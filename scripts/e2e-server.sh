#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard this SDK pins (PERMGUARD_CONTRACT) as one all-in-one process on loopback,
# its Data Plane and Control Plane on TLS, publishes a ledger `e2e/policies` of the tenant
# `application` that permits `User:alice` to `read` and nothing else, and waits until the Data
# Plane serves it. The Data Plane listens on 127.0.0.1:7443, or 7443 plus E2E_PORT_OFFSET when
# another server holds the usual ports; the Platform Plane on 11443 plus the offset.
#
# A release tag is downloaded; a commit is built beforehand, its binaries in E2E_PERMGUARD_BIN.
#
#   scripts/e2e-server.sh [<directory>]          serve in the background, publish, print the directory
#   scripts/e2e-server.sh serve <directory>      write the configuration and serve in the foreground
#   scripts/e2e-server.sh publish <directory>    publish the ledger to a server `serve` started
#   scripts/e2e-server.sh stop <directory>       stop the server the first form started
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
offset="${E2E_PORT_OFFSET:-0}"
port() { echo $(($1 + offset)); }
# The development identifiers config.local.yml gives its Planes; its administrator is the identity
# `administrator` of the tenant `administration`, proved by the Identity Source `local`.
control_plane="permguard://localhost/global/local/control-plane/local"
platform_plane="permguard://localhost/global/local/platform-plane"

binaries() {
  local work="$1"
  mkdir -p "$work/bin"
  if [[ "$pin" != v* ]]; then
    if [[ -z "${E2E_PERMGUARD_BIN:-}" ]]; then
      echo "PERMGUARD_CONTRACT pins the commit $pin: build it and name its binaries in E2E_PERMGUARD_BIN" >&2
      exit 1
    fi
    cp "$E2E_PERMGUARD_BIN/permguard-all-in-one" "$E2E_PERMGUARD_BIN/permguard" "$work/bin/"
    return
  fi
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform="Linux_x86_64" ;;
    Linux-aarch64) platform="Linux_arm64" ;;
    Darwin-arm64) platform="Darwin_arm64" ;;
    Darwin-x86_64) platform="Darwin_x86_64" ;;
    *) echo "no Permguard release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  for package in all_in_one cli; do
    curl -fsSL "https://github.com/permguard/permguard/releases/download/${pin}/permguard_${package}_${platform}.tar.gz" \
      | tar -xz -C "$work/bin"
  done
}

configure() {
  local work="$1"
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/crates/permguard-all-in-one/config.local.yml" \
    -o "$work/config.yml"
  for p in 5443 5444 5445 6443 7443 8443 9443 10443 11443; do
    perl -pi -e "s/(127\.0\.0\.1|localhost):${p}\b/\$1:$(port $p)/g" "$work/config.yml"
  done
  # The Control and Data Plane on TLS, each serving its own credential, which the CLI proves by its
  # URI SAN: a credential is presented over TLS only.
  python3 - "$work/config.yml" "$(port 6443)" "$(port 7443)" <<'PYTHON'
import re, sys
path, control, data = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
for plane, port, credential in (('controlPlane', control, 'control-plane'), ('dataPlane', data, 'data-plane')):
    tls = '      tls:\n        cert: tls/%s.pem\n        key: tls/%s.key\n' % (credential, credential)
    listener = re.compile(r'(%s:\n  public:\n    http:\n      enabled: true\n      addr: 127\.0\.0\.1:%s\n)'
                          r'(    grpc:\n      enabled: true\n      addr: 127\.0\.0\.1:%s\n)' % (plane, port, port))
    replaced, count = listener.subn(
        lambda m: m.group(1) + f'      public_url: "https://localhost:{port}"\n' + tls + m.group(2) + tls, text)
    if count != 1:
        sys.exit(f'{path}: no {plane} listener on {port} to put on TLS')
    text = replaced
open(path, 'w').write(text)
PYTHON
}

serve() {
  local work="$1"
  mkdir -p "$work"
  binaries "$work"
  configure "$work"
  cd "$work"
  exec env -u E2E_PERMGUARD_BIN -u E2E_PORT_OFFSET "$work/bin/permguard-all-in-one" "$work/config.yml"
}

publish() {
  local work="$1"
  local tls="$work/.volume/all-in-one/tls"
  local control="https://localhost:$(port 6443)"
  local data="https://localhost:$(port 7443)"
  local platform="https://localhost:$(port 11443)"
  for _ in $(seq 1 120); do
    if curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 \
      && curl -fsS --cacert "$tls/ca.pem" "$data/.well-known/permguard-pdp-v1-configuration" > /dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  # The development administrator, its certificate the credential, which the Identity Source
  # `local` vouches for; the catalog's commands name the Control Plane, a workspace's reach it
  # through its remote.
  ws() {
    PERMGUARD_CONFIG="$work/cli.yml" PERMGUARD_TLS_CA_FILE="$tls/ca.pem" \
      PERMGUARD_CREDENTIAL_CERT="$tls/administrator.pem" PERMGUARD_CREDENTIAL_KEY="$tls/administrator.key" \
      PERMGUARD_PLATFORM_ENDPOINT="$platform" PERMGUARD_PLATFORM_ANCHOR="$tls/ca.pem" PERMGUARD_PLATFORM="$platform_plane" \
      "$work/bin/permguard" "$@"
  }
  pg() { PERMGUARD_CONTROL_PLANE="$control_plane" PERMGUARD_CONTROL_PLANE_ENDPOINT="$control" ws "$@"; }
  pg authority identities permissions attach administrator --tenant administration --resource "$control_plane" \
    --permission "zone-manager@plane/control/*" \
    --permission "ledger-manager@plane/control/tenant/application/profile/native/*" \
    --permission "ledger-pusher@plane/control/tenant/application/profile/native/*" > /dev/null
  # The first call after a permission is attached may meet the token it revoked: it is dropped,
  # and the next asks a new one.
  pg zones create e2e > /dev/null 2>&1 || pg zones create e2e > /dev/null
  pg ledgers create policies --zone e2e > /dev/null
  mkdir -p "$work/ws"
  ws -w "$work/ws" init policies --language cedar > /dev/null
  cat > "$work/ws/cedar/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR
  local checkout=origin/tenants/application/profile/native/zones/e2e/ledgers/policies
  ws -w "$work/ws" remote add origin "$control_plane" --url "$control" > /dev/null
  # Its Host identity, pinned at first contact: the server this script started on loopback, whose
  # fingerprint the first contact names.
  local identity
  identity="$(ws -w "$work/ws" -o json --accept-identity sha256:unknown checkout "$checkout" 2>&1 >/dev/null \
    | grep -oE 'sha256:[0-9a-f]{64}' | head -1 || true)"
  ws -w "$work/ws" --accept-identity "$identity" checkout "$checkout" > /dev/null
  ws -w "$work/ws" apply -m "e2e policies" > /dev/null

  # Served once the Data Plane mirrored the ledger: alice's read is permitted.
  request='{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}'
  for _ in $(seq 1 120); do
    if curl -fsS --cacert "$tls/ca.pem" -X POST "$data/access/v1/evaluation" -H 'content-type: application/json' \
      -d "$request" 2>/dev/null | grep -q '"decision":true'; then
      echo "$work"
      return 0
    fi
    sleep 1
  done
  echo "the Data Plane never served the e2e ledger" >&2
  return 1
}

case "${1:-}" in
  stop)
    kill "$(cat "$2/server.pid")" 2>/dev/null || true
    ;;
  serve)
    serve "$2"
    ;;
  publish)
    publish "$2"
    ;;
  *)
    work="${1:-$(mktemp -d)}"
    mkdir -p "$work"
    (serve "$work" > "$work/server.log" 2>&1) &
    echo $! > "$work/server.pid"
    if ! publish "$work"; then
      echo "the server's log:" >&2
      tail -50 "$work/server.log" >&2
      exit 1
    fi
    ;;
esac
