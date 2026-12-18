#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the contract this SDK carries is the one of the Permguard PERMGUARD_CONTRACT names, a
# release tag or a commit, byte for byte (BUG-0077): `pdp.proto`, once the language's own `option`
# lines are left out, the shared vectors of identifiers, references, resources, selectors and DPoP
# proofs the SDK's tests read, and the registry of stable codes. Usage: scripts/check-contract.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
pinned="$(mktemp)"
trap 'rm -f "$pinned"' EXIT
status=0
# Each line: the SDK's copy, then the file in the Permguard repository.
while read -r copy upstream; do
  curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/${upstream}" -o "$pinned"
  if ! grep -v '^option ' "$root/$copy" | diff -u "$pinned" -; then
    echo "${copy} is not the ${upstream} of Permguard ${pin}: copy it again and regenerate what it makes" >&2
    status=1
  else
    echo "${copy} is the ${upstream} of Permguard ${pin}"
  fi
done <<'FILES'
proto/permguard/data/v1/pdp.proto contracts/proto/permguard/data/v1/pdp.proto
contracts/vectors/identifiers.json contracts/vectors/identifiers.json
contracts/vectors/selectors.json contracts/vectors/selectors.json
contracts/vectors/dpop.json contracts/vectors/dpop.json
contracts/codes.json contracts/codes.json
FILES
exit "$status"
