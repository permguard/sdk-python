<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Python SDK

[![PyPI](https://img.shields.io/pypi/v/permguard)](https://pypi.org/project/permguard/)
[![ci](https://github.com/permguard/sdk-python/actions/workflows/sdk-python-ci.yml/badge.svg)](https://github.com/permguard/sdk-python/actions/workflows/sdk-python-ci.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-python/main/assets/readme/hero.png?v=2" alt="Permguard SDK for Python. Ask Permguard, from Python: the official Python client of the Permguard Policy Decision Point, Python 3.8 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a Python window opens a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official Python client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This SDK is how Python code asks: one synchronous client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-python/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your Python code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard Python SDK, one client with evaluate and evaluate_many, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or a permguard.Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The SDK needs Python 3.8 or newer, and is published on PyPI.

```bash
pip install permguard
```

With uv, `uv add permguard`; with Poetry, `poetry add permguard`.
It needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```python
from permguard import Action, Client, Entity, EvaluateRequest, Refusal

request = EvaluateRequest(
    zone="acme",
    ledger="main-ledger",
    subject=Entity(type="User", id="alice"),
    resource=Entity(type="Document", id="budget-2026"),
    action=Action(name="read"),
    request_id="example-1",
)

try:
    # grpc:// or grpcs:// speaks gRPC; http:// or https:// speaks JSON.
    with Client("grpc://localhost:7443") as client:
        response = client.evaluate(request)
except Refusal as refusal:
    raise SystemExit(f"refused: class={refusal.error_class} code={refusal.code} message={refusal.message}")

print("permitted:", response.decision)
```

The same program is in [examples/cmd](examples/cmd/check.py); set `PERMGUARD_PDP_URL` to point it at another data plane, and `PERMGUARD_DATA_PLANE` to its identifier to ask with the credential the environment names (see Credentials).

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Field              | What it says                                                            |
| ------------------ | ----------------------------------------------------------------------- |
| `tenant`           | the tenant the zone belongs to; `application` when left out             |
| `zone`, `ledger`   | the ledger whose policies decide, in its zone                           |
| `profile`          | the profile of the ledger's manifest that selects the partitions to run |
| `subject`          | who asks: a type and an id, with optional properties                    |
| `resource`         | what is acted on: a type and an id, with optional properties            |
| `action`           | what is done: a name, with optional properties                          |
| `context`          | any other fact the policies read, as a JSON object                      |
| `partition_inputs` | runtime data for the partitions of the profile, see below               |
| `request_id`       | your id for the call, given back in the answer                          |
| `request_nonce`    | asks for a signed response, see below                                   |

### The answer

A deny is not an exception: it is a successful response whose `decision` is `False`.
Validation, authorization, availability and server failures raise `permguard.Refusal`, with their stable `error_class` and `code`.
A data plane that does not answer in time raises class `unavailable` and code `timeout`, one that cannot be reached class `unavailable` and code `connect_failed`, the same on HTTP and gRPC.
Cannot be reached means it never answered: a refused, reset or closed connection, an answer cut short, a name that does not resolve, or a TLS handshake that fails.
A `context` or properties that are not a JSON object raise before the call with class `validation` and code `payload_malformed`.

Each decision's `context.evidence` says how the plane recorded it: its `mode`, its `status` and, once recorded, its `record_id` and `position`.
A request that sets `request_nonce` (base64url without padding, 16 to 64 bytes) asks for a signed response, and the answer carries the plane's `attestation`: the plane signs only for an authenticated caller, and refuses with `unauthenticated` rather than answer unsigned.
A set nonce is sent as it is on both transports, even an empty one, which the plane refuses rather than take for none; so are an empty `profile` and an empty evaluation `request_id`.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares:

```python
from permguard import PartitionInput

request.partition_inputs["cedar"] = PartitionInput(
    type="permguard.cedar.entities.v1",
    data=[
        {
            "uid": {"type": "Team", "id": "engineering"},
            "attrs": {"active": True},
            "parents": [],
        }
    ],
)
```

The key selects a partition the profile already declares.
The input `type` is checked against that declaration; it does not select a runtime.

## Many evaluations at once

Set the defaults on the request, list the `evaluations`, and call `evaluate_many`:

```python
from permguard import (
    Action,
    Entity,
    EvaluateRequest,
    Evaluation,
    EvaluationOptions,
    EvaluationsSemantic,
)

response = client.evaluate_many(
    EvaluateRequest(
        zone="acme",
        ledger="main-ledger",
        subject=Entity(type="User", id="alice"),
        evaluations=[
            Evaluation(
                resource=Entity(type="Document", id="budget-2026"),
                action=Action(name="read"),
                request_id="read",
            ),
            Evaluation(
                resource=Entity(type="Document", id="budget-2026"),
                action=Action(name="update"),
                request_id="update",
            ),
        ],
        options=EvaluationOptions(
            evaluations_semantic=EvaluationsSemantic.EXECUTE_ALL,
        ),
    )
)
```

Each evaluation inherits what it does not set from the request.

## Endpoints and options

| Endpoint   | Transport                                      |
| ---------- | ---------------------------------------------- |
| `http://`  | JSON over HTTP                                 |
| `https://` | JSON over HTTPS                                |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`        |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS |

```python
with Client("https://pdp.example.com", timeout=5.0, ca_file="/etc/acme/ca.pem") as client:
    configuration = client.get_configuration()
```

An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.

| Keyword             | Sets                                                                                                                     |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `resource`          | the data plane's identifier, the destination of every token; required with a credential, never taken from the server     |
| `credentials`       | the one credential the client signs in with, see Credentials                                                             |
| `platform_endpoint` | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                 |
| `ca_file`           | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise     |
| `expect_identifier` | `https://` only: the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch`          |
| `timeout`           | the timeout of every call, in seconds, 5 by default                                                                      |
| `headers`           | static headers, also sent as gRPC metadata; never `authorization` or `dpop`                                              |

Every call also takes its own `timeout`.
`get_configuration` reads the data plane's discovery document.
The client reuses its HTTP connection or gRPC channel: use it as a context manager, or call `close()`.
A server is trusted by its DNS name, under `ca_file` or the system's authorities.
`ca_file` refuses, with `usage` when the client is built, a file holding a certificate that does not read or an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of an attestation CA.
With `expect_identifier=True` its certificate must also name `resource` as its one URI SAN, checked on the connection before anything is sent, so a decision is proved to come from that Plane; any other is refused with class `conflict` and code `identity_mismatch`.
It needs `https://`: grpcio does its TLS itself and shows a client no peer certificate, so over `grpcs://` it is refused, `usage`, rather than checked on a handshake other than the channel's.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`, `grpc_proxy`): a connection is what its listener's profile, its attestation and its DPoP nonce belong to.

## Credentials

A data plane in production admits a call only with an access token of its partition's Authority Plane, for that data plane, whose `authorization_details` give `decision.evaluate` on the ledger's zone.
The SDK reads a credential, gets the token for the data plane you name itself, renews it when a third of its lifetime is left, and proves on every call that it holds the token's key.

```python
from permguard import Client, Credentials

with Client(
    "grpcs://dp-01.billing.acme.internal:7443",
    resource="permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
    credentials=Credentials.from_env(),
) as client:
    response = client.evaluate(request)
```

`resource` is the data plane's identifier: the SDK asks every token for it and never takes it from what the server says.
`Credentials.from_env()` takes the one credential the environment names, and refuses none or more than one:

| Credential  | Environment                                                             | In code                                              |
| ----------- | ----------------------------------------------------------------------- | ---------------------------------------------------- |
| Access key  | `PERMGUARD_SECRET_KEY_FILE`: the key file `authority keys create` wrote | `Credentials.from_secret_key_file(path)`             |
| Certificate | `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE`                     | `Credentials.from_files(cert=..., key=...)`          |
| SPIFFE      | `SPIFFE_ENDPOINT_SOCKET`: the Workload API                              | `Credentials.from_spiffe(socket, spiffe_id=...)`     |
| Token       | none: a token given by the caller, never renewed                        | `Credentials.from_token(token)`                      |

These are the only variables the SDK reads, the same in every Permguard SDK: a SPIFFE ID is named in code, `Credentials.from_spiffe(socket, spiffe_id=...)`, when the socket gives more than one SVID.
A secret key file or a private key is read only as the Permguard CLI reads its secret key file: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A given token is an access key's bearer for one data plane: it must be an access token (`typ` `at+jwt`) without `cnf`, whose `aud` is the `resource`, which is required with it; any other is refused before anything is sent.
Every credential but a given token also needs the Platform Plane, `PERMGUARD_PLATFORM_ENDPOINT` or the client's `platform_endpoint`, where the SDK reads which Authority Plane to ask and the issuer its tokens carry, at start and every five minutes.

The access key file is the one `permguard authority keys create` writes, an `access_key:` line and a `secret_key:` line.
Files are read again when they change, an SVID once half its validity has passed: a new certificate gets a new token, shown on a new connection.

A certificate or an SVID is always offered on the wire, and the token takes the profile of the listener, learnt from the handshake:

| Listener                                | Token                     | Sent as                                                           |
| --------------------------------------- | ------------------------- | ----------------------------------------------------------------- |
| TLS                                     | `cnf.jkt`, `DPoP`         | `Authorization: DPoP <token>` and a `DPoP` proof of each request  |
| mTLS: it asks for a client certificate  | `cnf.x5t#S256`, `Bearer`  | `Authorization: Bearer <token>`, beside the same certificate      |

An access key reaches TLS listeners only, with a bearer token, unless its Authority Plane binds every token: then the SDK binds it to a key of its own, kept in memory.
Toward an mTLS listener it is refused with `tls_client_certificate_required`.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, in [contracts/vectors](contracts/vectors): an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.

`Credentials.from_token(token)` sends a token you got elsewhere as it is, never renewed: a bearer, so an access key's token only, toward a TLS listener.
A credential is presented over TLS only: `https://` or `grpcs://`.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs none.

## Identifiers, references and selectors

`permguard.Identifier`, `Prefix`, `Reference`, `Resource` and `Selector` read and write Permguard's names in their one canonical form, the resources of a Control or Data Plane in the resource profile `native`:

```python
from permguard import Reference, Selector, Resource

ledger = Reference.parse(
    "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release"
)
zone = Selector.parse("plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*")
zone.covers(Resource("data", "application", "0198f2aa-0000-7000-8000-000000000010"))  # True
```

Any other spelling, another profile, none where a zone follows, or `profile/*`, raises `Refusal` with class `validation` and code `invalid_argument`, or `invalid_selector` for a selector: never normalised, never read as `native`.
The tests read Permguard's shared vectors, [contracts/vectors](contracts/vectors).

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor release.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `proto/`, and its shared vectors of identifiers, selectors and DPoP proofs and its registry of stable codes, in `contracts/`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, with a certificate and with an access key.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `request_nonce`, and the answer carries the plane's `attestation` and each decision's `context.evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```bash
hatch run protoc
hatch run dev
hatch -e lint run all
hatch build
```

`proto/permguard/data/v1/pdp.proto` and `contracts/vectors/` are copies of the Permguard `PERMGUARD_CONTRACT` names; `bash scripts/check-contract.sh` checks them, and the bindings are regenerated with grpcio-tools 1.70.0 whenever the proto changes.
`bash scripts/e2e-server.sh` starts that Permguard with a ledger the end-to-end tests ask, a release downloaded, a commit from the binaries `E2E_PERMGUARD_BIN` names, and prints its directory.
Then `E2E_DIR=<directory> E2E_HTTP=https://localhost:7443 E2E_GRPC=grpcs://localhost:7443 E2E_PLATFORM=https://localhost:11443 python -m pytest -q e2e`; `E2E_PORT_OFFSET` moves every port when another server holds them.

A release tag publishes to PyPI.
The package version is read from `permguard/__about__.py` and set from the release tag.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Python and the Python logos are trademarks of the Python Software Foundation, shown only to name the language this SDK is for.
