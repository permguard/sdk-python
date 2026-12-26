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

The same program is in [examples/cmd](examples/cmd/check.py); set `PERMGUARD_PDP_URL` to point it at another data plane, and `PERMGUARD_DATA_PLANE` to its identifier to ask with the credential the environment names (see Credential).

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.

### The request

| Field              | What it says                                                            |
| ------------------ | ----------------------------------------------------------------------- |
| `tenant`           | the tenant the zone belongs to; `platform` when left out                |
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
| `credential`        | the one credential the client proves who it is with, see Credential                                                      |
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
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of the CA of an `x509` Identity Source.
With `expect_identifier=True` its certificate must also name `resource` as its one URI SAN, checked on the connection before anything is sent, so a decision is proved to come from that Plane; any other is refused with class `conflict` and code `identity_mismatch`.
It needs `https://`: grpcio does its TLS itself and shows a client no peer certificate, so over `grpcs://` it is refused, `usage`, rather than checked on a handshake other than the channel's.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`, `grpc_proxy`): a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

## Credential

A data plane in production admits a call only with an access token of its partition's Authority Plane, for that data plane, whose `authorization_details` give `decision.evaluate` on the ledger's zone.
The client asks its credential for that token, holds it, asks again when a third of its lifetime is left, and proves on every call that it holds the token's key.

```python
from permguard import Client, Credential

with Client(
    "grpcs://dp-01.billing.acme.internal:7443",
    resource="permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    credential=Credential.from_env(),
) as client:
    response = client.evaluate(request)
```

`resource` is the data plane's identifier: the SDK asks every token for it and never takes it from what the server says.
`Credential.from_env()` takes the one credential the environment names, and refuses none or more than one, naming the variables:

| Credential  | Environment                                                                                          | In code                                                                    |
| ----------- | ---------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Certificate | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`; `PERMGUARD_CREDENTIAL_CHAIN`, intermediates | `Credential.from_files(cert=..., key=..., chain=...)`                      |
| SPIFFE      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`; `PERMGUARD_CREDENTIAL_SPIFFE_ID` when it gives several SVIDs   | `Credential.from_spiffe(socket, spiffe_id=...)`                            |
| JWT         | `PERMGUARD_CREDENTIAL_JWT_FILE`: a JWT of an `oidc` Identity Source, read again for each token       | `Credential.from_jwt_file(path)`, `Credential.from_jwt_provider(provider)` |
| Token       | none: a token given with the key it is bound to, never renewed                                       | `Credential.from_token(token, key=ProofKey)`, `(token, cert=Certificate)`  |

These are the variables every Permguard SDK, the CLI and a Host read for a credential.
`SPIFFE_ENDPOINT_SOCKET` alone names none; `Credential.from_spiffe()` reads it only when the code names no socket.
A private key or a JWT file is read only as the Permguard CLI reads its own: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A credential that exchanges at the token endpoint, a certificate, an SVID or a JWT, also needs the Platform Plane, `PERMGUARD_PLATFORM_ENDPOINT` or the client's `platform_endpoint`, where the SDK reads which Authority Plane to ask and the issuer its tokens carry, at start and every five minutes; without it, the first token asked is refused `usage`, naming both.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.

Files are read when the credential is made, so a missing or wrong one is refused at start, and again when they change, an SVID once half its validity has passed: a new certificate gets a new token, shown on a new connection.
While what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.
At the token endpoint a certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, and an SVID's its SPIFFE ID.
A certificate an external PKI names by its own names alone, DNS names or a URI of its own, carries no Permguard ID: it is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused when the credential is made: a credential proves one.
A certificate or an SVID is always offered on the wire, and the token takes the profile of the listener, learnt from the handshake:

| Listener                               | Token                    | Sent as                                                          |
| -------------------------------------- | ------------------------ | ---------------------------------------------------------------- |
| TLS                                    | `cnf.jkt`, `DPoP`        | `Authorization: DPoP <token>` and a `DPoP` proof of each request |
| mTLS: it asks for a client certificate | `cnf.x5t#S256`, `Bearer` | `Authorization: Bearer <token>`, beside the same certificate     |

A JWT has no certificate to show: it is presented at the token endpoint as a client assertion with a DPoP proof, and its token is `DPoP`, bound to an EC P-256 key the SDK makes in memory.
It reaches TLS listeners only: toward an mTLS listener it is refused with `tls_client_certificate_required`, before anything is asked or sent.
A JWT is spent at the token endpoint, so the file or the provider is asked again for each token; one already used is refused `invalid_client`, a JWT to replace.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, in [contracts/vectors](contracts/vectors): an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.

`Credential.from_token(token, key=...)` sends a `DPoP` token you got elsewhere, `key` the `ProofKey` its `cnf.jkt` names, with a proof of each request; `Credential.from_token(token, cert=...)` sends a certificate-bound one beside `cert`, the `Certificate` with its key, toward listeners that ask for one.
Both are objects in memory, never a file's path: where a key comes from, a file, a vault or a hardware module, is yours, and `ProofKey.from_pem(key_pem)` and `Certificate.from_pem(chain_pem, key_pem)` read a PEM you hold:

```python
from permguard import Certificate, Credential, ProofKey

with open('given.key', 'rb') as key:
    credential = Credential.from_token(token, key=ProofKey.from_pem(key.read()))
with open('orders.pem', 'rb') as chain, open('orders.key', 'rb') as key:
    credential = Credential.from_token(token, cert=Certificate.from_pem(chain.read(), key.read()))
```

A token given is never renewed: it is refused `usage` when it is given unless it is an access token (`typ` `at+jwt`) bound to the key given, with an `exp` and an `aud`, a string or an array of one.
Before anything is sent, one for another `resource` is refused `usage`, a certificate-bound one toward a TLS listener `usage`, and an expired one `unauthenticated`: no token travels without its key.
A credential is presented over TLS only: `https://` or `grpcs://`.
The development configurations Permguard ships grant `decision.evaluate` to everybody, so the quick start needs none.

### A credential of your own

`Credential` is an abstract class, and a package of your own adds a credential by subclassing it, for an Authority Plane of another product or a cloud's workload identity, with no change to the SDK.
The client asks it three questions:

| Method           | The client asks                                                                                         |
| ---------------- | ------------------------------------------------------------------------------------------------------- |
| `certificate()`  | the `Certificate` to show on each new connection, `Certificate.from_pem(chain, key)`; `None` for none   |
| `proof_key()`    | the `ProofKey` its DPoP proofs are signed with, `ProofKey.generate()` for a key made in memory          |
| `token(request)` | a `Token` for `request.resource`, bound as `request.binding` asks, `TokenRequest.DPOP` or `CERTIFICATE` |

A `Token` is its `value`, its `type`, `Token.DPOP` or `Token.BEARER`, its `expires_at` in seconds since the epoch, and `bound`, the thumbprint it is bound to: the proof key's `jkt` for `DPoP`, the certificate's `x5t#S256` for `Bearer`.
The client refuses a token of another type or bound to another key, `unauthenticated`, and never sends it; it holds the token, renews it when a third of its lifetime is left, never past the certificate's end, and drops it when a Plane refuses it.
While the Authority Plane is unavailable, a refusal of class `unavailable`, the token held serves until it ends; any other failure to get a new one drops it.
`request.endpoint` exchanges at the token endpoint of the Authority Plane the Platform Plane names, as the built-ins do: `exchange_certificate()` with the certificate the connection shows, `exchange_assertion(jwt)` with a JWT and a DPoP proof of the proof key.

An example, written here only: a workload whose platform hands it a JWT of an `oidc` Identity Source over a local endpoint.

```python
import urllib.request
from typing import Optional

from permguard import Certificate, Credential, ProofKey, Token, TokenRequest


class HandedJwt(Credential):
    """A JWT the platform hands this workload at a local endpoint, exchanged at the Authority Plane
    for a token bound to a key it makes once."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._key = ProofKey.generate()

    def certificate(self) -> Optional[Certificate]:
        return None

    def proof_key(self) -> ProofKey:
        return self._key

    def token(self, request: TokenRequest) -> Token:
        # A JWT is spent at the token endpoint: one asked of the platform for each token.
        with urllib.request.urlopen(self._url, timeout=5) as answer:
            jwt = answer.read(64 * 1024).decode('ascii').strip()
        return request.endpoint.exchange_assertion(jwt)
```

`Client(..., credential=HandedJwt('http://127.0.0.1:8080/jwt'))` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.

## Permguard IDs, references and selectors

`permguard.PermguardId`, `PermguardIdPrefix`, `Name`, `Tenant`, `Kind`, `ObjectKind`, `Scope`, `Reference`, `Resource` and `Selector` read and write Permguard's names in their one canonical form, the resources of a Control or Data Plane in the resource profile `native`.
A Permguard ID is `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`: the tenant `platform` or an Account ID of 16 digits, a singleton Plane never named, every instance always named, and a name a UUID v7 or a chosen name.
Every constructor takes a `Tenant`, a `Kind`, an `ObjectKind` and a `Name`, each read in its one spelling with its `parse` or taken from its constants, so a part that was never checked cannot be written: a plain `str` raises `TypeError`.

```python
from permguard import Kind, Name, ObjectKind, PermguardId, PermguardIdPrefix, Reference, Resource, Scope, Selector, Tenant

scope = Scope("acme.com", "global", "eu-west-1")
data_plane = PermguardId.instance(scope, Tenant.PLATFORM, Kind.DATA_PLANE, Name.parse("billing-dp-01"))
billing = PermguardId.pool_object(scope, Tenant.PLATFORM, Name.parse("default"), ObjectKind.WORKLOAD, Name.parse("billing"))
billing.to_spiffe()  # 'spiffe://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing'

# Every Control Plane of an Account ID, never written by hand.
control_planes = PermguardIdPrefix.for_instances(scope, Tenant.parse("1048293746102938"), Kind.CONTROL_PLANE)
str(control_planes)  # 'permguard://acme.com/global/eu-west-1/1048293746102938/control-plane/'

ledger = Reference.parse(
    "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release"
)
zone = Selector.parse("plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*")
zone.covers(Resource("data", "platform", "0198f2aa-0000-7000-8000-000000000010"))  # True
```

A prefix is made with `for_scope`, `for_tenant`, `for_instances`, `for_pool` or `for_pool_objects`, and reads back its `region`, `tenant`, `kind`, `pool` and `object_kind`, each `None` where the prefix stops before it.
`for_instances` refuses a singleton's kind, below which nothing lies, with the reason `covers_nothing`, and a kind only `platform` has under an Account ID with `platform_kind`.
A `Reference` is read with `parse` or made from its parts, the Plane's `PermguardId`, a `Tenant`, then the zone, the ledger and the ref, and refused as its text would be.
The SDK never generates a name: a UUID v7 is generated once, by the server that creates the resource.

Any other spelling, another profile, none where a zone follows, or `profile/*`, raises `Refusal` with class `validation` and code `invalid_argument`, or `invalid_selector` for a selector: never normalised, never read as `native`.
A Permguard ID, a prefix, a reference, a name or a SPIFFE ID refused names its `reason`, the stable token of Permguard's vectors, such as `no_tenant` for the form before Permguard IDs.
Every kind and object kind of the grammar is read, Enterprise's included; which a Plane serves is the Plane's.
The tests read Permguard's shared vectors, [contracts/vectors](contracts/vectors).

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor release.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `proto/`, and its shared vectors of identifiers, selectors and DPoP proofs and its registry of stable codes, in `contracts/`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane over HTTP and gRPC, without a credential and with a certificate, its administrator's permissions attached with the CLI's `permguard authority identities permissions attach`.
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
`bash scripts/e2e-server.sh` starts that Permguard from its `config.local-tls.yml`, every Plane over TLS, with a ledger the end-to-end tests ask, a release downloaded, a commit from the binaries `E2E_PERMGUARD_BIN` names, and prints its directory.
Then `E2E_DIR=<directory> E2E_HTTP=https://localhost:7443 E2E_GRPC=grpcs://localhost:7443 E2E_PLATFORM=https://localhost:11443 python -m pytest -q e2e`; `E2E_PORT_OFFSET` moves every port when another server holds them.

A release tag publishes to PyPI.
The package version is read from `permguard/__about__.py` and set from the release tag.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Python and the Python logos are trademarks of the Python Software Foundation, shown only to name the language this SDK is for.
