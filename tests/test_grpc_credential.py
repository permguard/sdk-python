# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The credential over gRPC, and an SVID from the SPIFFE Workload API (req1-iam-community.md SDKs,
Token profiles, What a Plane checks: the DPoP proof as `dpop` metadata with the Permguard profile's
`htu`, one retry on `use_dpop_nonce`; SEC-004, SEC-017)."""

from __future__ import annotations

import os
import shutil
import tempfile
from concurrent import futures
from typing import Any, Dict, Iterator, List, Tuple

import grpc
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard import Client, Credential, EvaluateRequest, Refusal
from permguard.data.v1 import pdp_pb2, pdp_pb2_grpc
from tests._planes import (
    BILLING,
    DATA_PLANE,
    ORDERS,
    Authority,
    Planes,
    claims_of,
    jwt_of,
    key_pem,
    pem,
    verify_proof,
    x5t,
)

SVID = 'spiffe://localhost/ns/checkout/sa/checkout'


class DataPlane(pdp_pb2_grpc.PolicyDecisionPointServicer):
    """A Data Plane's gRPC listener: the token checked against the proof or the certificate."""

    def __init__(self, port: List[int], nonce: str = 'n-1') -> None:
        self.port = port
        self.nonce = nonce
        self.seen: List[Dict[str, Any]] = []

    def Evaluate(self, request: pdp_pb2.EvaluateRequest, context: grpc.ServicerContext) -> pdp_pb2.EvaluateResponse:
        metadata = dict(context.invocation_metadata())
        peer = context.auth_context().get('x509_pem_cert')
        der = x509.load_pem_x509_certificate(peer[0]).public_bytes(serialization.Encoding.DER) if peer else None
        authorization = metadata.get('authorization', ' ')
        scheme, _, token = authorization.partition(' ')
        self.seen.append({'scheme': scheme, 'token': token, 'peer': der, 'proof': metadata.get('dpop')})
        if scheme == 'DPoP':
            url = f'https://localhost:{self.port[0]}/permguard.data.v1.PolicyDecisionPoint/Evaluate'
            checked = verify_proof(metadata['dpop'], 'POST', url, token)
            assert claims_of(token)['cnf'] == {'jkt': checked['jkt']}
            if checked.get('nonce') != self.nonce:
                context.set_trailing_metadata((('permguard-error-code', 'use_dpop_nonce'), ('dpop-nonce', self.nonce)))
                context.abort(grpc.StatusCode.UNAUTHENTICATED, 'use the nonce')
        else:
            assert scheme == 'Bearer' and der is not None
            assert claims_of(token)['cnf'] == {'x5t#S256': x5t(der)}
        return pdp_pb2.EvaluateResponse(decision=True, request_id=request.request_id)


@pytest.fixture
def planes(tmp_path: Any) -> Iterator[Planes]:
    held = Planes(Authority(str(tmp_path)))
    try:
        yield held
    finally:
        held.close()


def _serve(authority: Authority, mutual: bool) -> Tuple[grpc.Server, DataPlane, int]:
    certificate, key = authority.server
    port: List[int] = [0]
    plane = DataPlane(port)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    pdp_pb2_grpc.add_PolicyDecisionPointServicer_to_server(plane, server)  # type: ignore[no-untyped-call]
    credentials = grpc.ssl_server_credentials(
        [(key_pem(key), pem(certificate))],
        root_certificates=pem(authority.certificate) if mutual else None,
        require_client_auth=mutual,
    )
    port[0] = server.add_secure_port('127.0.0.1:0', credentials)
    server.start()
    return server, plane, port[0]


def _ask() -> EvaluateRequest:
    return EvaluateRequest(zone='z', ledger='l', request_id='r1')


@pytest.mark.parametrize('mutual', [False, True])
def test_a_certificate_over_grpc_takes_the_listeners_profile(planes: Planes, mutual: bool) -> None:
    """A gRPC channel learns its listener's profile from a handshake of its own: toward TLS a `jkt`
    token sent as `DPoP` with a proof as `dpop` metadata, the replica's nonce asked once per
    channel; toward mTLS an `x5t#S256` token beside the same certificate."""
    cert, key = planes.authority.credential('orders')
    credential = Credential.from_files(cert=cert, key=key)
    server, plane, port = _serve(planes.authority, mutual)
    try:
        with Client(
            f'grpcs://localhost:{port}',
            resource=DATA_PLANE,
            credential=credential,
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
        ) as client:
            assert client.evaluate(_ask()).decision
            assert client.evaluate(_ask()).decision
    finally:
        server.stop(grace=None).wait(timeout=5)
    schemes = [seen['scheme'] for seen in plane.seen]
    assert schemes == (['Bearer', 'Bearer'] if mutual else ['DPoP', 'DPoP', 'DPoP'])
    assert len(planes.token_asks) == 1 and planes.token_asks[0]['form']['client_id'] == ORDERS
    assert ('proof' in planes.token_asks[0]) is not mutual


def test_a_jwt_over_grpc_takes_a_dpop_token_toward_tls_and_never_reaches_mtls(planes: Planes) -> None:
    """Who can use mTLS: a JWT of an `oidc` source is exchanged with a DPoP proof and its token proved
    by `dpop` metadata toward a TLS listener; toward an mTLS one it has no certificate to show, and is
    refused before anything is asked or sent."""
    credential = Credential.from_jwt_provider(lambda: jwt_of({'sub': 'pipeline/billing'}))
    for mutual in (False, True):
        server, plane, port = _serve(planes.authority, mutual)
        try:
            with Client(
                f'grpcs://localhost:{port}',
                resource=DATA_PLANE,
                credential=credential,
                ca_file=planes.authority.ca_file,
                platform_endpoint=planes.platform.url,
            ) as client:
                if mutual:
                    with pytest.raises(Refusal) as caught:
                        client.evaluate(_ask())
                    assert caught.value.code == 'tls_client_certificate_required'
                    assert not plane.seen and len(planes.token_asks) == 1
                else:
                    assert client.evaluate(_ask()).decision
                    assert [seen['scheme'] for seen in plane.seen] == ['DPoP', 'DPoP']
                    assert claims_of(plane.seen[-1]['token'])['sub'] == BILLING
                    assert planes.token_asks[0]['proof']['jkt'] == credential.proof_key().jkt
        finally:
            server.stop(grace=None).wait(timeout=5)


def _field(number: int, data: bytes) -> bytes:
    """A length-delimited protobuf field."""
    length, encoded = len(data), b''
    while True:
        byte = length & 0x7F
        length >>= 7
        encoded += bytes([byte | (0x80 if length else 0)])
        if not length:
            break
    return bytes([number << 3 | 2]) + encoded + data


class WorkloadApi:
    """A SPIFFE agent's Workload API on a Unix socket, answering `FetchX509SVID`."""

    def __init__(self, svids: List[Tuple[str, bytes, bytes]]) -> None:
        self.svids = svids
        self.asked: List[Dict[str, str]] = []
        self.directory = tempfile.mkdtemp(prefix='pg')
        self.socket = f'unix://{self.directory}/agent.sock'
        self.server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
        handler = grpc.unary_stream_rpc_method_handler(
            self._fetch, request_deserializer=lambda data: data, response_serializer=lambda data: data
        )
        self.server.add_generic_rpc_handlers(
            (grpc.method_handlers_generic_handler('SpiffeWorkloadAPI', {'FetchX509SVID': handler}),)
        )
        self.server.add_insecure_port(self.socket)
        self.server.start()

    def _fetch(self, _request: bytes, context: grpc.ServicerContext) -> Iterator[bytes]:
        self.asked.append(dict(context.invocation_metadata()))
        # An unknown field beside the SVIDs, as a newer agent may send: skipped.
        yield b''.join(
            _field(1, _field(1, spiffe_id.encode()) + _field(2, chain) + _field(3, key) + b'\x48\x01')
            for spiffe_id, chain, key in self.svids
        ) + _field(3, b'federated')

    def close(self) -> None:
        self.server.stop(grace=None).wait(timeout=5)
        shutil.rmtree(self.directory, ignore_errors=True)


def _svid(authority: Authority, spiffe_id: str) -> Tuple[str, bytes, bytes]:
    certificate, key = authority.issue(uris=(spiffe_id,))
    der = serialization.Encoding.DER
    chain = certificate.public_bytes(der) + authority.certificate.public_bytes(der)
    return spiffe_id, chain, key.private_bytes(der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def test_an_svid_from_the_workload_api_is_the_credential(planes: Planes) -> None:
    """SDKs, SPIFFE: the X.509-SVID the Workload API gives is shown at `/token` and on the wire."""
    api = WorkloadApi([_svid(planes.authority, SVID)])
    try:
        credential = Credential.from_spiffe(api.socket)
        with Client(
            planes.mtls.url,
            resource=DATA_PLANE,
            credential=credential,
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
        ) as client:
            assert client.evaluate(_ask()).decision
            assert client.evaluate(_ask()).decision
    finally:
        api.close()
    assert api.asked[0].get('workload.spiffe.io') == 'true'
    assert len(api.asked) == 1, 'held until half its validity has passed'
    assert planes.token_asks[0]['form']['client_id'] == SVID
    seen = planes.data_seen.requests[0]
    assert claims_of(seen['authorization'].split(' ', 1)[1])['cnf'] == {'x5t#S256': x5t(seen['peer'])}


def test_the_workload_api_gives_the_one_svid_named(planes: Planes) -> None:
    other = 'spiffe://localhost/ns/checkout/sa/other'
    api = WorkloadApi([_svid(planes.authority, SVID), _svid(planes.authority, other)])
    try:
        several = Credential.from_spiffe(api.socket)
        with pytest.raises(Refusal) as caught:
            several.certificate()
        assert caught.value.code == 'usage' and 'gives 2 SVIDs' in caught.value.message
        named = Credential.from_spiffe(api.socket, spiffe_id=other).certificate()
        assert named is not None and named.identifier == other
    finally:
        api.close()
    assert os.path.basename(api.socket) == 'agent.sock'
