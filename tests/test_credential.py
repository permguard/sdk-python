# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The credential, the token and the wire: the client asks its credential for the certificate it
shows, the key its proofs are signed with and a token of the listener's profile for the Data Plane
it names, holds the token, asks again ahead of its end, and proves its key on every call
(req1-iam-community.md SDKs, Token profiles, What a Plane checks, Present the JWT at `/token`; D31;
SEC-004, SEC-017, SEC-020)."""

from __future__ import annotations

import datetime as dt
import os
import socket
import threading
import time
from typing import Any, Dict, Iterator, List, Optional, Tuple

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from permguard import (
    Certificate,
    Client,
    Credential,
    EvaluateRequest,
    ProofKey,
    Refusal,
    Token,
    TokenRequest,
)
from permguard._dpop import thumbprint
from permguard._platform import Platform
from permguard.credential import platform_endpoint_of
from tests._planes import (
    AUTHORITY,
    BILLING,
    DATA_PLANE,
    ISSUER,
    ORDERS,
    Authority,
    Planes,
    claims_of,
    jwt_of,
    key_pem,
    pem,
    token_of,
    verify_proof,
    x5t,
)

PLATFORM = {'PERMGUARD_PLATFORM_ENDPOINT': 'https://platform.localhost:11443'}
NO_AUDIENCE = 'the token given names no `aud`, the one Plane it is for: a string, or an array of one'


@pytest.fixture
def authority(tmp_path: Any) -> Authority:
    return Authority(str(tmp_path))


@pytest.fixture
def planes(authority: Authority) -> Iterator[Planes]:
    held = Planes(authority)
    try:
        yield held
    finally:
        held.close()


def _ask() -> EvaluateRequest:
    return EvaluateRequest(zone='z', ledger='l', request_id='r1')


def _refused(call: Any) -> Refusal:
    with pytest.raises(Refusal) as caught:
        call()
    return caught.value


def _client(planes: Planes, credential: Credential, listener: str = 'tls', **kwargs: Any) -> Client:
    server = planes.tls if listener == 'tls' else planes.mtls
    return Client(
        server.url,
        resource=DATA_PLANE,
        credential=credential,
        ca_file=planes.authority.ca_file,
        platform_endpoint=planes.platform.url,
        **kwargs,
    )


def _files(planes: Planes, name: str = 'orders', **kwargs: Any) -> Credential:
    cert, key = planes.authority.credential(name, **kwargs)
    return Credential.from_files(cert=cert, key=key)


def _proof_key() -> ProofKey:
    """A proof key read from its PEM, as a caller that keeps it in a file, a vault or a hardware module
    reads it before giving it with a token."""
    return ProofKey.from_pem(key_pem(ec.generate_private_key(ec.SECP256R1())))


def _jwt_file(authority: Authority, subject: str = 'pipeline/billing', mode: int = 0o600) -> str:
    return authority.write('billing.jwt', jwt_of({'iss': 'https://idp.localhost', 'sub': subject}).encode(), mode)


# The credential, from the environment.


def test_from_env_takes_the_one_credential_the_environment_names(authority: Authority) -> None:
    cert, key = authority.credential('orders')
    chain = authority.write('chain.pem', pem(authority.certificate), 0o644)
    jwt = _jwt_file(authority)
    files = Credential.from_env({**PLATFORM, 'PERMGUARD_CREDENTIAL_CERT': cert, 'PERMGUARD_CREDENTIAL_KEY': key})
    assert repr(files) == f'Credential(cert={cert!r})' and files.certificate().client_id == ORDERS  # type: ignore[union-attr]
    chained = Credential.from_env(
        {'PERMGUARD_CREDENTIAL_CERT': cert, 'PERMGUARD_CREDENTIAL_KEY': key, 'PERMGUARD_CREDENTIAL_CHAIN': chain}
    )
    shown = chained.certificate()
    assert shown is not None and len(x509.load_pem_x509_certificates(shown.chain_pem)) == 3, 'certificate, CA, chain'
    spiffe = Credential.from_env(
        {
            'PERMGUARD_CREDENTIAL_SPIFFE_SOCKET': 'unix:///run/spire/agent.sock',
            'PERMGUARD_CREDENTIAL_SPIFFE_ID': 'spiffe://acme.com/ns/checkout/sa/checkout',
        }
    )
    assert "socket='unix:///run/spire/agent.sock'" in repr(spiffe) and 'sa/checkout' in repr(spiffe)
    from_jwt = Credential.from_env({'PERMGUARD_CREDENTIAL_JWT_FILE': jwt})
    assert repr(from_jwt) == f'Credential(jwt=file={jwt!r})' and from_jwt.certificate() is None

    every = (
        'PERMGUARD_CREDENTIAL_CERT',
        'PERMGUARD_CREDENTIAL_KEY',
        'PERMGUARD_CREDENTIAL_CHAIN',
        'PERMGUARD_CREDENTIAL_SPIFFE_SOCKET',
        'PERMGUARD_CREDENTIAL_SPIFFE_ID',
        'PERMGUARD_CREDENTIAL_JWT_FILE',
        'SPIFFE_ENDPOINT_SOCKET alone names none',
    )
    for environ, says in (
        ({}, every),
        # The Workload API's own variable never names the credential.
        ({'SPIFFE_ENDPOINT_SOCKET': 'unix:///run/spire/agent.sock'}, every),
        # The variables of before name nothing.
        ({'PERMGUARD_TLS_CERT_FILE': cert, 'PERMGUARD_TLS_KEY_FILE': key}, ('names no credential',)),
        (
            {'PERMGUARD_CREDENTIAL_CERT': cert, 'PERMGUARD_CREDENTIAL_KEY': key, 'PERMGUARD_CREDENTIAL_JWT_FILE': jwt},
            (
                (
                    'more than one credential (PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY, '
                    'PERMGUARD_CREDENTIAL_JWT_FILE)'
                ),
            ),
        ),
        (
            {'PERMGUARD_CREDENTIAL_SPIFFE_SOCKET': 'unix:///s', 'PERMGUARD_CREDENTIAL_JWT_FILE': jwt},
            ('more than one credential (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, PERMGUARD_CREDENTIAL_JWT_FILE)',),
        ),
        ({'PERMGUARD_CREDENTIAL_CERT': cert}, ('both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY',)),
        ({'PERMGUARD_CREDENTIAL_CHAIN': chain}, ('both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY',)),
        (
            {'PERMGUARD_CREDENTIAL_SPIFFE_ID': 'spiffe://acme.com/x'},
            ('PERMGUARD_CREDENTIAL_SPIFFE_SOCKET', 'PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none'),
        ),
        ({'PERMGUARD_CREDENTIAL_SPIFFE_SOCKET': 'unix://relative'}, ('Workload API socket',)),
    ):
        refusal = _refused(lambda environ=environ: Credential.from_env(environ))
        assert (refusal.error_class, refusal.code) == ('validation', 'usage')
        for said in says:
            assert said in refusal.message, refusal.message
    # The Platform Plane: none named is none; one named is over verified TLS.
    assert platform_endpoint_of(None, {}) is None
    assert platform_endpoint_of(None, PLATFORM) == 'https://platform.localhost:11443'
    refusal = _refused(lambda: platform_endpoint_of(None, {'PERMGUARD_PLATFORM_ENDPOINT': 'http://p:11443'}))
    assert refusal.code == 'usage' and 'https://' in refusal.message
    # D-G6.s-10: the same words in the six SDKs.
    refusal = _refused(lambda: platform_endpoint_of('https://p.acme.com/platform'))
    assert (refusal.error_class, refusal.code, refusal.message) == (
        'validation',
        'usage',
        (
            "the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: "
            'not "https://p.acme.com/platform"'
        ),
    )


@pytest.mark.skipif(os.name != 'posix', reason='owner and mode are POSIX')
def test_a_private_key_or_a_jwt_others_can_read_is_refused(authority: Authority) -> None:
    """The key stays put: a private key or a JWT file readable by others is refused, as the CLI
    refuses it."""
    cert, key = authority.credential('orders')
    os.chmod(key, 0o640)
    refusal = _refused(lambda: Credential.from_files(cert=cert, key=key))
    assert refusal.code == 'usage'
    assert f'the private key {key}: may be read by others than its owner: chmod 600 it' in refusal.message
    link = os.path.join(authority.directory, 'linked.key')
    os.chmod(key, 0o600)
    os.symlink(key, link)
    assert 'is a link' in _refused(lambda: Credential.from_files(cert=cert, key=link)).message
    jwt = _jwt_file(authority, mode=0o644)
    refusal = _refused(lambda: Credential.from_jwt_file(jwt))
    assert f'the JWT file {jwt}: may be read by others than its owner: chmod 600 it' in refusal.message


def test_a_certificate_names_at_most_one_permguard_id_with_its_own_key(authority: Authority) -> None:
    """An external PKI: a certificate naming two Permguard IDs is refused, from its files and given
    with a token alike; a credential proves one."""
    cert, key = authority.credential(
        'many',
        uris=(ORDERS, 'permguard://cluster.local/global/local-region/platform/identity-pool/default/application/other'),
    )
    refusal = _refused(lambda: Credential.from_files(cert=cert, key=key))
    assert refusal.code == 'usage' and '2 Permguard IDs' in refusal.message
    with open(cert, 'rb') as chain, open(key, 'rb') as own:
        refusal = _refused(lambda: Certificate.from_pem(chain.read(), own.read()))
    assert refusal.code == 'usage' and '2 Permguard IDs' in refusal.message
    cert, _ = authority.credential('orders')
    _, other = authority.credential('other')
    assert 'not the key of its certificate' in _refused(lambda: Credential.from_files(cert=cert, key=other)).message
    with open(cert, 'rb') as chain, open(other, 'rb') as wrong:
        refusal = _refused(lambda: Certificate.from_pem(chain.read(), wrong.read()))
    assert refusal.code == 'usage' and 'not the key of its certificate' in refusal.message


def test_a_credential_needs_tls_and_its_destination(planes: Planes) -> None:
    credential = _files(planes)
    insecure = _refused(lambda: Client('http://localhost:7443', resource=DATA_PLANE, credential=credential))
    assert insecure.code == 'usage' and 'TLS' in insecure.message
    assert _refused(lambda: Client('grpcs://localhost:7443', credential=credential)).code == 'usage'
    # The destination is a Data Plane's identifier, in its canonical form.
    assert _refused(lambda: Client('https://localhost:7443', resource=ORDERS, credential=credential)).code == 'usage'
    wrong = _refused(lambda: Client('https://localhost:7443', resource='https://dp', credential=credential))
    assert wrong.code == 'invalid_argument'
    # A credential is a Credential: a built-in or a subclass of it.
    not_one = _refused(lambda: Client('https://localhost:7443', resource=DATA_PLANE, credential='token'))  # type: ignore[arg-type]
    assert not_one.code == 'usage' and 'permguard.Credential' in not_one.message


# DPoP.


def test_a_proof_names_the_request_and_proves_the_key() -> None:
    key = ProofKey.generate()
    proof = key.proof('POST', 'https://dp:7443/access/v1/evaluation?x=1#y', token='t0ken', nonce='n-7')
    claims = verify_proof(proof, 'POST', 'https://dp:7443/access/v1/evaluation', 't0ken')
    assert claims['nonce'] == 'n-7' and claims['jkt'] == key.jkt
    # RFC 7638, section 3.1: the thumbprint of its example key.
    assert (
        thumbprint(
            {
                'kty': 'RSA',
                'n': (
                    '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebW'
                    'KRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQM'
                    'icAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcR'
                    'wr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw'
                ),
                'e': 'AQAB',
                'alg': 'RS256',
            }
        )
        == 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'
    )


# The wire, over HTTP.


def test_a_certificate_toward_a_tls_listener_proves_its_key_with_dpop(planes: Planes) -> None:
    """Token profiles, DPoP: a `jkt` token, asked with a proof at `/token`, sent as `DPoP` with a
    proof of each request; the replica's nonce asked once, and kept for the connection."""
    planes.ask_nonce_at_token = True
    with _client(planes, _files(planes)) as client:
        assert client.evaluate(_ask()).decision
        assert client.evaluate(_ask()).decision
        client.get_configuration()
    first, second = planes.token_asks
    assert second['proof']['nonce'] == planes.nonce and 'nonce' not in first['proof']
    assert second['form'] == {'grant_type': 'client_credentials', 'resource': DATA_PLANE, 'client_id': ORDERS}
    assert second['authorization'] is None and second['peer'], 'the certificate is the credential at /token'
    token = planes.data_seen.requests[0]['authorization'].split(' ', 1)[1]
    assert claims_of(token)['cnf'] == {'jkt': second['proof']['jkt']} and claims_of(token)['aud'] == DATA_PLANE
    authorizations = [seen['authorization'].split(' ')[0] for seen in planes.data_seen.requests]
    assert authorizations == ['DPoP'] * 4, 'one refusal for the nonce, then served: the token held'
    assert len({seen['connection'] for seen in planes.data_seen.requests}) == 1, 'the retry on the same connection'
    assert planes.data_seen.requests[0]['peer'] is None, 'a TLS listener asks no certificate'


def test_a_certificate_toward_an_mtls_listener_is_bound_to_its_certificate(planes: Planes) -> None:
    """Token profiles, Certificate: a `cnf.x5t#S256` token sent as `Bearer` beside the same
    certificate, which the handshake proves."""
    with _client(planes, _files(planes), 'mtls') as client:
        assert client.evaluate(_ask()).decision
    ask = planes.token_asks[0]
    assert 'proof' not in ask
    seen = planes.data_seen.requests[0]
    token = seen['authorization'].split(' ', 1)[1]
    assert seen['authorization'].startswith('Bearer ') and seen['proof'] is None
    assert claims_of(token)['cnf'] == {'x5t#S256': x5t(seen['peer'])} and seen['peer'] == ask['peer']


@pytest.mark.parametrize(
    ('uris', 'client_dns', 'client_id'),
    [
        ((), ('orders.apps.acme.internal',), None),
        (('https://id.acme.internal/app/orders',), (), None),
        (('https://id.acme.internal/app/orders', ORDERS), ('orders.acme.com',), ORDERS),
        ((ORDERS,), (), ORDERS),
    ],
)
def test_a_certificate_sends_a_client_id_only_when_it_names_a_permguard_id(
    planes: Planes, uris: Tuple[str, ...], client_dns: Tuple[str, ...], client_id: Optional[str]
) -> None:
    """An external PKI, 5. Exchange it for a token (step 4): a certificate an external PKI names by
    its own names, DNS names or a URI of its own, is read and asks its token with no `client_id`, its
    source's rules naming it; one with its `permguard://` URI SAN among them sends that Permguard ID."""
    credential = _files(planes, uris=uris, client_dns=client_dns)
    shown = credential.certificate()
    assert shown is not None and shown.client_id == client_id
    for listener in ('tls', 'mtls'):
        with _client(planes, credential, listener) as client:
            assert client.evaluate(_ask()).decision
    assert len(planes.token_asks) == 2
    for ask in planes.token_asks:
        assert ask['peer'] and ask['form'].get('client_id') == client_id, ask


@pytest.mark.parametrize(
    ('override', 'says'),
    [
        ({'claims': {'aud': 'permguard://cluster.local/global/local-region/platform/data-plane/dp-02'}}, 'is not for'),
        ({'claims': {'iss': 'https://elsewhere'}}, 'another issuer'),
        ({'claims': {'cnf': {'x5t#S256': 'x'}}, 'answer': {'token_type': 'DPoP'}}, 'another confirmation'),
        ({'answer': {'token_type': 'Bearer'}}, 'a Bearer token where a DPoP one'),
        ({'answer': {'access_token': 'opaque'}}, 'other than an access token'),
    ],
)
def test_sec_004_a_token_other_than_the_one_asked_is_never_sent(
    planes: Planes, override: Dict[str, Any], says: str
) -> None:
    """SEC-004, SEC-017: a token of another profile, bound to another key, for another destination or
    from another issuer is refused and never reaches the Plane."""
    planes.claims_override = override.get('claims', {})
    planes.answer_override = override.get('answer', {})
    with _client(planes, _files(planes)) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('authorization', 'unauthenticated')
    assert says in refusal.message
    assert not planes.data_seen.requests


def test_a_token_refused_at_the_token_endpoint_says_why(planes: Planes) -> None:
    """The Authority Plane's OAuth error is the refusal's code, its description the message."""
    planes.token_refusal = (400, {'error': 'invalid_target', 'error_description': 'not a destination of it'})
    with _client(planes, _files(planes)) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code, refusal.message) == (
        'validation',
        'invalid_target',
        'not a destination of it',
    )
    planes.token_refusal = (401, {'error': 'invalid_client'})
    with _client(planes, _files(planes)) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('authorization', 'invalid_client')
    assert f'did not accept the certificate of {ORDERS}' in refusal.message
    assert not planes.data_seen.requests


def test_a_token_is_renewed_when_a_third_of_its_lifetime_is_left(planes: Planes) -> None:
    """After the token: renewed at the source, ahead of its end (a third of its lifetime)."""
    planes.lifetime = 3
    with _client(planes, _files(planes), 'mtls') as client:
        client.evaluate(_ask())
        client.evaluate(_ask())
        assert len(planes.token_asks) == 1, 'held while it serves'
        time.sleep(2.2)
        client.evaluate(_ask())
    assert len(planes.token_asks) == 2, 'obtained again once a third of its lifetime is left'


def test_sec_020_a_certificate_its_token_and_its_connection_rotate_together(planes: Planes) -> None:
    """SEC-020: a certificate replaced on disk is shown on a new connection, with a new token bound
    to it; no connection shows a certificate its token does not name."""
    cert, key = planes.authority.credential('orders')
    credential = Credential.from_files(cert=cert, key=key)
    with _client(planes, credential, 'mtls') as client:
        client.evaluate(_ask())
        planes.authority.credential('orders')
        os.utime(cert, (time.time() + 5, time.time() + 5))
        client.evaluate(_ask())
    first, second = planes.data_seen.requests
    assert first['peer'] != second['peer'] and first['connection'] != second['connection']
    for seen in (first, second):
        assert claims_of(seen['authorization'].split(' ', 1)[1])['cnf'] == {'x5t#S256': x5t(seen['peer'])}
    assert len(planes.token_asks) == 2


def test_a_token_never_outlives_its_certificate(planes: Planes) -> None:
    """Run a Plane with its credential: no token past the certificate's `notAfter`, and none asked
    with a certificate that expired."""
    lifetime = dt.timedelta(seconds=3)
    with _client(planes, _files(planes, lifetime=lifetime), 'mtls') as client:
        client.evaluate(_ask())
        time.sleep(3.5)
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('validation', 'usage')
    assert f'the certificate of {ORDERS} expired at ' in refusal.message
    assert refusal.message.endswith('no new token is asked with it; renew the certificate')
    assert len(planes.token_asks) == 1


def test_a_held_token_serves_while_the_authority_plane_is_unavailable_and_a_refusal_drops_it(
    planes: Planes,
) -> None:
    """D-G6-3 rule 1: once a third of its lifetime is left, a token held serves until it ends while
    the Authority Plane is unavailable (class `unavailable`); a refusal drops it, so the next failure
    finds none held."""
    planes.lifetime = 3
    with _client(planes, _files(planes), 'mtls') as client:
        client.evaluate(_ask())
        time.sleep(2.2)
        planes.token_refusal = (503, {'error': 'temporarily_unavailable'})
        assert client.evaluate(_ask()).decision, 'the Authority Plane unavailable: the token held serves'
        first = planes.data_seen.requests[0]['authorization']
        assert planes.data_seen.requests[1]['authorization'] == first
        planes.token_refusal = (401, {'error': 'invalid_client'})
        refusal = _refused(lambda: client.evaluate(_ask()))
        assert (refusal.error_class, refusal.code) == ('authorization', 'invalid_client')
        planes.token_refusal = (503, {'error': 'temporarily_unavailable'})
        refusal = _refused(lambda: client.evaluate(_ask()))
        assert refusal.error_class == 'unavailable', 'the refusal dropped the token held: none serves'
    assert len(planes.token_asks) == 4 and len(planes.data_seen.requests) == 2


def test_certificate_files_are_read_when_made_and_again_when_they_change(planes: Planes) -> None:
    """D-G6-3 rule 2: the files are read when the credential is made, so a missing one is refused
    then; read again when they change, and while what is read is no certificate with its key, as
    halfway through a replacement, the certificate held serves until it expires."""
    cert, key = planes.authority.credential('orders', lifetime=dt.timedelta(seconds=3))
    missing = os.path.join(planes.authority.directory, 'missing.pem')
    refusal = _refused(lambda: Credential.from_files(cert=missing, key=key))
    assert (refusal.error_class, refusal.code) == ('validation', 'usage') and missing in refusal.message
    credential = Credential.from_files(cert=cert, key=key)
    held = credential.certificate()
    assert held is not None
    with open(cert, 'wb') as half:
        half.write(b'-----BEGIN CERTIFICATE-----\nMII')
    os.utime(cert, (time.time() + 5, time.time() + 5))
    assert credential.certificate() is held, 'halfway through a replacement: the certificate held serves'
    time.sleep(3.5)
    refusal = _refused(credential.certificate)
    assert refusal.code == 'usage' and 'does not read' in refusal.message, 'expired: none held serves'
    renewed, _ = planes.authority.credential('orders')
    assert renewed == cert
    os.utime(cert, (time.time() + 10, time.time() + 10))
    again = credential.certificate()
    assert again is not None and again.x5t != held.x5t, 'a replacement read whole is the new certificate'


def test_a_second_use_dpop_nonce_refusal_is_returned_never_retried_again(planes: Planes) -> None:
    planes.always_ask_nonce = False
    with _client(planes, _files(planes)) as client:
        planes.always_ask_nonce = True
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'use_dpop_nonce'
    assert len(planes.data_seen.requests) == 2, 'two proofs, never a loop'


# The Platform Plane.


def test_the_platform_plane_names_the_authority_plane_and_a_new_one_is_never_followed(
    planes: Planes, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """SDKs, Platform Plane: the client reads the Authority Plane at the Platform Plane, once and
    again every `platform.refresh`. A document naming another Authority Plane is another
    installation, never followed: the record held is kept. A new address or issuer of the one held
    applies at once, and while the document cannot be read, or is refused, the one held serves."""
    platform = Platform(planes.platform.url, planes.authority.ca_file, 5.0)
    assert platform.authority().url == planes.authority_plane.url
    monkeypatch.setattr('permguard._platform.REFRESH_SECONDS', 0)
    planes.platform_document['authority'] = {
        'identifier': AUTHORITY_ELSEWHERE,
        'url': 'https://elsewhere:8443',
        'issuer': 'https://elsewhere',
    }
    with caplog.at_level('WARNING', logger='permguard'):
        assert platform.authority().url == planes.authority_plane.url, 'another installation: not followed'
    assert f'names {AUTHORITY_ELSEWHERE}, not {AUTHORITY}: another installation, not followed' in caplog.text
    planes.platform_document['authority'] = {
        'identifier': AUTHORITY,
        'url': 'https://moved.localhost:8443',
        'issuer': 'https://moved.localhost',
    }
    authority = platform.authority()
    assert (authority.url, authority.issuer) == ('https://moved.localhost:8443', 'https://moved.localhost')
    planes.platform_document['version'] = 2
    assert platform.authority().url == 'https://moved.localhost:8443', 'refused: the record held serves'
    fresh = Platform(planes.platform.url, planes.authority.ca_file, 5.0)
    assert _refused(fresh.authority).code == 'malformed_response'


def test_a_refresh_naming_another_authority_plane_sends_nothing_toward_it(
    planes: Planes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SDKs: a later document that names another Authority Plane is another installation: the client
    keeps the one it holds and sends nothing toward the other, no connection, certificate, assertion
    or token request; the token it needs next is asked of the Authority Plane it holds."""
    elsewhere = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    elsewhere.bind(('127.0.0.1', 0))
    elsewhere.listen(8)
    elsewhere.settimeout(0.2)
    reached: List[Any] = []
    stop = threading.Event()

    def count() -> None:
        while not stop.is_set():
            try:
                connection, peer = elsewhere.accept()
            except (socket.timeout, OSError):
                continue
            reached.append(peer)
            connection.close()

    counter = threading.Thread(target=count, daemon=True)
    counter.start()
    try:
        planes.lifetime = 3
        with _client(planes, _files(planes), 'mtls') as client:
            assert client.evaluate(_ask()).decision
            assert len(planes.token_asks) == 1
            monkeypatch.setattr('permguard._platform.REFRESH_SECONDS', 0)
            planes.platform_document['authority'] = {
                'identifier': AUTHORITY_ELSEWHERE,
                'url': f'https://localhost:{elsewhere.getsockname()[1]}',
                'issuer': 'https://elsewhere',
            }
            time.sleep(2.2)
            assert client.evaluate(_ask()).decision
        assert len(planes.token_asks) == 2, 'the token it needs next is asked of the Authority Plane held'
    finally:
        stop.set()
        counter.join(timeout=5)
        elsewhere.close()
    assert not reached, 'nothing is sent toward another installation'


def test_the_platform_plane_document_is_checked_as_the_specification_asks_a_client(planes: Planes) -> None:
    """SDKs, Platform Plane, Version: a client checks the document's version, 1, its org and
    partition, and the Authority Plane's identifier, of that org and partition, its `url`, an
    https:// address, and its `issuer`; every other member is a Host's or unknown, and is ignored:
    the Platform Plane's identifier, the Audit and Inventory Planes, the infrastructure's sources
    and the digest."""
    authority_plane = {'identifier': AUTHORITY, 'url': planes.authority_plane.url, 'issuer': ISSUER}
    checked: Dict[str, Any] = {
        'version': 1,
        'org': 'cluster.local',
        'partition': 'global',
        'authority': authority_plane,
    }
    read: List[Dict[str, Any]] = [
        checked,
        {
            **checked,
            'platform': 'permguard://cluster.local/global/local-region/platform/audit-plane/default',
            'infrastructure': 'none',
            'audit': {'identifier': 7, 'url': 'http://audit', 'history': 'none'},
            'inventory': [],
            'digest': 'sha256:not-the-digest',
            'later': {'added': 'by a later minor version'},
        },
    ]
    for document in read:
        planes.platform_document = document
        authority = Platform(planes.platform.url, planes.authority.ca_file, 5.0).authority()
        assert (str(authority.identifier), authority.url, authority.issuer) == (
            AUTHORITY,
            planes.authority_plane.url,
            ISSUER,
        )

    def without(member: str) -> Dict[str, Any]:
        return {name: value for name, value in checked.items() if name != member}

    def naming(**members: Any) -> Dict[str, Any]:
        named = {**authority_plane, **members}
        return {**checked, 'authority': {name: value for name, value in named.items() if value is not None}}

    refused: List[Tuple[Dict[str, Any], str]] = [
        (without('version'), 'is not of version 1'),
        ({**checked, 'version': 2}, 'is not of version 1'),
        ({**checked, 'version': True}, 'is not of version 1'),
        ({**checked, 'version': '1'}, 'is not of version 1'),
        (without('org'), 'names no org and partition'),
        ({**checked, 'org': ''}, 'names no org and partition'),
        (without('partition'), 'names no org and partition'),
        ({**checked, 'partition': 7}, 'names no org and partition'),
        (without('authority'), 'names no Authority Plane'),
        (naming(identifier=None), "names no Authority Plane's identifier"),
        (naming(identifier='not an identifier'), 'names no identifier'),
        (
            naming(identifier='permguard://cluster.local/global/local-region/platform/platform-plane'),
            'not an Authority Plane',
        ),
        (naming(identifier=BILLING), 'not an Authority Plane'),
        (
            naming(identifier='permguard://acme.com/global/local-region/platform/authority-plane'),
            'of cluster.local/global',
        ),
        (
            naming(identifier=f'permguard://cluster.local/{OTHER_PARTITION}/local-region/platform/authority-plane'),
            'of cluster.local/global',
        ),
        ({**checked, 'org': 'acme.com'}, 'of acme.com/global'),
        ({**checked, 'partition': OTHER_PARTITION}, f'of cluster.local/{OTHER_PARTITION}'),
        (naming(url='http://ap.localhost:8443'), 'not reached over https'),
        (naming(url='https://'), 'not reached over https'),
        (naming(url=None), 'not reached over https'),
        (naming(issuer=None), 'names no issuer'),
        (naming(issuer=''), 'names no issuer'),
    ]
    for document, says in refused:
        planes.platform_document = document
        refusal = _refused(Platform(planes.platform.url, planes.authority.ca_file, 5.0).authority)
        assert (refusal.error_class, refusal.code) == ('unavailable', 'malformed_response'), document
        assert says in refusal.message, (document, refusal.message)
    # A document with the members a client checks only is enough to get a token.
    planes.platform_document = checked
    with _client(planes, _files(planes), 'mtls') as client:
        assert client.evaluate(_ask()).decision
    assert len(planes.token_asks) == 1


AUTHORITY_ELSEWHERE = 'permguard://cluster.local/global/elsewhere/platform/authority-plane'
OTHER_PARTITION = '0198f2aa-0000-7000-8000-000000000010'


def test_the_x5t_is_the_certificate_in_der(authority: Authority) -> None:
    """Exchange it for a token: `cnf.x5t#S256` is the SHA-256 of the certificate in DER."""
    cert, key = authority.credential('orders')
    shown = Credential.from_files(cert=cert, key=key).certificate()
    assert shown is not None
    with open(cert, 'rb') as file:
        leaf = x509.load_pem_x509_certificates(file.read())[0]
    assert shown.x5t == x5t(leaf.public_bytes(serialization.Encoding.DER))
    assert shown.client_id == ORDERS and 'PRIVATE' not in repr(shown)


def test_a_ca_file_that_constrains_uri_names_is_refused(tmp_path: Any) -> None:
    """Attestation, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI
    names, permitted or excluded, is refused before any connection, naming the file and the DNS form;
    a CA constrained to DNS names is trusted as any other, and a call goes through it."""
    uri = [x509.UniformResourceIdentifier('acme.com')]
    for index, constraints in enumerate((x509.NameConstraints(uri, None), x509.NameConstraints(None, uri))):
        directory = tmp_path / f'uri-{index}'
        directory.mkdir()
        constrained = Authority(str(directory), constraints)
        for endpoint in ('https://localhost:7443', 'grpcs://localhost:7443'):
            refusal = _refused(lambda endpoint=endpoint, ca=constrained.ca_file: Client(endpoint, ca_file=ca))
            assert refusal.code == 'usage'
            for says in (constrained.ca_file, 'constrains URI names', 'DNS:<domain>'):
                assert says in refusal.message, refusal.message
    unreadable = tmp_path / 'unreadable.pem'
    unreadable.write_bytes(b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')
    assert _refused(lambda: Client('https://localhost:7443', ca_file=str(unreadable))).code == 'usage'
    directory = tmp_path / 'dns'
    directory.mkdir()
    # The listener's certificate names `localhost`, inside the DNS subtree, and the Data Plane's
    # identifier as its URI SAN, which a DNS subtree leaves alone: proved with expect_identifier.
    planes = Planes(Authority(str(directory), x509.NameConstraints([x509.DNSName('localhost')], None)))
    try:
        with Client(
            planes.named.url,
            resource=DATA_PLANE,
            credential=_files(planes),
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
            expect_identifier=True,
        ) as client:
            assert client.evaluate(_ask()).decision
    finally:
        planes.close()


def test_expect_identifier_trusts_only_the_plane_named(planes: Planes) -> None:
    """SDKs (`expect_identifier`): the server's certificate must name `resource` as its one URI SAN,
    checked before anything is sent, so a decision is proved to come from that Plane."""
    credential = _files(planes)
    with Client(
        planes.named.url,
        resource=DATA_PLANE,
        credential=credential,
        ca_file=planes.authority.ca_file,
        platform_endpoint=planes.platform.url,
        expect_identifier=True,
    ) as client:
        assert client.evaluate(_ask()).decision
    asks = len(planes.token_asks)
    for server in (planes.tls, planes.named):
        other = (
            'permguard://cluster.local/global/local-region/platform/data-plane/dp-02'
            if server is planes.named
            else DATA_PLANE
        )
        seen = len(planes.data_seen.requests)
        with Client(
            server.url,
            resource=other,
            credential=credential,
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
            expect_identifier=True,
        ) as client:
            refusal = _refused(lambda client=client: client.evaluate(_ask()))
        assert (refusal.error_class, refusal.code) == ('conflict', 'identity_mismatch'), refusal.message
        assert len(planes.data_seen.requests) == seen, 'nothing sent to another Plane'
    assert len(planes.token_asks) == asks, 'no token asked for a server that is not the Plane'
    for refused in (
        lambda: Client(planes.named.url, credential=credential, expect_identifier=True),
        lambda: Client(f'grpcs://localhost:{planes.named.port}', resource=DATA_PLANE, expect_identifier=True),
    ):
        assert _refused(refused).code == 'usage'


def test_a_destination_of_another_partition_is_never_asked_a_token(planes: Planes) -> None:
    """SDKs: Planes work together only inside one partition: a resource outside the Authority Plane's
    org and partition is refused `usage` before any token is asked, so no credential is shown to
    another installation."""
    for resource in (
        'permguard://acme.com/global/eu-west-1/platform/data-plane/dp-01',
        f'permguard://cluster.local/{OTHER_PARTITION}/local-region/platform/data-plane/dp-01',
    ):
        with Client(
            planes.mtls.url,
            resource=resource,
            credential=_files(planes),
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
        ) as client:
            refusal = _refused(lambda client=client: client.evaluate(_ask()))
        assert (refusal.error_class, refusal.code) == ('validation', 'usage'), refusal.message
        assert refusal.message == (
            f"the resource {resource} is not of the Platform Plane's partition, cluster.local/global: "
            'its tokens would be asked of another installation'
        )
    assert not planes.token_asks and not planes.data_seen.requests


# A JWT of an `oidc` source.


def test_a_jwt_file_is_read_again_for_each_token_and_exchanged_with_dpop(planes: Planes) -> None:
    """SDKs, JWT; Present the JWT at `/token`: the file read again for each token, presented as a
    client assertion of `client_credentials` with a DPoP proof of a key the SDK made, and no
    certificate; the token is `DPoP`, bound to that key, proved on every call."""
    planes.ask_nonce_at_token = True
    planes.lifetime = 3
    path = _jwt_file(planes.authority, 'pipeline/billing')
    credential = Credential.from_jwt_file(path)
    with _client(planes, credential) as client:
        assert client.evaluate(_ask()).decision
        planes.authority.write('billing.jwt', jwt_of({'sub': 'pipeline/billing', 'jti': 'second'}).encode())
        time.sleep(2.2)
        assert client.evaluate(_ask()).decision
    issued = [ask for ask in planes.token_asks if 'nonce' in ask.get('proof', {})]
    assert len(issued) == 2, 'a JWT is spent at /token: renewing presents the file read again'
    first, second = (ask['form']['client_assertion'] for ask in issued)
    assert first != second and claims_of(second)['jti'] == 'second'
    for ask in planes.token_asks:
        assert ask['form']['client_assertion_type'] == 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        assert ask['form']['grant_type'] == 'client_credentials' and ask['form']['resource'] == DATA_PLANE
        assert 'client_id' not in ask['form'] and ask['peer'] is None, 'a JWT alone authenticates the client'
        assert ask['proof']['jkt'] == credential.proof_key().jkt, "the DPoP proof of the SDK's own key"
    for seen in planes.data_seen.requests:
        token = seen['authorization'].split(' ', 1)[1]
        assert seen['authorization'].startswith('DPoP ') and seen['peer'] is None
        assert claims_of(token)['cnf'] == {'jkt': credential.proof_key().jkt}
        assert claims_of(token)['sub'] == BILLING


def test_a_jwt_provider_is_asked_for_each_token_and_reaches_tls_listeners_only(planes: Planes) -> None:
    """SDKs, JWT, a provider; Who can use mTLS: a JWT has no certificate to show, so a listener
    that asks for one is refused before anything is asked or sent."""
    given: List[str] = []

    def provider() -> str:
        given.append(jwt_of({'sub': 'pipeline/billing', 'jti': f'j-{len(given)}'}))
        return given[-1]

    credential = Credential.from_jwt_provider(provider)
    assert credential.certificate() is None and repr(credential) == 'Credential(jwt=provider)'
    with _client(planes, credential) as client:
        assert client.evaluate(_ask()).decision
        assert client.evaluate(_ask()).decision
    assert [ask['form']['client_assertion'] for ask in planes.token_asks] == given, 'held while it serves'
    asks, seen = len(planes.token_asks), len(planes.data_seen.requests)
    with _client(planes, credential, 'mtls') as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('validation', 'tls_client_certificate_required')
    assert refusal.message.startswith(f'localhost:{planes.mtls.port} asks for a client certificate')
    assert 'PERMGUARD_CREDENTIAL_CERT' in refusal.message
    assert (len(planes.token_asks), len(planes.data_seen.requests)) == (asks, seen), 'nothing asked, nothing sent'
    assert _refused(lambda: Credential.from_jwt_provider('not a function')).code == 'usage'  # type: ignore[arg-type]
    with _client(planes, Credential.from_jwt_provider(lambda: 'not a jwt')) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'usage' and 'not one compact JWT' in refusal.message and 'not a jwt' not in refusal.message


def test_a_jwt_already_spent_is_refused_as_one_to_replace(planes: Planes) -> None:
    """Present the JWT at `/token`, step 8: a JWT admitted once is refused `invalid_client`, which
    names no source; the SDK says it is a JWT to replace."""
    credential = Credential.from_jwt_file(_jwt_file(planes.authority))
    with _client(planes, credential) as client:
        assert client.evaluate(_ask()).decision
    seen = len(planes.data_seen.requests)
    with _client(planes, credential) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('authorization', 'invalid_client')
    assert 'did not accept the JWT' in refusal.message and 'already used' in refusal.message
    assert len(planes.data_seen.requests) == seen, 'nothing sent without a token'


# A token given with its key.


def test_a_dpop_token_given_is_sent_with_proofs_of_its_key_and_never_renewed(planes: Planes) -> None:
    """SDKs, Token: a DPoP token given with the private key of its `cnf.jkt` is sent as it is, each
    request proved by that key, never asked of the Authority Plane; toward an mTLS listener it has no
    certificate to show."""
    key = _proof_key()
    token = token_of({'aud': DATA_PLANE, 'exp': int(time.time()) + 600, 'cnf': {'jkt': key.jkt}})
    credential = Credential.from_token(token, key=key)
    assert repr(credential) == "Credential(token=***, type='DPoP')" and token not in repr(credential)
    with Client(planes.tls.url, resource=DATA_PLANE, credential=credential, ca_file=planes.authority.ca_file) as client:
        assert client.evaluate(_ask()).decision
        assert client.evaluate(_ask()).decision
    assert not planes.token_asks, 'a token given is never asked again, and needs no Platform Plane'
    for seen in planes.data_seen.requests:
        assert seen['authorization'] == f'DPoP {token}'
        assert verify_proof(seen['proof'], 'POST', f'{planes.tls.url}/access/v1/evaluation', token)['jkt'] == key.jkt
    count = len(planes.data_seen.requests)
    with _client(planes, credential, 'mtls') as client:
        assert _refused(lambda: client.evaluate(_ask())).code == 'tls_client_certificate_required'
    assert len(planes.data_seen.requests) == count


def test_a_certificate_bound_token_given_is_sent_beside_its_certificate(planes: Planes) -> None:
    """SDKs, Token: a certificate-bound token given with its certificate and key reaches an mTLS
    listener as `Bearer` beside that certificate; a TLS listener asks a DPoP token, which it is
    not."""
    cert, key = planes.authority.credential('orders')
    with open(cert, 'rb') as chain, open(key, 'rb') as private:
        shown = Certificate.from_pem(chain.read(), private.read())
    token = token_of({'aud': DATA_PLANE, 'exp': int(time.time()) + 600, 'cnf': {'x5t#S256': shown.x5t}})
    credential = Credential.from_token(token, cert=shown)
    with _client(planes, credential, 'mtls') as client:
        assert client.evaluate(_ask()).decision
    seen = planes.data_seen.requests[0]
    assert seen['authorization'] == f'Bearer {token}' and x5t(seen['peer']) == shown.x5t and not planes.token_asks
    with _client(planes, credential) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('validation', 'usage')
    assert refusal.message == (
        'the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners with '
        'mutual TLS only: this listener asks for no client certificate'
    )
    assert len(planes.data_seen.requests) == 1


def test_a_token_given_is_refused_unless_it_is_the_one_its_key_and_destination_name(planes: Planes) -> None:
    key = _proof_key()
    cert, cert_key = planes.authority.credential('orders')
    with open(cert, 'rb') as chain, open(cert_key, 'rb') as private:
        certificate = Certificate.from_pem(chain.read(), private.read())
    later = int(time.time()) + 600
    for token, kwargs, says in (
        ('', {}, 'one printable word'),
        ('not a word', {}, 'one printable word'),
        (jwt_of({'aud': DATA_PLANE, 'exp': later}), {}, 'not an access token'),
        (token_of({'aud': DATA_PLANE, 'cnf': {'jkt': key.jkt}}), {}, 'names no `exp`'),
        # A bearer is never given: every token is bound to a key (SEC-004).
        (token_of({'aud': DATA_PLANE, 'exp': later}), {}, 'not bound to the key given'),
        (token_of({'aud': DATA_PLANE, 'exp': later, 'cnf': {'jkt': 'another'}}), {}, 'not bound to the key given'),
        (token_of({'aud': DATA_PLANE, 'exp': later, 'cnf': {'jkt': key.jkt}}), {'cert': certificate}, 'not bound'),
        # RFC 7519: `aud` is a string or an array; a token given is for one Plane.
        (token_of({'exp': later, 'cnf': {'jkt': key.jkt}}), {}, NO_AUDIENCE),
        (token_of({'aud': [DATA_PLANE, BILLING], 'exp': later, 'cnf': {'jkt': key.jkt}}), {}, NO_AUDIENCE),
        (token_of({'aud': 7, 'exp': later, 'cnf': {'jkt': key.jkt}}), {}, NO_AUDIENCE),
    ):
        arguments: Dict[str, Any] = kwargs or {'key': key}
        refusal = _refused(lambda token=token, arguments=arguments: Credential.from_token(token, **arguments))
        assert refusal.code == 'usage' and says in refusal.message, refusal.message
    # For another Data Plane, `usage`; expired, `unauthenticated`: refused before anything is sent.
    elsewhere = token_of(
        {
            'aud': ['permguard://cluster.local/global/local-region/platform/data-plane/dp-02'],
            'exp': later,
            'cnf': {'jkt': key.jkt},
        }
    )
    ended_at = int(time.time()) - 1
    ended = token_of({'aud': DATA_PLANE, 'exp': ended_at, 'cnf': {'jkt': key.jkt}})
    expired_at = dt.datetime.fromtimestamp(ended_at, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    for token, refused, says in (
        (elsewhere, ('validation', 'usage'), f'the token given is not for {DATA_PLANE}: its `aud` names another'),
        (ended, ('authorization', 'unauthenticated'), f'the token given expired at {expired_at}: a token given'),
    ):
        with _client(planes, Credential.from_token(token, key=key)) as client:
            refusal = _refused(lambda client=client: client.evaluate(_ask()))
        assert (refusal.error_class, refusal.code) == refused and says in refusal.message, refusal.message
    assert not planes.data_seen.requests and not planes.token_asks
    # An `aud` of one element is the Plane it names.
    listed = token_of({'aud': [DATA_PLANE], 'exp': later, 'cnf': {'jkt': key.jkt}})
    with _client(planes, Credential.from_token(listed, key=key)) as client:
        assert client.evaluate(_ask()).decision
    assert planes.data_seen.requests[0]['authorization'] == f'DPoP {listed}' and not planes.token_asks
    # A token is a credential, never a header beside one.
    header = _refused(lambda: Client(planes.tls.url, headers={'Authorization': 'Bearer x'}))
    assert header.code == 'usage' and 'credential=Credential.from_token' in header.message


def test_a_token_given_takes_its_key_or_its_certificate_as_objects(planes: Planes) -> None:
    """D-G6-4: a token given comes with the SDK's in-memory ProofKey or Certificate, exactly one,
    never a file's path; reading a PEM is the caller's, through ProofKey.from_pem and
    Certificate.from_pem, which refuse what is no key."""
    key = _proof_key()
    cert, cert_key = planes.authority.credential('orders')
    with open(cert, 'rb') as chain, open(cert_key, 'rb') as private:
        certificate = Certificate.from_pem(chain.read(), private.read())
    token = token_of({'aud': DATA_PLANE, 'exp': int(time.time()) + 600, 'cnf': {'jkt': key.jkt}})
    one = 'a token given comes with the one key it is bound to: key=ProofKey for a DPoP token'
    for arguments, says in (
        ({}, one),
        ({'key': key, 'cert': certificate}, one),
        ({'key': cert_key}, 'key is the ProofKey a DPoP token is bound to: ProofKey.from_pem reads one'),
        ({'cert': cert}, 'cert is the Certificate a certificate-bound token is bound to: Certificate.from_pem'),
    ):
        refusal = _refused(lambda arguments=arguments: Credential.from_token(token, **arguments))
        assert (refusal.error_class, refusal.code) == ('validation', 'usage') and says in refusal.message
    refusal = _refused(lambda: ProofKey.from_pem(b'-----BEGIN PRIVATE KEY-----\nnone\n-----END PRIVATE KEY-----\n'))
    assert refusal.code == 'usage' and 'not an unencrypted PEM private key' in refusal.message
    with open(cert_key, 'rb') as private:
        assert ProofKey.from_pem(private.read()).jkt == certificate.proof_key.jkt
    with _client(planes, Credential.from_token(token, key=key)) as client:
        assert client.evaluate(_ask()).decision
    assert planes.data_seen.requests[0]['authorization'] == f'DPoP {token}' and not planes.token_asks


# The Platform Plane, for a credential that exchanges.


def test_a_credential_that_exchanges_needs_the_platform_plane(planes: Planes, monkeypatch: pytest.MonkeyPatch) -> None:
    """SDKs: a credential that exchanges at `/token` reads the Authority Plane at the Platform Plane,
    `PERMGUARD_PLATFORM_ENDPOINT` when the client names none; without either it is refused, naming
    both, before anything is sent."""
    monkeypatch.delenv('PERMGUARD_PLATFORM_ENDPOINT', raising=False)
    with Client(
        planes.tls.url, resource=DATA_PLANE, credential=_files(planes), ca_file=planes.authority.ca_file
    ) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'usage' and 'platform_endpoint= or PERMGUARD_PLATFORM_ENDPOINT' in refusal.message
    assert not planes.token_asks and not planes.data_seen.requests
    monkeypatch.setenv('PERMGUARD_PLATFORM_ENDPOINT', planes.platform.url)
    with Client(
        planes.tls.url, resource=DATA_PLANE, credential=_files(planes), ca_file=planes.authority.ca_file
    ) as client:
        assert client.evaluate(_ask()).decision


# An extension: a credential of a package outside the SDK.


class _OwnTokens(Credential):
    """A credential of its own, as an Authority Plane of another product gives one: no certificate,
    a key it made, and tokens it gets itself, bound to that key."""

    def __init__(self, bound: Optional[str] = None) -> None:
        self._key = ProofKey.generate()
        self._bound = bound
        self.asked: List[TokenRequest] = []

    def certificate(self) -> None:
        return None

    def proof_key(self) -> ProofKey:
        return self._key

    def token(self, request: TokenRequest) -> Token:
        self.asked.append(request)
        jkt = self._bound or self._key.jkt
        claims = {'aud': request.resource, 'exp': int(time.time()) + 600, 'cnf': {'jkt': jkt}}
        return Token(token_of(claims), Token.DPOP, time.time() + 600, jkt)


class _ExchangedJwt(Credential):
    """A credential of its own that exchanges a JWT it fetched at the Authority Plane the Platform
    Plane names, through ``request.endpoint``."""

    def __init__(self, certificate: Optional[Certificate] = None) -> None:
        self._key = ProofKey.generate()
        self._certificate = certificate

    def certificate(self) -> Optional[Certificate]:
        return self._certificate

    def proof_key(self) -> ProofKey:
        return self._key

    def token(self, request: TokenRequest) -> Token:
        return request.endpoint.exchange_assertion(jwt_of({'sub': 'pipeline/billing', 'jti': str(time.time())}))


def test_an_extension_implements_the_credential_and_the_client_asks_it_the_three_questions(planes: Planes) -> None:
    """D31: a package outside the SDK adds a credential by implementing `Credential`; the client asks
    it the token of the listener's profile, holds it, and proves its key on every call."""
    own = _OwnTokens()
    with _client(planes, own) as client:
        assert client.evaluate(_ask()).decision
        assert client.evaluate(_ask()).decision
    assert len(own.asked) == 1, 'held while it serves'
    request = own.asked[0]
    assert (request.resource, request.binding) == (DATA_PLANE, TokenRequest.DPOP)
    assert not planes.token_asks, 'it gets its tokens itself'
    for seen in planes.data_seen.requests:
        token = seen['authorization'].split(' ', 1)[1]
        assert (
            verify_proof(seen['proof'], 'POST', f'{planes.tls.url}/access/v1/evaluation', token)['jkt']
            == own.proof_key().jkt
        )

    exchanged = _ExchangedJwt()
    with _client(planes, exchanged) as client:
        assert client.evaluate(_ask()).decision
    ask = planes.token_asks[0]
    assert (
        ask['form']['client_assertion_type'].endswith('jwt-bearer') and ask['proof']['jkt'] == exchanged.proof_key().jkt
    )


def test_a_token_an_extension_gives_bound_to_another_key_is_never_sent(planes: Planes) -> None:
    """SEC-004: whatever credential gives it, a token of another binding or bound to another key than
    the one the client proves with is refused and never reaches the Plane."""
    with _client(planes, _OwnTokens(bound=thumbprint(ProofKey.generate().jwk))) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('authorization', 'unauthenticated')
    assert 'bound to another key' in refusal.message and not planes.data_seen.requests


def test_exchange_assertion_binds_by_dpop_only(planes: Planes) -> None:
    """Who can use mTLS: a JWT's token is bound by DPoP; an extension that shows a certificate toward
    an mTLS listener and exchanges a JWT is refused by the endpoint, nothing asked."""
    cert, key = planes.authority.credential('orders')
    shown = Credential.from_files(cert=cert, key=key).certificate()
    with _client(planes, _ExchangedJwt(shown), 'mtls') as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'usage' and 'bound by DPoP' in refusal.message
    assert not planes.token_asks and not planes.data_seen.requests


def test_the_proof_key_and_its_certificate_are_one_key(authority: Authority) -> None:
    """A certificate's proof key is its own key: its thumbprint is the one a DPoP token names."""
    certificate, key = authority.issue(uris=(ORDERS,))
    shown = Certificate.from_pem(pem(certificate), key_pem(key))
    assert shown.proof_key.jkt == ProofKey(key).jkt and shown.client_id == ORDERS
    assert dt.datetime.fromtimestamp(shown.not_after, dt.timezone.utc) <= certificate.not_valid_after_utc
