# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The credential, the token and the wire: the SDK reads its credential from files, gets its token
of the listener's profile for the Data Plane it names, renews it ahead of its end, and proves its key
on every call (req1-iam-community.md SDKs, Token profiles, What a Plane checks; SEC-004, SEC-017,
SEC-020)."""

from __future__ import annotations

import datetime as dt
import os
import time
from typing import Any, Dict, Iterator

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard import Client, Credentials, EvaluateRequest, Refusal
from permguard._dpop import ProofKey, thumbprint
from permguard._platform import Platform
from permguard.credentials import platform_endpoint_of
from tests._planes import DATA_PLANE, ORDERS, Authority, Planes, claims_of, token_of, verify_proof, x5t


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


def _access_key(authority: Authority, mode: int = 0o600) -> str:
    return authority.write('billing.key', b'access_key: pgak_billing\nsecret_key: pgsk_secret\n', mode)


def _client(planes: Planes, credentials: Credentials, listener: str = 'tls', **kwargs: Any) -> Client:
    server = planes.tls if listener == 'tls' else planes.mtls
    return Client(
        server.url,
        resource=DATA_PLANE,
        credentials=credentials,
        ca_file=planes.authority.ca_file,
        platform_endpoint=planes.platform.url,
        **kwargs,
    )


def _files(planes: Planes, name: str = 'orders', **kwargs: Any) -> Credentials:
    cert, key = planes.authority.attestation(name, **kwargs)
    return Credentials.from_files(cert=cert, key=key)


# The credential.


def test_from_env_takes_the_one_credential_the_environment_names(authority: Authority) -> None:
    cert, key = authority.attestation('orders')
    secret = _access_key(authority)
    platform = {'PERMGUARD_PLATFORM_ENDPOINT': 'https://platform.localhost:11443'}
    assert repr(Credentials.from_env({**platform, 'PERMGUARD_SECRET_KEY_FILE': secret})).startswith(
        'Credentials(access_key_file='
    )
    files = Credentials.from_env({**platform, 'PERMGUARD_TLS_CERT_FILE': cert, 'PERMGUARD_TLS_KEY_FILE': key})
    assert 'cert=' in repr(files)
    spiffe = Credentials.from_env({**platform, 'SPIFFE_ENDPOINT_SOCKET': 'unix:///run/spire/agent.sock'})
    assert 'spiffe' in repr(spiffe)

    for environ, says in (
        (platform, 'names no credential'),
        (
            {
                **platform,
                'PERMGUARD_SECRET_KEY_FILE': secret,
                'PERMGUARD_TLS_CERT_FILE': cert,
                'PERMGUARD_TLS_KEY_FILE': key,
            },
            'more than one credential',
        ),
        ({**platform, 'PERMGUARD_SECRET_KEY_FILE': secret, 'SPIFFE_ENDPOINT_SOCKET': 'unix:///s'}, 'more than one'),
        ({**platform, 'PERMGUARD_TLS_CERT_FILE': cert}, 'both PERMGUARD_TLS_CERT_FILE and PERMGUARD_TLS_KEY_FILE'),
        ({**platform, 'SPIFFE_ENDPOINT_SOCKET': 'unix://relative'}, 'Workload API socket'),
    ):
        refusal = _refused(lambda environ=environ: Credentials.from_env(environ))
        assert (refusal.error_class, refusal.code) == ('validation', 'usage')
        assert says in refusal.message, refusal.message
    # A credential that gets its tokens needs the Platform Plane, over verified TLS.
    for environ, says in (
        ({}, 'PERMGUARD_PLATFORM_ENDPOINT'),
        ({'PERMGUARD_PLATFORM_ENDPOINT': 'http://p:11443'}, 'https://'),
    ):
        refusal = _refused(lambda environ=environ: platform_endpoint_of(None, environ))
        assert (refusal.error_class, refusal.code) == ('validation', 'usage')
        assert says in refusal.message, refusal.message


@pytest.mark.skipif(os.name != 'posix', reason='owner and mode are POSIX')
def test_a_secret_or_private_key_others_can_read_is_refused(authority: Authority) -> None:
    """The key stays put: a secret key file or an attestation key readable by others is refused."""
    refusal = _refused(lambda: Credentials.from_secret_key_file(_access_key(authority, 0o644)))
    assert refusal.code == 'usage' and 'chmod 600' in refusal.message
    cert, key = authority.attestation('orders')
    os.chmod(key, 0o640)
    refusal = _refused(lambda: Credentials.from_files(cert=cert, key=key))
    assert refusal.code == 'usage'
    assert f'the private key {key}: may be read by others than its owner: chmod 600 it' in refusal.message
    link = os.path.join(authority.directory, 'linked.key')
    os.chmod(key, 0o600)
    os.symlink(key, link)
    assert 'is a link' in _refused(lambda: Credentials.from_files(cert=cert, key=link)).message


def test_an_attestation_names_exactly_one_identifier_with_its_own_key(authority: Authority) -> None:
    for uris in ((), (ORDERS, 'permguard://localhost/global/local/application/other')):
        cert, key = authority.attestation('many', uris=uris)
        refusal = _refused(lambda cert=cert, key=key: Credentials.from_files(cert=cert, key=key))
        assert f'{len(uris)} URI SANs' in refusal.message
    cert, _ = authority.attestation('orders')
    _, other = authority.attestation('other')
    assert 'not the key of its certificate' in _refused(lambda: Credentials.from_files(cert=cert, key=other)).message
    unreadable = authority.write('billing.key', b'secret_key: pgsk_only\n')
    assert 'access_key' in _refused(lambda: Credentials.from_secret_key_file(unreadable)).message


def test_a_given_token_is_an_access_keys_bearer_only() -> None:
    assert repr(Credentials.from_token(token_of({'sub': 's'}))) == 'Credentials(token=***)'
    for token in ('', 'not a word', 'a.b', token_of({'cnf': {'jkt': 'x'}})):
        assert _refused(lambda token=token: Credentials.from_token(token)).code == 'usage'


def test_a_credential_needs_tls_and_its_destination(planes: Planes) -> None:
    credentials = _files(planes)
    insecure = _refused(lambda: Client('http://localhost:7443', resource=DATA_PLANE, credentials=credentials))
    assert insecure.code == 'usage' and 'TLS' in insecure.message
    assert _refused(lambda: Client('grpcs://localhost:7443', credentials=credentials)).code == 'usage'
    # The destination is a Data Plane's identifier, in its canonical form.
    assert _refused(lambda: Client('https://localhost:7443', resource=ORDERS, credentials=credentials)).code == 'usage'
    wrong = _refused(lambda: Client('https://localhost:7443', resource='https://dp', credentials=credentials))
    assert wrong.code == 'invalid_argument'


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


def test_an_attestation_toward_a_tls_listener_proves_its_key_with_dpop(planes: Planes) -> None:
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
    assert second['basic'] is None and second['peer'], 'the certificate is the credential at /token'
    token = planes.data_seen.requests[0]['authorization'].split(' ', 1)[1]
    assert claims_of(token)['cnf'] == {'jkt': second['proof']['jkt']} and claims_of(token)['aud'] == DATA_PLANE
    authorizations = [seen['authorization'].split(' ')[0] for seen in planes.data_seen.requests]
    assert authorizations == ['DPoP'] * 4, 'one refusal for the nonce, then served: the token held'
    assert len({seen['connection'] for seen in planes.data_seen.requests}) == 1, 'the retry on the same connection'
    assert planes.data_seen.requests[0]['peer'] is None, 'a TLS listener asks no certificate'


def test_an_attestation_toward_an_mtls_listener_is_bound_to_its_certificate(planes: Planes) -> None:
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


def test_an_access_key_gets_a_bearer_for_tls_listeners_only(planes: Planes) -> None:
    credentials = Credentials.from_secret_key_file(_access_key(planes.authority))
    with _client(planes, credentials) as client:
        assert client.evaluate(_ask()).decision
    ask = planes.token_asks[0]
    assert ask['basic'].startswith('Basic ') and 'pgsk_secret' not in repr(credentials)
    assert planes.data_seen.requests[0]['authorization'].startswith('Bearer ')
    assert 'cnf' not in claims_of(planes.data_seen.requests[0]['authorization'].split(' ', 1)[1])

    asks = len(planes.token_asks)
    with _client(planes, credentials, 'mtls') as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.error_class, refusal.code) == ('validation', 'tls_client_certificate_required')
    assert refusal.message.startswith(f'localhost:{planes.mtls.port} asks for a client certificate')
    assert len(planes.token_asks) == asks, 'no token is asked for a listener it cannot reach'


def test_an_access_key_binds_a_key_of_its_own_when_every_token_is_bound(planes: Planes) -> None:
    """Who can use mTLS: an Authority Plane that binds every token, as under `regulated`, refuses a
    bearer ask `invalid_dpop_proof`; the client binds a key of its own and asks once more."""
    planes.binds_every_token = True
    credentials = Credentials.from_secret_key_file(_access_key(planes.authority))
    with _client(planes, credentials) as client:
        assert client.evaluate(_ask()).decision
        assert client.evaluate(_ask()).decision
    assert [('proof' in ask) for ask in planes.token_asks] == [False, True]
    assert all(seen['authorization'].startswith('DPoP ') for seen in planes.data_seen.requests)


def test_a_given_token_is_sent_as_it_is_toward_tls_only(planes: Planes) -> None:
    token = token_of({'sub': 'given', 'aud': DATA_PLANE})
    with _client(planes, Credentials.from_token(token)) as client:
        assert client.evaluate(_ask()).decision
    assert planes.data_seen.requests[0]['authorization'] == f'Bearer {token}' and not planes.token_asks
    with _client(planes, Credentials.from_token(token), 'mtls') as client:
        assert _refused(lambda: client.evaluate(_ask())).code == 'tls_client_certificate_required'
    # A bearer for one Data Plane: its audience is the resource, which is required to check it.
    elsewhere = Credentials.from_token(token_of({'aud': 'permguard://acme.com/global/eu-west-1/data-plane/other'}))
    assert _refused(lambda: _client(planes, elsewhere)).code == 'usage'
    assert _refused(lambda: Client(planes.tls.url, credentials=Credentials.from_token(token))).code == 'usage'


@pytest.mark.parametrize(
    ('override', 'says'),
    [
        ({'claims': {'aud': 'permguard://localhost/global/local/data-plane/dp-02'}}, 'is not for'),
        ({'claims': {'iss': 'https://elsewhere'}}, 'another issuer'),
        ({'claims': {'cnf': {'x5t#S256': 'x'}}, 'answer': {'token_type': 'DPoP'}}, 'another confirmation'),
        ({'answer': {'token_type': 'Bearer'}}, 'a Bearer token where a dpop one'),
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
    assert f'did not accept the attestation of {ORDERS}' in refusal.message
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
    cert, key = planes.authority.attestation('orders')
    credentials = Credentials.from_files(cert=cert, key=key)
    with _client(planes, credentials, 'mtls') as client:
        client.evaluate(_ask())
        planes.authority.attestation('orders')
        os.utime(cert, (time.time() + 5, time.time() + 5))
        client.evaluate(_ask())
    first, second = planes.data_seen.requests
    assert first['peer'] != second['peer'] and first['connection'] != second['connection']
    for seen in (first, second):
        assert claims_of(seen['authorization'].split(' ', 1)[1])['cnf'] == {'x5t#S256': x5t(seen['peer'])}
    assert len(planes.token_asks) == 2


def test_a_token_never_outlives_its_attestation(planes: Planes) -> None:
    """Run a Plane with its attestation: no token past the certificate's `notAfter`, and none asked
    with a certificate that expired."""
    lifetime = dt.timedelta(seconds=3)
    with _client(planes, _files(planes, lifetime=lifetime), 'mtls') as client:
        client.evaluate(_ask())
        time.sleep(3.5)
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert (refusal.code, 'expired' in refusal.message) == ('usage', True)
    assert len(planes.token_asks) == 1


def test_a_second_use_dpop_nonce_refusal_is_returned_never_retried_again(planes: Planes) -> None:
    planes.always_ask_nonce = False
    with _client(planes, _files(planes)) as client:
        planes.always_ask_nonce = True
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'use_dpop_nonce'
    assert len(planes.data_seen.requests) == 2, 'two proofs, never a loop'


# The Platform Plane.


def test_the_platform_plane_names_the_authority_plane_and_a_new_one_is_never_followed(
    planes: Planes, monkeypatch: pytest.MonkeyPatch
) -> None:
    platform = Platform(planes.platform.url, planes.authority.ca_file, 5.0)
    assert platform.authority().url == planes.authority_plane.url
    monkeypatch.setattr('permguard._platform.REFRESH_SECONDS', 0)
    planes.platform_document['authority'] = {
        'identifier': AUTHORITY_ELSEWHERE,
        'url': 'https://elsewhere:8443',
        'issuer': 'https://elsewhere',
    }
    assert platform.authority().url == planes.authority_plane.url, 'another installation: not followed'
    planes.platform_document['authority'] = {
        'identifier': 'permguard://localhost/global/local/authority-plane',
        'url': 'https://moved.localhost:8443',
        'issuer': 'https://issuer.localhost',
    }
    assert platform.authority().url == 'https://moved.localhost:8443', 'a new address applies at once'
    planes.platform_document['version'] = 2
    assert platform.authority().url == 'https://moved.localhost:8443', 'unreadable: the record held serves'
    fresh = Platform(planes.platform.url, planes.authority.ca_file, 5.0)
    assert _refused(fresh.authority).code == 'malformed_response'


AUTHORITY_ELSEWHERE = 'permguard://localhost/global/elsewhere/authority-plane'


def test_the_x5t_is_the_certificate_in_der(authority: Authority) -> None:
    """Exchange it for a token: `cnf.x5t#S256` is the SHA-256 of the certificate in DER."""
    cert, key = authority.attestation('orders')
    attested = Credentials.from_files(cert=cert, key=key)._attestation.current()  # type: ignore[union-attr]
    with open(cert, 'rb') as file:
        leaf = x509.load_pem_x509_certificates(file.read())[0]
    assert attested.x5t == x5t(leaf.public_bytes(serialization.Encoding.DER))
    assert attested.identifier == ORDERS and 'PRIVATE' not in repr(attested)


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
            credentials=_files(planes),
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
    credentials = _files(planes)
    with Client(
        planes.named.url,
        resource=DATA_PLANE,
        credentials=credentials,
        ca_file=planes.authority.ca_file,
        platform_endpoint=planes.platform.url,
        expect_identifier=True,
    ) as client:
        assert client.evaluate(_ask()).decision
    asks = len(planes.token_asks)
    for server in (planes.tls, planes.named):
        other = 'permguard://localhost/global/local/data-plane/dp-02' if server is planes.named else DATA_PLANE
        seen = len(planes.data_seen.requests)
        with Client(
            server.url,
            resource=other,
            credentials=credentials,
            ca_file=planes.authority.ca_file,
            platform_endpoint=planes.platform.url,
            expect_identifier=True,
        ) as client:
            refusal = _refused(lambda client=client: client.evaluate(_ask()))
        assert (refusal.error_class, refusal.code) == ('conflict', 'identity_mismatch'), refusal.message
        assert len(planes.data_seen.requests) == seen, 'nothing sent to another Plane'
    assert len(planes.token_asks) == asks, 'no token asked for a server that is not the Plane'
    for refused in (
        lambda: Client(planes.named.url, credentials=credentials, expect_identifier=True),
        lambda: Client(f'grpcs://localhost:{planes.named.port}', resource=DATA_PLANE, expect_identifier=True),
    ):
        assert _refused(refused).code == 'usage'


def test_a_destination_of_another_partition_is_never_asked_a_token(planes: Planes) -> None:
    """Planes work together only inside one partition: a resource outside the Authority Plane's is
    refused before the credential is presented."""
    with Client(
        planes.tls.url,
        resource='permguard://acme.com/global/eu-west-1/data-plane/dp-01',
        credentials=_files(planes),
        ca_file=planes.authority.ca_file,
        platform_endpoint=planes.platform.url,
    ) as client:
        refusal = _refused(lambda: client.evaluate(_ask()))
    assert refusal.code == 'usage' and 'partition' in refusal.message
    assert not planes.token_asks and not planes.data_seen.requests
