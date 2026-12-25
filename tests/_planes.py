# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""A test authority and the Planes a client reaches, on loopback: the Platform Plane, the Authority
Plane's token endpoint and a Data Plane over HTTP, each checking what the specification has it check
of a token and a DPoP proof, so the tests assert what reached the wire."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import ssl
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple, cast
from urllib.parse import parse_qs

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from permguard._dpop import b64url, thumbprint

ISSUER = 'https://issuer.localhost'
AUTHORITY = 'permguard://cluster.local/global/local-region/platform/authority-plane'
PLATFORM = 'permguard://cluster.local/global/local-region/platform/platform-plane'
DATA_PLANE = 'permguard://cluster.local/global/local-region/platform/data-plane/dp-01'
ORDERS = 'permguard://cluster.local/global/local-region/platform/identity-pool/default/application/orders'
#: The Permguard ID a JWT of the test issuer maps to: a workload of the tenant `platform`'s pool `default`.
BILLING = 'permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing'
JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def key_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


class Authority:
    """A CA that signs servers for ``localhost`` and credentials with URI SANs."""

    def __init__(self, directory: str, constraints: Optional[x509.NameConstraints] = None) -> None:
        """``constraints``, when given, are the CA's critical name constraints."""
        self.directory = directory
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'permguard test CA')])
        builder = (
            self._builder(name, self.key.public_key(), _now() + dt.timedelta(days=1))
            .issuer_name(name)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
        )
        if constraints is not None:
            builder = builder.add_extension(constraints, critical=True)
        self.certificate = builder.sign(self.key, hashes.SHA256())
        self.ca_file = self.write('ca.pem', pem(self.certificate))
        self.server = self.issue(dns='localhost')

    @staticmethod
    def _builder(name: x509.Name, public: Any, not_after: dt.datetime) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(_now() - dt.timedelta(minutes=1))
            .not_valid_after(not_after)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        )

    def write(self, name: str, data: bytes, mode: int = 0o600) -> str:
        path = os.path.join(self.directory, name)
        with open(path, 'wb') as file:
            file.write(data)
        os.chmod(path, mode)
        return path

    def issue(
        self,
        *,
        dns: Optional[str] = None,
        uris: Tuple[str, ...] = (),
        lifetime: dt.timedelta = dt.timedelta(days=1),
        client_dns: Tuple[str, ...] = (),
    ) -> Tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
        """A server's certificate for ``dns``, else a client's naming ``uris`` and ``client_dns``, the
        DNS names an external PKI names a workload by."""
        key = ec.generate_private_key(ec.SECP256R1())
        names: List[x509.GeneralName] = [x509.UniformResourceIdentifier(uri) for uri in uris]
        names.extend(x509.DNSName(name) for name in client_dns)
        if dns is not None:
            names.append(x509.DNSName(dns))
        usage = [ExtendedKeyUsageOID.SERVER_AUTH] if dns is not None else [ExtendedKeyUsageOID.CLIENT_AUTH]
        builder = (
            self._builder(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns or 'workload')]),
                key.public_key(),
                _now() + lifetime,
            )
            .issuer_name(self.certificate.subject)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage(usage), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
        )
        if names:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return builder.sign(self.key, hashes.SHA256()), key

    def credential(self, name: str, uris: Tuple[str, ...] = (ORDERS,), **kwargs: Any) -> Tuple[str, str]:
        """A certificate's two files, its chain to the CA and its key, readable by its owner only."""
        certificate, key = self.issue(uris=uris, **kwargs)
        return self.write(f'{name}.pem', pem(certificate) + pem(self.certificate), 0o644), self.write(
            f'{name}.key', key_pem(key)
        )

    def server_context(self, client_auth: ssl.VerifyMode, uris: Tuple[str, ...] = ()) -> ssl.SSLContext:
        """A listener's context: the server certificate for ``localhost``, naming ``uris`` beside it
        when a Plane serves its credential."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        certificate, key = self.issue(dns='localhost', uris=uris) if uris else self.server
        name = 'named' if uris else 'server'
        context.load_cert_chain(self.write(f'{name}.pem', pem(certificate)), self.write(f'{name}.key', key_pem(key)))
        context.verify_mode = client_auth
        if client_auth != ssl.CERT_NONE:
            context.load_verify_locations(self.ca_file)
        return context


def _segment(text: str) -> Dict[str, Any]:
    return cast(Dict[str, Any], json.loads(base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))))


def verify_proof(proof: str, method: str, url: str, token: Optional[str]) -> Dict[str, Any]:
    """A DPoP proof's claims once its header, signature, method, URL and token hash check, as a Plane
    checks them; its key's thumbprint under ``jkt``."""
    header_text, claims_text, signature = proof.split('.')
    header, claims = _segment(header_text), _segment(claims_text)
    assert header['typ'] == 'dpop+jwt' and header['alg'] == 'ES256'
    jwk = header['jwk']
    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(base64.urlsafe_b64decode(jwk['x'] + '=='), 'big'),
        int.from_bytes(base64.urlsafe_b64decode(jwk['y'] + '=='), 'big'),
        ec.SECP256R1(),
    )
    raw = base64.urlsafe_b64decode(signature + '=' * (-len(signature) % 4))
    numbers.public_key().verify(
        encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')),
        f'{header_text}.{claims_text}'.encode('ascii'),
        ec.ECDSA(hashes.SHA256()),
    )
    assert claims['htm'] == method and claims['htu'] == url, claims
    assert abs(claims['iat'] - time.time()) < 60
    if token is None:
        assert 'ath' not in claims
    else:
        assert claims['ath'] == b64url(hashlib.sha256(token.encode('ascii')).digest())
    claims['jkt'] = thumbprint(jwk)
    return claims


def token_of(claims: Dict[str, Any]) -> str:
    """An access token as the Authority Plane issues one; its signature is the Planes' to check."""
    header = b64url(json.dumps({'alg': 'EdDSA', 'typ': 'at+jwt'}).encode())
    return f'{header}.{b64url(json.dumps(claims).encode())}.c2lnbmF0dXJl'


def jwt_of(claims: Dict[str, Any]) -> str:
    """A JWT as an issuer of an `oidc` source writes one; its signature is the Authority Plane's to check."""
    header = b64url(json.dumps({'alg': 'ES256', 'typ': 'JWT', 'kid': 'k1'}).encode())
    return f'{header}.{b64url(json.dumps(claims).encode())}.c2lnbmF0dXJl'


def claims_of(token: str) -> Dict[str, Any]:
    return _segment(token.split('.')[1])


def x5t(der: bytes) -> str:
    return b64url(hashlib.sha256(der).digest())


@dataclass
class Seen:
    """What a Plane received."""

    requests: List[Dict[str, Any]] = field(default_factory=list)
    connections: List[int] = field(default_factory=list)


class _Server:
    def __init__(self, handler: Callable[[BaseHTTPRequestHandler], None], context: ssl.SSLContext) -> None:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self) -> None:
                handler(self)

            def do_POST(self) -> None:
                handler(self)

            def log_message(self, _format: str, *_args: Any) -> None:
                return

        class Server(ThreadingHTTPServer):
            def handle_error(self, request: Any, client_address: Any) -> None:
                # A client that drops a connection, or shows no certificate where one is asked, is
                # what some tests do: nothing to report.
                return

        self.server = Server(('127.0.0.1', 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = cast(Tuple[str, int], self.server.server_address)[1]
        self.url = f'https://localhost:{self.port}'
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.owner = owner

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)


def answer(
    request: BaseHTTPRequestHandler, status: int, payload: Any, headers: Optional[Dict[str, str]] = None
) -> None:
    body = json.dumps(payload).encode('utf-8')
    request.send_response(status)
    request.send_header('Content-Type', 'application/json')
    request.send_header('Content-Length', str(len(body)))
    for name, value in (headers or {}).items():
        request.send_header(name, value)
    request.end_headers()
    request.wfile.write(body)


class Planes:
    """The Platform Plane, the Authority Plane and two Data Plane listeners, TLS and mTLS."""

    def __init__(self, authority: Authority) -> None:
        self.authority = authority
        self.platform_document: Dict[str, Any] = {}
        self.token_asks: List[Dict[str, Any]] = []
        self.data_seen = Seen()
        # How the Authority Plane answers: overrides of the claims, of the answer, or a refusal.
        self.claims_override: Dict[str, Any] = {}
        self.answer_override: Dict[str, Any] = {}
        self.lifetime = 600
        # The JWTs the token endpoint admitted: one presented again is refused, as a spent JWT is.
        self.spent: List[str] = []
        # A refusal the token endpoint answers every ask with: a status and its OAuth error.
        self.token_refusal: Optional[Tuple[int, Dict[str, Any]]] = None
        self.ask_nonce_at_token = False
        self.nonce = 'n-1'
        self.always_ask_nonce = False
        self.platform = _Server(self._platform, authority.server_context(ssl.CERT_NONE))
        self.authority_plane = _Server(self._token, authority.server_context(ssl.CERT_OPTIONAL))
        self.tls = _Server(self._data, authority.server_context(ssl.CERT_NONE))
        self.mtls = _Server(self._data, authority.server_context(ssl.CERT_REQUIRED))
        # A TLS listener serving the Data Plane's credential: its URI SAN names the Plane.
        self.named = _Server(self._data, authority.server_context(ssl.CERT_NONE, (DATA_PLANE,)))
        self.platform_document = {
            'version': 1,
            'platform': PLATFORM,
            'org': 'cluster.local',
            'partition': 'global',
            'infrastructure': {'sources': [{'name': 'local', 'kind': 'x509'}]},
            'authority': {'identifier': AUTHORITY, 'url': self.authority_plane.url, 'issuer': ISSUER},
            'audit': {},
            'inventory': {},
            'digest': 'sha256:' + '0' * 64,
        }

    def close(self) -> None:
        for server in (self.platform, self.authority_plane, self.tls, self.mtls, self.named):
            server.close()

    def _platform(self, request: BaseHTTPRequestHandler) -> None:
        assert request.path == '/.well-known/permguard-platform'
        assert 'authorization' not in {name.lower() for name in request.headers}
        answer(request, 200, self.platform_document)

    def _token(self, request: BaseHTTPRequestHandler) -> None:
        assert request.path == '/authority/v1/token'
        length = int(request.headers.get('Content-Length', '0'))
        form = {name: values[0] for name, values in parse_qs(request.rfile.read(length).decode('ascii')).items()}
        peer = request.connection.getpeercert(binary_form=True)
        ask: Dict[str, Any] = {'form': form, 'authorization': request.headers.get('Authorization'), 'peer': peer}
        self.token_asks.append(ask)
        if self.token_refusal is not None:
            answer(request, *self.token_refusal)
            return
        claims: Dict[str, Any] = {'iss': ISSUER, 'aud': form['resource'], 'exp': int(time.time()) + self.lifetime}
        proof = request.headers.get('DPoP')
        assertion = form.get('client_assertion')
        if assertion is not None:
            # A client assertion alone authenticates the client: no certificate, no client_id.
            assert form['client_assertion_type'] == JWT_BEARER and not peer and 'client_id' not in form, ask
            if proof is None:
                answer(request, 400, {'error': 'invalid_dpop_proof', 'error_description': 'send a DPoP proof'})
                return
            if assertion in self.spent:
                answer(request, 401, {'error': 'invalid_client'})
                return
        if proof is not None:
            checked = verify_proof(proof, 'POST', self.authority_plane.url + '/authority/v1/token', None)
            ask['proof'] = checked
            if (self.ask_nonce_at_token or self.always_ask_nonce) and checked.get('nonce') != self.nonce:
                answer(request, 400, {'error': 'use_dpop_nonce'}, {'DPoP-Nonce': self.nonce})
                return
            claims['cnf'] = {'jkt': checked['jkt']}
        elif peer:
            claims['cnf'] = {'x5t#S256': x5t(peer)}
        if peer:
            certificate = x509.load_der_x509_certificate(peer)
            try:
                names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                uris = names.get_values_for_type(x509.UniformResourceIdentifier)
            except x509.ExtensionNotFound:
                uris = []
            # A `client_id`, when sent, is one the certificate names; without one, the lab's source
            # maps the PKI's own names to `orders`.
            assert 'client_id' not in form or form['client_id'] in uris, ask
            claims['sub'] = form.get('client_id', ORDERS)
        else:
            assert assertion is not None and 'authorization' not in {name.lower() for name in request.headers}
            self.spent.append(assertion)
            claims['sub'] = BILLING
        claims.update(self.claims_override)
        payload = {
            'access_token': token_of(claims),
            'token_type': 'DPoP' if 'jkt' in claims.get('cnf', {}) else 'Bearer',
            'expires_in': self.lifetime,
        }
        payload.update(self.answer_override)
        answer(request, 200, payload)

    def _data(self, request: BaseHTTPRequestHandler) -> None:
        peer = request.connection.getpeercert(binary_form=True)
        length = int(request.headers.get('Content-Length', '0'))
        body = request.rfile.read(length) if length else b''
        url = f'https://localhost:{cast(Tuple[str, int], request.server.server_address)[1]}{request.path}'
        seen: Dict[str, Any] = {
            'path': request.path,
            'authorization': request.headers.get('Authorization'),
            'proof': request.headers.get('DPoP'),
            'peer': peer,
            'connection': request.client_address,
        }
        self.data_seen.requests.append(seen)
        scheme, _, token = (seen['authorization'] or ' ').partition(' ')
        if scheme == 'DPoP':
            checked = verify_proof(seen['proof'], request.command, url, token)
            assert claims_of(token)['cnf'] == {'jkt': checked['jkt']}
            if self.always_ask_nonce or checked.get('nonce') != self.nonce:
                answer(
                    request,
                    401,
                    {'code': 'use_dpop_nonce', 'message': 'use the nonce'},
                    {'WWW-Authenticate': 'DPoP error="use_dpop_nonce"', 'DPoP-Nonce': self.nonce},
                )
                return
        elif scheme == 'Bearer' and peer:
            assert claims_of(token)['cnf'] == {'x5t#S256': x5t(peer)}
        if request.path.startswith('/.well-known'):
            answer(request, 200, {'interface': 'permguard.api.pdp.native.v1', 'pdp': DATA_PLANE})
            return
        decision = json.loads(body)
        answer(request, 200, {'decision': True, 'request_id': decision.get('request_id')})
