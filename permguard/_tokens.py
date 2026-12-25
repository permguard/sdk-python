# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Access tokens for a client: asked of its :class:`~permguard.Credential` for the one destination it
names, held while they serve and asked again when a third of their lifetime is left, and the token
endpoint a credential exchanges at (req1-iam-community.md SDKs, Token profiles, Exchange a credential
for a token, After the token).

| Listener | Binding         | Token                        | Sent as                                    |
| -------- | --------------- | ---------------------------- | ------------------------------------------ |
| TLS      | ``dpop``        | ``DPoP``, ``cnf.jkt``        | ``Authorization: DPoP``, a ``DPoP`` proof  |
| mTLS     | ``certificate`` | ``Bearer``, ``cnf.x5t#S256`` | ``Authorization: Bearer``, the certificate |

A credential that shows no certificate reaches no mTLS listener: refused before anything is asked or
sent. Tokens are held by destination, binding, the certificate shown and the key bound to; a token
never outlives the certificate shown. While the Authority Plane is unavailable (a refusal of class
``unavailable``), the one held serves until it ends; any other failure drops it.

| Exchange                    | At ``/authority/v1/token``                                                        |
| --------------------------- | --------------------------------------------------------------------------------- |
| ``exchange_certificate()``  | ``tls_client_auth``: the certificate shown, ``client_id`` when it names one       |
| ``exchange_assertion(jwt)`` | ``private_key_jwt``: the JWT as a client assertion, a DPoP proof of the proof key |

A certificate's ``client_id`` is the Permguard ID its one ``permguard://`` URI SAN names, or an
SVID's SPIFFE ID; a certificate an external PKI names by its own names sends none, and its Identity
Source's rules map it (``req1-iam-community.md`` 5. Exchange it for a token, step 4).
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode

from permguard import _https, _tls
from permguard._dpop import ProofKey
from permguard._files import usage
from permguard._platform import AuthorityPlane, Platform
from permguard.credential import (
    ACCESS_TOKEN_TYPE,
    PLATFORM_ENDPOINT,
    Certificate,
    Credential,
    Token,
    TokenRequest,
    jwt_parts,
    utc,
)
from permguard.errors import Refusal
from permguard.identifiers import PermguardId

TOKEN_PATH = '/authority/v1/token'
USE_DPOP_NONCE = 'use_dpop_nonce'
#: RFC 7523, section 2.2: a JWT presented as the client's authentication.
JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'


def _refused(message: str) -> Refusal:
    return Refusal('authorization', 'unauthenticated', message)


@dataclass(frozen=True)
class _Held:
    """A token held, and when it is asked again and when it stops serving."""

    token: Token
    renew_at: float
    expires_at: float

    def serves(self, now: float) -> bool:
        return now < self.renew_at

    def valid(self, now: float) -> bool:
        return now < self.expires_at


def nonce_of_token_endpoint(answer: _https.Answer) -> Optional[str]:
    """RFC 9449, section 8: the token endpoint's ``400`` with the ``use_dpop_nonce`` error gives the
    nonce to sign again with."""
    nonce = answer.headers.get('dpop-nonce', '')
    if answer.status != HTTPStatus.BAD_REQUEST or not nonce:
        return None
    try:
        error = json.loads(answer.body.decode('utf-8')).get('error')
    except (UnicodeDecodeError, ValueError, AttributeError):
        return None
    return nonce if error == USE_DPOP_NONCE else None


class TokenEndpoint:
    """The token endpoint of the Authority Plane the Platform Plane names, as the client gives it to a
    credential for one :class:`~permguard.TokenRequest`: what it exchanges there is checked to be
    the token asked, of the binding asked, toward the destination asked, from that Authority
    Plane's issuer."""

    def __init__(
        self,
        *,
        platform: Optional[Platform],
        ca_file: Optional[str],
        timeout: float,
        resource: str,
        binding: str,
        shown: Optional[Certificate],
        proof_key: Optional[ProofKey],
    ) -> None:
        self._platform = platform
        self._ca_file = ca_file
        self._timeout = timeout
        self._resource = resource
        self._binding = binding
        self._shown = shown
        self._proof_key = proof_key

    def exchange_certificate(self) -> Token:
        """A token for the certificate the connection shows, presented at ``/token`` on a connection
        that shows it (RFC 8705, ``tls_client_auth``), with a DPoP proof of the proof key when the
        binding is ``dpop``; ``client_id`` its Permguard ID or SPIFFE ID when it names one."""
        if self._shown is None:
            raise usage(
                'exchange_certificate presents the certificate the connection shows: this credential shows none'
            )
        form = {'grant_type': 'client_credentials', 'resource': self._resource}
        if self._shown.client_id is not None:
            form['client_id'] = self._shown.client_id
        return self._exchange(form, (self._shown.chain_pem, self._shown.key_pem))

    def exchange_assertion(self, jwt: str) -> Token:
        """A ``DPoP`` token for ``jwt``, a JWT of an ``oidc`` Identity Source, presented at ``/token``
        as a client assertion (RFC 7523, ``private_key_jwt``) with a DPoP proof of the proof key: a
        JWT's token is bound by DPoP, toward TLS listeners only."""
        if self._binding != TokenRequest.DPOP:
            raise usage("a JWT's token is bound by DPoP: it reaches no listener that asks for a client certificate")
        form = {
            'grant_type': 'client_credentials',
            'client_assertion_type': JWT_BEARER,
            'client_assertion': jwt,
            'resource': self._resource,
        }
        return self._exchange(form, None)

    def _authority(self) -> AuthorityPlane:
        if self._platform is None:
            raise usage(
                'a credential that exchanges at the token endpoint needs the Platform Plane, where the Authority '
                f'Plane is read: platform_endpoint= or {PLATFORM_ENDPOINT}'
            )
        authority = self._platform.authority()
        held = authority.identifier
        destination = PermguardId.parse(self._resource)
        if (destination.org, destination.partition) != (held.org, held.partition):
            # Planes work together only inside one partition: no credential goes toward another's.
            raise usage(
                f"the resource {self._resource} is not of the Platform Plane's partition, "
                f'{held.org}/{held.partition}: its tokens would be asked of another installation'
            )
        return authority

    def _exchange(self, form: Dict[str, str], identity: Optional[Tuple[bytes, bytes]]) -> Token:
        authority = self._authority()
        proof_key = self._proof_key if self._binding == TokenRequest.DPOP else None
        if self._binding == TokenRequest.DPOP and proof_key is None:
            raise usage("a DPoP token is asked with its key's proof")
        url = token_url(authority.url)

        def headers(nonce: Optional[str]) -> List[Tuple[str, str]]:
            sent = [('Content-Type', 'application/x-www-form-urlencoded')]
            if proof_key is not None:
                sent.append(('DPoP', proof_key.proof('POST', url, nonce=nonce)))
            return sent

        asked = time.time()
        answer = _https.exchange(
            authority.url,
            'POST',
            TOKEN_PATH,
            headers,
            urlencode(form).encode('ascii'),
            ca_file=self._ca_file,
            identity=identity,
            timeout=self._timeout,
            what=f'the Authority Plane at {authority.url}',
            nonce_asked=nonce_of_token_endpoint if proof_key is not None else lambda _: None,
        )
        if answer.status != HTTPStatus.OK:
            raise _token_refusal(answer, self._shown if identity is not None else None)
        return self._read(answer, authority, proof_key, asked)

    def _read(
        self, answer: _https.Answer, authority: AuthorityPlane, proof_key: Optional[ProofKey], asked: float
    ) -> Token:
        try:
            payload = json.loads(answer.body.decode('utf-8'))
            token, token_type, lifetime = payload['access_token'], payload['token_type'], payload['expires_in']
        except (UnicodeDecodeError, ValueError, KeyError, TypeError) as error:
            raise Refusal(
                Refusal.UNAVAILABLE,
                Refusal.MALFORMED_RESPONSE,
                'the Authority Plane answered something that is not a token answer',
            ) from error
        if (
            not isinstance(token, str)
            or not isinstance(token_type, str)
            or not isinstance(lifetime, int)
            or lifetime <= 0
        ):
            raise Refusal(
                Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, 'the Authority Plane answered a malformed token answer'
            )
        parts = jwt_parts(token)
        if parts is None or parts[0].get('typ') != ACCESS_TOKEN_TYPE:
            raise _refused('the token endpoint issued something other than an access token')
        claims = parts[1]
        expected = Token.DPOP if proof_key is not None else Token.BEARER
        if token_type.lower() != expected.lower():
            raise _refused(f'the token endpoint issued a {token_type} token where a {expected} one was asked')
        if proof_key is not None:
            confirmation = {'jkt': proof_key.jkt}
        else:
            confirmation = {'x5t#S256': self._shown.x5t if self._shown is not None else ''}
        if claims.get('cnf') != confirmation:
            raise _refused('the token endpoint bound the token to another confirmation than the one asked')
        if claims.get('iss') != authority.issuer:
            raise _refused(f'the token was issued by another issuer than {authority.issuer}')
        if claims.get('aud') != self._resource:
            raise _refused(f'the token is not for {self._resource}')
        return Token(token, expected, asked + lifetime, next(iter(confirmation.values())))


def _token_refusal(answer: _https.Answer, shown: Optional[Certificate]) -> Refusal:
    """RFC 6749's refusal, its ``error`` the code, its ``error_description`` the message: never
    anything sent."""
    try:
        payload = json.loads(answer.body.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        payload = None
    payload = payload if isinstance(payload, dict) else {}
    code = str(payload.get('error') or payload.get('code') or f'http_{answer.status}')
    description = str(payload.get('error_description') or payload.get('message') or '')
    description = ''.join(character for character in description if character.isprintable())[:256]
    if code == 'invalid_client':
        # The Authority Plane names no source on the wire (SEC-053): what it may be is said here.
        description = (
            f'the Authority Plane did not accept the certificate of {shown.named}: no Identity Source the '
            'identity of its longest match admits vouches for it, it is outside its dates or revoked, or the '
            'identity is not active'
            if shown is not None
            else 'the Authority Plane did not accept the JWT: no Identity Source the identity it maps to admits '
            'names its issuer, it is for another audience, expired or already used (a JWT is spent at the '
            'token endpoint: give a new one), or the identity is not active'
        )
    error_class = {400: 'validation', 401: 'authorization', 403: 'authorization'}.get(answer.status, 'unavailable')
    return Refusal(error_class, code, description or 'the Authority Plane issued no token', http_status=answer.status)


def token_url(authority: str) -> str:
    """The Authority Plane's token endpoint at ``authority``: the URL a token request's DPoP proof
    names."""
    return authority.rstrip('/') + TOKEN_PATH


class Authorizer:
    """What a connection shows and each request toward one destination carries, asked of the
    client's credential."""

    def __init__(
        self,
        credential: Credential,
        resource: str,
        ca_file: Optional[str],
        timeout: float,
        platform_endpoint: Optional[str],
    ) -> None:
        self._credential = credential
        self._resource = resource
        self._ca_file = ca_file
        self._timeout = timeout
        self._platform = Platform(platform_endpoint, ca_file, timeout) if platform_endpoint else None
        self._lock = threading.Lock()
        self._held: Dict[Tuple[str, bytes, str], _Held] = {}

    def certificate(self) -> Optional[Certificate]:
        """The certificate a new connection shows, as the credential holds it now."""
        return self._credential.certificate()

    def headers(
        self,
        listener: str,
        shown: Optional[Certificate],
        *,
        method: str,
        url: str,
        nonce: Optional[str],
        address: str,
    ) -> List[Tuple[str, str]]:
        """``Authorization``, and a ``DPoP`` proof of this request for a ``DPoP`` token, on a
        connection to ``listener`` showing ``shown``."""
        if listener == _tls.MTLS:
            if shown is None:
                raise _tls.certificate_asked(address)
            token = self.token(TokenRequest.CERTIFICATE, shown, None)
            return [('Authorization', f'Bearer {token.value}')]
        proof_key = self._credential.proof_key()
        token = self.token(TokenRequest.DPOP, shown, proof_key)
        proof = proof_key.proof(method, url, token=token.value, nonce=nonce)
        return [('Authorization', f'DPoP {token.value}'), ('DPoP', proof)]

    def refused(self) -> None:
        """A listener refused a token: the next request asks another."""
        with self._lock:
            self._held.clear()

    def token(self, binding: str, shown: Optional[Certificate], proof_key: Optional[ProofKey]) -> Token:
        """The token of ``binding`` for a connection showing ``shown``, proved by ``proof_key``: the one
        held while it serves, else one the credential gives."""
        bound = proof_key.jkt if proof_key is not None else shown.x5t if shown is not None else ''
        key = (binding, shown.digest if shown is not None else b'', bound)
        with self._lock:
            now = time.time()
            held = self._held.get(key)
            if held is not None and held.serves(now):
                return held.token
            try:
                if shown is not None and shown.not_after <= now:
                    raise Refusal(
                        'validation',
                        _tls.USAGE,
                        f'the certificate of {shown.named} expired at {utc(shown.not_after)}: no new token is '
                        'asked with it; renew the certificate',
                    )
                endpoint = TokenEndpoint(
                    platform=self._platform,
                    ca_file=self._ca_file,
                    timeout=self._timeout,
                    resource=self._resource,
                    binding=binding,
                    shown=shown,
                    proof_key=proof_key,
                )
                token = self._credential.token(TokenRequest(self._resource, binding, endpoint))
                expected = Token.DPOP if binding == TokenRequest.DPOP else Token.BEARER
                if token.type != expected or token.bound != bound:
                    raise _refused(
                        f'the credential gave a {token.type} token bound to another key than the {expected} one asked'
                    )
                if token.expires_at <= now:
                    raise _refused('the credential gave a token that has expired')
            except Exception as failure:
                # While the Authority Plane is unavailable, the token held serves until it ends; any
                # other failure, a refusal above all, drops it.
                unavailable = isinstance(failure, Refusal) and failure.error_class == Refusal.UNAVAILABLE
                if unavailable and held is not None and held.valid(now):
                    return held.token
                self._held.pop(key, None)
                raise
            ends = min(token.expires_at, float(shown.not_after)) if shown is not None else token.expires_at
            self._held[key] = _Held(token, now + (ends - now) * 2 / 3, ends)
            return token
