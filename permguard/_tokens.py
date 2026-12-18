# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Access tokens for a client: obtained at the Authority Plane's token endpoint with the client's
credential, for the one destination it names, held while they serve and obtained again ahead of
their end, always by presenting the credential again, never by sending a token anywhere.

| Credential  | Listener | Token                                          | Sent as                               |
| ----------- | -------- | ---------------------------------------------- | ------------------------------------- |
| Access key  | TLS      | a bearer, no ``cnf``                           | ``Authorization: Bearer``             |
| Access key  | TLS      | ``DPoP``, its own key's, when every one is bound | ``Authorization: DPoP``, ``DPoP``   |
| Access key  | mTLS     | none: it has no certificate to show            | refused                               |
| Attestation | TLS      | ``DPoP``, ``cnf.jkt``, a proof at ``/token``   | ``Authorization: DPoP``, ``DPoP``     |
| Attestation | mTLS     | ``Bearer``, ``cnf.x5t#S256``                   | ``Authorization: Bearer``, the cert   |
| Token given | TLS      | the token given                                | ``Authorization: Bearer``             |
| Token given | mTLS     | none                                           | refused                               |

Tokens are held by issuer, subject, destination, profile and confirmation. A token is obtained
again when a third of its lifetime is left, never outlives its attestation's ``notAfter``, and
while the Authority Plane cannot give another the one held serves until it ends.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from permguard import _https, _tls
from permguard._dpop import ProofKey
from permguard._files import usage
from permguard._platform import Platform
from permguard.credentials import Attested, Credentials, jwt_parts
from permguard.errors import Refusal
from permguard.identifiers import Identifier

TOKEN_PATH = '/authority/v1/token'
#: The `typ` of an access token's header (RFC 9068).
ACCESS_TOKEN_TYPE = 'at+jwt'
USE_DPOP_NONCE = 'use_dpop_nonce'
INVALID_DPOP_PROOF = 'invalid_dpop_proof'

BEARER = 'bearer'
DPOP = 'dpop'
CERTIFICATE = 'certificate'


def _refused(message: str) -> Refusal:
    return Refusal('authorization', 'unauthenticated', message)


@dataclass(frozen=True)
class Issued:
    """A token, its profile, and when it stops serving."""

    token: str
    profile: str
    expires_at: float
    ahead: float

    def serves(self, now: float) -> bool:
        return self.expires_at > now + self.ahead

    def valid(self, now: float) -> bool:
        return self.expires_at > now

    def __repr__(self) -> str:
        return f'Issued(token=***, profile={self.profile!r}, expires_at={self.expires_at})'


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


class Authorizer:
    """What a connection shows and each request toward one destination carries."""

    def __init__(
        self,
        credentials: Credentials,
        resource: Optional[str],
        ca_file: Optional[str],
        timeout: float,
        platform_endpoint: Optional[str],
    ) -> None:
        self._credentials = credentials
        self._resource = resource
        self._ca_file = ca_file
        self._timeout = timeout
        self._platform = Platform(platform_endpoint, ca_file, timeout) if platform_endpoint else None
        self._lock = threading.Lock()
        self._held: Dict[Tuple[str, str, str, str, str], Issued] = {}
        # The key an access key's tokens are bound to once the Authority Plane binds every token:
        # generated for this client, never written anywhere, kept for its life.
        self._bound: Optional[ProofKey] = None

    def attested(self) -> Optional[Attested]:
        """The attestation as its source holds it now, which a connection shows; ``None`` for an
        access key or a token."""
        if self._credentials._attestation is None:
            return None
        return self._credentials._attestation.current()

    def profile(self, listener: str, address: str) -> str:
        """The profile a token toward ``listener`` takes with this credential."""
        if self._credentials._attestation is not None:
            return CERTIFICATE if listener == _tls.MTLS else DPOP
        if listener == _tls.MTLS:
            raise _tls.certificate_asked(address)
        return DPOP if self._bound is not None else BEARER

    def headers(
        self,
        listener: str,
        attested: Optional[Attested],
        *,
        method: str,
        url: str,
        nonce: Optional[str],
        address: str,
    ) -> List[Tuple[str, str]]:
        """``Authorization``, and a ``DPoP`` proof of this request for a ``DPoP`` token."""
        if self._credentials._token is not None:
            if listener == _tls.MTLS:
                raise _tls.certificate_asked(address)
            return [('Authorization', f'Bearer {self._credentials._token}')]
        issued = self.token(listener, attested, address)
        if issued.profile == DPOP:
            proof = self._proof_key(attested).proof(method, url, token=issued.token, nonce=nonce)
            return [('Authorization', f'DPoP {issued.token}'), ('DPoP', proof)]
        return [('Authorization', f'Bearer {issued.token}')]

    def refused(self) -> None:
        """A listener refused a token: the next request obtains another."""
        with self._lock:
            self._held.clear()

    def token(self, listener: str, attested: Optional[Attested], address: str) -> Issued:
        """The token toward the destination for a connection to ``listener`` showing ``attested``:
        the one held while it serves, else a new one."""
        with self._lock:
            profile = self.profile(listener, address)
            key = self._key(profile, attested)
            now = time.time()
            held = self._held.get(key)
            if held is not None and held.serves(now):
                return held
            try:
                if attested is not None and attested.not_after <= now:
                    raise Refusal(
                        'validation',
                        _tls.USAGE,
                        f'the attestation of {attested.identifier} expired: no token is asked with it',
                    )
                try:
                    issued = self._obtain(profile, attested, now)
                except Refusal as refusal:
                    # The Authority Plane binds every token, as under `regulated`: the access key
                    # binds a key of its own and asks once more.
                    if profile != BEARER or refusal.code != INVALID_DPOP_PROOF:
                        raise
                    self._bound = ProofKey.generate()
                    profile = DPOP
                    key = self._key(profile, attested)
                    issued = self._obtain(profile, attested, now)
            except Refusal:
                if held is not None and held.valid(now):
                    return held
                raise
            self._held[key] = issued
            return issued

    def _key(self, profile: str, attested: Optional[Attested]) -> Tuple[str, str, str, str, str]:
        if attested is not None:
            subject = attested.identifier
            confirmation = attested.proof_key.jkt if profile == DPOP else attested.x5t
        else:
            subject = self._access_key()[0]
            confirmation = self._bound.jkt if profile == DPOP and self._bound is not None else ''
        issuer = self._platform.authority().issuer if self._platform is not None else ''
        return issuer, subject, self._resource or '', profile, confirmation

    def _access_key(self) -> Tuple[str, str]:
        access_key = self._credentials._access_key
        if access_key is None:
            raise usage('no access key is configured: nothing to ask a token with')
        return access_key.current()

    def _proof_key(self, attested: Optional[Attested]) -> ProofKey:
        """The key a ``DPoP`` token is proved with: the attestation's, or the one the access key bound."""
        key = attested.proof_key if attested is not None else self._bound
        if key is None:
            raise usage("a DPoP token is sent only with its key's proof")
        return key

    def _obtain(self, profile: str, attested: Optional[Attested], now: float) -> Issued:
        """A new token, checked to be what was asked: an access token of the profile asked, bound as
        asked, toward the destination asked, from the issuer the Platform Plane publishes."""
        if self._platform is None or self._resource is None:
            raise usage("a token is asked of the Platform Plane's Authority Plane, for one destination")
        authority = self._platform.authority()
        destination = Identifier.parse(self._resource)
        if (destination.org, destination.partition) != (authority.identifier.org, authority.identifier.partition):
            # Planes work together only inside one partition: no credential goes toward another's.
            raise usage(
                f'{self._resource} is not of the partition of the Authority Plane the Platform Plane names, '
                f'{authority.identifier}'
            )
        form = {'grant_type': 'client_credentials', 'resource': self._resource}
        basic: Optional[str] = None
        if attested is not None:
            form['client_id'] = attested.identifier
        else:
            access, secret = self._access_key()
            pair = f'{quote(access, safe="")}:{quote(secret, safe="")}'
            basic = 'Basic ' + base64.b64encode(pair.encode('utf-8')).decode('ascii')
        proof_key = self._proof_key(attested) if profile == DPOP else None
        url = token_url(authority.url)

        def headers(nonce: Optional[str]) -> List[Tuple[str, str]]:
            sent = [('Content-Type', 'application/x-www-form-urlencoded')]
            if basic is not None:
                sent.append(('Authorization', basic))
            if proof_key is not None:
                sent.append(('DPoP', proof_key.proof('POST', url, nonce=nonce)))
            return sent

        answer = _https.exchange(
            authority.url,
            'POST',
            TOKEN_PATH,
            headers,
            urlencode(form).encode('ascii'),
            ca_file=self._ca_file,
            identity=(attested.chain_pem, attested.key_pem) if attested is not None else None,
            timeout=self._timeout,
            what=f'the Authority Plane at {authority.url}',
            nonce_asked=nonce_of_token_endpoint if profile == DPOP else lambda _: None,
        )
        if answer.status != HTTPStatus.OK:
            raise _token_refusal(answer, attested)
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
        expected_type = 'dpop' if profile == DPOP else 'bearer'
        if token_type.lower() != expected_type:
            raise _refused(f'the token endpoint issued a {token_type} token where a {expected_type} one was asked')
        if profile == DPOP:
            bound = proof_key is not None and claims.get('cnf') == {'jkt': proof_key.jkt}
        elif profile == CERTIFICATE:
            bound = attested is not None and claims.get('cnf') == {'x5t#S256': attested.x5t}
        else:
            bound = 'cnf' not in claims
        if not bound:
            raise _refused('the token endpoint bound the token to another confirmation than the one asked')
        if claims.get('iss') != authority.issuer:
            raise _refused(f'the token was issued by another issuer than {authority.issuer}')
        if claims.get('aud') != self._resource:
            raise _refused(f'the token is not for {self._resource}')
        ends = float(attested.not_after) if attested is not None else float('inf')
        return Issued(token, profile, min(now + lifetime, ends), lifetime / 3)


def _token_refusal(answer: _https.Answer, attested: Optional[Attested]) -> Refusal:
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
        description = (
            f'the Authority Plane did not accept the attestation of {attested.identifier}: the certificate does '
            "not chain to the one active authority of its identifier's longest prefix, is outside its dates, "
            'or is revoked'
            if attested is not None
            else 'the Authority Plane did not accept the access key: its secret key does not match, the key '
            'is unknown, expired or deleted, or its account is suspended'
        )
    error_class = {400: 'validation', 401: 'authorization', 403: 'authorization'}.get(answer.status, 'unavailable')
    return Refusal(error_class, code, description or 'the Authority Plane issued no token', http_status=answer.status)


def token_url(authority: str) -> str:
    """The Authority Plane's token endpoint at ``authority``: the URL a token request's DPoP proof
    names."""
    return authority.rstrip('/') + TOKEN_PATH
