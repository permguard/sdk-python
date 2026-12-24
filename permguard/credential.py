# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""What a client proves who it is with: one :class:`Credential`, an open abstraction the client asks
three questions (req1-iam-community.md SDKs, D31).

| Question            | Answer                                                                                   |
| ------------------- | ---------------------------------------------------------------------------------------- |
| ``certificate()``   | the certificate shown on every connection, read each time it is asked; ``None`` for none |
| ``proof_key()``     | the key DPoP proofs are signed with                                                      |
| ``token(request)``  | a token for ``request.resource``, bound as ``request.binding`` asks                      |

| Built-in    | ``Credential.``                                         | ``from_env``, ``PERMGUARD_CREDENTIAL_`` |
| ----------- | ------------------------------------------------------- | --------------------------------------- |
| Certificate | ``from_files(cert=..., key=..., chain=...)``            | ``CERT``, ``KEY``, ``CHAIN``            |
| SPIFFE      | ``from_spiffe(socket, spiffe_id=...)``                  | ``SPIFFE_SOCKET``, ``SPIFFE_ID``        |
| JWT         | ``from_jwt_file(path)``, ``from_jwt_provider(fn)``      | ``JWT_FILE``                            |
| Token given | ``from_token(token, key=...)`` or ``(token, cert=...)`` | none: itself until it expires           |

A package outside the SDK adds a credential of its own by subclassing :class:`Credential`, and may
exchange at the Authority Plane through ``request.endpoint``. Nothing here prints a private key, a
JWT or a token.
"""

from __future__ import annotations

import abc
import base64
import datetime as dt
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, ClassVar, Dict, Mapping, Optional, Tuple
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard._dpop import ProofKey, b64url
from permguard._files import Watched, read, usage
from permguard._workload_api import SOCKET_VARIABLE, WorkloadApi
from permguard.errors import Refusal
from permguard.identifiers import SCHEME

if TYPE_CHECKING:
    from permguard._tokens import TokenEndpoint

CERT = 'PERMGUARD_CREDENTIAL_CERT'
KEY = 'PERMGUARD_CREDENTIAL_KEY'
CHAIN = 'PERMGUARD_CREDENTIAL_CHAIN'
SPIFFE_SOCKET = 'PERMGUARD_CREDENTIAL_SPIFFE_SOCKET'
SPIFFE_ID = 'PERMGUARD_CREDENTIAL_SPIFFE_ID'
JWT_FILE = 'PERMGUARD_CREDENTIAL_JWT_FILE'
PLATFORM_ENDPOINT = 'PERMGUARD_PLATFORM_ENDPOINT'

#: The `typ` of an access token's header (RFC 9068).
ACCESS_TOKEN_TYPE = 'at+jwt'


@dataclass(frozen=True)
class Certificate:
    """A certificate with its chain and its own key, as a connection shows it: its ``client_id`` at
    the token endpoint, the SHA-256 of its DER (``cnf.x5t#S256``), when it ends, and its key as the
    key DPoP proofs are signed with. Build one with :meth:`from_pem`.

    Its ``client_id`` is the Permguard ID its one ``permguard://`` URI SAN names, or an X.509-SVID's
    SPIFFE ID; a certificate an external PKI names by its own names, a URI or a DNS name its
    Identity Source's rules map, names none, ``None``, and is sent without one
    (``req1-iam-community.md`` An external PKI, 5. Exchange it for a token, step 4)."""

    chain_pem: bytes
    key_pem: bytes
    client_id: Optional[str]
    x5t: str
    not_after: int
    proof_key: ProofKey
    digest: bytes

    @classmethod
    def from_pem(cls, chain_pem: bytes, key_pem: bytes) -> Certificate:
        """The certificate of ``chain_pem``, the certificate first and its intermediates after it,
        and ``key_pem``, its unencrypted private key: refused when it names two Permguard IDs as
        URI SANs, or the key is not its own."""
        return certificate_of(chain_pem, key_pem, 'the certificate')

    @property
    def named(self) -> str:
        """What a message names the certificate by: its ``client_id``, else its thumbprint."""
        return self.client_id or f'the certificate x5t#S256 {self.x5t}'

    def __repr__(self) -> str:
        return f'Certificate(client_id={self.client_id!r}, x5t={self.x5t!r}, not_after={self.not_after})'


def _digest(chain_pem: bytes, key_pem: bytes) -> bytes:
    """What tells one certificate from another: another digest is another certificate."""
    return hashlib.sha256(chain_pem + b'\0' + key_pem).digest()


def _client_id_of(uris: list[str]) -> Optional[str]:
    """The ``client_id`` a certificate whose URI SANs are ``uris`` is asked a token with: its one
    ``permguard://`` URI SAN, the Permguard ID it names; an X.509-SVID's SPIFFE ID, its one URI SAN;
    none for a certificate an external PKI names by its own names, a URI or a DNS name the rules of
    its Identity Source map. Two Permguard IDs are refused: a credential proves one."""
    named = [uri for uri in uris if uri.startswith(SCHEME)]
    if len(named) > 1:
        raise ValueError(f'the certificate names {len(named)} Permguard IDs as URI SANs: a credential proves one')
    if named:
        return named[0]
    if len(uris) == 1 and uris[0].startswith('spiffe://'):
        return uris[0]
    return None


def certificate_of(chain_pem: bytes, key_pem: bytes, named: str) -> Certificate:
    """:meth:`Certificate.from_pem`, its refusals naming where it was read."""
    try:
        chain = x509.load_pem_x509_certificates(chain_pem)
    except ValueError as error:
        raise usage(f'{named}: the certificate does not read: {error}') from error
    leaf = chain[0]
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = names.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        uris = []
    try:
        client_id = _client_id_of(uris)
    except ValueError as error:
        raise usage(f'{named}: {error}') from error
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (TypeError, ValueError) as error:
        raise usage(f'{named}: the key is not an unencrypted PEM private key') from error
    public = serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(serialization.Encoding.DER, public) != leaf.public_key().public_bytes(
        serialization.Encoding.DER, public
    ):
        raise usage(f'{named}: the key is not the key of its certificate')
    try:
        proof_key = ProofKey(key)  # type: ignore[arg-type]
    except ValueError as error:
        raise usage(f'{named}: {error}') from error
    der = leaf.public_bytes(serialization.Encoding.DER)
    return Certificate(
        chain_pem=chain_pem,
        key_pem=key_pem,
        client_id=client_id,
        x5t=b64url(hashlib.sha256(der).digest()),
        not_after=int(leaf.not_valid_after_utc.timestamp()),
        proof_key=proof_key,
        digest=_digest(chain_pem, key_pem),
    )


@dataclass(frozen=True)
class Token:
    """A token toward one Plane: its value, its type, ``DPoP`` or the certificate-bound ``Bearer``,
    when it ends, in seconds since the epoch, and the thumbprint it is bound to, the proof key's
    ``jkt`` or the certificate's ``x5t#S256``."""

    DPOP: ClassVar[str] = 'DPoP'
    BEARER: ClassVar[str] = 'Bearer'

    value: str = field(repr=False)
    type: str
    expires_at: float
    bound: str


@dataclass(frozen=True)
class TokenRequest:
    """What the client asks a credential for: a token toward ``resource``, the Plane's identifier,
    bound by ``binding``, :data:`CERTIFICATE` toward a listener that asks for a client certificate,
    :data:`DPOP` toward one that does not; ``endpoint`` exchanges a credential at the token endpoint
    of the Authority Plane the Platform Plane names."""

    CERTIFICATE: ClassVar[str] = 'certificate'
    DPOP: ClassVar[str] = 'dpop'

    resource: str
    binding: str
    endpoint: TokenEndpoint


class Credential(abc.ABC):
    """The one credential a :class:`permguard.Client` proves who it is with.

    Build a built-in with :meth:`from_env`, :meth:`from_files`, :meth:`from_spiffe`,
    :meth:`from_jwt_file`, :meth:`from_jwt_provider` or :meth:`from_token`, or subclass it: the
    client asks :meth:`certificate` for every connection, :meth:`proof_key` for every DPoP proof,
    and :meth:`token` whenever it holds no token that serves.
    """

    @abc.abstractmethod
    def certificate(self) -> Optional[Certificate]:
        """The certificate to show on the connection, as its source holds it now; ``None`` when
        this credential has none, and then it reaches no listener that asks for one."""

    @abc.abstractmethod
    def proof_key(self) -> ProofKey:
        """The key DPoP proofs are signed with."""

    @abc.abstractmethod
    def token(self, request: TokenRequest) -> Token:
        """A token for ``request.resource``, bound as ``request.binding`` asks."""

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> Credential:
        """The one credential the environment names: a certificate, ``PERMGUARD_CREDENTIAL_CERT`` and
        ``PERMGUARD_CREDENTIAL_KEY``, with ``PERMGUARD_CREDENTIAL_CHAIN`` when it chains through
        intermediates; an SVID, ``PERMGUARD_CREDENTIAL_SPIFFE_SOCKET``, with
        ``PERMGUARD_CREDENTIAL_SPIFFE_ID`` when the socket gives several; or a JWT,
        ``PERMGUARD_CREDENTIAL_JWT_FILE``. None, or more than one, is refused, naming the variables;
        ``SPIFFE_ENDPOINT_SOCKET`` alone names none."""
        held = os.environ if environ is None else environ
        given = {name: held.get(name, '') for name in (CERT, KEY, CHAIN, SPIFFE_SOCKET, SPIFFE_ID, JWT_FILE)}
        named = [
            names
            for names in ((CERT, KEY, CHAIN), (SPIFFE_SOCKET, SPIFFE_ID), (JWT_FILE,))
            if any(given[name] for name in names)
        ]
        if not named:
            raise usage(
                f'the environment names no credential: a certificate, {CERT} and {KEY} ({CHAIN} for its '
                f'intermediates); an SVID, {SPIFFE_SOCKET} ({SPIFFE_ID} when it gives several); or a JWT, '
                f'{JWT_FILE}. {SOCKET_VARIABLE} alone names none'
            )
        if len(named) > 1:
            listed = ', '.join(name for names in named for name in names if given[name])
            raise usage(f'the environment names more than one credential ({listed}): a client has one')
        if given[CERT] or given[KEY] or given[CHAIN]:
            if not (given[CERT] and given[KEY]):
                raise usage(f'a certificate is named by both {CERT} and {KEY}')
            return cls.from_files(cert=given[CERT], key=given[KEY], chain=given[CHAIN] or None)
        if given[SPIFFE_SOCKET] or given[SPIFFE_ID]:
            if not given[SPIFFE_SOCKET]:
                raise usage(
                    f'an SVID is read from the Workload API {SPIFFE_SOCKET} names: {SPIFFE_ID} alone names none'
                )
            return cls.from_spiffe(given[SPIFFE_SOCKET], spiffe_id=given[SPIFFE_ID] or None)
        return cls.from_jwt_file(given[JWT_FILE])

    @classmethod
    def from_files(cls, *, cert: str, key: str, chain: Optional[str] = None) -> Credential:
        """A certificate and its private key, PEM files
        read again when they change, the key's readable by its owner only; ``chain``, its
        intermediates up to its Identity Source's CA."""
        if not cert or not key:
            raise usage('a certificate is named by its file and its private key file')
        credential = _CertificateFiles(cert, key, chain)
        credential.certificate()
        return credential

    @classmethod
    def from_spiffe(cls, socket: Optional[str] = None, *, spiffe_id: Optional[str] = None) -> Credential:
        """The X.509-SVID the SPIFFE Workload API at ``socket`` gives, ``SPIFFE_ENDPOINT_SOCKET`` when
        ``None``: the one of ``spiffe_id``, or the only one; read again once half its validity has
        passed."""
        held = socket if socket is not None else os.environ.get(SOCKET_VARIABLE, '')
        if not held:
            raise usage(f'an SVID is read from the Workload API: its socket, or {SOCKET_VARIABLE}')
        return _Svid(WorkloadApi(held, spiffe_id))

    @classmethod
    def from_jwt_file(cls, path: str) -> Credential:
        """A JWT of an ``oidc`` Identity Source in the file at ``path``, which its issuer's agent keeps
        fresh: read again for each token, as a private file only its owner reads, and exchanged as a
        client assertion with a DPoP proof; toward TLS listeners only."""
        if not path:
            raise usage(f'a JWT is read from its file: {JWT_FILE}')

        def provider() -> str:
            return read(path, 'the JWT file', private=True).decode('utf-8', 'replace').strip()

        _jwt(provider())
        return _Jwt(provider, f'file={path!r}')

    @classmethod
    def from_jwt_provider(cls, provider: Callable[[], str]) -> Credential:
        """A JWT of an ``oidc`` Identity Source that ``provider``, a function of the application,
        returns, asked again for each token and exchanged as a client assertion with a DPoP proof;
        toward TLS listeners only."""
        if not callable(provider):
            raise usage('a JWT provider is a function that returns one JWT')
        return _Jwt(provider, 'provider')

    @classmethod
    def from_token(
        cls, token: str, *, key: Optional[ProofKey] = None, cert: Optional[Certificate] = None
    ) -> Credential:
        """A token got elsewhere, given with the key it is bound to and never renewed: a ``DPoP`` token
        with ``key``, the :class:`ProofKey` its ``cnf.jkt`` names; or a certificate-bound one with
        ``cert``, the :class:`Certificate`, with its key, its ``cnf.x5t#S256`` names. Exactly one of
        the two; reading them from files, a vault or a hardware module is the caller's, through
        :meth:`ProofKey.from_pem` and :meth:`Certificate.from_pem`."""
        if (key is None) == (cert is None):
            raise usage(
                'a token given comes with the one key it is bound to: key=ProofKey for a DPoP token, '
                'or cert=Certificate for a certificate-bound one'
            )
        if key is not None and not isinstance(key, ProofKey):
            raise usage('key is the ProofKey a DPoP token is bound to: ProofKey.from_pem reads one')
        if cert is not None and not isinstance(cert, Certificate):
            raise usage('cert is the Certificate a certificate-bound token is bound to: Certificate.from_pem reads one')
        if not token or not token.isascii() or not token.isprintable() or ' ' in token:
            raise usage('a token is one printable word')
        parts = jwt_parts(token)
        if parts is None or parts[0].get('typ') != ACCESS_TOKEN_TYPE:
            raise usage('the token given is not an access token, a JWT of `typ` at+jwt')
        claims = parts[1]
        expires_at = claims.get('exp')
        if not isinstance(expires_at, int):
            raise usage('the token given names no `exp`')
        audience = _audience_of(claims)
        certificate: Optional[Certificate] = cert
        if certificate is not None:
            proof_key, confirmation = certificate.proof_key, {'x5t#S256': certificate.x5t}
        elif key is not None:
            proof_key, confirmation = key, {'jkt': key.jkt}
        if claims.get('cnf') != confirmation:
            raise usage(
                'the token given is not bound to the key given: a DPoP token comes with the key its `cnf.jkt` '
                'names, a certificate-bound one with the certificate its `cnf.x5t#S256` names and its key'
            )
        kind = Token.BEARER if certificate is not None else Token.DPOP
        return _Given(
            Token(token, kind, float(expires_at), next(iter(confirmation.values()))), audience, proof_key, certificate
        )


class _CertificateCredential(Credential):
    """A certificate with its key, exchanged at the token endpoint by showing it."""

    def __init__(self) -> None:
        self._held: Optional[Certificate] = None

    @abc.abstractmethod
    def _read(self) -> Tuple[bytes, bytes, str]:
        """The chain and the key as their source holds them now, and what names the source."""

    def certificate(self) -> Certificate:
        try:
            chain, key, named = self._read()
            # The same certificate and key are the same certificate: what a connection shows is kept.
            if self._held is not None and self._held.digest == _digest(chain, key):
                return self._held
            self._held = certificate_of(chain, key, named)
        except Refusal:
            # What is read holds no certificate and its key, as halfway through a replacement: the
            # certificate held serves until it expires.
            if self._held is not None and time.time() < self._held.not_after:
                return self._held
            raise
        return self._held

    def proof_key(self) -> ProofKey:
        return self.certificate().proof_key

    def token(self, request: TokenRequest) -> Token:
        return request.endpoint.exchange_certificate()


class _CertificateFiles(_CertificateCredential):
    def __init__(self, cert: str, key: str, chain: Optional[str]) -> None:
        super().__init__()
        self._cert, self._key, self._chain = cert, key, chain
        paths = [cert, key] + ([chain] if chain else [])
        self._files: Watched[Tuple[bytes, bytes]] = Watched(paths, self._read_files)

    def _read_files(self) -> Tuple[bytes, bytes]:
        chain = read(self._cert, 'the certificate file')
        if self._chain:
            chain = chain.rstrip(b'\n') + b'\n' + read(self._chain, 'the chain file')
        return chain, read(self._key, 'the private key', private=True)

    def _read(self) -> Tuple[bytes, bytes, str]:
        chain, key = self._files.current()
        return chain, key, self._cert

    def __repr__(self) -> str:
        return f'Credential(cert={self._cert!r})'


class _Svid(_CertificateCredential):
    def __init__(self, api: WorkloadApi) -> None:
        super().__init__()
        self._api = api

    def _read(self) -> Tuple[bytes, bytes, str]:
        chain, key = self._api.fetch()
        return chain, key, repr(self._api)

    def __repr__(self) -> str:
        return f'Credential(spiffe={self._api!r})'


def _jwt(text: str) -> str:
    """``text`` when it reads as a compact JWS, one printable word of three parts; refused otherwise,
    never shown."""
    if not text.isascii() or not text.isprintable() or ' ' in text or len(text.split('.')) != len(('h', 'p', 's')):
        raise usage('the JWT given is not one compact JWT: three base64url parts, one printable word')
    return text


class _Jwt(Credential):
    """A JWT of an ``oidc`` source: no certificate, and a key made once in memory that every token
    is bound to by DPoP."""

    def __init__(self, provider: Callable[[], str], named: str) -> None:
        self._provider = provider
        self._named = named
        self._key = ProofKey.generate()

    def certificate(self) -> None:
        return None

    def proof_key(self) -> ProofKey:
        return self._key

    def token(self, request: TokenRequest) -> Token:
        return request.endpoint.exchange_assertion(_jwt(self._provider()))

    def __repr__(self) -> str:
        return f'Credential(jwt={self._named})'


class _Given(Credential):
    """A token given with its key: itself until it ends, never renewed."""

    def __init__(self, given: Token, audience: str, proof_key: ProofKey, certificate: Optional[Certificate]) -> None:
        self._given = given
        self._audience = audience
        self._proof_key = proof_key
        self._certificate = certificate

    def certificate(self) -> Optional[Certificate]:
        return self._certificate

    def proof_key(self) -> ProofKey:
        return self._proof_key

    def token(self, request: TokenRequest) -> Token:
        if self._audience != request.resource:
            raise usage(f'the token given is not for {request.resource}: its `aud` names another destination')
        if self._certificate is not None and request.binding != TokenRequest.CERTIFICATE:
            raise usage(
                'the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it to listeners with '
                'mutual TLS only: this listener asks for no client certificate'
            )
        if time.time() >= self._given.expires_at:
            raise Refusal(
                'authorization',
                'unauthenticated',
                f'the token given expired at {utc(self._given.expires_at)}: a token given is never renewed',
            )
        return self._given

    def __repr__(self) -> str:
        return f'Credential(token=***, type={self._given.type!r})'


def utc(seconds: float) -> str:
    """``seconds`` since the epoch as an ISO-8601 time in UTC, as a refusal names a time."""
    return dt.datetime.fromtimestamp(int(seconds), dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _audience_of(claims: Dict[str, Any]) -> str:
    """The one Plane a token given is for: its ``aud``, a string or an array of one string (RFC 7519)."""
    audience = claims.get('aud')
    if isinstance(audience, list) and len(audience) == 1:
        audience = audience[0]
    if not isinstance(audience, str) or not audience:
        raise usage('the token given names no `aud`, the one Plane it is for: a string, or an array of one')
    return audience


def platform_endpoint_of(endpoint: Optional[str], environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The Platform Plane's address, where the Authority Plane a credential exchanges at is read: the
    one given, else ``PERMGUARD_PLATFORM_ENDPOINT``, else ``None``; an ``https://`` address with
    nothing after its host and port."""
    held = endpoint if endpoint is not None else (os.environ if environ is None else environ).get(PLATFORM_ENDPOINT, '')
    if not held:
        return None
    parsed = urlparse(held)
    if (
        parsed.scheme != 'https'
        or not parsed.hostname
        or parsed.path not in ('', '/')
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise usage(
            "the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: "
            f'not "{held}"'
        )
    return held.rstrip('/')


def _segment(text: str) -> Optional[Dict[str, Any]]:
    try:
        decoded = json.loads(base64.urlsafe_b64decode(text + '=' * (-len(text) % 4)))
    except ValueError:
        return None
    return decoded if isinstance(decoded, dict) else None


def jwt_parts(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """The header and the payload of a JWT, without checking its signature: what the client checks
    of a token is that it is the one it asked, never that it is genuine, which is the Plane's to
    check."""
    parts = token.split('.')
    if len(parts) != len(('header', 'payload', 'signature')):
        return None
    header, claims = _segment(parts[0]), _segment(parts[1])
    if header is None or claims is None:
        return None
    return header, claims
