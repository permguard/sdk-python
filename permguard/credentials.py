# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""What a client proves who it is with: one credential, never two.

| Credential  | Read from                                                  | Token                       |
| ----------- | ---------------------------------------------------------- | --------------------------- |
| Access key  | ``PERMGUARD_SECRET_KEY_FILE``, as ``keys create`` wrote it | got and renewed, a bearer   |
| Certificate | ``PERMGUARD_TLS_CERT_FILE``, ``PERMGUARD_TLS_KEY_FILE``    | got and renewed, key-bound  |
| SPIFFE      | ``SPIFFE_ENDPOINT_SOCKET``: the Workload API's X.509-SVID  | got and renewed, key-bound  |
| Token       | given by the caller                                        | sent as it is, a bearer     |

A bearer reaches TLS listeners only.
Every credential but a given token also needs ``PERMGUARD_PLATFORM_ENDPOINT``: the Platform Plane,
where the SDK reads the Authority Plane's address and issuer. Files are read again when they change,
and an SVID once half its validity has passed. Nothing here prints a secret key, a private key or a
token.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard._dpop import ProofKey, b64url
from permguard._files import Watched, read, usage
from permguard._workload_api import SOCKET_VARIABLE, WorkloadApi

SECRET_KEY_FILE = 'PERMGUARD_SECRET_KEY_FILE'
TLS_CERT_FILE = 'PERMGUARD_TLS_CERT_FILE'
TLS_KEY_FILE = 'PERMGUARD_TLS_KEY_FILE'
PLATFORM_ENDPOINT = 'PERMGUARD_PLATFORM_ENDPOINT'


@dataclass(frozen=True)
class Attested:
    """An attestation as its source holds it now: the chain and key a connection shows, the one
    identifier its certificate's URI SAN names, its thumbprints and when it expires."""

    chain_pem: bytes
    key_pem: bytes
    identifier: str
    x5t: str
    not_after: int
    proof_key: ProofKey
    digest: bytes

    def __repr__(self) -> str:
        return f'Attested(identifier={self.identifier!r}, x5t={self.x5t!r}, not_after={self.not_after})'


def _digest(chain_pem: bytes, key_pem: bytes) -> bytes:
    """What tells one attestation from another: another digest is another attestation."""
    return hashlib.sha256(chain_pem + b'\0' + key_pem).digest()


def attested(chain_pem: bytes, key_pem: bytes, named: str) -> Attested:
    """The attestation of ``chain_pem`` and ``key_pem``: a certificate with exactly one URI SAN, and
    its own key."""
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
    if len(uris) != 1:
        raise usage(
            f'{named}: the certificate holds {len(uris)} URI SANs: an attestation holds exactly one, '
            "the workload's identifier"
        )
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
    return Attested(
        chain_pem=chain_pem,
        key_pem=key_pem,
        identifier=uris[0],
        x5t=b64url(hashlib.sha256(der).digest()),
        not_after=int(leaf.not_valid_after_utc.timestamp()),
        proof_key=proof_key,
        digest=_digest(chain_pem, key_pem),
    )


class _AccessKey:
    """A service account's access key and its secret key, from the key file ``authority keys
    create`` wrote: an ``access_key: pgak_…`` line and a ``secret_key: pgsk_…`` line."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._watched: Watched[Tuple[str, str]] = Watched([path], self._read)

    def _read(self) -> Tuple[str, str]:
        text = read(self.path, 'the secret key file', private=True).decode('utf-8', 'replace')
        lines = [line.strip() for line in text.splitlines()]
        access = next((line[len('access_key:') :].strip() for line in lines if line.startswith('access_key:')), '')
        secret = next((line[len('secret_key:') :].strip() for line in lines if line.startswith('secret_key:')), '')
        if not access.startswith('pgak_') or not secret.startswith('pgsk_'):
            raise usage(
                f'the secret key file {self.path} holds no access key and secret key: an `access_key: pgak_…` '
                'line and a `secret_key: pgsk_…` line, as `permguard authority keys create` writes them'
            )
        return access, secret

    def current(self) -> Tuple[str, str]:
        return self._watched.current()


class _Attestation:
    """A certificate and its key, from files read again when they change, or an SVID from the
    Workload API, read again once half its validity has passed."""

    def __init__(
        self, cert: Optional[str] = None, key: Optional[str] = None, api: Optional[WorkloadApi] = None
    ) -> None:
        self.cert, self.key, self.api = cert, key, api
        self._files: Watched[Tuple[bytes, bytes]] = Watched([cert or '', key or ''], self._read_files)
        self._held: Optional[Attested] = None

    def _read_files(self) -> Tuple[bytes, bytes]:
        return read(self.cert or '', 'the certificate file'), read(self.key or '', 'the private key file', private=True)

    def current(self) -> Attested:
        if self.api is not None:
            chain, key = self.api.fetch()
            named = repr(self.api)
        else:
            chain, key = self._files.current()
            named = str(self.cert)
        # The same certificate and key are the same attestation: what a connection shows is kept.
        if self._held is not None and self._held.digest == _digest(chain, key):
            return self._held
        self._held = attested(chain, key, named)
        return self._held


def _platform(endpoint: Optional[str], environ: Mapping[str, str]) -> str:
    held = endpoint if endpoint is not None else environ.get(PLATFORM_ENDPOINT, '')
    if not held:
        raise usage(
            f'a credential that gets its tokens needs the Platform Plane, where the Authority Plane is read: '
            f'{PLATFORM_ENDPOINT}'
        )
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
        raise usage(f'{PLATFORM_ENDPOINT} is an https:// address with no path, query or user: not {held!r}')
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


class Credentials:
    """The one credential a :class:`permguard.Client` proves who it is with.

    Build it with :meth:`from_env`, :meth:`from_files`, :meth:`from_access_key_file`,
    :meth:`from_spiffe` or :meth:`from_token`.
    """

    def __init__(
        self,
        *,
        _access_key: Optional[_AccessKey] = None,
        _attestation: Optional[_Attestation] = None,
        _token: Optional[str] = None,
        _platform: Optional[str] = None,
    ) -> None:
        if sum(value is not None for value in (_access_key, _attestation, _token)) != 1:
            raise usage('a client proves who it is with one credential: build it with a Credentials.from_ method')
        self._access_key = _access_key
        self._attestation = _attestation
        self._token = _token
        self.platform_endpoint = _platform

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> Credentials:
        """The one credential the environment names: ``PERMGUARD_SECRET_KEY_FILE``, the pair
        ``PERMGUARD_TLS_CERT_FILE`` and ``PERMGUARD_TLS_KEY_FILE``, or ``SPIFFE_ENDPOINT_SOCKET``;
        with ``PERMGUARD_PLATFORM_ENDPOINT``. None, or more than one, is refused."""
        held = os.environ if environ is None else environ
        secret, cert, key, socket = (
            held.get(name, '') for name in (SECRET_KEY_FILE, TLS_CERT_FILE, TLS_KEY_FILE, SOCKET_VARIABLE)
        )
        named = [
            name
            for name, given in ((SECRET_KEY_FILE, secret), (TLS_CERT_FILE, cert or key), (SOCKET_VARIABLE, socket))
            if given
        ]
        if not named:
            raise usage(
                f'the environment names no credential: {SECRET_KEY_FILE}, {TLS_CERT_FILE} and {TLS_KEY_FILE}, '
                f'or {SOCKET_VARIABLE}'
            )
        if len(named) > 1:
            raise usage(f'the environment names more than one credential ({", ".join(named)}): a client has one')
        if secret:
            return cls.from_access_key_file(secret, platform_endpoint=_platform(None, held))
        if cert or key:
            if not (cert and key):
                raise usage(f'a certificate is named by both {TLS_CERT_FILE} and {TLS_KEY_FILE}')
            return cls.from_files(cert=cert, key=key, platform_endpoint=_platform(None, held))
        return cls.from_spiffe(socket, platform_endpoint=_platform(None, held))

    @classmethod
    def from_files(cls, *, cert: str, key: str, platform_endpoint: Optional[str] = None) -> Credentials:
        """A certificate whose one URI SAN is the client's identifier, and its private key, PEM
        files read again when they change; the key's file readable by its owner only."""
        if not cert or not key:
            raise usage('a certificate is named by its file and its private key file')
        credentials = cls(
            _attestation=_Attestation(cert=cert, key=key), _platform=_platform(platform_endpoint, os.environ)
        )
        credentials._attestation.current()  # type: ignore[union-attr]
        return credentials

    @classmethod
    def from_access_key_file(cls, path: str, *, platform_endpoint: Optional[str] = None) -> Credentials:
        """A service account's key file, as ``permguard authority keys create`` wrote it, readable by
        its owner only: bearer tokens, toward TLS listeners only."""
        if not path:
            raise usage(f'an access key is read from its key file: {SECRET_KEY_FILE}')
        credentials = cls(_access_key=_AccessKey(path), _platform=_platform(platform_endpoint, os.environ))
        credentials._access_key.current()  # type: ignore[union-attr]
        return credentials

    @classmethod
    def from_spiffe(
        cls,
        socket: Optional[str] = None,
        *,
        spiffe_id: Optional[str] = None,
        platform_endpoint: Optional[str] = None,
    ) -> Credentials:
        """The X.509-SVID the SPIFFE Workload API at ``socket`` gives, ``SPIFFE_ENDPOINT_SOCKET``
        when ``None``: the one of ``spiffe_id``, or the only one."""
        held = socket if socket is not None else os.environ.get(SOCKET_VARIABLE, '')
        if not held:
            raise usage(f'an SVID is read from the Workload API: {SOCKET_VARIABLE}')
        return cls(
            _attestation=_Attestation(api=WorkloadApi(held, spiffe_id)),
            _platform=_platform(platform_endpoint, os.environ),
        )

    @classmethod
    def from_token(cls, token: str) -> Credentials:
        """A token the caller got elsewhere, sent as it is and never renewed: a bearer, so only an
        access key's token, toward a TLS listener."""
        if not token or not token.isascii() or not token.isprintable() or ' ' in token:
            raise usage('a token is one printable word')
        parts = jwt_parts(token)
        if parts is None or parts[0].get('typ') != 'at+jwt':
            raise usage('the token given is not an access token, a JWT of `typ` at+jwt')
        if 'cnf' in parts[1]:
            raise usage(
                "the token given is bound to a key: only an access key's bearer token is given; a "
                'credential with a key gets its own tokens'
            )
        return cls(_token=token)

    def __repr__(self) -> str:
        if self._access_key is not None:
            return f'Credentials(access_key_file={self._access_key.path!r})'
        if self._attestation is not None:
            if self._attestation.api is not None:
                return f'Credentials(spiffe={self._attestation.api!r})'
            return f'Credentials(cert={self._attestation.cert!r})'
        return 'Credentials(token=***)'
