# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""DPoP proofs (RFC 9449) and key thumbprints (RFC 7638).

A proof is a JWT of ``typ`` ``dpop+jwt`` signed with the key a token is bound to: the attestation's
own key, checked to be its certificate's, or the EC P-256 key an access key's client generates and
keeps in memory. It names the method and the URL called (``htm``, ``htu``), the access token's
SHA-256 (``ath``) toward a Plane, none toward the token endpoint, and the replica's nonce once one
was given.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Any, Dict, Optional, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

PROOF_TYPE = 'dpop+jwt'

_Key = Union[ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey, rsa.RSAPrivateKey]
_CURVES = {'secp256r1': ('P-256', 'ES256', hashes.SHA256(), 32), 'secp384r1': ('P-384', 'ES384', hashes.SHA384(), 48)}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _json(value: Dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def thumbprint(jwk: Dict[str, str]) -> str:
    """The RFC 7638 thumbprint of a public JWK: the SHA-256 of its required members, in that order
    and without spaces, in unpadded base64url."""
    members = {'EC': ('crv', 'kty', 'x', 'y'), 'OKP': ('crv', 'kty', 'x'), 'RSA': ('e', 'kty', 'n')}[jwk['kty']]
    return b64url(hashlib.sha256(_json({name: jwk[name] for name in members})).digest())


def token_hash(token: str) -> str:
    """``ath``: the SHA-256 of the access token, in unpadded base64url."""
    return b64url(hashlib.sha256(token.encode('ascii')).digest())


class ProofKey:
    """A private key proofs are signed with, its public JWK and its thumbprint (``cnf.jkt``)."""

    def __init__(self, key: _Key) -> None:
        public = key.public_key()
        if isinstance(key, ec.EllipticCurvePrivateKey):
            curve = _CURVES.get(key.curve.name)
            if curve is None:
                raise ValueError(f'a proof is signed with EC P-256 or P-384, not {key.curve.name}')
            name, self.alg, self._hash, size = curve
            numbers = key.public_key().public_numbers()
            self.jwk: Dict[str, str] = {
                'kty': 'EC',
                'crv': name,
                'x': b64url(numbers.x.to_bytes(size, 'big')),
                'y': b64url(numbers.y.to_bytes(size, 'big')),
            }
            self._size = size
        elif isinstance(key, ed25519.Ed25519PrivateKey):
            self.alg = 'EdDSA'
            raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            self.jwk = {'kty': 'OKP', 'crv': 'Ed25519', 'x': b64url(raw)}
        elif isinstance(key, rsa.RSAPrivateKey):
            self.alg = 'PS256'
            numbers_rsa = key.public_key().public_numbers()
            self.jwk = {
                'kty': 'RSA',
                'n': b64url(numbers_rsa.n.to_bytes((numbers_rsa.n.bit_length() + 7) // 8, 'big')),
                'e': b64url(numbers_rsa.e.to_bytes((numbers_rsa.e.bit_length() + 7) // 8, 'big')),
            }
        else:
            raise ValueError('a proof is signed with an EC P-256 or P-384, Ed25519 or RSA key')
        self._key = key
        self.jkt = thumbprint(self.jwk)

    @classmethod
    def generate(cls) -> ProofKey:
        """A new EC P-256 key, kept in memory only."""
        return cls(ec.generate_private_key(ec.SECP256R1()))

    def __repr__(self) -> str:
        return f'ProofKey(alg={self.alg!r}, jkt={self.jkt!r})'

    def _sign(self, data: bytes) -> bytes:
        key = self._key
        if isinstance(key, ec.EllipticCurvePrivateKey):
            r, s = decode_dss_signature(key.sign(data, ec.ECDSA(self._hash)))
            return r.to_bytes(self._size, 'big') + s.to_bytes(self._size, 'big')
        if isinstance(key, ed25519.Ed25519PrivateKey):
            return key.sign(data)
        return key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size),
            hashes.SHA256(),
        )

    def proof(self, method: str, url: str, *, token: Optional[str] = None, nonce: Optional[str] = None) -> str:
        """A proof for one request of ``method`` to ``url``, its query and fragment left out."""
        claims: Dict[str, Any] = {
            'jti': b64url(secrets.token_bytes(16)),
            'htm': method,
            'htu': url.split('?', 1)[0].split('#', 1)[0],
            'iat': int(time.time()),
        }
        if token is not None:
            claims['ath'] = token_hash(token)
        if nonce is not None:
            claims['nonce'] = nonce
        header = {'typ': PROOF_TYPE, 'alg': self.alg, 'jwk': self.jwk}
        signing = b64url(_json(header)) + '.' + b64url(_json(claims))
        return signing + '.' + b64url(self._sign(signing.encode('ascii')))
