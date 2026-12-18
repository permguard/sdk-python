# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The DPoP vectors of Permguard's contracts, ``contracts/vectors/dpop.json``, a copy of the one of the
commit ``PERMGUARD_CONTRACT`` names (``scripts/check-contract.sh`` checks it), run whole: the keys load
as the client's proof keys with their RFC 7638 thumbprints, every thumbprint, ``ath`` and ``htu`` is
computed exactly, and for every proof the client builds the proof of the same key, request, token,
``jti``, ``iat`` and nonce. An accepted proof's header and claims are the vector's, and its signature
verifies with the key's public JWK; an Ed25519 proof is the vector's to the byte. The client signs
only the algorithms it offers: given the RSA key, a proof of an ``RS256`` vector is signed ``PS256``,
never ``RS256``. A refused proof differs from the client's at the member its check names, where the client decides
that member; ``htu.compare`` is the Planes' comparison, which the client never makes."""

import base64
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from permguard._dpop import ProofKey, thumbprint, token_hash
from permguard._grpc_transport import GRPCTransport, grpc_url
from permguard._http_transport import HTTPTransport
from permguard._tokens import TOKEN_PATH, token_url

VECTORS: Dict[str, Any] = json.loads(
    (Path(__file__).resolve().parent.parent / 'contracts' / 'vectors' / 'dpop.json').read_text(encoding='utf-8')
)
KEYS: Dict[str, Dict[str, Any]] = {entry['name']: entry for entry in VECTORS['keys']}
# The algorithms the client signs, and the one it signs with a key of each type that has several.
OFFERED = {'ES256', 'ES384', 'EdDSA', 'PS256'}
OFFERED_FOR = {'RSA': 'PS256'}
CURVES = {'P-256': (ec.SECP256R1(), hashes.SHA256()), 'P-384': (ec.SECP384R1(), hashes.SHA384())}


def _bytes(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _int(text: str) -> int:
    return int.from_bytes(_bytes(text), 'big')


def _proof_key(entry: Dict[str, Any]) -> ProofKey:
    """The vector key ``entry`` as the client's proof key: its algorithm and its public JWK are the
    ones the client chooses and writes from the key, never the vector's."""
    private = entry['private_jwk']
    key: Any
    if private['kty'] == 'EC':
        curve = CURVES[private['crv']][0]
        public = ec.EllipticCurvePublicNumbers(_int(private['x']), _int(private['y']), curve)
        key = ec.EllipticCurvePrivateNumbers(_int(private['d']), public).private_key()
    elif private['kty'] == 'OKP':
        key = ed25519.Ed25519PrivateKey.from_private_bytes(_bytes(private['d']))
    else:
        numbers = rsa.RSAPublicNumbers(_int(private['e']), _int(private['n']))
        key = rsa.RSAPrivateNumbers(
            _int(private['p']),
            _int(private['q']),
            _int(private['d']),
            _int(private['dp']),
            _int(private['dq']),
            _int(private['qi']),
            numbers,
        ).private_key()
    return ProofKey(key)


def _verified(proof: str, public: Dict[str, str]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """``proof``'s header and claims, its signature verified with ``public``, the vector key's public
    JWK, under the header's ``alg``."""
    parts = proof.split('.')
    assert len(parts) == 3, proof
    header, claims = json.loads(_bytes(parts[0])), json.loads(_bytes(parts[1]))
    data, signature = f'{parts[0]}.{parts[1]}'.encode('ascii'), _bytes(parts[2])
    alg = header['alg']
    try:
        if alg in ('ES256', 'ES384'):
            curve, digest = CURVES[public['crv']]
            size = len(signature) // 2
            der = encode_dss_signature(int.from_bytes(signature[:size], 'big'), int.from_bytes(signature[size:], 'big'))
            key = ec.EllipticCurvePublicNumbers(_int(public['x']), _int(public['y']), curve).public_key()
            key.verify(der, data, ec.ECDSA(digest))
        elif alg == 'EdDSA':
            ed25519.Ed25519PublicKey.from_public_bytes(_bytes(public['x'])).verify(signature, data)
        elif alg in ('PS256', 'RS256'):
            rsa_key = rsa.RSAPublicNumbers(_int(public['e']), _int(public['n'])).public_key()
            scheme: padding.AsymmetricPadding = (
                padding.PKCS1v15()
                if alg == 'RS256'
                else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)
            )
            rsa_key.verify(signature, data, scheme, hashes.SHA256())
        else:
            pytest.fail(f'no verifier for {alg}')
    except InvalidSignature:
        pytest.fail(f'the proof does not verify with its key: {proof}')
    return header, claims


def _url_of(public_url: str, path: str) -> str:
    """The URL the client calls for ``path`` at ``public_url``: a gRPC method over ``grpcs://``, the
    token endpoint at the Authority Plane's address, any other path at the Data Plane's HTTPS
    endpoint."""
    if path.startswith('/permguard.'):
        endpoint = urlparse(public_url.replace('https://', 'grpcs://', 1).rstrip('/'))
        return grpc_url(GRPCTransport(endpoint, 5.0, {}, None, None)._target, path)
    if path == TOKEN_PATH:
        return token_url(public_url)
    return HTTPTransport(urlparse(public_url), 5.0, {}, None, None)._url(path)


def test_dpop_vectors_keys_load_as_proof_keys_with_their_thumbprints() -> None:
    assert VECTORS['version'] == 1
    algorithms: Counter[str] = Counter()
    for entry in VECTORS['keys']:
        assert entry['test_key'] is True
        key = _proof_key(entry)
        assert key.alg == entry['alg'], entry['name']
        assert key.jwk == entry['public_jwk'], entry['name']
        assert key.jkt == entry['thumbprint'], entry['name']
        algorithms[key.alg] += 1
    assert algorithms == Counter({'ES256': 1, 'ES384': 1, 'EdDSA': 1, 'PS256': 1})


def test_dpop_vectors_thumbprints_ath_and_htu_are_computed_exactly() -> None:
    assert len(VECTORS['thumbprints']) == 7
    refused = 0
    for entry in VECTORS['thumbprints']:
        if entry['thumbprint'] is None:
            with pytest.raises(ValueError, match='no thumbprint'):
                thumbprint(entry['jwk'])
            refused += 1
        else:
            assert thumbprint(entry['jwk']) == entry['thumbprint'], entry['name']
    assert refused == 1
    assert len(VECTORS['ath']) == 3
    for entry in VECTORS['ath']:
        assert token_hash(entry['access_token']) == entry['ath']
    assert len(VECTORS['htu']['url_of']) == 5
    for entry in VECTORS['htu']['url_of']:
        assert _url_of(entry['public_url'], entry['path']) == entry['htu'], entry


def _checked(check: str, header: Dict[str, Any], claims: Dict[str, Any]) -> Tuple[bool, Optional[Any]]:
    """Whether the builder decides the member a refusal's check names, and that member as written;
    not for the clock's ``iat`` or the replica's ``jti`` cache."""
    if check in ('htm', 'htu', 'ath', 'jti', 'nonce'):
        return True, claims.get(check)
    if check in ('typ', 'alg', 'jwk'):
        return True, header.get(check)
    if check == 'nonce_type':
        return True, claims.get('nonce')
    if check == 'private_key':
        return True, header.get('jwk')
    return False, None


def test_dpop_vectors_proofs_are_the_ones_the_client_builds() -> None:
    now, nonce = VECTORS['now'], VECTORS['nonce']
    accepted = refused = asserted = bytes_equal = 0
    by_algorithm: Counter[str] = Counter()
    not_produced: Counter[str] = Counter()
    for vector in VECTORS['proofs']:
        name = vector['name']
        entry = KEYS[vector['key']]
        public = entry['public_jwk']
        alg = vector['header']['alg']
        key = _proof_key(entry)
        request = vector['request']
        url = _url_of(vector['public_url'], vector['path'])
        assert url == request['url'], name
        token = vector['access_token']
        assert (token is not None) == (vector['plane'] == 'data-plane'), name
        claims = vector['claims']
        jti = claims.get('jti', 'a-jti-of-the-client')
        iat = claims['iat'] if isinstance(claims.get('iat'), int) else now
        built = key._proof(request['method'], url, token=token, nonce=nonce, jti=jti, iat=iat)
        header, written = _verified(built, public)
        assert header['typ'] == 'dpop+jwt', name
        assert header['jwk'] == public, name
        assert thumbprint(header['jwk']) == entry['thumbprint']
        assert written['htm'] == request['method'], name
        assert written['htu'] == request['url'], name
        assert written['nonce'] == nonce, name
        assert written.get('ath') == (token_hash(token) if token is not None else None), name
        outcome = vector['outcomes'][0]
        if alg in set(VECTORS['algorithms']) - OFFERED:
            # An algorithm of the vectors the client does not offer: given the same key it signs the one it offers
            # for that key, never this one; everything else of the proof is the vector's.
            assert outcome['accepted'], name
            assert header['alg'] == OFFERED_FOR[public['kty']] != alg, name
            assert header == dict(vector['header'], alg=header['alg']), name
            assert written == claims, name
            assert _verified(vector['proof'], public)[0] == vector['header']
            not_produced[alg] += 1
            continue
        if outcome['accepted']:
            accepted += 1
            by_algorithm[alg] += 1
            assert outcome['jkt'] == entry['thumbprint'], name
            if vector['jkt'] is not None:
                assert vector['jkt'] == key.jkt, name
            assert header == vector['header'], name
            # The vector's own proof verifies with the key too, and decodes to its header.
            assert _verified(vector['proof'], public)[0] == vector['header']
            if written['htu'] == claims['htu']:
                assert written == claims, name
                if alg == 'EdDSA':
                    assert built == vector['proof'], f'{name}: the same bytes'
                    bytes_equal += 1
            else:
                # A client that sent the query, the fragment or another case: the client sends the
                # URL it calls, which the Planes compare the same.
                assert written == dict(claims, htu=request['url']), name
            # A replay: the client's next proof of the same request carries a new `jti`.
            if len(vector['outcomes']) > 1:
                again = key.proof(request['method'], url, token=token, nonce=nonce)
                following = key.proof(request['method'], url, token=token, nonce=nonce)
                assert _verified(again, public)[1]['jti'] != _verified(following, public)[1]['jti']
                assert vector['outcomes'][1]['check'] == 'jti_replayed'
                asserted += 1
        else:
            refused += 1
            check = outcome['check']
            if check == 'signature':
                # Signed with another key type's algorithm, or altered after signing: the client's
                # proof is signed under its key's algorithm and verifies.
                assert header['alg'] == key.alg, name
                asserted += 1
            elif check == 'jkt':
                # Proved with another key than the token's: the client proves the key it holds.
                assert vector['jkt'] != entry['thumbprint'], name
                assert key.jkt == entry['thumbprint']
                asserted += 1
            elif _checked(check, header, written)[0]:
                member = _checked(check, header, written)[1]
                theirs = _checked(check, vector['header'], claims)[1]
                assert member != theirs, f'{name}: the client writes {check} otherwise'
                assert member is not None, f'{name}: the client writes {check}'
                if check == 'private_key':
                    assert 'd' not in member
                if check == 'nonce_type':
                    assert isinstance(member, str)
                asserted += 1
            elif check == 'iat' and not isinstance(claims.get('iat'), int):
                # An `iat` that is not a number: the client writes the time as one.
                assert isinstance(written['iat'], int), name
                asserted += 1
            else:
                # An `iat` outside the window: the client's clock decides it, not the builder.
                assert check == 'iat', name
    assert (accepted, refused) == (10, 27)
    assert not_produced == Counter({'RS256': 1})
    assert bytes_equal == 2
    # The replay, and every refusal but the two of an `iat` outside the window.
    assert asserted == 1 + 25
    assert by_algorithm == Counter({'ES256': 6, 'EdDSA': 2, 'ES384': 1, 'PS256': 1})


def test_dpop_vectors_algorithms_the_client_does_not_offer_are_never_produced() -> None:
    assert set(VECTORS['algorithms']) - OFFERED == {'RS256'}
    rsa_key = _proof_key(KEYS['rsa'])
    assert rsa_key.alg == 'PS256'
    assert rsa_key.jkt == KEYS['rsa']['thumbprint']
    for _ in range(2):
        header, _claims = _verified(rsa_key.proof('POST', 'https://dp.example/x'), KEYS['rsa']['public_jwk'])
        assert header['alg'] == 'PS256'
