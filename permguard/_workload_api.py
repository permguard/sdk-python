# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The SPIFFE Workload API, read for an X.509-SVID.

| Step   | Here                                                                                   |
| ------ | -------------------------------------------------------------------------------------- |
| ask    | ``SpiffeWorkloadAPI/FetchX509SVID``, with the ``workload.spiffe.io: true`` metadata     |
| answer | the first message of the stream: every SVID the workload is entitled to                |
| choose | the one whose SPIFFE ID is named; without one, the only one, refused when there are more |
| read   | the SVID's certificates, DER one after the other, and its key, PKCS#8 DER              |
| again  | an SVID is held until half its validity has passed, as SPIRE rotates it, then read anew |

Only the X.509-SVID is read: a JWT-SVID is a bearer, refused for workloads. The messages are read
from their protobuf wire form here, three fields of two messages, without generated code.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from permguard._files import usage

#: The variable every SPIFFE library reads the Workload API's socket from.
SOCKET_VARIABLE = 'SPIFFE_ENDPOINT_SOCKET'
_METHOD = '/SpiffeWorkloadAPI/FetchX509SVID'
_SECURITY_HEADER = ('workload.spiffe.io', 'true')
_TIMEOUT = 10.0


def _varint(data: bytes, at: int) -> Tuple[int, int]:
    value = shift = 0
    while True:
        if at >= len(data) or shift > 63:
            raise ValueError('a varint runs past the message')
        byte = data[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7


def _fields(data: bytes) -> List[Tuple[int, bytes]]:
    """The length-delimited fields of a protobuf message, by number; every other one skipped."""
    held: List[Tuple[int, bytes]] = []
    at = 0
    while at < len(data):
        key, at = _varint(data, at)
        number, wire = key >> 3, key & 7
        if wire == 0:
            _, at = _varint(data, at)
        elif wire == 1:
            at += 8
        elif wire == 5:
            at += 4
        elif wire == 2:
            length, at = _varint(data, at)
            if at + length > len(data):
                raise ValueError('a field runs past the message')
            held.append((number, data[at : at + length]))
            at += length
        else:
            raise ValueError(f'wire type {wire} is not one the Workload API sends')
        if at > len(data):
            raise ValueError('a field runs past the message')
    return held


def _svids(response: bytes) -> List[Dict[int, bytes]]:
    """``X509SVIDResponse.svids``: each ``X509SVID``'s ``spiffe_id`` (1), ``x509_svid`` (2) and
    ``x509_svid_key`` (3)."""
    return [dict(_fields(svid)) for number, svid in _fields(response) if number == 1]


def _target(socket: str) -> str:
    """The gRPC target of a Workload API socket: ``unix://`` and an absolute path, or ``tcp://`` and
    an IP address with its port (SPIFFE Workload Endpoint, section 4)."""
    parsed = urlparse(socket)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise usage(f'{socket} is not a Workload API socket: no query, fragment or user')
    if parsed.scheme == 'unix' and not parsed.netloc and parsed.path.startswith('/'):
        return 'unix://' + parsed.path
    if parsed.scheme == 'tcp' and parsed.hostname and parsed.port and parsed.path in ('', '/'):
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            address = None
        if address is not None:
            return f'[{address}]:{parsed.port}' if address.version == 6 else f'{address}:{parsed.port}'
    raise usage(f'{socket} is not a Workload API socket: unix:///<absolute path> or tcp://<IP address>:<port>')


def _split_der(chain: bytes) -> List[bytes]:
    """The certificates of a chain written DER one after the other."""
    held = []
    at = 0
    while at < len(chain):
        if chain[at] != 0x30 or at + 2 > len(chain):
            raise ValueError('the chain is not DER certificates one after the other')
        first = chain[at + 1]
        if first < 0x80:
            length, header = first, 2
        else:
            count = first & 0x7F
            if count == 0 or count > 4 or at + 2 + count > len(chain):
                raise ValueError('a certificate has no definite length')
            length, header = int.from_bytes(chain[at + 2 : at + 2 + count], 'big'), 2 + count
        end = at + header + length
        if end > len(chain):
            raise ValueError('a certificate runs past the chain')
        held.append(chain[at:end])
        at = end
    if not held:
        raise ValueError('the SVID holds no certificate')
    return held


class WorkloadApi:
    """The Workload API at one socket, and the SVID taken from it, as PEM."""

    def __init__(self, socket: str, spiffe_id: Optional[str] = None) -> None:
        self._target = _target(socket)
        self.socket = socket
        if spiffe_id is not None and not (spiffe_id.startswith('spiffe://') and len(spiffe_id) > len('spiffe://')):
            raise usage(f'{spiffe_id} is not a SPIFFE ID')
        self.spiffe_id = spiffe_id
        self._lock = threading.Lock()
        self._held: Optional[Tuple[bytes, bytes, float]] = None

    def __repr__(self) -> str:
        return f'WorkloadApi(socket={self.socket!r}, spiffe_id={self.spiffe_id!r})'

    def fetch(self) -> Tuple[bytes, bytes]:
        """The SVID's chain and key, PEM: the one held until half its validity has passed, else
        read from the socket now."""
        with self._lock:
            if self._held is not None and time.time() < self._held[2]:
                return self._held[0], self._held[1]
            svid = self._choose(self._ask())
            try:
                certificates = [x509.load_der_x509_certificate(der) for der in _split_der(svid.get(2, b''))]
                key = serialization.load_der_private_key(svid.get(3, b''), password=None)
            except ValueError as error:
                raise usage(f'the SVID of the Workload API at {self.socket} does not read: {error}') from error
            chain_pem = b''.join(cert.public_bytes(serialization.Encoding.PEM) for cert in certificates)
            key_pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            leaf = certificates[0]
            begins, ends = leaf.not_valid_before_utc.timestamp(), leaf.not_valid_after_utc.timestamp()
            self._held = (chain_pem, key_pem, begins + (ends - begins) / 2)
            return chain_pem, key_pem

    def _ask(self) -> List[Dict[int, bytes]]:
        channel = grpc.insecure_channel(self._target, options=[('grpc.enable_http_proxy', 0)])
        try:
            fetch = channel.unary_stream(
                _METHOD, request_serializer=lambda _: b'', response_deserializer=lambda data: data
            )
            stream = fetch(None, timeout=_TIMEOUT, metadata=(_SECURITY_HEADER,))
            try:
                first = next(iter(stream))
            finally:
                stream.cancel()
        except (grpc.RpcError, StopIteration) as error:
            raise usage(f'the Workload API at {self.socket} gave no SVID: {error}') from error
        finally:
            channel.close()
        try:
            return _svids(first)
        except ValueError as error:
            raise usage(f'the Workload API at {self.socket} answered no X509SVIDResponse: {error}') from error

    def _choose(self, svids: List[Dict[int, bytes]]) -> Dict[int, bytes]:
        if self.spiffe_id is not None:
            for svid in svids:
                if svid.get(1, b'').decode('utf-8', 'replace') == self.spiffe_id:
                    return svid
            raise usage(f'the Workload API at {self.socket} gives no SVID {self.spiffe_id}')
        if len(svids) != 1:
            raise usage(
                f'the Workload API at {self.socket} gives {len(svids)} SVIDs: name the one to take '
                '(Credentials.from_spiffe(spiffe_id=...))'
            )
        return svids[0]
