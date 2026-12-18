# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, TypeVar
from urllib.parse import ParseResult

import grpc

from permguard import _tls
from permguard._tokens import Authorizer
from permguard._wire import configuration_from_proto, request_to_proto, response_from_proto
from permguard.credentials import Attested
from permguard.data.v1 import pdp_pb2, pdp_pb2_grpc
from permguard.errors import Refusal
from permguard.models import Configuration, EvaluateRequest, EvaluateResponse

GRPC_ERROR_CLASS = 'permguard-error-class'
GRPC_ERROR_CODE = 'permguard-error-code'
DPOP_NONCE = 'dpop-nonce'
USE_DPOP_NONCE = 'use_dpop_nonce'
_SERVICE = '/permguard.data.v1.PolicyDecisionPoint/'

T = TypeVar('T')

#: The channel connects to the data plane itself: no proxy of the environment (``grpc_proxy``,
#: ``https_proxy``, ``http_proxy``) stands between it and the listener its connection is for, whose
#: profile, attestation and DPoP nonce the connection carries.
NO_PROXY = [('grpc.enable_http_proxy', 0)]


def grpc_url(target: str, path: str) -> str:
    """The URL a gRPC call's DPoP proof names, the Planes' gRPC profile of RFC 9449:
    ``https://<host>:<port>/<service>/<method>``."""
    return f'https://{target.lower()}{path}'


class _Channel:
    """One channel, what the listener's handshake told and the nonce its replica gave last: a gRPC
    channel stays on one replica, and pays the nonce's round trip once."""

    def __init__(self, held: grpc.Channel, attested: Optional[Attested], listener: str) -> None:
        self.held = held
        self.stub = pdp_pb2_grpc.PolicyDecisionPointStub(held)  # type: ignore[no-untyped-call]
        self.attested = attested
        self.listener = listener
        self.nonce: Optional[str] = None


class GRPCTransport:
    def __init__(
        self,
        endpoint: ParseResult,
        timeout: float,
        headers: Mapping[str, str],
        ca_file: Optional[str],
        authorizer: Optional[Authorizer],
    ) -> None:
        if endpoint.path not in ('', '/') or endpoint.params or endpoint.query or endpoint.fragment:
            raise ValueError('gRPC Permguard endpoint must not contain a path, query, or fragment')
        if endpoint.hostname is None:
            raise ValueError('gRPC Permguard endpoint requires a host')
        self._secure = endpoint.scheme.lower() == 'grpcs'
        self._host = endpoint.hostname
        self._port = endpoint.port or 443
        self._target = endpoint.netloc
        self._timeout = timeout
        self._ca_file = ca_file
        self._root: Optional[bytes] = None
        if ca_file is not None:
            with open(ca_file, 'rb') as file:
                self._root = file.read()
        self._authorizer = authorizer
        self._metadata: Sequence[Tuple[str, str]] = tuple((name.lower(), value) for name, value in headers.items())
        self._lock = threading.Lock()
        self._channel: Optional[_Channel] = None

    def evaluate(self, request: EvaluateRequest, many: bool, timeout: Optional[float]) -> EvaluateResponse:
        message = request_to_proto(request)
        method = 'EvaluateMany' if many else 'Evaluate'
        response = self._call(method, lambda stub: getattr(stub, method), message, timeout)
        return response_from_proto(response)

    def configuration(self, timeout: Optional[float]) -> Configuration:
        response = self._call(
            'GetConfiguration', lambda stub: stub.GetConfiguration, pdp_pb2.GetConfigurationRequest(), timeout
        )
        return configuration_from_proto(response)

    def close(self) -> None:
        with self._lock:
            if self._channel is not None:
                self._channel.held.close()
                self._channel = None

    def _open(self) -> _Channel:
        """The channel: the one held while the attestation it shows is the current one, else a new
        one, so a certificate replaced or an SVID rotated is shown on a new connection, with a new
        token."""
        attested = self._authorizer.attested() if self._authorizer is not None else None
        with self._lock:
            held = self._channel
            if held is not None and (
                attested is None or held.attested is None or held.attested.digest == attested.digest
            ):
                return held
            if held is not None:
                held.held.close()
                self._channel = None
            if not self._secure:
                self._channel = _Channel(grpc.insecure_channel(self._target, options=NO_PROXY), None, _tls.TLS)
                return self._channel
            identity = (attested.chain_pem, attested.key_pem) if attested is not None else None
            listener = _tls.TLS
            if self._authorizer is not None:
                # gRPC does its TLS itself: the listener's profile is learnt by a handshake of the
                # client's own, to the same address, showing the same attestation.
                listener = _tls.probe(
                    self._host, self._port, timeout=self._timeout, ca_file=self._ca_file, identity=identity, alpn=['h2']
                )
            credentials = grpc.ssl_channel_credentials(
                root_certificates=self._root,
                private_key=identity[1] if identity is not None else None,
                certificate_chain=identity[0] if identity is not None else None,
            )
            self._channel = _Channel(
                grpc.secure_channel(self._target, credentials, options=NO_PROXY), attested, listener
            )
            return self._channel

    def _call(
        self,
        method: str,
        stub_method: Callable[[Any], Any],
        message: Any,
        timeout: Optional[float],
    ) -> Any:
        channel = self._open()
        url = grpc_url(self._target, _SERVICE + method)
        retried = False
        while True:
            metadata: List[Tuple[str, str]] = list(self._metadata)
            proving = False
            if self._authorizer is not None:
                for name, value in self._authorizer.headers(
                    channel.listener,
                    channel.attested,
                    method='POST',
                    url=url,
                    nonce=channel.nonce,
                    address=self._target,
                ):
                    metadata.append((name.lower(), value))
                    proving |= name == 'DPoP'
            try:
                response, call = stub_method(channel.stub).with_call(message, timeout=timeout, metadata=metadata)
            except grpc.RpcError as error:
                given = _metadata(error).get(DPOP_NONCE)
                if proving and given:
                    channel.nonce = given
                if proving and not retried and given and _metadata(error).get(GRPC_ERROR_CODE) == USE_DPOP_NONCE:
                    # Signed again with the replica's nonce, once: a second refusal is the answer.
                    retried = True
                    continue
                if self._authorizer is not None and error.code() == grpc.StatusCode.UNAUTHENTICATED:
                    self._authorizer.refused()
                raise _refusal(error) from error
            if proving:
                given = _metadata(call).get(DPOP_NONCE)
                if given:
                    channel.nonce = given
            return response


def _metadata(call: Any) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for source in (call.initial_metadata, call.trailing_metadata):
        for key, value in source() or ():
            values[key] = value.decode('ascii') if isinstance(value, bytes) else str(value)
    return values


def _refusal(error: grpc.RpcError) -> Refusal:
    values: Dict[str, str] = {}
    metadata = error.trailing_metadata() or error.initial_metadata() or ()
    for key, value in metadata:
        values[key] = value.decode('ascii') if isinstance(value, bytes) else str(value)
    grpc_code = error.code()
    # A status the data plane did not name is the transport's: a deadline that passed or a plane
    # never reached, said as over HTTP and in every Permguard SDK (BUG-0284).
    if GRPC_ERROR_CLASS not in values and GRPC_ERROR_CODE not in values:
        if grpc_code == grpc.StatusCode.DEADLINE_EXCEEDED:
            return Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, error.details() or str(error), grpc_code=grpc_code)
        if grpc_code == grpc.StatusCode.UNAVAILABLE:
            return Refusal(
                Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, error.details() or str(error), grpc_code=grpc_code
            )
    return Refusal(
        values.get(GRPC_ERROR_CLASS, _grpc_class(grpc_code)),
        values.get(GRPC_ERROR_CODE, grpc_code.name.lower()),
        error.details() or str(error),
        grpc_code=grpc_code,
    )


def _grpc_class(code: grpc.StatusCode) -> str:
    if code in (grpc.StatusCode.INVALID_ARGUMENT, grpc.StatusCode.OUT_OF_RANGE):
        return 'validation'
    if code in (grpc.StatusCode.FAILED_PRECONDITION, grpc.StatusCode.ALREADY_EXISTS, grpc.StatusCode.ABORTED):
        return 'conflict'
    if code in (grpc.StatusCode.UNAUTHENTICATED, grpc.StatusCode.PERMISSION_DENIED):
        return 'authorization'
    if code == grpc.StatusCode.NOT_FOUND:
        return 'not_found'
    if code in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
        return 'unavailable'
    return 'internal'
