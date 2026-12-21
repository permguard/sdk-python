# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
from http import HTTPStatus
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import ParseResult

from permguard import _tls
from permguard._tokens import Authorizer
from permguard._wire import configuration_from_dict, request_to_dict, response_from_dict
from permguard.credentials import Attested
from permguard.errors import Refusal
from permguard.models import Configuration, EvaluateRequest, EvaluateResponse

EVALUATION_PATH = '/access/v1/evaluation'
EVALUATIONS_PATH = '/access/v1/evaluations'
CONFIGURATION_PATH = '/.well-known/permguard-pdp-v1-configuration'
MAX_RESPONSE_BYTES = 16 << 20
USE_DPOP_NONCE = 'use_dpop_nonce'


# What a connection the server has closed gives when a request is written to it or its answer read:
# no answer at all. `RemoteDisconnected` is a `ConnectionResetError`, named for who reads this.
_CLOSED_BEFORE_ANSWER = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, http.client.RemoteDisconnected)


class _StaleConnection(Exception):
    """The connection kept from an earlier call was closed by the server before this request got
    any answer: the request is sent again, once, on a new connection."""


class _Connection:
    """One connection, what its handshake showed and told, and the nonce the replica it reaches
    gave last: a nonce is kept per connection, never carried to another."""

    def __init__(self, held: http.client.HTTPConnection, attested: Optional[Attested], listener: str) -> None:
        self.held = held
        self.attested = attested
        self.listener = listener
        self.nonce: Optional[str] = None


class HTTPTransport:
    def __init__(
        self,
        endpoint: ParseResult,
        timeout: float,
        headers: Mapping[str, str],
        ca_file: Optional[str],
        authorizer: Optional[Authorizer],
        *,
        expected: Optional[str] = None,
    ) -> None:
        if endpoint.params or endpoint.query or endpoint.fragment:
            raise ValueError('HTTP Permguard endpoint must not contain a query or fragment')
        if endpoint.hostname is None:
            raise ValueError('HTTP Permguard endpoint requires a host')
        self._scheme = endpoint.scheme.lower()
        self._host = endpoint.hostname
        self._port = endpoint.port
        self._netloc = endpoint.netloc.lower()
        # The path a gateway serves the Data Plane under, its `public_url`, without its trailing `/`:
        # every call goes below it.
        self._prefix = endpoint.path.rstrip('/')
        self._timeout = timeout
        self._headers = dict(headers)
        self._ca_file = ca_file
        self._authorizer = authorizer
        # The identifier the server's certificate must name as its one URI SAN (`expect_identifier`).
        self._expected = expected
        self._connection: Optional[_Connection] = None
        self._lock = threading.Lock()

    def evaluate(self, request: EvaluateRequest, many: bool, timeout: Optional[float]) -> EvaluateResponse:
        path = EVALUATIONS_PATH if many else EVALUATION_PATH
        payload = self._call('POST', path, request_to_dict(request), timeout)
        return response_from_dict(payload)

    def configuration(self, timeout: Optional[float]) -> Configuration:
        return configuration_from_dict(self._call('GET', CONFIGURATION_PATH, None, timeout))

    def close(self) -> None:
        with self._lock:
            self._drop()

    def _drop(self) -> None:
        if self._connection is not None:
            self._connection.held.close()
            self._connection = None

    def _connect(self, timeout: float) -> _Connection:
        if self._scheme != 'https':
            return _Connection(http.client.HTTPConnection(self._host, self._port, timeout=timeout), None, _tls.TLS)
        attested = self._authorizer.attested() if self._authorizer is not None else None
        showing = _tls.Showing() if self._authorizer is not None else None
        identity = (attested.chain_pem, attested.key_pem) if attested is not None else None
        held = http.client.HTTPSConnection(
            self._host, self._port, timeout=timeout, context=_tls.context(self._ca_file, identity, showing)
        )
        try:
            # The handshake first: it tells the listener's profile, which the token follows.
            held.connect()
        except ssl.SSLCertVerificationError:
            held.close()
            raise
        except (OSError, ssl.SSLError):
            held.close()
            if showing is not None and showing.asked and attested is None:
                raise _tls.certificate_asked(self._netloc) from None
            raise
        if self._expected is not None:
            # Before anything is sent: no token and no request reaches another Plane.
            try:
                _tls.check_identifier(held.sock.getpeercert(binary_form=True), self._expected, self._netloc)
            except Refusal:
                held.close()
                raise
        return _Connection(held, attested, showing.listener() if showing is not None else _tls.TLS)

    def _url(self, path: str) -> str:
        """The URL of the call to ``path``, the one its DPoP proof's ``htu`` names: the endpoint, its
        path included, then the operation's path."""
        return f'https://{self._netloc}{self._prefix}{path}'

    def _call(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]],
        timeout: Optional[float],
    ) -> Dict[str, Any]:
        body = None if payload is None else json.dumps(payload, separators=(',', ':')).encode('utf-8')
        effective = timeout if timeout is not None else self._timeout
        with self._lock:
            status, raw = self._exchange(method, path, body, effective)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise Refusal(
                Refusal.UNAVAILABLE,
                Refusal.MALFORMED_RESPONSE,
                f"the data plane's answer exceeds {MAX_RESPONSE_BYTES} bytes",
            )
        # The status first: an error body need not be JSON, a proxy's or the PDP's own `413`
        # (BUG-0282).
        if status < HTTPStatus.OK or status >= HTTPStatus.MULTIPLE_CHOICES:
            raise _refusal(status, raw)
        # An answer that does not read as the contract's is no server not reached, in every SDK.
        try:
            decoded = json.loads(raw.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise Refusal(
                Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, f"the data plane's answer does not read: {error}"
            ) from error
        if not isinstance(decoded, dict):
            raise Refusal(
                Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, "the data plane's answer is not a JSON object"
            )
        return decoded

    def _exchange(self, method: str, path: str, body: Optional[bytes], timeout: float) -> Tuple[int, bytes]:
        """One request, and once more on the same connection when the replica asks a nonce.

        A connection kept open from an earlier call may have been closed by the server since, its
        idle timeout passed: that shows only when the request is written to it or its answer read,
        with no answer at all. The request is then sent once more, on a new connection. The server
        gave no answer, so the question is asked again, never an answer replaced; a connection made
        for this call is never retried.
        """
        try:
            try:
                return self._attempt(method, path, body, timeout)
            except _StaleConnection:
                self._drop()
            return self._attempt(method, path, body, timeout)
        except (OSError, http.client.HTTPException) as error:
            self._drop()
            raise _client_failure(error, timeout) from error
        except Refusal:
            self._drop()
            raise

    def _attempt(self, method: str, path: str, body: Optional[bytes], timeout: float) -> Tuple[int, bytes]:
        """One request on the connection kept open, or on a new one; :class:`_StaleConnection` when
        the kept one turns out closed before any answer."""
        if self._connection is not None and self._authorizer is not None:
            # A certificate replaced or an SVID rotated is shown on a new connection, with a new
            # token: no connection shows a certificate its token does not name.
            current = self._authorizer.attested()
            shown = self._connection.attested
            if current is not None and shown is not None and current.digest != shown.digest:
                self._drop()
        # A connection kept from an earlier call, which the server may have closed since.
        kept = self._connection is not None
        if self._connection is None:
            self._connection = self._connect(timeout)
        else:
            # Each call's own timeout, on a connection kept open too: `HTTPConnection.timeout`
            # is read only when it connects, so the open socket is given it as well (BUG-0276).
            self._connection.held.timeout = timeout
            if self._connection.held.sock is not None:
                self._connection.held.sock.settimeout(timeout)
        connection = self._connection
        retried = False
        while True:
            headers = dict(self._headers)
            headers['Accept'] = 'application/json'
            if body is not None:
                headers['Content-Type'] = 'application/json'
            proving = False
            if self._authorizer is not None:
                url = self._url(path)
                for name, value in self._authorizer.headers(
                    connection.listener,
                    connection.attested,
                    method=method,
                    url=url,
                    nonce=connection.nonce,
                    address=self._netloc,
                ):
                    headers[name] = value
                    proving |= name == 'DPoP'
            try:
                connection.held.request(method, self._prefix + path, body=body, headers=headers)
                response = connection.held.getresponse()
            except _CLOSED_BEFORE_ANSWER as error:
                if kept and not retried:
                    raise _StaleConnection() from error
                raise
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) <= MAX_RESPONSE_BYTES and response.length:
                # The connection closed before the length the answer announced.
                raise http.client.IncompleteRead(raw, response.length)
            given = response.getheader('DPoP-Nonce')
            if proving and given:
                connection.nonce = given
            if response.will_close:
                # The server closes it: a nonce, and a retry with it, never go to another.
                self._drop()
            elif (
                proving
                and not retried
                and response.status == HTTPStatus.UNAUTHORIZED
                and given
                and USE_DPOP_NONCE in (response.getheader('WWW-Authenticate') or '')
            ):
                # Signed again with the replica's nonce, once: a second refusal is the answer.
                retried = True
                continue
            if response.status == HTTPStatus.UNAUTHORIZED and self._authorizer is not None:
                self._authorizer.refused()
            return response.status, raw


def _client_failure(error: Exception, timeout: float) -> Exception:
    """A call that failed in the client, said as over gRPC and in every Permguard SDK (BUG-0284).

    Anything but a timeout is an answer the data plane never gave: a refused, reset or closed
    connection, an answer cut short, a host or network that cannot be reached, a name that does not
    resolve, a TLS handshake that fails.
    """
    if isinstance(error, socket.timeout):
        return Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, f'the data plane did not answer within {timeout}s')
    return Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, f'the data plane could not be reached: {error}')


def _refusal(status: int, raw: bytes) -> Refusal:
    text = raw.decode('utf-8', errors='replace').strip()
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError:
        decoded = None
    payload: Mapping[str, Any] = decoded if isinstance(decoded, dict) else {}
    # A body that is not a JSON object is the message as the server wrote it.
    body = '' if isinstance(decoded, dict) else text
    error_class = str(payload.get('class') or _http_class(status))
    code = str(payload.get('code') or 'http_status')
    message = str(payload.get('message') or body or http.client.responses.get(status, 'HTTP request failed'))
    return Refusal(error_class, code, message, http_status=status)


def _http_class(status: int) -> str:
    if status in (HTTPStatus.BAD_REQUEST, HTTPStatus.UNPROCESSABLE_ENTITY):
        return 'validation'
    if status == HTTPStatus.CONFLICT:
        return 'conflict'
    if status in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
        return 'authorization'
    if status == HTTPStatus.NOT_FOUND:
        return 'not_found'
    if status in (HTTPStatus.SERVICE_UNAVAILABLE, HTTPStatus.GATEWAY_TIMEOUT):
        return 'unavailable'
    return 'internal'
