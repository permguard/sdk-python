# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from types import TracebackType
from typing import Mapping, Optional, Type
from urllib.parse import urlparse

from permguard import _tls
from permguard._files import usage
from permguard._grpc_transport import GRPCTransport
from permguard._http_transport import HTTPTransport
from permguard._tokens import Authorizer
from permguard._transport import Transport
from permguard.credentials import Credentials, jwt_parts, platform_endpoint_of
from permguard.identifiers import Identifier
from permguard.models import Configuration, EvaluateRequest, EvaluateResponse

#: What a credential carries, never a static header.
_CREDENTIAL_HEADERS = ('authorization', 'dpop')


class Client:
    """A reusable client for the Permguard native PDP v1 interface of one Data Plane.

    ``resource`` is the Data Plane's identifier, the destination every token is asked for: the SDK
    never takes it from what the server says, and trusts the server by its DNS name. With
    ``expect_identifier`` the server's certificate must also name ``resource`` as its one URI SAN,
    checked before anything is sent, so a decision is proved to come from that Plane. With
    ``credentials`` the client gets its tokens itself, of the profile the listener's handshake tells,
    at the Authority Plane the Platform Plane names (``platform_endpoint``,
    ``PERMGUARD_PLATFORM_ENDPOINT`` when left out), and renews them before they expire.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        resource: Optional[str] = None,
        credentials: Optional[Credentials] = None,
        timeout: float = 5.0,
        headers: Optional[Mapping[str, str]] = None,
        ca_file: Optional[str] = None,
        expect_identifier: bool = False,
        platform_endpoint: Optional[str] = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError('timeout must be greater than zero')
        parsed = urlparse(endpoint)
        if not parsed.netloc:
            raise ValueError('Permguard endpoint requires a host')
        if parsed.username is not None or parsed.password is not None:
            raise ValueError('Permguard endpoint must not contain embedded credentials')
        scheme = parsed.scheme.lower()
        held_headers = dict(headers or {})
        for name in held_headers:
            if name.lower() in _CREDENTIAL_HEADERS:
                raise usage(f'the {name} header is a credential: give it as credentials=Credentials.from_token(...)')
        if resource is not None:
            destination = Identifier.parse(resource)
            if destination.kind != 'data-plane':
                raise usage(f'{resource} is not a Data Plane: the decisions are asked of one')
        if expect_identifier:
            if resource is None:
                raise usage("expect_identifier checks the server against the Data Plane's identifier: resource=")
            if scheme != 'https':
                # grpcio does its TLS itself and shows a client no peer certificate: a check on a
                # handshake of the SDK's own would not prove the channel's connection.
                raise usage('expect_identifier is checked on the connection itself: an https:// endpoint')
        if ca_file is not None:
            # Read now, so a CA file that does not read or that constrains URI names is refused
            # before any connection; every connection reads it again.
            _tls.authorities(ca_file)
        authorizer: Optional[Authorizer] = None
        if credentials is not None:
            if scheme not in ('https', 'grpcs'):
                raise usage('a credential is presented only over TLS: the endpoint is https:// or grpcs://')
            if resource is None:
                raise usage(
                    "a credential's tokens are for one Data Plane, named by its identifier: resource=; a given "
                    "token's audience is checked against it before it is sent"
                )
            if credentials._token is not None:
                parts = jwt_parts(credentials._token)
                audience = parts[1].get('aud') if parts is not None else None
                if audience != str(Identifier.parse(resource)):
                    raise usage(f'the token given is not for {resource}: its `aud` names another destination')
            platform = None if credentials._token is not None else platform_endpoint_of(platform_endpoint)
            authorizer = Authorizer(credentials, resource, ca_file, timeout, platform)
        if scheme in ('http', 'https'):
            self._transport: Transport = HTTPTransport(
                parsed, timeout, held_headers, ca_file, authorizer, expected=resource if expect_identifier else None
            )
        elif scheme in ('grpc', 'grpcs'):
            self._transport = GRPCTransport(parsed, timeout, held_headers, ca_file, authorizer)
        else:
            raise ValueError(f'unsupported Permguard endpoint scheme {parsed.scheme!r}')
        self._timeout = timeout

    def evaluate(self, request: EvaluateRequest, *, timeout: Optional[float] = None) -> EvaluateResponse:
        """Evaluate one request."""

        if request is None:
            raise ValueError('Permguard evaluation request cannot be None')
        return self._transport.evaluate(request, False, self._call_timeout(timeout))

    def evaluate_many(self, request: EvaluateRequest, *, timeout: Optional[float] = None) -> EvaluateResponse:
        """Evaluate a boxcarred request."""

        if request is None:
            raise ValueError('Permguard evaluation request cannot be None')
        return self._transport.evaluate(request, True, self._call_timeout(timeout))

    def get_configuration(self, *, timeout: Optional[float] = None) -> Configuration:
        """Return the PDP native v1 discovery document."""

        return self._transport.configuration(self._call_timeout(timeout))

    def close(self) -> None:
        self._transport.close()

    def _call_timeout(self, timeout: Optional[float]) -> float:
        held = self._timeout if timeout is None else timeout
        if held <= 0:
            raise ValueError('timeout must be greater than zero')
        return held

    def __enter__(self) -> Client:
        return self

    def __exit__(
        self,
        exception_type: Optional[Type[BaseException]],
        exception: Optional[BaseException],
        traceback: Optional[TracebackType],
    ) -> None:
        self.close()
