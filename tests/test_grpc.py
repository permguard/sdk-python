# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

import socket
import threading
import time
from concurrent import futures
from typing import Any, Callable, Dict, Iterator, List, Tuple

import grpc
import pytest

from permguard import Client, EvaluateRequest, Evaluation, Refusal
from permguard._grpc_transport import _grpc_class
from permguard._wire import MAX_EXACT_PROTO_INTEGER, request_to_dict, request_to_proto
from permguard.data.v1 import pdp_pb2, pdp_pb2_grpc


class PDP(pdp_pb2_grpc.PolicyDecisionPointServicer):
    def Evaluate(
        self,
        request: pdp_pb2.EvaluateRequest,
        context: grpc.ServicerContext,
    ) -> pdp_pb2.EvaluateResponse:
        if request.ledger == 'bad':
            context.set_trailing_metadata(
                (('permguard-error-class', 'validation'), ('permguard-error-code', 'ledger_invalid'))
            )
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, 'bad ledger')
        return pdp_pb2.EvaluateResponse(
            decision=True,
            request_id=request.request_id,
            context=pdp_pb2.DecisionContext(policies=['policy-1']),
        )

    def EvaluateMany(
        self,
        request: pdp_pb2.EvaluateRequest,
        _context: grpc.ServicerContext,
    ) -> pdp_pb2.EvaluateResponse:
        return pdp_pb2.EvaluateResponse(
            decision=False,
            evaluations=[
                pdp_pb2.Decision(decision=True, request_id='one'),
                pdp_pb2.Decision(decision=False, request_id='two'),
            ],
        )

    def GetConfiguration(
        self,
        _request: pdp_pb2.GetConfigurationRequest,
        _context: grpc.ServicerContext,
    ) -> pdp_pb2.GetConfigurationResponse:
        return pdp_pb2.GetConfigurationResponse(
            interface='permguard.api.pdp.native.v1',
            pdp='grpc://test',
        )


@pytest.fixture
def grpc_endpoint() -> Iterator[Tuple[str, grpc.Server]]:
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    pdp_pb2_grpc.add_PolicyDecisionPointServicer_to_server(PDP(), server)  # type: ignore[no-untyped-call]
    port = server.add_insecure_port('127.0.0.1:0')
    server.start()
    try:
        yield f'grpc://127.0.0.1:{port}', server
    finally:
        server.stop(grace=None).wait(timeout=5)


def test_grpc_native_contract(grpc_endpoint: Tuple[str, grpc.Server]) -> None:
    service = pdp_pb2.DESCRIPTOR.services_by_name['PolicyDecisionPoint']
    assert service.full_name == 'permguard.data.v1.PolicyDecisionPoint'
    endpoint, _ = grpc_endpoint
    with Client(endpoint) as client:
        response = client.evaluate(EvaluateRequest(zone='acme', ledger='documents', request_id='r1'))
        batch = client.evaluate_many(
            EvaluateRequest(zone='acme', ledger='documents', evaluations=[Evaluation(), Evaluation()])
        )
        configuration = client.get_configuration()

    assert response.decision is True
    assert response.request_id == 'r1'
    assert response.context is not None
    assert response.context.policies == ['policy-1']
    assert batch.decision is False
    assert len(batch.evaluations) == 2
    assert configuration.interface == 'permguard.api.pdp.native.v1'


def test_grpc_refusal_is_structured(grpc_endpoint: Tuple[str, grpc.Server]) -> None:
    endpoint, _ = grpc_endpoint
    with Client(endpoint) as client, pytest.raises(Refusal) as caught:
        client.evaluate(EvaluateRequest(zone='acme', ledger='bad'))

    assert caught.value.error_class == 'validation'
    assert caught.value.code == 'ledger_invalid'
    assert caught.value.grpc_code == grpc.StatusCode.INVALID_ARGUMENT


def test_the_tenant_beside_the_zone_is_sent_on_both_transports() -> None:
    tenant = '0198f2aa-0000-7000-8000-000000000077'
    named = EvaluateRequest(zone='acme', ledger='documents', tenant=tenant)
    assert request_to_dict(named)['tenant'] == tenant
    assert request_to_proto(named).tenant == tenant
    left = EvaluateRequest(zone='acme', ledger='documents')
    assert 'tenant' not in request_to_dict(left)
    assert request_to_proto(left).tenant == ''


def test_grpc_mapper_preserves_presence_and_rejects_lossy_integers() -> None:
    request = EvaluateRequest(
        zone='acme',
        ledger='documents',
        evaluations=[Evaluation(context={}, partition_inputs={})],
    )
    payload = request_to_dict(request)
    assert payload['evaluations'][0]['context'] == {}
    assert payload['evaluations'][0]['partition_inputs'] == {}

    wire = request_to_proto(request)
    assert wire.evaluations[0].HasField('context')
    assert wire.evaluations[0].HasField('partition_inputs')

    # BUG-0306, BUG-0307: the server's rule, the same on both transports: 2^53 crosses, an
    # integer past it is `value_unrepresentable`, what is not JSON is `payload_malformed`.
    def ask(context: Dict[str, Any]) -> EvaluateRequest:
        return EvaluateRequest(zone='acme', ledger='documents', context=context)

    for encode in (request_to_dict, request_to_proto):
        encode(ask({'n': MAX_EXACT_PROTO_INTEGER, 'm': -MAX_EXACT_PROTO_INTEGER, 'f': 0.5}))
        cases: List[Tuple[Dict[Any, Any], str]] = [
            ({'n': MAX_EXACT_PROTO_INTEGER + 1}, 'value_unrepresentable'),
            ({'n': -MAX_EXACT_PROTO_INTEGER - 1}, 'value_unrepresentable'),
            ({'n': float('nan')}, 'payload_malformed'),
            ({'n': float('inf')}, 'payload_malformed'),
            ({1: 'integer key'}, 'payload_malformed'),
            ({'n': {1, 2}}, 'payload_malformed'),
            ({'n': [1, b'bytes']}, 'payload_malformed'),
        ]
        for context, code in cases:
            with pytest.raises(Refusal) as caught:
                encode(ask(context))
            assert (caught.value.error_class, caught.value.code) == ('validation', code)


def test_a_context_that_is_not_an_object_is_the_same_refusal_on_both_transports() -> None:
    """BUG-0307: a list, a string or a number as context is refused alike, never a TypeError."""
    for encode in (request_to_dict, request_to_proto):
        for context in ([1, 2], 'text', 7):
            with pytest.raises(Refusal) as caught:
                encode(EvaluateRequest(zone='acme', ledger='documents', context=context))  # type: ignore[arg-type]
            assert (caught.value.error_class, caught.value.code) == ('validation', 'payload_malformed')
        with pytest.raises(Refusal) as caught:
            encode(EvaluateRequest(zone='acme', ledger='documents', evaluations=[Evaluation(context=[1])]))  # type: ignore[arg-type]
        assert caught.value.code == 'payload_malformed'


def test_a_timeout_and_an_unreachable_plane_are_the_same_refusal_on_both_transports() -> None:
    """BUG-0284: a client-side failure is `unavailable` with one code, whatever the scheme."""
    silent = socket.socket()
    silent.bind(('127.0.0.1', 0))
    silent.listen(16)
    held = silent.getsockname()[1]
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    gone = closed.getsockname()[1]
    closed.close()
    try:
        for scheme in ('http', 'grpc'):
            for port, code in ((held, 'timeout'), (gone, 'connect_failed')):
                with Client(f'{scheme}://127.0.0.1:{port}', timeout=0.5) as client:
                    started = time.monotonic()
                    with pytest.raises(Refusal) as caught:
                        client.evaluate(EvaluateRequest(zone='acme', ledger='documents'))
                    assert (scheme, caught.value.error_class, caught.value.code) == (scheme, 'unavailable', code)
                    assert time.monotonic() - started < 3, 'bounded by the timeout'
    finally:
        silent.close()


def _misbehaving(serve: Callable[[socket.socket], None]) -> socket.socket:
    """A loopback listener that hands every connection it accepts to `serve`, until closed."""
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(16)

    def accept() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener


def _port(listener: socket.socket) -> int:
    return int(listener.getsockname()[1])


def _answer_and_close(answer: bytes) -> Callable[[socket.socket], None]:
    def serve(connection: socket.socket) -> None:
        with connection:
            try:
                connection.settimeout(5)
                connection.recv(4096)
                connection.sendall(answer)
            except OSError:
                pass  # The client may hang up first.

    return serve


def test_a_peer_that_closes_or_speaks_no_tls_is_the_same_refusal_on_both_transports() -> None:
    """BUG-0284: a peer that accepts and closes, cuts its answer short, or speaks plaintext to a TLS
    call never answers: the same refusal as a data plane that cannot be reached, on both transports."""
    closing = _misbehaving(lambda connection: connection.close())
    plaintext = _misbehaving(
        _answer_and_close(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    )
    cut = _misbehaving(
        _answer_and_close(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{"deci')
    )
    try:
        for endpoint in (
            f'http://127.0.0.1:{_port(closing)}',
            f'grpc://127.0.0.1:{_port(closing)}',
            f'https://127.0.0.1:{_port(plaintext)}',
            f'grpcs://127.0.0.1:{_port(plaintext)}',
            f'http://127.0.0.1:{_port(cut)}',
        ):
            with Client(endpoint, timeout=5) as client:
                with pytest.raises(Refusal) as caught:
                    client.evaluate(EvaluateRequest(zone='acme', ledger='documents'))
                refusal = caught.value
                assert (endpoint, refusal.error_class, refusal.code) == (endpoint, 'unavailable', 'connect_failed')
    finally:
        for listener in (closing, plaintext, cut):
            listener.close()


def test_grpc_conflict_fallback_matches_shared_contract() -> None:
    for code in (
        grpc.StatusCode.FAILED_PRECONDITION,
        grpc.StatusCode.ALREADY_EXISTS,
        grpc.StatusCode.ABORTED,
    ):
        assert _grpc_class(code) == 'conflict'
