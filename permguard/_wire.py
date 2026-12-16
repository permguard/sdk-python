# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import math
from typing import Any, Dict, Mapping, Optional

from google.protobuf import json_format, struct_pb2

from permguard.data.v1 import pdp_pb2
from permguard.errors import Refusal
from permguard.models import (
    Action,
    Attestation,
    Configuration,
    Decision,
    DecisionContext,
    Endpoints,
    Entity,
    EvaluateRequest,
    EvaluateResponse,
    Evaluation,
    EvaluationOptions,
    EvaluationsSemantic,
    Evidence,
    EvidencePosition,
    PartitionInput,
    PartitionInputs,
    Reason,
    ResponseSigning,
    StoreScope,
)

# The largest integer both transports carry exactly, the server's bound: 2^53 (BUG-0306).
MAX_EXACT_PROTO_INTEGER = 1 << 53


def request_to_dict(request: EvaluateRequest) -> Dict[str, Any]:
    """Render the canonical HTTP/JSON request without losing field presence."""

    _check_request(request)
    payload: Dict[str, Any] = {'zone': request.zone, 'ledger': request.ledger}
    _put(payload, 'tenant', request.tenant)
    _put(payload, 'profile', request.profile)
    _put(payload, 'subject', _entity_to_dict(request.subject))
    _put(payload, 'resource', _entity_to_dict(request.resource))
    _put(payload, 'action', _action_to_dict(request.action))
    _put(payload, 'context', request.context)
    _put(payload, 'principal', _entity_to_dict(request.principal))
    if request.partition_inputs:
        payload['partition_inputs'] = _inputs_to_dict(request.partition_inputs)
    if request.evaluations:
        payload['evaluations'] = [_evaluation_to_dict(item) for item in request.evaluations]
    if request.options is not None:
        options = _options_to_dict(request.options)
        if options:
            payload['options'] = options
    _put(payload, 'request_id', request.request_id)
    _put(payload, 'request_nonce', request.request_nonce)
    return payload


def response_from_dict(payload: Mapping[str, Any]) -> EvaluateResponse:
    return EvaluateResponse(
        decision=bool(payload.get('decision', False)),
        request_id=_optional_text(payload.get('request_id')),
        context=_context_from_dict(payload.get('context')),
        evaluations=[_decision_from_dict(item) for item in payload.get('evaluations', [])],
        attestation=_attestation_from_dict(payload.get('attestation')),
    )


def configuration_from_dict(payload: Mapping[str, Any]) -> Configuration:
    endpoints = payload.get('endpoints') or {}
    scope = payload.get('store_scope') or {}
    return Configuration(
        interface=str(payload.get('interface', '')),
        pdp=str(payload.get('pdp', '')),
        endpoints=Endpoints(
            evaluation=str(endpoints.get('evaluation', '')),
            evaluations=str(endpoints.get('evaluations', '')),
        ),
        capabilities=[str(item) for item in payload.get('capabilities', [])],
        store_scope=StoreScope(
            in_=str(scope.get('in', '')),
            zone=str(scope.get('zone', '')),
            ledger=str(scope.get('ledger', '')),
            profile=str(scope.get('profile', '')),
        ),
        version=str(payload.get('version', '')),
        component=str(payload.get('component', '')),
        state=str(payload.get('state', '')),
        stage=str(payload.get('stage', '')),
        sunset=_optional_text(payload.get('sunset')),
        limits={str(name): int(value) for name, value in (payload.get('limits') or {}).items()},
        response_signing=_signing_from_dict(payload.get('response_signing')),
    )


def request_to_proto(request: EvaluateRequest) -> pdp_pb2.EvaluateRequest:
    _check_request(request)
    semantic = _semantic_to_proto(request.options)
    return pdp_pb2.EvaluateRequest(
        tenant=request.tenant or '',
        zone=request.zone,
        ledger=request.ledger,
        # A set profile or nonce is sent even when empty, as over HTTP: the plane refuses an empty one
        # rather than take it for none (BUG-0355).
        profile=request.profile,
        subject=_entity_to_proto(request.subject),
        resource=_entity_to_proto(request.resource),
        action=_action_to_proto(request.action),
        context=_struct_to_proto(request.context),
        principal=_entity_to_proto(request.principal),
        evaluations=[_evaluation_to_proto(item) for item in request.evaluations],
        evaluations_semantic=semantic,
        request_id=request.request_id or '',
        partition_inputs=_inputs_to_proto(request.partition_inputs),
        request_nonce=request.request_nonce,
    )


def response_from_proto(response: pdp_pb2.EvaluateResponse) -> EvaluateResponse:
    return EvaluateResponse(
        decision=response.decision,
        request_id=response.request_id or None,
        context=_context_from_proto(response.context) if response.HasField('context') else None,
        evaluations=[_decision_from_proto(item) for item in response.evaluations],
        attestation=(
            Attestation(
                protected=response.attestation.protected,
                payload=response.attestation.payload,
                signature=response.attestation.signature,
            )
            if response.HasField('attestation')
            else None
        ),
    )


def configuration_from_proto(response: pdp_pb2.GetConfigurationResponse) -> Configuration:
    endpoints = response.endpoints if response.HasField('endpoints') else pdp_pb2.Endpoints()
    scope = response.store_scope if response.HasField('store_scope') else pdp_pb2.StoreScope()
    return Configuration(
        interface=response.interface,
        pdp=response.pdp,
        endpoints=Endpoints(evaluation=endpoints.evaluation, evaluations=endpoints.evaluations),
        capabilities=list(response.capabilities),
        store_scope=StoreScope(
            in_=getattr(scope, 'in'),
            zone=scope.zone,
            ledger=scope.ledger,
            profile=scope.profile,
        ),
        version=response.version,
        component=response.component,
        state=response.state,
        stage=response.stage,
        sunset=response.sunset if response.HasField('sunset') else None,
        limits=dict(response.limits),
        response_signing=ResponseSigning(
            state=response.response_signing.state,
            validity_seconds=response.response_signing.validity_seconds or None,
            clock_skew_seconds=response.response_signing.clock_skew_seconds or None,
        ),
    )


def _put(target: Dict[str, Any], key: str, value: Any) -> None:
    if value is not None:
        target[key] = value


def _entity_to_dict(entity: Optional[Entity]) -> Optional[Dict[str, Any]]:
    if entity is None:
        return None
    value: Dict[str, Any] = {'type': entity.type, 'id': entity.id}
    if entity.properties:
        value['properties'] = entity.properties
    return value


def _action_to_dict(action: Optional[Action]) -> Optional[Dict[str, Any]]:
    if action is None:
        return None
    value: Dict[str, Any] = {'name': action.name}
    if action.properties:
        value['properties'] = action.properties
    return value


def _input_to_dict(value: PartitionInput) -> Dict[str, Any]:
    result: Dict[str, Any] = {'type': value.type}
    _put(result, 'data', value.data)
    return result


def _inputs_to_dict(inputs: PartitionInputs) -> Dict[str, Any]:
    return {name: _input_to_dict(value) for name, value in inputs.items()}


def _evaluation_to_dict(evaluation: Evaluation) -> Dict[str, Any]:
    value: Dict[str, Any] = {}
    _put(value, 'subject', _entity_to_dict(evaluation.subject))
    _put(value, 'resource', _entity_to_dict(evaluation.resource))
    _put(value, 'action', _action_to_dict(evaluation.action))
    _put(value, 'context', evaluation.context)
    if evaluation.partition_inputs is not None:
        value['partition_inputs'] = _inputs_to_dict(evaluation.partition_inputs)
    _put(value, 'request_id', evaluation.request_id)
    return value


def _options_to_dict(options: EvaluationOptions) -> Dict[str, Any]:
    if options.evaluations_semantic is None:
        return {}
    return {'evaluations_semantic': options.evaluations_semantic.value}


def _entity_to_proto(entity: Optional[Entity]) -> Optional[pdp_pb2.Entity]:
    if entity is None:
        return None
    return pdp_pb2.Entity(type=entity.type, id=entity.id, properties=_struct_to_proto(entity.properties))


def _action_to_proto(action: Optional[Action]) -> Optional[pdp_pb2.Action]:
    if action is None:
        return None
    return pdp_pb2.Action(name=action.name, properties=_struct_to_proto(action.properties))


def _struct_to_proto(value: Optional[Mapping[str, Any]]) -> Optional[struct_pb2.Struct]:
    if value is None:
        return None
    _check_proto_numbers(value)
    return json_format.ParseDict(dict(value), struct_pb2.Struct())


def _value_to_proto(value: Any) -> Optional[struct_pb2.Value]:
    if value is None:
        return None
    _check_proto_numbers(value)
    return json_format.ParseDict(value, struct_pb2.Value())


def _inputs_to_proto(inputs: PartitionInputs) -> Dict[str, pdp_pb2.PartitionInput]:
    return {
        name: pdp_pb2.PartitionInput(type=value.type, data=_value_to_proto(value.data))
        for name, value in inputs.items()
    }


def _evaluation_to_proto(evaluation: Evaluation) -> pdp_pb2.Evaluation:
    result = pdp_pb2.Evaluation(
        subject=_entity_to_proto(evaluation.subject),
        resource=_entity_to_proto(evaluation.resource),
        action=_action_to_proto(evaluation.action),
        context=_struct_to_proto(evaluation.context),
        request_id=evaluation.request_id,
    )
    if evaluation.partition_inputs is not None:
        result.partition_inputs.CopyFrom(pdp_pb2.PartitionInputs(inputs=_inputs_to_proto(evaluation.partition_inputs)))
    return result


def _semantic_to_proto(options: Optional[EvaluationOptions]) -> pdp_pb2.EvaluationsSemantic:
    if options is None or options.evaluations_semantic is None:
        return pdp_pb2.EVALUATIONS_SEMANTIC_UNSPECIFIED
    values = {
        EvaluationsSemantic.EXECUTE_ALL: pdp_pb2.EVALUATIONS_SEMANTIC_EXECUTE_ALL,
        EvaluationsSemantic.DENY_ON_FIRST_DENY: pdp_pb2.EVALUATIONS_SEMANTIC_DENY_ON_FIRST_DENY,
        EvaluationsSemantic.PERMIT_ON_FIRST_PERMIT: pdp_pb2.EVALUATIONS_SEMANTIC_PERMIT_ON_FIRST_PERMIT,
    }
    try:
        return values[options.evaluations_semantic]
    except KeyError as error:
        raise ValueError(f'unknown evaluations semantic {options.evaluations_semantic!r}') from error


def _decision_from_dict(payload: Mapping[str, Any]) -> Decision:
    return Decision(
        decision=bool(payload.get('decision', False)),
        request_id=_optional_text(payload.get('request_id')),
        context=_context_from_dict(payload.get('context')),
    )


def _context_from_dict(payload: Any) -> Optional[DecisionContext]:
    if not isinstance(payload, Mapping):
        return None
    return DecisionContext(
        id=_optional_text(payload.get('id')),
        reason_admin=_reason_from_dict(payload.get('reason_admin')),
        reason_user=_reason_from_dict(payload.get('reason_user')),
        policies=[str(item) for item in payload.get('policies', [])],
        absent_inputs=[str(item) for item in payload.get('absent_inputs', [])],
        evidence=_evidence_from_dict(payload.get('evidence')),
    )


def _evidence_from_dict(payload: Any) -> Optional[Evidence]:
    if not isinstance(payload, Mapping):
        return None
    position = payload.get('position')
    return Evidence(
        mode=str(payload.get('mode', '')),
        status=str(payload.get('status', '')),
        record_id=_optional_text(payload.get('record_id')),
        position=(
            EvidencePosition(
                host_id=str(position.get('host_id', '')),
                run=str(position.get('run', '')),
                sequence=str(position.get('sequence', '')),
            )
            if isinstance(position, Mapping)
            else None
        ),
    )


def _attestation_from_dict(payload: Any) -> Optional[Attestation]:
    if not isinstance(payload, Mapping):
        return None
    return Attestation(
        protected=str(payload.get('protected', '')),
        payload=str(payload.get('payload', '')),
        signature=str(payload.get('signature', '')),
    )


def _signing_from_dict(payload: Any) -> ResponseSigning:
    if not isinstance(payload, Mapping):
        return ResponseSigning()

    def seconds(value: Any) -> Optional[int]:
        return int(value) if isinstance(value, int) and value > 0 else None

    return ResponseSigning(
        state=str(payload.get('state', '')),
        validity_seconds=seconds(payload.get('validity_seconds')),
        clock_skew_seconds=seconds(payload.get('clock_skew_seconds')),
    )


def _reason_from_dict(payload: Any) -> Optional[Reason]:
    if not isinstance(payload, Mapping):
        return None
    return Reason(code=str(payload.get('code', '')), message=str(payload.get('message', '')))


def _decision_from_proto(decision: pdp_pb2.Decision) -> Decision:
    return Decision(
        decision=decision.decision,
        request_id=decision.request_id or None,
        context=_context_from_proto(decision.context) if decision.HasField('context') else None,
    )


def _context_from_proto(context: pdp_pb2.DecisionContext) -> DecisionContext:
    return DecisionContext(
        id=context.id or None,
        reason_admin=_reason_from_proto(context.reason_admin) if context.HasField('reason_admin') else None,
        reason_user=_reason_from_proto(context.reason_user) if context.HasField('reason_user') else None,
        policies=list(context.policies),
        absent_inputs=list(context.absent_inputs),
        evidence=_evidence_from_proto(context.evidence) if context.HasField('evidence') else None,
    )


def _evidence_from_proto(evidence: pdp_pb2.Evidence) -> Evidence:
    return Evidence(
        mode=evidence.mode,
        status=evidence.status,
        record_id=evidence.record_id if evidence.HasField('record_id') else None,
        position=(
            EvidencePosition(
                host_id=evidence.position.host_id,
                run=evidence.position.run,
                sequence=evidence.position.sequence,
            )
            if evidence.HasField('position')
            else None
        ),
    )


def _reason_from_proto(reason: pdp_pb2.Reason) -> Reason:
    return Reason(code=reason.code, message=reason.message)


def _optional_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value)
    return text or None


def _check_request(request: EvaluateRequest) -> None:
    """Check every value of `request` with the server's rule, the same for both transports."""

    def entity(held: Any) -> None:
        if held is not None:
            _check_object(getattr(held, 'properties', None), 'properties')

    def inputs(held: Optional[PartitionInputs]) -> None:
        for value in (held or {}).values():
            _check_proto_numbers(value.data)

    _check_object(request.context, 'context')
    entity(request.subject)
    entity(request.resource)
    entity(request.action)
    entity(request.principal)
    inputs(request.partition_inputs)
    for evaluation in request.evaluations or []:
        _check_object(evaluation.context, 'context')
        entity(evaluation.subject)
        entity(evaluation.resource)
        entity(evaluation.action)
        inputs(evaluation.partition_inputs)


def _check_object(value: Any, name: str) -> None:
    """A context or properties is a JSON object on both transports, refused alike otherwise (BUG-0307)."""
    if value is not None and not isinstance(value, Mapping):
        message = f'the {name} must be a JSON object, not a {type(value).__name__}'
        raise Refusal('validation', 'payload_malformed', message)
    _check_proto_numbers(value)


def _check_proto_numbers(value: Any) -> None:
    """Refuse what the PDP refuses, before either transport sends it (BUG-0306, BUG-0307).

    An integer past +-2^53 is `value_unrepresentable`; what is not JSON at all, a NaN or an
    infinity, a key that is not a string, a value of another type, is `payload_malformed`, never
    rewritten (json.dumps would turn an integer key into a string, a set into nothing).
    """
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if value > MAX_EXACT_PROTO_INTEGER or value < -MAX_EXACT_PROTO_INTEGER:
            raise Refusal(
                'validation',
                'value_unrepresentable',
                f'{value} is beyond the largest integer both transports carry exactly (2^53): send it as a string',
            )
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise Refusal('validation', 'payload_malformed', f'{value} is not a JSON number')
        return
    if isinstance(value, Mapping):
        for key, held in value.items():
            if not isinstance(key, str):
                raise Refusal('validation', 'payload_malformed', f'the key {key!r} is not a string')
            _check_proto_numbers(held)
        return
    if isinstance(value, (list, tuple)):
        for held in value:
            _check_proto_numbers(held)
        return
    raise Refusal('validation', 'payload_malformed', f'a {type(value).__name__} is not a JSON value')
