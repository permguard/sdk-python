# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Against a real Permguard: ``scripts/e2e-server.sh`` starts the one PERMGUARD_CONTRACT pins, its
Data Plane on TLS, serving a ledger ``e2e/policies`` of the tenant ``platform`` that permits
``User:alice`` to ``read`` (BUG-0077). ``E2E_DIR`` names the directory it printed, ``E2E_HTTP`` and
``E2E_GRPC`` the Data Plane, ``E2E_PLATFORM`` the Platform Plane. Run with
``python -m pytest -q e2e``."""

import os
from typing import Any, Callable

import pytest

from permguard import Action, Client, Credential, Entity, EvaluateRequest, Evaluation, Refusal

# The development identifiers the all-in-one gives its Data Plane.
DATA_PLANE = 'permguard://cluster.local/global/local-region/platform/data-plane/default'


def _variable(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.fail('E2E_DIR, E2E_HTTP, E2E_GRPC and E2E_PLATFORM name what scripts/e2e-server.sh started')
    return value


def _tls(name: str) -> str:
    return os.path.join(_variable('E2E_DIR'), 'volume', 'tls', name)


def _ask(subject: str) -> EvaluateRequest:
    return EvaluateRequest(
        zone='e2e',
        ledger='policies',
        subject=Entity(type='User', id=subject),
        resource=Entity(type='Document', id='d'),
        action=Action(name='read'),
    )


def _refusal_code(call: Callable[[], Any]) -> str:
    with pytest.raises(Refusal) as refused:
        call()
    return refused.value.code


@pytest.mark.parametrize('variable', ['E2E_HTTP', 'E2E_GRPC'])
def test_against_a_real_data_plane(variable: str) -> None:
    """Over both transports, without a credential, as the development configuration's public grant
    allows: a permit with its decision evidence, a deny, a batch, a refusal, a request for a signed
    response, and the discovery document (BUG-0077, BUG-0274)."""
    client = Client(_variable(variable), ca_file=_tls('ca.pem'))
    try:
        permit = client.evaluate(_ask('alice'))
        assert permit.decision, 'alice reads'
        assert permit.context is not None and permit.context.evidence is not None
        assert permit.context.evidence.status, "the decision's evidence"
        assert not client.evaluate(_ask('bob')).decision, 'bob reads'

        batch = _ask('alice')
        batch.evaluations = [
            Evaluation(subject=Entity(type='User', id='alice')),
            Evaluation(subject=Entity(type='User', id='bob')),
        ]
        many = client.evaluate_many(batch)
        assert [item.decision for item in many.evaluations] == [True, False], 'the batch'

        missing = _ask('alice')
        missing.ledger = 'nope'
        assert _refusal_code(lambda: client.evaluate(missing)) == 'ledger_not_served'

        # The tenant beside the zone: `platform`, the zone's own, decides as when left out;
        # another tenant, an Account ID, holds no such zone, and this plane does not serve it.
        named = _ask('alice')
        named.tenant = 'platform'
        assert client.evaluate(named).decision, 'alice reads, the tenant named'
        elsewhere = _ask('alice')
        elsewhere.tenant = '2000000000000077'
        assert _refusal_code(lambda: client.evaluate(elsewhere)) == 'ledger_not_served'

        # A signed response is addressed to an authenticated caller, and this one presents no
        # token, so the plane refuses rather than answer unsigned; an empty nonce is a nonce too,
        # on both transports (BUG-0355).
        signed = _ask('alice')
        signed.request_nonce = 'ZTJlLW5vbmNlLTE2LWJ5dGVz'
        assert _refusal_code(lambda: client.evaluate(signed)) == 'unauthenticated'
        empty = _ask('alice')
        empty.request_nonce = ''
        assert _refusal_code(lambda: client.evaluate(empty)) == 'unauthenticated'

        configuration = client.get_configuration()
        assert configuration.version and configuration.stage
        assert configuration.limits.get('max_evaluations', 0) > 0
        assert configuration.response_signing.state
    finally:
        client.close()


@pytest.mark.parametrize('variable', ['E2E_HTTP', 'E2E_GRPC'])
def test_a_certificate_gets_its_token_and_proves_its_key(variable: str) -> None:
    """The development volume's developer, `…/platform/identity-pool/default/identity/developer`, whose
    certificate the Identity Source `local` vouches for: the SDK reads the Authority Plane from the
    Platform Plane, exchanges the certificate for a token for the Data Plane bound to the
    certificate's key, proves the key with DPoP on the TLS listener, and is answered as the
    authenticated caller it is: its signed response is made."""
    credential = Credential.from_files(cert=_tls('developer.pem'), key=_tls('developer.key'))
    with Client(
        _variable(variable),
        resource=DATA_PLANE,
        credential=credential,
        ca_file=_tls('ca.pem'),
        platform_endpoint=_variable('E2E_PLATFORM'),
    ) as client:
        assert client.evaluate(_ask('alice')).decision
        assert not client.evaluate(_ask('bob')).decision
        signed = _ask('alice')
        signed.request_nonce = 'ZTJlLW5vbmNlLTE2LWJ5dGVz'
        answered = client.evaluate(signed)
        assert answered.decision and answered.attestation is not None, 'a signed response'
