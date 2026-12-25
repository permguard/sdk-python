# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

import os

from permguard import Action, Client, Credential, Entity, EvaluateRequest, Refusal


def main() -> None:
    endpoint = os.environ.get('PERMGUARD_PDP_URL', 'grpc://localhost:7443')
    # With a Data Plane's identifier, the credential the environment names gets the tokens for it:
    # PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, or
    # PERMGUARD_CREDENTIAL_JWT_FILE, with PERMGUARD_PLATFORM_ENDPOINT.
    data_plane = os.environ.get('PERMGUARD_DATA_PLANE')
    credential = Credential.from_env() if data_plane else None
    request = EvaluateRequest(
        zone='acme',
        ledger='main-ledger',
        subject=Entity(type='User', id='alice'),
        resource=Entity(type='Document', id='budget-2026'),
        action=Action(name='read'),
        request_id='example-1',
    )

    try:
        with Client(endpoint, resource=data_plane, credential=credential) as client:
            response = client.evaluate(request)
    except Refusal as refusal:
        raise SystemExit(
            f'PDP refused the request: class={refusal.error_class} code={refusal.code} message={refusal.message}'
        ) from refusal

    print(f'permitted: {response.decision}')


if __name__ == '__main__':
    main()
