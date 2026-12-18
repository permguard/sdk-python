# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The registry of stable codes, `contracts/codes.json`, the one of the Permguard PERMGUARD_CONTRACT
names (`scripts/check-contract.sh` checks it): every code the SDK refuses with is the registry's,
with its class where the registry gives one."""

import json
from pathlib import Path
from typing import Dict, Optional

from permguard import Refusal, _tls

REGISTRY = json.loads((Path(__file__).resolve().parent.parent / 'contracts' / 'codes.json').read_text(encoding='utf-8'))


def test_the_sdks_codes_are_the_registrys() -> None:
    classes: Dict[str, Optional[str]] = {entry['code']: entry.get('class') for entry in REGISTRY['codes'].values()}
    for code, error_class in (
        (Refusal.TIMEOUT, Refusal.UNAVAILABLE),
        (Refusal.CONNECT_FAILED, Refusal.UNAVAILABLE),
        (_tls.IDENTITY_MISMATCH, 'conflict'),
        (_tls.TLS_CLIENT_CERTIFICATE_REQUIRED, 'validation'),
        (_tls.USAGE, 'validation'),
        ('invalid_argument', 'validation'),
        ('invalid_selector', 'validation'),
        (Refusal.MALFORMED_RESPONSE, Refusal.UNAVAILABLE),
        ('http_status', None),
        ('unauthenticated', None),
        ('use_dpop_nonce', None),
    ):
        assert code in classes, f'{code} is a code of the registry'
        assert classes[code] == error_class, code
