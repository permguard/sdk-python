# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Optional

import grpc


class Refusal(Exception):
    """A structured failure, with a stable class and a code of Permguard's `codes.json`. A deny is a
    successful response, not a refusal.

    The Planes answer their own: the Data Plane's, and the Authority Plane's when it issues no
    token, its OAuth `error` the code (`invalid_client`, `invalid_target`, ...). A call that fails
    in the client is a refusal too, the same on HTTP and gRPC and in every Permguard SDK: class
    `unavailable`, code `timeout` when the call's timeout passed, code `connect_failed` when the plane
    could not be reached (BUG-0284). A credential misconfigured is class `validation`, code
    `usage`; a credential that shows no certificate toward a listener that asks for one,
    `tls_client_certificate_required`; a token the Authority Plane issued, or a credential gave,
    other than the one asked,
    class `authorization`, code `unauthenticated`; an identifier, a reference or a resource not in
    its canonical form, `invalid_argument`, and a selector, `invalid_selector`, a Permguard ID's
    refusal naming its `reason`, the stable token of Permguard's vectors; a server whose
    certificate does not name the expected identifier (`expect_identifier`), class `conflict`, code
    `identity_mismatch`.
    """

    UNAVAILABLE = 'unavailable'
    TIMEOUT = 'timeout'
    CONNECT_FAILED = 'connect_failed'
    MALFORMED_RESPONSE = 'malformed_response'

    def __init__(
        self,
        error_class: str,
        code: str,
        message: str,
        *,
        http_status: Optional[int] = None,
        grpc_code: Optional[grpc.StatusCode] = None,
        reason: Optional[str] = None,
    ) -> None:
        super().__init__(f'{code}: {message}' if code else message)
        self.error_class = error_class
        self.code = code
        self.message = message
        self.http_status = http_status
        self.grpc_code = grpc_code
        #: Why an identifier, a prefix, a reference, a name or a SPIFFE ID is refused: the stable
        #: token Permguard's vectors write beside the refusal, such as ``no_tenant``; ``None`` for
        #: every other refusal.
        self.reason = reason
