# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""One HTTPS exchange with the Platform Plane or the Authority Plane, the server trusted by its DNS
name, and a request signed again once on the same connection when the answer asks for a nonce."""

from __future__ import annotations

import http.client
import socket
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from permguard import _tls
from permguard.errors import Refusal

MAX_ANSWER_BYTES = 1024 * 1024


@dataclass
class Answer:
    status: int
    headers: Dict[str, str]
    body: bytes


def exchange(
    base: str,
    method: str,
    path: str,
    headers: Callable[[Optional[str]], List[Tuple[str, str]]],
    body: Optional[bytes],
    *,
    ca_file: Optional[str],
    identity: Optional[Tuple[bytes, bytes]],
    timeout: float,
    what: str,
    nonce_asked: Callable[[Answer], Optional[str]] = lambda _: None,
) -> Answer:
    """``method`` ``path`` at ``base``, an ``https://`` address, with ``headers(nonce)``; when the
    answer asks a nonce, signed again with it and sent once more on the same connection: a second
    ask is the answer, never a loop."""
    parsed = urlparse(base)
    if parsed.scheme != 'https' or not parsed.hostname:
        raise Refusal('validation', _tls.USAGE, f'{what} is reached over https:// only, not {base!r}')
    connection = http.client.HTTPSConnection(
        parsed.hostname, parsed.port, timeout=timeout, context=_tls.context(ca_file, identity)
    )
    prefix = parsed.path.rstrip('/')
    nonce: Optional[str] = None
    try:
        while True:
            sent = dict(headers(nonce))
            sent['Accept'] = 'application/json'
            if body is not None:
                sent['Content-Length'] = str(len(body))
            connection.request(method, prefix + path, body=body, headers=sent)
            response = connection.getresponse()
            raw = response.read(MAX_ANSWER_BYTES + 1)
            if len(raw) > MAX_ANSWER_BYTES:
                raise Refusal(
                    Refusal.UNAVAILABLE,
                    Refusal.MALFORMED_RESPONSE,
                    f'{what} answered more than {MAX_ANSWER_BYTES} bytes',
                )
            answer = Answer(response.status, {name.lower(): value for name, value in response.getheaders()}, raw)
            asked = nonce_asked(answer) if nonce is None else None
            if asked is None:
                return answer
            nonce = asked
    except socket.timeout as error:
        raise Refusal(Refusal.UNAVAILABLE, Refusal.TIMEOUT, f'{what} did not answer within {timeout}s') from error
    except (OSError, http.client.HTTPException) as error:
        raise Refusal(Refusal.UNAVAILABLE, Refusal.CONNECT_FAILED, f'{what} could not be reached: {error}') from error
    finally:
        connection.close()
