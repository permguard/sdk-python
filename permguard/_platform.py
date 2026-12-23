# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The Platform Plane: where the SDK reads which Authority Plane its partition uses, its address
and its issuer, once at start and again every ``platform.refresh``.

The document is public and grants nothing: it says where to go. The SDK trusts the Platform Plane
by its DNS name, as every server it reaches. It checks of the document what the specification asks
a client: its version, 1, its org and partition, and the Authority Plane's identifier, of that org
and partition, its address, ``https://``, and its issuer, the ``iss`` its tokens carry; every other
member, the Platform Plane's identifier, the Audit and Inventory Planes, the infrastructure's
sources and the digest, is a Host's and is ignored. A new address of the same Authority Plane
applies at once; a document naming another Authority Plane is another installation and is never
followed: the record held is kept, and nothing is sent toward the other. While the Platform Plane
cannot be read, or answers a document refused, the one held serves.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, Optional
from urllib.parse import urlparse

from permguard import _https
from permguard.errors import Refusal
from permguard.identifiers import Identifier

DOCUMENT_PATH = '/.well-known/permguard-platform'
DOCUMENT_VERSION = 1
#: ``platform.refresh``: how often the document is read again.
REFRESH_SECONDS = 5 * 60

_log = logging.getLogger('permguard')


@dataclass(frozen=True)
class AuthorityPlane:
    """The Authority Plane the Platform Plane names: its identifier, of the document's org and
    partition, where tokens are asked, and the ``iss`` its tokens carry."""

    identifier: Identifier
    url: str
    issuer: str


def _malformed(endpoint: str, detail: str) -> Refusal:
    return Refusal(Refusal.UNAVAILABLE, Refusal.MALFORMED_RESPONSE, f'the platform document of {endpoint} {detail}')


def read_document(endpoint: str, payload: Any) -> AuthorityPlane:
    """The Authority Plane a document names, checked as a client checks it: version 1, its org and
    partition, the Authority Plane's identifier of that org and partition, reached over
    ``https://`` and naming its issuer; every other member ignored."""
    version = payload.get('version') if isinstance(payload, dict) else None
    if type(version) is not int or version != DOCUMENT_VERSION:
        raise _malformed(endpoint, f'is not of version {DOCUMENT_VERSION}')
    org, partition = payload.get('org'), payload.get('partition')
    if not isinstance(org, str) or not org or not isinstance(partition, str) or not partition:
        raise _malformed(endpoint, 'names no org and partition')
    authority = payload.get('authority')
    if not isinstance(authority, dict):
        raise _malformed(endpoint, 'names no Authority Plane')
    text = authority.get('identifier')
    if not isinstance(text, str):
        raise _malformed(endpoint, "names no Authority Plane's identifier")
    try:
        named = Identifier.parse(text)
    except Refusal as refusal:
        raise _malformed(endpoint, f'names no identifier: {refusal.message}') from refusal
    if named.kind != 'authority-plane' or named.tenant is not None or named.name is not None:
        raise _malformed(endpoint, f'names {named}, not an Authority Plane')
    if (named.org, named.partition) != (org, partition):
        raise _malformed(endpoint, f'names {named}, not the Authority Plane of {org}/{partition}')
    url, issuer = authority.get('url'), authority.get('issuer')
    if not isinstance(url, str) or urlparse(url).scheme != 'https' or not urlparse(url).hostname:
        raise _malformed(endpoint, 'names an Authority Plane not reached over https://')
    if not isinstance(issuer, str) or not issuer:
        raise _malformed(endpoint, "names no issuer of the Authority Plane's tokens")
    return AuthorityPlane(named, url.rstrip('/'), issuer)


class Platform:
    """The record of the Platform Plane at ``endpoint``, read once and again every
    :data:`REFRESH_SECONDS`; while it cannot be read again, the record held serves, and one naming
    another Authority Plane is never followed."""

    def __init__(self, endpoint: str, ca_file: Optional[str], timeout: float) -> None:
        self.endpoint = endpoint
        self._ca_file = ca_file
        self._timeout = timeout
        self._lock = threading.Lock()
        self._held: Optional[AuthorityPlane] = None
        self._read_at = 0.0

    def _read(self) -> AuthorityPlane:
        answer = _https.exchange(
            self.endpoint,
            'GET',
            DOCUMENT_PATH,
            lambda _: [],
            None,
            ca_file=self._ca_file,
            identity=None,
            timeout=self._timeout,
            what=f'the Platform Plane at {self.endpoint}',
        )
        if answer.status != HTTPStatus.OK:
            raise Refusal(
                Refusal.UNAVAILABLE,
                'http_status',
                f'the Platform Plane at {self.endpoint} answered HTTP {answer.status} for its document',
                http_status=answer.status,
            )
        try:
            payload = json.loads(answer.body.decode('utf-8'))
        except (UnicodeDecodeError, ValueError) as error:
            raise _malformed(self.endpoint, 'is not JSON') from error
        return read_document(self.endpoint, payload)

    def authority(self) -> AuthorityPlane:
        """The Authority Plane the record held names, read again once it is older than
        :data:`REFRESH_SECONDS`."""
        with self._lock:
            now = time.monotonic()
            if self._held is not None and now - self._read_at < REFRESH_SECONDS:
                return self._held
            try:
                read_now = self._read()
            except Refusal:
                if self._held is None:
                    raise
                _log.warning('the Platform Plane at %s could not be read again: the record held serves', self.endpoint)
                self._read_at = now
                return self._held
            self._read_at = now
            if self._held is not None and read_now.identifier != self._held.identifier:
                # Another Authority Plane is another installation: never followed.
                _log.warning(
                    'the Platform Plane at %s names %s, not %s: another installation, not followed',
                    self.endpoint,
                    read_now.identifier,
                    self._held.identifier,
                )
                return self._held
            self._held = read_now
            return read_now
