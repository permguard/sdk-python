# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Permguard IDs, their prefixes, the references below a Plane, and the resources and selectors a
Plane authorizes, each in its one canonical form (``req2-permguard-ids.md``).

A Permguard ID names a Plane, a Host, an identity pool or an object of a pool, every position fixed::

    permguard://{org}/{partition}/{region}/{tenant}/{kind}                     a singleton
    permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}              an instance
    permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id}

The tenant is ``platform`` or an Account ID of 16 digits; a kind is a singleton, never named, or an
instance, always named; a name, a pool and an object's id are a UUID v7 or a chosen name. Below a
Control or Data Plane, every resource sits in the resource profile ``native``: a reference names
``…/tenants/{tenant}/profile/native/zones/{zone}[/ledgers/{ledger}[@{ref}]]`` and a selector
``plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/*``. A text is read only in its canonical
form and written back unchanged: any other spelling is refused, never normalised.

A refusal is a :class:`permguard.Refusal` of class ``validation``: ``invalid_argument`` for an
identifier, a prefix, a reference, a name, a SPIFFE ID or a resource, with the stable ``reason`` of
Permguard's crate ``permguard-id`` for the first five, and ``invalid_selector`` for a selector. The
grammar is the one of Permguard's shared vectors, ``contracts/vectors/identifiers.json`` and
``selectors.json``, which this SDK's tests read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Pattern, Tuple

from permguard.errors import Refusal

SCHEME = 'permguard://'
#: The scheme of the SPIFFE ID a Permguard ID maps to: its path under the trust domain ``{org}``.
SPIFFE_SCHEME = 'spiffe://'
#: The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
MAX_BYTES = 2048
#: The installation's own tenant; any other is an Account ID.
PLATFORM = 'platform'
#: The segment that opens what a Plane holds of a tenant, in a reference: never a name.
TENANTS = 'tenants'

#: Each kind, the fifth segment, and whether its identifier takes a name: a singleton, one per
#: partition, ``never``; an instance ``always``. There is no third rule.
KINDS = {
    'platform-plane': 'never',
    'authority-plane': 'never',
    'audit-plane': 'always',
    'inventory-plane': 'always',
    'control-plane': 'always',
    'data-plane': 'always',
    'host': 'always',
    'identity-pool': 'always',
    'tenant-plane': 'never',
    # An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.
    'infrastructure-host': 'always',
}
#: The kinds an Account ID may have too: every other kind is only ever the tenant ``platform``'s.
TENANT_KINDS = ('control-plane', 'data-plane', 'identity-pool')
#: The kinds named by a Host's host_id, a UUID v7.
HOST_KINDS = ('host', 'infrastructure-host')
#: What an identity pool holds, the seventh segment: every object kind of the grammar, Community's
#: four first, then Enterprise's. Every one is parsed; which a product serves is the product's.
OBJECT_KINDS = (
    'identity',
    'workload',
    'application',
    'identity-source',
    'group',
    'role',
    'permission',
    'service-catalog',
    'ai-gateway',
    'model',
    'mcp-gateway',
    'mcp-server',
    'tool',
)
#: The object kinds Community serves.
COMMUNITY_OBJECT_KINDS = OBJECT_KINDS[:4]
#: The Planes whose resources go below the tenant, in the resource profile ``native``.
ZONE_PLANES = ('control', 'data')
PROFILE = 'native'

#: Why a text is refused, by the stable token Permguard's vectors write beside each refusal.
REASONS = {
    'too_long': 'it is longer than 2048 bytes',
    'scheme': 'it starts with `permguard://`, in lower case',
    'spiffe_scheme': 'it starts with `spiffe://`, in lower case',
    'encoded': 'percent-encoding is refused, never decoded',
    'wildcard': '`*` is refused everywhere: nothing holds a wildcard',
    'query_or_fragment': 'a query or a fragment is refused',
    'org': 'the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot',
    'empty_segment': 'an empty segment is refused',
    'trailing_slash': 'it never ends with `/`: a prefix does',
    'missing_slash': 'a prefix ends with `/`: without it an entry is one identifier',
    'segment': 'a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`',
    'partition': 'the partition is `global` or a UUID in lower case with hyphens',
    'tenant': 'a tenant is `platform` or an Account ID, exactly 16 decimal digits, the first not `0`',
    'no_tenant': 'the fourth segment is the tenant, `platform` or an Account ID, and the kind the fifth',
    'kind': 'the fifth segment is a kind: ' + ', '.join(KINDS),
    'platform_kind': 'only a Control Plane, a Data Plane and an identity pool are of an Account ID',
    'pool_required': 'an identity pool always has its pool, `default` in Community',
    'object_kind': 'an object kind is ' + ', '.join(OBJECT_KINDS),
    'object_id_required': 'an object kind is always followed by its id',
    'object_outside_pool': 'an object kind follows only `identity-pool/{pool}`',
    'host_name': "a Host's name is its host_id, a UUID v7 in lower case",
    'name_required': 'a Control, Data, Audit or Inventory Plane and a Host, federated or not, always have a name',
    'name_refused': 'the Platform, Authority and Tenant Plane are one per partition and take no name',
    'name': (
        'a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then `[a-z0-9-]`, '
        '1 to 63 characters, ending with a letter or a digit'
    ),
    'name_uuid': 'a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant',
    'tenants_name': '`tenants` is never a name: it opens what a Plane holds of a tenant',
    'covers_nothing': 'no identifier lies below it',
    'not_a_plane': 'a reference starts with the identifier of an Authority, Audit, Inventory, Control or Data Plane',
    'profile_required': 'a zone follows the resource profile, `profile/native`',
    'profile_other': 'the resource profile is `native`, and nothing else',
    'profile_not_here': 'only a Control or Data Plane takes a resource profile',
    'catalog_name': 'a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens',
    'ref_name': (
        'a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter and ending with a '
        'letter or a digit'
    ),
    'shape': 'its segments are not one of the forms it takes',
}

_LOWER_DIGITS = frozenset('abcdefghijklmnopqrstuvwxyz0123456789')
_SEGMENT_CHARACTERS = _LOWER_DIGITS | {'-'}
_DIGITS = frozenset('0123456789')
_UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
_UUID_V7 = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
_GUID_SHAPE = re.compile(r'[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
_CATALOG_NAME = re.compile(r'[a-z][a-z0-9_-]{1,61}[a-z0-9]')
_REF_SEGMENT = re.compile(r'[a-z]([a-z0-9_-]{0,61}[a-z0-9])?')
_COMPONENT = re.compile(r'[A-Za-z0-9._:-]{1,128}')
_LONGEST_SEGMENT = 63
_ACCOUNT_DIGITS = 16

_INVALID_ARGUMENT = 'invalid_argument'
_INVALID_SELECTOR = 'invalid_selector'


class _Refused(Exception):
    """Why a text is not the form it was read as: a token of :data:`REASONS`, or none for a resource
    or a selector."""

    def __init__(self, reason: Optional[str] = None) -> None:
        super().__init__(reason)
        self.reason = reason


def _check(condition: object, reason: Optional[str] = None) -> None:
    if not condition:
        raise _Refused(reason)


def _matches(pattern: Pattern[str], text: str) -> bool:
    return pattern.fullmatch(text) is not None


def _refused(what: str, text: object, reason: Optional[str], code: str = _INVALID_ARGUMENT) -> Refusal:
    if reason == 'too_long' and isinstance(text, str):
        # Never quoted back whole: the bound is what keeps a log line short.
        message = f'{what} of {len(text.encode("utf-8"))} bytes is refused: {REASONS[reason]}'
    elif reason is not None:
        message = f'{text!r} is not {what}: {REASONS[reason]}'
    else:
        message = f'{text!r} is not {what} in its canonical form'
    return Refusal('validation', code, message, reason=reason)


def _reading(what: str, text: object, read: Callable[[], object]) -> object:
    """Runs ``read``, its refusal the ``invalid_argument`` of ``what`` with its reason."""
    try:
        return read()
    except _Refused as refused:
        raise _refused(what, text, refused.reason) from None


def _canonical(value: object, parse: Callable[[str], object], what: str, code: str = _INVALID_ARGUMENT) -> None:
    """Refuses a value built by hand unless it is what its own canonical text reads as."""
    try:
        text = str(value)
    except (TypeError, AttributeError, Refusal):
        raise _refused(what, value, None, code) from None
    try:
        read = parse(text)
    except Refusal as refusal:
        raise _refused(what, value, refusal.reason, code) from None
    if read != value:
        raise _refused(what, value, None, code)


# The parts, each in its one spelling.


def _is_segment(text: str) -> bool:
    return 1 <= len(text) <= _LONGEST_SEGMENT and set(text) <= _SEGMENT_CHARACTERS and not text.startswith('-')


def _is_org(text: str) -> bool:
    labels = text.split('.')
    return (
        len(text) <= 253
        and all(_is_segment(label) and not label.endswith('-') for label in labels)
        # A name whose last label is all digits is an IPv4 address, never a DNS name.
        and not set(labels[-1]) <= _DIGITS
    )


def _is_partition(text: str) -> bool:
    return text == 'global' or _matches(_UUID, text)


def _is_tenant(text: str) -> bool:
    return text == PLATFORM or (len(text) == _ACCOUNT_DIGITS and set(text) <= _DIGITS and not text.startswith('0'))


def _uuid_shaped(text: str) -> bool:
    data = text.encode('utf-8')
    return len(data) == 36 and all(data[at : at + 1] == b'-' for at in (8, 13, 18, 23))


def _name(text: str) -> str:
    """``text`` if it is a name: a UUID v7 in its one spelling, or a chosen name."""
    _check(len(text.encode('utf-8')) <= MAX_BYTES, 'too_long')
    _check(text != TENANTS, 'tenants_name')
    if _uuid_shaped(text):
        _check(_matches(_UUID_V7, text), 'name_uuid')
        return text
    _check(_is_segment(text) and not text.endswith('-'), 'name')
    return text


def _tenant(text: str) -> str:
    """The fourth segment: a tenant. A kind there, or the kind ``application`` of before, is the form
    before Permguard IDs."""
    _check(_is_tenant(text), 'no_tenant' if text in KINDS or text == 'application' else 'tenant')
    return text


def _kind(text: str, tenant: str) -> str:
    _check(text in KINDS, 'kind')
    _check(text in TENANT_KINDS or tenant == PLATFORM, 'platform_kind')
    return text


def _split(text: object, scheme: str, wrong_scheme: str) -> Tuple[str, Optional[str]]:
    """The org and the path after it, once the checks every form shares have passed."""
    if not isinstance(text, str):
        raise _Refused('shape')
    _check(len(text.encode('utf-8')) <= MAX_BYTES, 'too_long')
    _check(text.startswith(scheme), wrong_scheme)
    rest = text[len(scheme) :]
    _check('%' not in rest, 'encoded')
    _check('*' not in rest, 'wildcard')
    _check('?' not in rest and '#' not in rest, 'query_or_fragment')
    org, slash, path = rest.partition('/')
    _check(_is_org(org), 'org')
    return org, (path if slash else None)


def _segments(path: str) -> List[str]:
    segments = path.split('/')
    _check('' not in segments, 'empty_segment')
    return segments


def _identifier_of(org: str, segments: List[str]) -> PermguardId:
    """The identifier ``segments`` spell after the org, or why they spell none."""
    _check(len(segments) >= 3, 'shape')
    partition, region, tenant, rest = segments[0], segments[1], segments[2], segments[3:]
    _check(_is_partition(partition), 'partition')
    _check(_is_segment(region), 'segment')
    _tenant(tenant)
    _check(rest, 'shape')
    kind, tail = _kind(rest[0], tenant), rest[1:]
    name = object_kind = object_id = None
    if kind == 'identity-pool':
        _check(tail, 'pool_required')
        if len(tail) == 2:
            raise _Refused('object_id_required' if tail[1] in OBJECT_KINDS else 'object_kind')
        _check(len(tail) in (1, 3), 'shape')
        name = _name(tail[0])
        if len(tail) == 3:
            _check(tail[1] in OBJECT_KINDS, 'object_kind')
            object_kind, object_id = tail[1], _name(tail[2])
    elif not tail:
        _check(KINDS[kind] == 'never', 'name_required')
    elif KINDS[kind] == 'never':
        raise _Refused('name_refused')
    elif len(tail) == 1:
        if kind in HOST_KINDS:
            # A Host's name is its host_id: refused as that, whatever else is wrong with it.
            _check(_uuid_shaped(tail[0]) and _matches(_UUID_V7, tail[0]), 'host_name')
        name = _name(tail[0])
    else:
        raise _Refused('object_outside_pool' if tail[1] in OBJECT_KINDS else 'shape')
    return PermguardId._read(
        org=org,
        partition=partition,
        region=region,
        tenant=tenant,
        kind=kind,
        name=name,
        object_kind=object_kind,
        object_id=object_id,
    )


class Name(str):
    """A ``{name}``, ``{pool}`` or ``{id}``: a UUID v7 in its one spelling, lower-case hexadecimal,
    or a chosen name, ``[a-z0-9]``, then ``[a-z0-9-]``, 1 to 63 characters, ending with a letter or
    a digit, never shaped as a UUID. ``tenants`` is never a name. A text, checked when it is made."""

    __slots__ = ()

    def __new__(cls, text: str) -> Name:
        def read() -> str:
            _check(isinstance(text, str), 'name')
            return _name(text)

        _reading('a name', text, read)
        return super().__new__(cls, text)

    @classmethod
    def parse(cls, text: str) -> Name:
        """Reads ``text``, refused ``invalid_argument`` unless it is a name."""
        return cls(text)

    @property
    def is_uuid(self) -> bool:
        """Whether the name is a UUID v7, rather than a chosen name."""
        return _uuid_shaped(self)


@dataclass(frozen=True)
class Scope:
    """``{org}/{partition}/{region}``: where a resource was created, the first three segments of
    its Permguard ID."""

    org: str
    partition: str
    region: str

    def __post_init__(self) -> None:
        def read() -> None:
            _check(isinstance(self.org, str) and _is_org(self.org), 'org')
            _check(isinstance(self.partition, str) and _is_partition(self.partition), 'partition')
            _check(isinstance(self.region, str) and _is_segment(self.region), 'segment')

        _reading('a scope', f'{self.org}/{self.partition}/{self.region}', read)


@dataclass(frozen=True)
class PermguardId:
    """A Plane, a Host, an identity pool, or an object of a pool:
    ``permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]``.

    ``name`` is the sixth segment, an instance's name or the pool of an ``identity-pool``; a
    singleton has none. ``object_kind`` and ``object_id`` are only below ``identity-pool/{pool}``.
    Read with :meth:`parse` or made with :meth:`singleton`, :meth:`instance`,
    :meth:`identity_pool` or :meth:`pool_object`, which refuse what the parser refuses."""

    org: str
    partition: str
    region: str
    tenant: str
    kind: str
    name: Optional[str] = None
    object_kind: Optional[str] = None
    object_id: Optional[str] = None

    def __post_init__(self) -> None:
        # Only the canonical form exists: a value built by hand is checked as a text is.
        _canonical(self, PermguardId.parse, 'an identifier')

    @classmethod
    def _read(
        cls,
        *,
        org: str,
        partition: str,
        region: str,
        tenant: str,
        kind: str,
        name: Optional[str],
        object_kind: Optional[str],
        object_id: Optional[str],
    ) -> PermguardId:
        held = object.__new__(cls)
        for key, value in (
            ('org', org),
            ('partition', partition),
            ('region', region),
            ('tenant', tenant),
            ('kind', kind),
            ('name', name),
            ('object_kind', object_kind),
            ('object_id', object_id),
        ):
            object.__setattr__(held, key, value)
        return held

    @classmethod
    def parse(cls, text: str) -> PermguardId:
        """Reads ``text``, refused ``invalid_argument`` unless it is a Permguard ID's canonical form."""

        def read() -> PermguardId:
            org, path = _split(text, SCHEME, 'scheme')
            _check(path is not None, 'shape')
            _check(not (path or '').endswith('/'), 'trailing_slash')
            return _identifier_of(org, _segments(path or ''))

        return _reading('an identifier', text, read)  # type: ignore[return-value]

    @classmethod
    def from_spiffe(cls, text: str) -> PermguardId:
        """Reads the SPIFFE ID of a Permguard ID, ``spiffe://{org}/{partition}/{region}/{tenant}/…``;
        any other SPIFFE ID is refused: it maps to a Permguard ID only through an Identity Source's
        rules."""

        def read() -> PermguardId:
            _check(isinstance(text, str), 'shape')
            _check(len(text.encode('utf-8')) <= MAX_BYTES, 'too_long')
            _check(text.startswith(SPIFFE_SCHEME), 'spiffe_scheme')
            try:
                return cls.parse(SCHEME + text[len(SPIFFE_SCHEME) :])
            except Refusal as refusal:
                raise _Refused(refusal.reason) from None

        return _reading('the SPIFFE ID of a Permguard ID', text, read)  # type: ignore[return-value]

    @classmethod
    def _of_parts(cls, scope: Scope, tenant: str, kind: str, *after: str) -> PermguardId:
        """The identifier these parts write, each part checked first, then refused as the parser
        refuses its text."""
        if not isinstance(scope, Scope):
            raise _refused('an identifier', scope, 'shape')
        parts = [str(part) for part in after]
        text = SCHEME + '/'.join([scope.org, scope.partition, scope.region, str(tenant), str(kind), *parts])

        def check() -> None:
            _check(isinstance(tenant, str) and _is_tenant(tenant), 'tenant')
            _check(kind in KINDS, 'kind')
            if kind == 'identity-pool' and len(parts) == 3:
                _check(parts[1] in OBJECT_KINDS, 'object_kind')
            for part in parts:
                _name(part)

        _reading('an identifier', text, check)
        return cls.parse(text)

    @classmethod
    def singleton(cls, scope: Scope, kind: str) -> PermguardId:
        """The Platform, Authority or Tenant Plane of ``scope``, the tenant ``platform``'s; refused
        for a kind that is an instance."""
        return cls._of_parts(scope, PLATFORM, kind)

    @classmethod
    def instance(cls, scope: Scope, tenant: str, kind: str, name: str) -> PermguardId:
        """A Control, Data, Audit or Inventory Plane, a Host or an identity pool of ``tenant``, named
        ``name``; refused for a singleton, for a kind only ``platform`` has under an Account ID, and
        for a Host's name that is not a UUID v7."""
        return cls._of_parts(scope, tenant, kind, name)

    @classmethod
    def identity_pool(cls, scope: Scope, tenant: str, pool: str) -> PermguardId:
        """The identity pool ``pool`` of ``tenant``."""
        return cls._of_parts(scope, tenant, 'identity-pool', pool)

    @classmethod
    def pool_object(cls, scope: Scope, tenant: str, pool: str, object_kind: str, object_id: str) -> PermguardId:
        """The object ``object_id`` of kind ``object_kind`` in the pool ``pool`` of ``tenant``."""
        return cls._of_parts(scope, tenant, 'identity-pool', pool, object_kind, object_id)

    @property
    def scope(self) -> Scope:
        """``{org}/{partition}/{region}``: where the resource was created."""
        return Scope(self.org, self.partition, self.region)

    @property
    def pool(self) -> Optional[str]:
        """The pool, only under ``identity-pool``."""
        return self.name if self.kind == 'identity-pool' else None

    @property
    def parent(self) -> Optional[PermguardId]:
        """The identifier this one lies below: a pool object's pool. A Plane, a Host and a pool lie
        below no other identifier."""
        if self.object_kind is None:
            return None
        return PermguardId._read(
            org=self.org,
            partition=self.partition,
            region=self.region,
            tenant=self.tenant,
            kind=self.kind,
            name=self.name,
            object_kind=None,
            object_id=None,
        )

    def to_spiffe(self) -> str:
        """The SPIFFE ID of this Permguard ID: its path under the trust domain ``{org}``."""
        return SPIFFE_SCHEME + str(self)[len(SCHEME) :]

    def _path(self) -> List[str]:
        """The segments after the partition."""
        path = [self.region, self.tenant, self.kind]
        return path + [part for part in (self.name, self.object_kind, self.object_id) if part is not None]

    def __str__(self) -> str:
        return SCHEME + '/'.join([self.org, self.partition, *self._path()])


def _covers_some(below: List[str]) -> None:
    """Whether the segments after a prefix's partition can be followed by more of some identifier."""
    if not below:
        return
    _check(_is_segment(below[0]), 'segment')
    if len(below) == 1:
        return
    tenant = _tenant(below[1])
    if len(below) == 2:
        return
    kind, tail = _kind(below[2], tenant), below[3:]
    if not tail:
        _check(KINDS[kind] == 'always', 'covers_nothing')
        return
    _check(kind == 'identity-pool' and len(tail) <= 2, 'covers_nothing')
    _name(tail[0])
    if len(tail) == 2:
        _check(tail[1] in OBJECT_KINDS, 'object_kind')


@dataclass(frozen=True)
class PermguardIdPrefix:
    """Whole segments ending with ``/``, covering every Permguard ID strictly below them, never part
    of a name: ``…/platform/data-plane/`` covers every Data Plane of ``platform``. A prefix reaches
    at least the partition, and covers at least one identifier."""

    org: str
    partition: str
    #: The segments after the partition: the region, the tenant, the kind, the pool, the object kind.
    segments: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        _canonical(self, PermguardIdPrefix.parse, 'a prefix')

    @classmethod
    def parse(cls, text: str) -> PermguardIdPrefix:
        """Reads ``text``, refused ``invalid_argument`` unless it is a prefix's canonical form."""

        def read() -> PermguardIdPrefix:
            org, path = _split(text, SCHEME, 'scheme')
            _check(text.endswith('/'), 'missing_slash')
            path = (path or '')[:-1] if (path or '').endswith('/') else ''
            _check(path, 'shape')
            segments = _segments(path)
            _check(_is_partition(segments[0]), 'partition')
            _covers_some(segments[1:])
            held = object.__new__(cls)
            object.__setattr__(held, 'org', org)
            object.__setattr__(held, 'partition', segments[0])
            object.__setattr__(held, 'segments', tuple(segments[1:]))
            return held

        return _reading('a prefix', text, read)  # type: ignore[return-value]

    def _segment(self, at: int) -> Optional[str]:
        return self.segments[at] if len(self.segments) > at else None

    @property
    def region(self) -> Optional[str]:
        return self._segment(0)

    @property
    def tenant(self) -> Optional[str]:
        """The tenant, when the prefix reaches it: ``None`` for a prefix above it, which covers every
        tenant."""
        return self._segment(1)

    @property
    def kind(self) -> Optional[str]:
        return self._segment(2)

    @property
    def pool(self) -> Optional[str]:
        return self._segment(3)

    @property
    def object_kind(self) -> Optional[str]:
        return self._segment(4)

    def covers(self, identifier: PermguardId) -> bool:
        """Whether ``identifier`` lies below this prefix, segment by segment, never part of a name."""
        return str(identifier).startswith(str(self))

    def __str__(self) -> str:
        return SCHEME + '/'.join([self.org, self.partition, *self.segments]) + '/'


def _catalog(text: str) -> str:
    # A zone or a ledger by id, a UUID in lower case, or by a name the catalog accepts.
    _check(
        _matches(_UUID, text) or (_matches(_CATALOG_NAME, text) and not _matches(_GUID_SHAPE, text)),
        'catalog_name',
    )
    return text


def _is_ref(text: str) -> bool:
    return 0 < len(text) <= 255 and all(_matches(_REF_SEGMENT, segment) for segment in text.split('/'))


def _leading_identifier(text: object) -> Tuple[PermguardId, str]:
    """The Permguard ID ``text`` starts with, and what follows it: it ends after the kind for a
    singleton, after the name for an instance."""
    org, path = _split(text, SCHEME, 'scheme')
    _check(path is not None, 'shape')
    every = (path or '').split('/')
    _check(len(every) >= 4, 'shape')
    # The tenant is read first, so that a text of the form before Permguard IDs is refused for it.
    _tenant(every[2])
    _check(every[3] in KINDS, 'kind')
    own = every[: 4 if KINDS[every[3]] == 'never' else 5]
    _check('' not in own, 'empty_segment')
    identifier = _identifier_of(org, own)
    return identifier, (path or '')[len('/'.join(own)) :]


@dataclass(frozen=True)
class Reference:
    """What a Plane holds, by tenant: ``{plane identifier}/tenants/{tenant}``, then, below a Control
    or Data Plane, ``/profile/native/zones/{zone}``, and below a Control Plane's zone
    ``/ledgers/{ledger}`` and an optional ``@{ref}``. A reference is never an identifier."""

    identifier: PermguardId
    tenant: str
    zone: Optional[str] = None
    ledger: Optional[str] = None
    ref: Optional[str] = None

    def __post_init__(self) -> None:
        _canonical(self, Reference.parse, 'a reference')

    @classmethod
    def parse(cls, text: str) -> Reference:
        """Reads ``text``, refused ``invalid_argument`` unless it is a reference's canonical form."""
        return _reading('a reference', text, lambda: cls._parse(text))  # type: ignore[return-value]

    @classmethod
    def _parse(cls, text: str) -> Reference:
        identifier, below = _leading_identifier(text)
        path, at, ref = below.partition('@')
        _check(not path.endswith('/'), 'trailing_slash')
        kind = identifier.kind
        _check(
            kind in ('authority-plane', 'audit-plane', 'inventory-plane', 'control-plane', 'data-plane'), 'not_a_plane'
        )
        _check(path.startswith('/'), 'shape')
        parts = _segments(path[1:])
        _check(len(parts) >= 2 and parts[0] == TENANTS, 'shape')
        _check(_is_tenant(parts[1]), 'tenant')
        after = parts[2:]
        holds_zones = kind in ('control-plane', 'data-plane')
        zone = ledger = None
        if after:
            # Only a Control or Data Plane holds zones, each under `profile/native`, and only a
            # Control Plane a zone's ledgers.
            _check(holds_zones or after[0] != 'profile', 'profile_not_here')
            _check(not (holds_zones and after[0] == 'zones'), 'profile_required')
            _check(not (after[0] == 'profile' and len(after) > 1 and after[1] != PROFILE), 'profile_other')
            _check(holds_zones and after[:3] == ['profile', PROFILE, 'zones'], 'shape')
            if len(after) == 4:
                zone = _catalog(after[3])
            else:
                _check(kind == 'control-plane' and len(after) == 6 and after[4] == 'ledgers', 'shape')
                zone, ledger = _catalog(after[3]), _catalog(after[5])
        if at:
            _check(ledger is not None, 'shape')
            _check(_is_ref(ref), 'ref_name')
        held = object.__new__(cls)
        object.__setattr__(held, 'identifier', identifier)
        object.__setattr__(held, 'tenant', parts[1])
        object.__setattr__(held, 'zone', zone)
        object.__setattr__(held, 'ledger', ledger)
        object.__setattr__(held, 'ref', ref if at else None)
        return held

    def __str__(self) -> str:
        text = f'{self.identifier}/{TENANTS}/{self.tenant}'
        if self.zone is not None:
            text += f'/profile/{PROFILE}/zones/{self.zone}'
        if self.ledger is not None:
            text += f'/ledgers/{self.ledger}'
        if self.ref is not None:
            text += f'@{self.ref}'
        return text


def _resource_parts(text: str) -> Tuple[str, ...]:
    """A resource as a tuple, the Plane first: ``("host",)``, ``(plane,)``, ``(plane, tenant)``,
    ``(plane, tenant, zone)`` or ``(plane, tenant, zone, ledger)``. The profile is checked and kept
    in none: ``native`` is the only one, between the tenant and the zone of a Control or Data Plane."""
    parts = text.split('/')
    _check(all(_matches(_COMPONENT, part) for part in parts))
    if parts == ['host']:
        return ('host',)
    _check(len(parts) >= 2 and parts[0] == 'plane')
    plane, rest = parts[1], parts[2:]
    if not rest:
        return (plane,)
    _check(rest[0] == 'tenant' and len(rest) >= 2 and _is_tenant(rest[1]))
    tenant, below = rest[1], rest[2:]
    if not below:
        return (plane, tenant)
    # No zone without the profile first, no profile without a zone after it.
    _check(plane in ZONE_PLANES and below[0] == 'profile' and len(below) in (4, 6))
    _check(below[1] == PROFILE and below[2] == 'zone')
    if len(below) == 4:
        return (plane, tenant, below[3])
    _check(below[4] == 'ledger')
    return (plane, tenant, below[3], below[5])


def _resource_text(parts: Tuple[str, ...]) -> str:
    if parts == ('host',):
        return 'host'
    names = ('plane/{}', 'tenant/{}', 'profile/' + PROFILE + '/zone/{}', 'ledger/{}')
    return '/'.join(name.format(part) for name, part in zip(names, parts))


@dataclass(frozen=True)
class Resource:
    """What an operation acts on: ``host``, ``plane/{plane}``, ``…/tenant/{tenant}``, and on a
    Control or Data Plane ``…/profile/native/zone/{zone}[/ledger/{ledger}]``. ``plane`` is ``None``
    for the Host."""

    plane: Optional[str] = None
    tenant: Optional[str] = None
    zone: Optional[str] = None
    ledger: Optional[str] = None

    def __post_init__(self) -> None:
        _canonical(self, Resource.parse, 'a resource')

    @classmethod
    def parse(cls, text: str) -> Resource:
        """Reads ``text``, refused ``invalid_argument`` unless it is a resource's canonical form."""
        try:
            _check(isinstance(text, str))
            return cls._of(_resource_parts(text))
        except _Refused:
            raise _refused('a resource', text, None) from None

    @classmethod
    def _of(cls, parts: Tuple[str, ...]) -> Resource:
        held = object.__new__(cls)
        values = (None, None, None, None) if parts == ('host',) else tuple(parts) + (None,) * (4 - len(parts))
        for key, value in zip(('plane', 'tenant', 'zone', 'ledger'), values):
            object.__setattr__(held, key, value)
        return held

    def _parts(self) -> Tuple[str, ...]:
        if self.plane is None:
            return ('host',)
        return tuple(part for part in (self.plane, self.tenant, self.zone, self.ledger) if part is not None)

    @property
    def type(self) -> str:
        """``host``, ``plane``, ``tenant``, ``zone`` or ``ledger``: the deepest level it names."""
        if self.plane is None:
            return 'host'
        return ('plane', 'tenant', 'zone', 'ledger')[len(self._parts()) - 1]

    def __str__(self) -> str:
        if self.plane is None and (self.tenant, self.zone, self.ledger) != (None, None, None):
            raise _refused('a resource', self, None)
        return _resource_text(self._parts())


def _at_or_above(upper: Tuple[str, ...], lower: Tuple[str, ...]) -> bool:
    if ('host',) in (upper, lower):
        return upper == lower
    return len(upper) <= len(lower) and lower[: len(upper)] == upper


@dataclass(frozen=True)
class Selector:
    """What a scope reaches: ``exactly`` one resource, ``under`` a resource and everything below it
    (``…/*``), ``native``, every native resource of a tenant on a Control or Data Plane
    (``plane/{plane}/tenant/{tenant}/profile/native/*``), or ``every_tenant`` on a Plane, ``platform``
    included (``plane/{plane}/tenant/*``)."""

    form: str
    plane: Optional[str] = None
    tenant: Optional[str] = None
    zone: Optional[str] = None
    ledger: Optional[str] = None

    def __post_init__(self) -> None:
        _canonical(self, Selector.parse, 'a selector', _INVALID_SELECTOR)

    @classmethod
    def parse(cls, text: str) -> Selector:
        """Reads ``text``, refused ``invalid_selector`` unless it is a selector's canonical form."""
        try:
            _check(isinstance(text, str))
            return cls._parse(text)
        except _Refused:
            raise _refused('a selector', text, None, _INVALID_SELECTOR) from None

    @classmethod
    def _parse(cls, text: str) -> Selector:
        if not text.endswith('/*'):
            return cls._held('exactly', _resource_parts(text))
        parts = text[:-2].split('/')
        _check(all(_matches(_COMPONENT, part) for part in parts))
        if len(parts) == 3 and parts[0] == 'plane' and parts[2] == 'tenant':
            return cls._held('every_tenant', (parts[1],))
        if len(parts) == 6 and parts[0] == 'plane' and parts[2] == 'tenant' and parts[4] == 'profile':
            _check(parts[1] in ZONE_PLANES and parts[5] == PROFILE and _is_tenant(parts[3]))
            return cls._held('native', (parts[1], parts[3]))
        resource = _resource_parts('/'.join(parts))
        # `plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it.
        _check(not (len(resource) == 2 and resource[0] == 'authority'))
        return cls._held('under', resource)

    @classmethod
    def _held(cls, form: str, at: Tuple[str, ...]) -> Selector:
        held = object.__new__(cls)
        values: Tuple[Optional[str], ...] = (None, None, None, None) if at == ('host',) else tuple(at)
        values = values + (None,) * (4 - len(values))
        object.__setattr__(held, 'form', form)
        for key, value in zip(('plane', 'tenant', 'zone', 'ledger'), values):
            object.__setattr__(held, key, value)
        return held

    def _at(self) -> Tuple[str, ...]:
        if self.form in ('exactly', 'under') and self.plane is None:
            return ('host',)
        return tuple(part for part in (self.plane, self.tenant, self.zone, self.ledger) if part is not None)

    def covers(self, resource: Resource) -> bool:
        """Whether this selector reaches ``resource``, compared segment by segment."""
        at, parts = self._at(), resource._parts()
        if self.form == 'exactly':
            # `plane/authority` alone is the whole Authority Plane, its tenants included.
            return _at_or_above(at, parts) if at == ('authority',) else at == parts
        if self.form == 'under':
            return _at_or_above(at, parts)
        if self.form == 'native':
            return len(parts) >= 3 and parts[:2] == at
        # every_tenant: every tenant on that Plane, `platform` included, never the Plane itself.
        return parts != ('host',) and parts[0] == at[0] and len(parts) >= 2

    def __str__(self) -> str:
        at = self._at()
        if self.form == 'every_tenant':
            return f'plane/{self.plane}/tenant/*'
        if self.form == 'native':
            return f'plane/{self.plane}/tenant/{self.tenant}/profile/{PROFILE}/*'
        if self.form == 'under':
            return _resource_text(at) + '/*'
        if self.form == 'exactly':
            return _resource_text(at)
        raise _refused('a selector', self, None, _INVALID_SELECTOR)
