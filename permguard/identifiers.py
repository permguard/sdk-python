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

Every constructor, of an identifier, a prefix or a reference, takes the SDK's own types,
:class:`Tenant`, :class:`Kind`, :class:`ObjectKind` and :class:`Name`, each a text read in its one
spelling when it is made: a part that was never read is refused with ``TypeError``, never written.

A refusal is a :class:`permguard.Refusal` of class ``validation``: ``invalid_argument`` for an
identifier, a prefix, a reference, a name, a SPIFFE ID or a resource, with the stable ``reason`` of
Permguard's crate ``permguard-id`` for the first five, and ``invalid_selector`` for a selector. The
grammar is the one of Permguard's shared vectors, ``contracts/vectors/identifiers.json`` and
``selectors.json``, which this SDK's tests read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, ClassVar, Dict, List, Optional, Pattern, Tuple, Type, TypeVar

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

# The grammar's tables, as text: the types below are built from them.
_KIND_NAMING = {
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
_TENANT_KINDS = ('control-plane', 'data-plane', 'identity-pool')
_HOST_KINDS = ('host', 'infrastructure-host')
_OBJECT_KINDS = (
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
    'kind': 'the fifth segment is a kind: ' + ', '.join(_KIND_NAMING),
    'platform_kind': 'only a Control Plane, a Data Plane and an identity pool are of an Account ID',
    'pool_required': 'an identity pool always has its pool, `default` in Community',
    'object_kind': 'an object kind is ' + ', '.join(_OBJECT_KINDS),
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
    _check(_is_tenant(text), 'no_tenant' if text in _KIND_NAMING or text == 'application' else 'tenant')
    return text


def _kind(text: str, tenant: str) -> str:
    _check(text in _KIND_NAMING, 'kind')
    _check(text in _TENANT_KINDS or tenant == PLATFORM, 'platform_kind')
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
            raise _Refused('object_id_required' if tail[1] in _OBJECT_KINDS else 'object_kind')
        _check(len(tail) in (1, 3), 'shape')
        name = _name(tail[0])
        if len(tail) == 3:
            _check(tail[1] in _OBJECT_KINDS, 'object_kind')
            object_kind, object_id = tail[1], _name(tail[2])
    elif not tail:
        _check(_KIND_NAMING[kind] == 'never', 'name_required')
    elif _KIND_NAMING[kind] == 'never':
        raise _Refused('name_refused')
    elif len(tail) == 1:
        if kind in _HOST_KINDS:
            # A Host's name is its host_id: refused as that, whatever else is wrong with it.
            _check(_uuid_shaped(tail[0]) and _matches(_UUID_V7, tail[0]), 'host_name')
        name = _name(tail[0])
    else:
        raise _Refused('object_outside_pool' if tail[1] in _OBJECT_KINDS else 'shape')
    return PermguardId._read(
        org=org,
        partition=partition,
        region=region,
        tenant=Tenant._checked(tenant),
        kind=Kind._checked(kind),
        name=None if name is None else Name._checked(name),
        object_kind=None if object_kind is None else ObjectKind._checked(object_kind),
        object_id=None if object_id is None else Name._checked(object_id),
    )


_Part = TypeVar('_Part', bound='_Text')


class _Text(str):
    """A part of a Permguard ID: a text in its one spelling, checked when it is made, so that every
    constructor takes a value that is already valid."""

    __slots__ = ()
    #: What the part is, for a refusal's message.
    _what = 'a part'

    def __new__(cls: Type[_Part], text: str) -> _Part:
        def read() -> None:
            _check(isinstance(text, str), cls._reason)
            cls._read(text)

        _reading(cls._what, text, read)
        return str.__new__(cls, text)

    #: The reason a text that is no such part is refused for.
    _reason = 'shape'

    @classmethod
    def _read(cls, text: str) -> None:
        raise NotImplementedError

    @classmethod
    def _checked(cls: Type[_Part], text: str) -> _Part:
        """A text the grammar has already read as this part."""
        return str.__new__(cls, text)

    @classmethod
    def parse(cls: Type[_Part], text: str) -> _Part:
        """Reads ``text``, refused ``invalid_argument`` unless it is this part in its one spelling."""
        return cls(text)


class Name(_Text):
    """A ``{name}``, ``{pool}`` or ``{id}``: a UUID v7 in its one spelling, lower-case hexadecimal,
    or a chosen name, ``[a-z0-9]``, then ``[a-z0-9-]``, 1 to 63 characters, ending with a letter or
    a digit, never shaped as a UUID. ``tenants`` is never a name. A text, checked when it is made.

    The SDK never generates one: a name is generated once, by the server that creates the resource."""

    __slots__ = ()
    _what = 'a name'
    _reason = 'name'

    @classmethod
    def _read(cls, text: str) -> None:
        _name(text)

    @property
    def is_uuid(self) -> bool:
        """Whether the name is a UUID v7, rather than a chosen name."""
        return _uuid_shaped(self)


class Tenant(_Text):
    """Who a resource is of, always the fourth segment: :attr:`PLATFORM`, the installation's own
    tenant, or an Account ID, exactly 16 decimal digits, the first not ``0``. Which tenants exist is
    the Authority Plane's tenant directory, never the parser's."""

    __slots__ = ()
    _what = 'a tenant'
    _reason = 'tenant'
    #: ``platform``, the installation's own tenant.
    PLATFORM: ClassVar[Tenant]

    @classmethod
    def _read(cls, text: str) -> None:
        _check(_is_tenant(text), 'tenant')

    @property
    def is_platform(self) -> bool:
        """Whether this is ``platform`` rather than an Account ID."""
        return str(self) == PLATFORM


class Kind(_Text):
    """What a resource is, always the fifth segment: a singleton, one per partition and never named,
    or an instance, always named. One constant per kind, :attr:`CONTROL_PLANE` among them."""

    __slots__ = ()
    _what = 'a kind'
    _reason = 'kind'
    PLATFORM_PLANE: ClassVar[Kind]
    AUTHORITY_PLANE: ClassVar[Kind]
    AUDIT_PLANE: ClassVar[Kind]
    INVENTORY_PLANE: ClassVar[Kind]
    CONTROL_PLANE: ClassVar[Kind]
    DATA_PLANE: ClassVar[Kind]
    HOST: ClassVar[Kind]
    #: A tenant's identity pool: its name is the pool, and below it its objects.
    IDENTITY_POOL: ClassVar[Kind]
    #: Enterprise's Tenant Plane: parsed, run by no Community product.
    TENANT_PLANE: ClassVar[Kind]
    #: An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.
    INFRASTRUCTURE_HOST: ClassVar[Kind]

    @classmethod
    def _read(cls, text: str) -> None:
        _check(text in _KIND_NAMING, 'kind')

    @property
    def naming(self) -> str:
        """``never`` for a singleton, ``always`` for an instance: there is no third rule."""
        return _KIND_NAMING[self]

    @property
    def platform_only(self) -> bool:
        """Whether this kind is only ever the tenant ``platform``'s: every kind but a Control Plane,
        a Data Plane and an identity pool."""
        return self not in _TENANT_KINDS

    @property
    def named_by_host_id(self) -> bool:
        """Whether this kind's name is its host_id, a UUID v7: a Host's, federated or not."""
        return self in _HOST_KINDS


class ObjectKind(_Text):
    """What an identity pool holds, the seventh segment, only after ``identity-pool/{pool}/``. Every
    object kind of the grammar is read, Enterprise's included; Community serves four of them."""

    __slots__ = ()
    _what = 'an object kind'
    _reason = 'object_kind'
    IDENTITY: ClassVar[ObjectKind]
    WORKLOAD: ClassVar[ObjectKind]
    APPLICATION: ClassVar[ObjectKind]
    IDENTITY_SOURCE: ClassVar[ObjectKind]
    GROUP: ClassVar[ObjectKind]
    ROLE: ClassVar[ObjectKind]
    PERMISSION: ClassVar[ObjectKind]
    SERVICE_CATALOG: ClassVar[ObjectKind]
    AI_GATEWAY: ClassVar[ObjectKind]
    MODEL: ClassVar[ObjectKind]
    MCP_GATEWAY: ClassVar[ObjectKind]
    MCP_SERVER: ClassVar[ObjectKind]
    TOOL: ClassVar[ObjectKind]

    @classmethod
    def _read(cls, text: str) -> None:
        _check(text in _OBJECT_KINDS, 'object_kind')

    @property
    def is_served_by_community(self) -> bool:
        """Whether Community serves this object kind: identity, workload, application, identity-source."""
        return self in _OBJECT_KINDS[:4]


Tenant.PLATFORM = Tenant._checked(PLATFORM)
for _text in _KIND_NAMING:
    setattr(Kind, _text.upper().replace('-', '_'), Kind._checked(_text))
for _text in _OBJECT_KINDS:
    setattr(ObjectKind, _text.upper().replace('-', '_'), ObjectKind._checked(_text))
del _text

#: Each kind and whether its identifier takes a name: a singleton ``never``, an instance ``always``.
KINDS: Dict[Kind, str] = {Kind._checked(kind): naming for kind, naming in _KIND_NAMING.items()}
#: The kinds an Account ID may have too: every other kind is only ever the tenant ``platform``'s.
TENANT_KINDS: Tuple[Kind, ...] = tuple(Kind._checked(kind) for kind in _TENANT_KINDS)
#: The kinds named by a Host's host_id, a UUID v7.
HOST_KINDS: Tuple[Kind, ...] = tuple(Kind._checked(kind) for kind in _HOST_KINDS)
#: What an identity pool holds: every object kind of the grammar, Community's four first, then
#: Enterprise's. Every one is parsed; which a product serves is the product's.
OBJECT_KINDS: Tuple[ObjectKind, ...] = tuple(ObjectKind._checked(kind) for kind in _OBJECT_KINDS)
#: The object kinds Community serves.
COMMUNITY_OBJECT_KINDS: Tuple[ObjectKind, ...] = OBJECT_KINDS[:4]


def _typed(value: object, expected: type, what: str) -> None:
    """Refuses a part that is not of its type: a text is read with that type's ``parse`` first, so
    that no constructor takes a value that was never checked."""
    if not isinstance(value, expected):
        raise TypeError(
            f'{what} is a {expected.__name__}, not a {type(value).__name__}: '
            f'a text is read with {expected.__name__}.parse first'
        )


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
    :meth:`identity_pool` or :meth:`pool_object`, which take a :class:`Tenant`, a :class:`Kind`, an
    :class:`ObjectKind` and a :class:`Name`, each already checked, and refuse what the parser
    refuses."""

    org: str
    partition: str
    region: str
    tenant: Tenant
    kind: Kind
    name: Optional[Name] = None
    object_kind: Optional[ObjectKind] = None
    object_id: Optional[Name] = None

    def __post_init__(self) -> None:
        # Only the canonical form exists: a value built by hand takes typed parts, and is checked
        # as a text is.
        _typed(self.tenant, Tenant, 'the tenant')
        _typed(self.kind, Kind, 'the kind')
        for value, expected, what in (
            (self.name, Name, 'the name'),
            (self.object_kind, ObjectKind, 'the object kind'),
            (self.object_id, Name, 'the object id'),
        ):
            if value is not None:
                _typed(value, expected, what)
        _canonical(self, PermguardId.parse, 'an identifier')

    @classmethod
    def _read(
        cls,
        *,
        org: str,
        partition: str,
        region: str,
        tenant: Tenant,
        kind: Kind,
        name: Optional[Name],
        object_kind: Optional[ObjectKind],
        object_id: Optional[Name],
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
    def _of_parts(cls, scope: Scope, tenant: Tenant, kind: Kind, *after: _Text) -> PermguardId:
        """The identifier these parts write, each of its type, refused as the parser refuses its
        text: every part is checked already, so only the rules between them can refuse it."""
        _typed(scope, Scope, 'the scope')
        _typed(tenant, Tenant, 'the tenant')
        _typed(kind, Kind, 'the kind')
        return cls.parse(SCHEME + '/'.join([scope.org, scope.partition, scope.region, tenant, kind, *after]))

    @classmethod
    def singleton(cls, scope: Scope, kind: Kind) -> PermguardId:
        """The Platform, Authority or Tenant Plane of ``scope``, the tenant ``platform``'s; refused
        for a kind that is an instance."""
        return cls._of_parts(scope, Tenant.PLATFORM, kind)

    @classmethod
    def instance(cls, scope: Scope, tenant: Tenant, kind: Kind, name: Name) -> PermguardId:
        """A Control, Data, Audit or Inventory Plane, a Host or an identity pool of ``tenant``, named
        ``name``; refused for a singleton, for a kind only ``platform`` has under an Account ID, and
        for a Host's name that is not a UUID v7."""
        _typed(name, Name, 'the name')
        return cls._of_parts(scope, tenant, kind, name)

    @classmethod
    def identity_pool(cls, scope: Scope, tenant: Tenant, pool: Name) -> PermguardId:
        """The identity pool ``pool`` of ``tenant``: every tenant has pools, so it is never refused."""
        _typed(pool, Name, 'the pool')
        return cls._of_parts(scope, tenant, Kind.IDENTITY_POOL, pool)

    @classmethod
    def pool_object(
        cls, scope: Scope, tenant: Tenant, pool: Name, object_kind: ObjectKind, object_id: Name
    ) -> PermguardId:
        """The object ``object_id`` of kind ``object_kind`` in the pool ``pool`` of ``tenant``: every
        pool holds every object kind of the grammar, so it is never refused."""
        _typed(pool, Name, 'the pool')
        _typed(object_kind, ObjectKind, 'the object kind')
        _typed(object_id, Name, 'the object id')
        return cls._of_parts(scope, tenant, Kind.IDENTITY_POOL, pool, object_kind, object_id)

    @property
    def scope(self) -> Scope:
        """``{org}/{partition}/{region}``: where the resource was created."""
        return Scope(self.org, self.partition, self.region)

    @property
    def pool(self) -> Optional[Name]:
        """The pool, only under ``identity-pool``."""
        return self.name if self.kind == Kind.IDENTITY_POOL else None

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
        _check(_KIND_NAMING[kind] == 'always', 'covers_nothing')
        return
    _check(kind == 'identity-pool' and len(tail) <= 2, 'covers_nothing')
    _name(tail[0])
    if len(tail) == 2:
        _check(tail[1] in _OBJECT_KINDS, 'object_kind')


@dataclass(frozen=True)
class PermguardIdPrefix:
    """Whole segments ending with ``/``, covering every Permguard ID strictly below them, never part
    of a name: ``…/platform/data-plane/`` covers every Data Plane of ``platform``. A prefix reaches
    at least the partition, and covers at least one identifier.

    Read with :meth:`parse` or made with :meth:`for_scope`, :meth:`for_tenant`,
    :meth:`for_instances`, :meth:`for_pool` or :meth:`for_pool_objects`, so that its text is never
    written by hand."""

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
            return cls._write(org, segments[0], segments[1:])

        return _reading('a prefix', text, read)  # type: ignore[return-value]

    @classmethod
    def _write(cls, org: str, partition: str, segments: List[str]) -> PermguardIdPrefix:
        """The prefix of segments that hold the rules of the grammar."""
        held = object.__new__(cls)
        object.__setattr__(held, 'org', org)
        object.__setattr__(held, 'partition', partition)
        object.__setattr__(held, 'segments', tuple(str(segment) for segment in segments))
        return held

    @classmethod
    def _below(cls, scope: Scope, *parts: str) -> PermguardIdPrefix:
        _typed(scope, Scope, 'the scope')
        return cls._write(scope.org, scope.partition, [scope.region, *parts])

    @classmethod
    def for_scope(cls, scope: Scope) -> PermguardIdPrefix:
        """Every identifier created in ``scope``: ``…/{region}/``."""
        return cls._below(scope)

    @classmethod
    def for_tenant(cls, scope: Scope, tenant: Tenant) -> PermguardIdPrefix:
        """Every identifier of ``tenant`` in ``scope``: ``…/{region}/{tenant}/``."""
        _typed(tenant, Tenant, 'the tenant')
        return cls._below(scope, tenant)

    @classmethod
    def for_instances(cls, scope: Scope, tenant: Tenant, kind: Kind) -> PermguardIdPrefix:
        """Every instance of ``kind`` of ``tenant``: ``…/{tenant}/{kind}/``, such as every Control
        Plane. Refused ``platform_kind`` for a kind only ``platform`` has under an Account ID, and
        ``covers_nothing`` for a singleton, below which nothing lies."""
        _typed(tenant, Tenant, 'the tenant')
        _typed(kind, Kind, 'the kind')
        prefix = cls._below(scope, tenant, kind)

        def check() -> None:
            _check(not kind.platform_only or tenant.is_platform, 'platform_kind')
            _check(kind.naming == 'always', 'covers_nothing')

        _reading('a prefix', str(prefix), check)
        return prefix

    @classmethod
    def for_pool(cls, scope: Scope, tenant: Tenant, pool: Name) -> PermguardIdPrefix:
        """Every object of the pool ``pool`` of ``tenant``: ``…/identity-pool/{pool}/``."""
        _typed(tenant, Tenant, 'the tenant')
        _typed(pool, Name, 'the pool')
        return cls._below(scope, tenant, Kind.IDENTITY_POOL, pool)

    @classmethod
    def for_pool_objects(cls, scope: Scope, tenant: Tenant, pool: Name, object_kind: ObjectKind) -> PermguardIdPrefix:
        """Every object of kind ``object_kind`` of the pool ``pool``:
        ``…/identity-pool/{pool}/{object-kind}/``."""
        _typed(tenant, Tenant, 'the tenant')
        _typed(pool, Name, 'the pool')
        _typed(object_kind, ObjectKind, 'the object kind')
        return cls._below(scope, tenant, Kind.IDENTITY_POOL, pool, object_kind)

    def _segment(self, at: int) -> Optional[str]:
        return self.segments[at] if len(self.segments) > at else None

    @property
    def region(self) -> Optional[str]:
        """The region, the first segment after the partition, when the prefix reaches it."""
        return self._segment(0)

    @property
    def tenant(self) -> Optional[Tenant]:
        """The tenant, when the prefix reaches it: ``None`` for a prefix above it, which covers every
        tenant."""
        segment = self._segment(1)
        return None if segment is None else Tenant._checked(segment)

    @property
    def kind(self) -> Optional[Kind]:
        """The kind every identifier it covers is of, when the prefix reaches it."""
        segment = self._segment(2)
        return None if segment is None else Kind._checked(segment)

    @property
    def pool(self) -> Optional[Name]:
        """The pool every identifier it covers lies in, when the prefix reaches it below
        ``identity-pool/``."""
        segment = self._segment(3)
        return None if segment is None or self.kind != Kind.IDENTITY_POOL else Name._checked(segment)

    @property
    def object_kind(self) -> Optional[ObjectKind]:
        """The object kind every identifier it covers is of, when the prefix reaches it below
        ``identity-pool/{pool}/``."""
        segment = self._segment(4)
        return None if segment is None or self.kind != Kind.IDENTITY_POOL else ObjectKind._checked(segment)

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
    _check(every[3] in _KIND_NAMING, 'kind')
    own = every[: 4 if _KIND_NAMING[every[3]] == 'never' else 5]
    _check('' not in own, 'empty_segment')
    identifier = _identifier_of(org, own)
    return identifier, (path or '')[len('/'.join(own)) :]


@dataclass(frozen=True)
class Reference:
    """What a Plane holds, by tenant: ``{plane identifier}/tenants/{tenant}``, then, below a Control
    or Data Plane, ``/profile/native/zones/{zone}``, and below a Control Plane's zone
    ``/ledgers/{ledger}`` and an optional ``@{ref}``. A reference is never an identifier.

    Read with :meth:`parse`, or made from its parts, the Plane's :class:`PermguardId` and a
    :class:`Tenant`, then the zone, the ledger and the ref as text. A reference made from its parts
    is refused as its text would be, and a part that would carry another, a zone holding
    ``/ledgers/…`` or a ledger holding ``@…``, is refused ``catalog_name``, a ref ``ref_name``: each
    part is read back from the text and must be the one given."""

    identifier: PermguardId
    tenant: Tenant
    zone: Optional[str] = None
    ledger: Optional[str] = None
    ref: Optional[str] = None

    def __post_init__(self) -> None:
        _typed(self.identifier, PermguardId, 'the identifier')
        _typed(self.tenant, Tenant, 'the tenant')
        text = str(self)

        def read() -> None:
            # Each part in its own spelling first, so that no part writes another into the text.
            for part in (self.zone, self.ledger):
                if part is not None:
                    _check(isinstance(part, str), 'catalog_name')
                    _catalog(part)
            if self.ref is not None:
                _check(isinstance(self.ref, str) and _is_ref(self.ref), 'ref_name')
            # Then the text read back: every part is the one given, never split into two.
            held = Reference._parse(text)
            _check((held.zone, held.ledger) == (self.zone, self.ledger), 'catalog_name')
            _check(held.ref == self.ref, 'ref_name')
            _check(held == self, 'shape')

        _reading('a reference', text, read)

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
            kind in (Kind.AUTHORITY_PLANE, Kind.AUDIT_PLANE, Kind.INVENTORY_PLANE, Kind.CONTROL_PLANE, Kind.DATA_PLANE),
            'not_a_plane',
        )
        _check(path.startswith('/'), 'shape')
        parts = _segments(path[1:])
        _check(len(parts) >= 2 and parts[0] == TENANTS, 'shape')
        _check(_is_tenant(parts[1]), 'tenant')
        after = parts[2:]
        holds_zones = kind in (Kind.CONTROL_PLANE, Kind.DATA_PLANE)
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
                _check(kind == Kind.CONTROL_PLANE and len(after) == 6 and after[4] == 'ledgers', 'shape')
                zone, ledger = _catalog(after[3]), _catalog(after[5])
        if at:
            _check(ledger is not None, 'shape')
            _check(_is_ref(ref), 'ref_name')
        held = object.__new__(cls)
        object.__setattr__(held, 'identifier', identifier)
        object.__setattr__(held, 'tenant', Tenant._checked(parts[1]))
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
