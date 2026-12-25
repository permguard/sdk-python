# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Workload identifiers, their prefixes, references, resources and selectors, in their one
canonical form.

Every Permguard workload is named by an identifier, ``permguard://{org}/{partition}/{region}/{kind}``
and a name where its kind takes one. Below a Control or Data Plane, every resource sits in the
resource profile ``native``: a reference names
``…/tenants/{tenant}/profile/native/zones/{zone}[/ledgers/{ledger}[@{ref}]]`` and a selector
``plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/*``. A text is read only in its canonical
form and written back unchanged: any other spelling, another profile, none where a zone follows,
or ``profile/*``, is refused, never normalised or read as ``native``.

A refusal is a :class:`permguard.Refusal` of class ``validation``: ``invalid_argument`` for an
identifier, a prefix, a reference or a resource, ``invalid_selector`` for a selector. The grammar is
the one of Permguard's shared vectors, ``contracts/vectors/identifiers.json`` and ``selectors.json``,
which this SDK's tests read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Pattern, Tuple

from permguard.errors import Refusal

SCHEME = 'permguard://'
#: The longest identifier, prefix or reference, in bytes, as a SPIFFE ID.
MAX_BYTES = 2048

_UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
_SEGMENT = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
_LABEL = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')
_CATALOG_NAME = re.compile(r'[a-z][a-z0-9_-]{1,61}[a-z0-9]')
_REF_SEGMENT = re.compile(r'[a-z]([a-z0-9_-]{0,61}[a-z0-9])?')
_COMPONENT = re.compile(r'[A-Za-z0-9._:-]{1,128}')

#: Each kind and how it is named: ``always`` with a name, ``never``, or ``successor``, a name only
#: for an Audit or Inventory Plane that succeeds the one before it.
KINDS = {
    'platform-plane': 'never',
    'authority-plane': 'never',
    'audit-plane': 'successor',
    'inventory-plane': 'successor',
    'control-plane': 'always',
    'data-plane': 'always',
    'host': 'always',
    'application': 'always',
    'tenant-plane': 'never',
    # An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is.
    'infrastructure-host': 'always',
}
#: The principal segment under ``authority-plane``: ``identity``, a person, or ``workload``, a tenant's
#: automation (D35).
PRINCIPALS = ('identity', 'workload')
#: The tenants every Permguard has; any other is a UUID.
TENANTS = ('administration', 'application')
#: The Planes whose resources go below the tenant, in the resource profile ``native``.
ZONE_PLANES = ('control', 'data')
ZONE_PLANES_KINDS = ('control-plane', 'data-plane')
PROFILE = 'native'

_INVALID_ARGUMENT = 'invalid_argument'
_INVALID_SELECTOR = 'invalid_selector'


class _Malformed(Exception):
    pass


def _check(condition: object) -> None:
    if not condition:
        raise _Malformed


def _matches(pattern: Pattern[str], text: str) -> bool:
    return pattern.fullmatch(text) is not None


def _is_org(text: str) -> bool:
    labels = text.split('.')
    return len(text) <= 253 and all(_matches(_LABEL, label) for label in labels) and not labels[-1].isdigit()


def _is_partition(text: str) -> bool:
    return text == 'global' or _matches(_UUID, text)


def _is_tenant(text: str) -> bool:
    return text in TENANTS or _matches(_UUID, text)


def _is_name(text: str) -> bool:
    return text != 'tenants' and _matches(_SEGMENT, text)


def _front(text: str) -> Tuple[str, Optional[str]]:
    """The org and the path after it: what every form begins with."""
    _check(isinstance(text, str) and len(text.encode('utf-8')) <= MAX_BYTES and text.startswith(SCHEME))
    rest = text[len(SCHEME) :]
    _check(not any(character in rest for character in '%*?#'))
    org, slash, path = rest.partition('/')
    _check(_is_org(org))
    return org, (path if slash else None)


def _identifier_of(org: str, segments: List[str]) -> Identifier:
    _check(len(segments) >= 3 and '' not in segments)
    partition, region, kind, tail = segments[0], segments[1], segments[2], segments[3:]
    _check(_is_partition(partition) and _matches(_SEGMENT, region) and kind in KINDS)
    naming = KINDS[kind]
    tenant = principal = name = None
    if kind == 'authority-plane' and len(tail) == 4:
        _check(tail[0] == 'tenants' and _is_tenant(tail[1]) and tail[2] in PRINCIPALS and _is_name(tail[3]))
        tenant, principal, name = tail[1], tail[2], tail[3]
    elif kind == 'application' and len(tail) == 3:
        _check(tail[0] == 'tenants' and _is_tenant(tail[1]) and tail[1] != 'administration' and _is_name(tail[2]))
        tenant, name = tail[1], tail[2]
    elif not tail:
        _check(naming != 'always')
    else:
        _check(len(tail) == 1 and naming != 'never' and _is_name(tail[0]))
        if kind in ('host', 'infrastructure-host'):
            _check(_matches(_UUID, tail[0]))
        name = tail[0]
    return Identifier._read(
        org=org, partition=partition, region=region, kind=kind, tenant=tenant, principal=principal, name=name
    )


def _refused(code: str, what: str, text: object) -> Refusal:
    return Refusal('validation', code, f'{text!r} is not {what} in its canonical form')


def _canonical(value: object, parse: Callable[[str], object], code: str, what: str) -> None:
    """Refuses a value built by hand unless it is what its own canonical text reads as."""
    try:
        text = str(value)
    except (TypeError, AttributeError, Refusal):
        raise _refused(code, what, value) from None
    if parse(text) != value:
        raise _refused(code, what, value)


@dataclass(frozen=True)
class Identifier:
    """A workload's identifier: ``permguard://{org}/{partition}/{region}/{kind}[/{name}]``, or a
    principal's, ``…/authority-plane/tenants/{tenant}/{principal}/{name}``, or a tenant's
    application's, ``…/application/tenants/{tenant}/{name}``."""

    org: str
    partition: str
    region: str
    kind: str
    tenant: Optional[str] = None
    principal: Optional[str] = None
    name: Optional[str] = None

    def __post_init__(self) -> None:
        # Only the canonical form exists: a value built by hand is checked as a text is.
        _canonical(self, Identifier.parse, _INVALID_ARGUMENT, 'an identifier')

    @classmethod
    def _read(
        cls,
        *,
        org: str,
        partition: str,
        region: str,
        kind: str,
        tenant: Optional[str],
        principal: Optional[str],
        name: Optional[str],
    ) -> Identifier:
        held = object.__new__(cls)
        for key, value in (
            ('org', org),
            ('partition', partition),
            ('region', region),
            ('kind', kind),
            ('tenant', tenant),
            ('principal', principal),
            ('name', name),
        ):
            object.__setattr__(held, key, value)
        return held

    @classmethod
    def parse(cls, text: str) -> Identifier:
        """Reads ``text``, refused ``invalid_argument`` unless it is an identifier's canonical form."""
        try:
            org, path = _front(text)
            _check(path is not None and not path.endswith('/'))
            return _identifier_of(org, (path or '').split('/'))
        except _Malformed:
            raise _refused(_INVALID_ARGUMENT, 'an identifier', text) from None

    def _path(self) -> List[str]:
        path = [self.region, self.kind]
        if self.tenant is not None:
            path += ['tenants', self.tenant]
        path += [part for part in (self.principal, self.name) if part is not None]
        return path

    def _text(self) -> str:
        return SCHEME + '/'.join([self.org, self.partition, *self._path()])

    def __str__(self) -> str:
        return self._text()


@dataclass(frozen=True)
class Prefix:
    """A prefix of identifiers: whole segments, ending with ``/``, at least down to the partition."""

    org: str
    partition: str
    segments: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        _canonical(self, Prefix.parse, _INVALID_ARGUMENT, 'a prefix')

    @classmethod
    def parse(cls, text: str) -> Prefix:
        """Reads ``text``, refused ``invalid_argument`` unless it is a prefix's canonical form."""
        try:
            return cls._parse(text)
        except _Malformed:
            raise _refused(_INVALID_ARGUMENT, 'a prefix', text) from None

    @classmethod
    def _parse(cls, text: str) -> Prefix:
        org, path = _front(text)
        _check(path is not None and path.endswith('/') and path != '/')
        segments = (path or '')[:-1].split('/')
        _check('' not in segments and _is_partition(segments[0]))
        _check(all(_matches(_SEGMENT, segment) for segment in segments[1:]))
        if len(segments) >= 3:
            kind, tail = segments[2], segments[3:]
            # Some identifier of the kind lies below the prefix.
            _check(kind in KINDS and kind not in ('platform-plane', 'tenant-plane'))
            if tail:
                _check(kind in ('application', 'authority-plane') and tail[0] == 'tenants')
                if len(tail) >= 2:
                    _check(_is_tenant(tail[1]))
                    if kind == 'application':
                        _check(len(tail) == 2 and tail[1] != 'administration')
                    else:
                        _check(len(tail) == 2 or (len(tail) == 3 and tail[2] in PRINCIPALS))
        held = object.__new__(cls)
        object.__setattr__(held, 'org', org)
        object.__setattr__(held, 'partition', segments[0])
        object.__setattr__(held, 'segments', tuple(segments[1:]))
        return held

    def covers(self, identifier: Identifier) -> bool:
        """Whether ``identifier`` lies below this prefix, segment by segment, never part of a name."""
        path = identifier._path()
        held = list(self.segments)
        return (
            self.org == identifier.org
            and self.partition == identifier.partition
            and len(path) > len(held)
            and path[: len(held)] == held
        )

    def __str__(self) -> str:
        return SCHEME + '/'.join([self.org, self.partition, *self.segments]) + '/'


def _catalog(text: str) -> str:
    # A zone or a ledger by id, a UUID in lower case, or by a name the catalog accepts.
    _check(_matches(_UUID, text) or _matches(_CATALOG_NAME, text))
    return text


@dataclass(frozen=True)
class Reference:
    """What a Plane holds, by tenant: ``{plane identifier}/tenants/{tenant}``, then, below a Control
    or Data Plane, ``/profile/native/zones/{zone}``, and below a Control Plane's zone
    ``/ledgers/{ledger}`` and an optional ``@{ref}``. A reference is never an identifier."""

    identifier: Identifier
    tenant: str
    zone: Optional[str] = None
    ledger: Optional[str] = None
    ref: Optional[str] = None

    def __post_init__(self) -> None:
        _canonical(self, Reference.parse, _INVALID_ARGUMENT, 'a reference')

    @classmethod
    def parse(cls, text: str) -> Reference:
        """Reads ``text``, refused ``invalid_argument`` unless it is a reference's canonical form."""
        try:
            return cls._parse(text)
        except _Malformed:
            raise _refused(_INVALID_ARGUMENT, 'a reference', text) from None

    @classmethod
    def _parse(cls, text: str) -> Reference:
        org, path = _front(text)
        _check(path is not None)
        path, at, ref = (path or '').partition('@')
        _check(not path.endswith('/'))
        segments = path.split('/')
        _check(len(segments) >= 3)
        kind = segments[2]
        _check(kind in ('authority-plane', 'audit-plane', 'inventory-plane', 'control-plane', 'data-plane'))
        if kind in ZONE_PLANES_KINDS:
            named = 1
        elif kind == 'authority-plane':
            named = 0
        else:
            named = 1 if len(segments) > 3 and segments[3] != 'tenants' else 0
        plane, below = segments[: 3 + named], segments[3 + named :]
        identifier = _identifier_of(org, plane)
        _check(len(below) >= 2 and below[0] == 'tenants' and _is_tenant(below[1]))
        after = below[2:]
        zone = ledger = None
        if after:
            # Only a Control or Data Plane holds zones, each under `profile/native`, and only a
            # Control Plane a zone's ledgers.
            _check(
                kind in ZONE_PLANES_KINDS
                and after[:2] == ['profile', PROFILE]
                and len(after) in (4, 6)
                and after[2] == 'zones'
            )
            zone = _catalog(after[3])
            if len(after) == 6:
                _check(kind == 'control-plane' and after[4] == 'ledgers')
                ledger = _catalog(after[5])
        if at:
            _check(
                ledger is not None
                and 0 < len(ref) <= 255
                and all(_matches(_REF_SEGMENT, segment) for segment in ref.split('/'))
            )
        held = object.__new__(cls)
        object.__setattr__(held, 'identifier', identifier)
        object.__setattr__(held, 'tenant', below[1])
        object.__setattr__(held, 'zone', zone)
        object.__setattr__(held, 'ledger', ledger)
        object.__setattr__(held, 'ref', ref if at else None)
        return held

    def __str__(self) -> str:
        text = f'{self.identifier}/tenants/{self.tenant}'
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
        _canonical(self, Resource.parse, _INVALID_ARGUMENT, 'a resource')

    @classmethod
    def parse(cls, text: str) -> Resource:
        """Reads ``text``, refused ``invalid_argument`` unless it is a resource's canonical form."""
        try:
            _check(isinstance(text, str))
            return cls._of(_resource_parts(text))
        except _Malformed:
            raise _refused(_INVALID_ARGUMENT, 'a resource', text) from None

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
            raise _refused(_INVALID_ARGUMENT, 'a resource', self)
        return _resource_text(self._parts())


def _at_or_above(upper: Tuple[str, ...], lower: Tuple[str, ...]) -> bool:
    if ('host',) in (upper, lower):
        return upper == lower
    return len(upper) <= len(lower) and lower[: len(upper)] == upper


@dataclass(frozen=True)
class Selector:
    """What a scope reaches: ``exactly`` one resource, ``under`` a resource and everything below it
    (``…/*``), ``native``, every native resource of a tenant on a Control or Data Plane
    (``plane/{plane}/tenant/{tenant}/profile/native/*``), or ``every_tenant`` but ``administration``
    on a Plane (``plane/{plane}/tenant/*``)."""

    form: str
    plane: Optional[str] = None
    tenant: Optional[str] = None
    zone: Optional[str] = None
    ledger: Optional[str] = None

    def __post_init__(self) -> None:
        _canonical(self, Selector.parse, _INVALID_SELECTOR, 'a selector')

    @classmethod
    def parse(cls, text: str) -> Selector:
        """Reads ``text``, refused ``invalid_selector`` unless it is a selector's canonical form."""
        try:
            _check(isinstance(text, str))
            return cls._parse(text)
        except _Malformed:
            raise _refused(_INVALID_SELECTOR, 'a selector', text) from None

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
        # every_tenant: every tenant but `administration` on that Plane, never the Plane itself.
        return parts != ('host',) and parts[0] == at[0] and len(parts) >= 2 and parts[1] != 'administration'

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
        raise _refused(_INVALID_SELECTOR, 'a selector', self)
