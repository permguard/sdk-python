# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The shared vectors of Permguard IDs, prefixes, references, names, SPIFFE IDs, resources and
selectors, read as the server reads them (D-025, SEC-048, ARCH-010): every accepted text writes back
unchanged with its parts, every refusal is the vector's code with its reason, a prefix or a selector
covers exactly what the vector says, a constructor of an identifier or a prefix makes what the parser
reads, and a generated name is read as a name and kept as written."""

import json
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict

import pytest

from permguard import (
    Kind,
    Name,
    ObjectKind,
    PermguardId,
    PermguardIdPrefix,
    Reference,
    Refusal,
    Resource,
    Scope,
    Selector,
    Tenant,
)
from permguard.identifiers import COMMUNITY_OBJECT_KINDS, HOST_KINDS, KINDS, MAX_BYTES, OBJECT_KINDS, TENANT_KINDS

VECTORS = Path(__file__).resolve().parent.parent / 'contracts' / 'vectors'
IDENTIFIERS: Dict[str, Any] = json.loads((VECTORS / 'identifiers.json').read_text(encoding='utf-8'))
SELECTORS: Dict[str, Any] = json.loads((VECTORS / 'selectors.json').read_text(encoding='utf-8'))
PARSERS: Dict[str, Callable[[str], object]] = {
    'identifiers': PermguardId.parse,
    'prefixes': PermguardIdPrefix.parse,
    'references': Reference.parse,
}
SCOPE = Scope(**IDENTIFIERS['construction']['scope'])
PREFIX_SCOPE = Scope(**IDENTIFIERS['prefix_construction']['scope'])


def _refused(parse: Callable[[], object]) -> Refusal:
    with pytest.raises(Refusal) as refused:
        parse()
    return refused.value


def _text(entry: Any) -> str:
    return entry['text'] if isinstance(entry, dict) else str(entry)


def test_the_kinds_object_kinds_and_bound_are_the_vectors() -> None:
    assert IDENTIFIERS['max_bytes'] == MAX_BYTES
    assert {entry['kind']: entry['naming'] for entry in IDENTIFIERS['kinds']} == KINDS
    assert {entry['kind'] for entry in IDENTIFIERS['kinds'] if not entry['platform_only']} == set(TENANT_KINDS)
    assert list(OBJECT_KINDS) == IDENTIFIERS['object_kinds']
    assert list(COMMUNITY_OBJECT_KINDS) == IDENTIFIERS['community_object_kinds']
    for entry in IDENTIFIERS['kinds']:
        kind = Kind.parse(entry['kind'])
        assert (kind.naming, kind.platform_only) == (entry['naming'], entry['platform_only'])
        assert kind.named_by_host_id == (kind in HOST_KINDS)
        assert getattr(Kind, entry['kind'].upper().replace('-', '_')) == kind
    for text in IDENTIFIERS['object_kinds']:
        object_kind = ObjectKind.parse(text)
        assert object_kind.is_served_by_community == (text in IDENTIFIERS['community_object_kinds'])
        assert getattr(ObjectKind, text.upper().replace('-', '_')) == object_kind
    assert all(isinstance(kind, Kind) for kind in (*KINDS, *TENANT_KINDS, *HOST_KINDS))
    assert all(isinstance(object_kind, ObjectKind) for object_kind in OBJECT_KINDS)


@pytest.mark.parametrize('entry', IDENTIFIERS['names']['accepted'], ids=_text)
def test_a_name_reads_in_its_form_and_writes_back(entry: Dict[str, Any]) -> None:
    name = Name.parse(entry['text'])
    assert (str(name), name.is_uuid) == (entry['text'], entry['uuid'])
    assert name == entry['text']


@pytest.mark.parametrize('entry', IDENTIFIERS['uuid_v7'], ids=_text)
def test_a_generated_name_is_a_uuid_name_kept_as_written(entry: Dict[str, Any]) -> None:
    """D-020: a name is generated once, by the server that creates the resource, never by this SDK;
    the names the generators make read here as names, UUIDs, and write back unchanged."""
    name = Name.parse(entry['text'])
    assert (str(name), name.is_uuid) == (entry['text'], True)


@pytest.mark.parametrize('entry', IDENTIFIERS['names']['refused'], ids=lambda entry: entry['why'])
def test_a_name_is_refused_for_its_reason(entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: Name.parse(entry['text']))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


@pytest.mark.parametrize('entry', IDENTIFIERS['identifiers']['accepted'], ids=_text)
def test_an_identifier_reads_as_its_parts_and_writes_back(entry: Dict[str, Any]) -> None:
    identifier = PermguardId.parse(entry['text'])
    fields = ('org', 'partition', 'region', 'tenant', 'kind', 'name', 'pool', 'object_kind', 'object_id')
    assert {key: getattr(identifier, key) for key in fields} == {key: entry[key] for key in fields}
    assert (str(identifier.parent) if identifier.parent else None) == entry['parent']
    assert str(identifier) == entry['text']
    assert identifier.scope == Scope(entry['org'], entry['partition'], entry['region'])
    held = ('org', 'partition', 'region', 'tenant', 'kind', 'name', 'object_kind', 'object_id')
    typed: Dict[str, Callable[[str], Any]] = {
        'tenant': Tenant.parse,
        'kind': Kind.parse,
        'name': Name.parse,
        'object_kind': ObjectKind.parse,
        'object_id': Name.parse,
    }
    parts = {key: typed[key](entry[key]) if key in typed and entry[key] is not None else entry[key] for key in held}
    assert PermguardId(**parts) == identifier
    assert (type(identifier.tenant), type(identifier.kind)) == (Tenant, Kind)
    for key, expected in (('name', Name), ('pool', Name), ('object_kind', ObjectKind), ('object_id', Name)):
        assert getattr(identifier, key) is None or type(getattr(identifier, key)) is expected, key
    # The SPIFFE ID, both ways.
    assert identifier.to_spiffe() == entry['spiffe']
    assert PermguardId.from_spiffe(entry['spiffe']) == identifier


@pytest.mark.parametrize(
    ('section', 'entry'),
    [(section, entry) for section in PARSERS for entry in IDENTIFIERS[section]['refused']],
    ids=lambda value: value['why'] if isinstance(value, dict) else value,
)
def test_every_other_spelling_is_refused_for_its_reason(section: str, entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: PARSERS[section](entry['text']))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


@pytest.mark.parametrize('entry', IDENTIFIERS['spiffe']['refused'], ids=lambda entry: entry['why'])
def test_a_spiffe_id_of_no_permguard_id_is_refused_for_its_reason(entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: PermguardId.from_spiffe(entry['text']))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


@pytest.mark.parametrize(
    ('section', 'other'), [(section, other) for section in PARSERS for other in PARSERS if other != section]
)
def test_a_text_of_one_form_is_refused_as_the_others(section: str, other: str) -> None:
    parse = PARSERS[other]
    for entry in IDENTIFIERS[section]['accepted']:
        text: str = entry['text']
        assert _refused(partial(parse, text)).code == 'invalid_argument', text


@pytest.mark.parametrize('entry', IDENTIFIERS['prefixes']['accepted'], ids=_text)
def test_a_prefix_covers_segment_by_segment(entry: Dict[str, Any]) -> None:
    prefix = PermguardIdPrefix.parse(entry['text'])
    assert (prefix.org, prefix.partition, list(prefix.segments)) == (
        entry['org'],
        entry['partition'],
        entry['segments'],
    )
    parts = [prefix.region, prefix.tenant, prefix.kind, prefix.pool, prefix.object_kind]
    assert [part for part in parts if part is not None] == entry['segments']
    # Each accessor answers in its type, and nothing where the prefix stops before it.
    for part, expected in zip(parts, (str, Tenant, Kind, Name, ObjectKind)):
        assert part is None or isinstance(part, expected)
    assert str(prefix) == entry['text']
    assert PermguardIdPrefix(entry['org'], entry['partition'], tuple(entry['segments'])) == prefix
    for covered in entry['covers']:
        assert prefix.covers(PermguardId.parse(covered)), covered
    for outside in entry['covers_not']:
        assert not prefix.covers(PermguardId.parse(outside)), outside


@pytest.mark.parametrize('entry', IDENTIFIERS['references']['accepted'], ids=_text)
def test_a_reference_reads_in_the_native_form_and_writes_back(entry: Dict[str, Any]) -> None:
    reference = Reference.parse(entry['text'])
    assert str(reference.identifier) == entry['identifier']
    assert (reference.tenant, reference.zone, reference.ledger, reference.ref) == (
        entry['tenant'],
        entry['zone'],
        entry['ledger'],
        entry['ref'],
    )
    assert str(reference) == entry['text']
    assert (
        Reference(
            PermguardId.parse(entry['identifier']),
            Tenant.parse(entry['tenant']),
            entry['zone'],
            entry['ledger'],
            entry['ref'],
        )
        == reference
    )
    assert type(reference.tenant) is Tenant


def test_a_reference_part_never_carries_another() -> None:
    """A part given to a Reference is read back from the text it writes: a zone holding a ledger and
    a ledger holding a ref are refused for their own spelling, never split into two parts. Each name in
    them is valid, so the text written from the parts is a valid reference: only reading each part back
    refuses it."""
    control = PermguardId.parse('permguard://acme.com/global/eu-west-1/platform/control-plane/billing')
    platform = Tenant.PLATFORM
    for zone, ledger, ref, reason in (
        ('delivery/ledgers/release-pipeline', None, None, 'catalog_name'),
        ('delivery', 'release-pipeline@main', None, 'catalog_name'),
        ('delivery', 'release', 'main@other', 'ref_name'),
        ('delivery', None, 'main', 'shape'),
    ):
        refusal = _refused(partial(Reference, control, platform, zone, ledger, ref))
        assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', 'invalid_argument', reason), zone


def _construct(entry: Dict[str, Any]) -> PermguardId:
    tenant = Tenant.parse(entry.get('tenant', 'platform'))
    constructor = entry['constructor']
    if constructor == 'singleton':
        return PermguardId.singleton(SCOPE, Kind.parse(entry['kind']))
    if constructor == 'instance':
        return PermguardId.instance(SCOPE, tenant, Kind.parse(entry['kind']), Name.parse(entry['name']))
    if constructor == 'identity_pool':
        return PermguardId.identity_pool(SCOPE, tenant, Name.parse(entry['pool']))
    assert constructor == 'pool_object', constructor
    return PermguardId.pool_object(
        SCOPE, tenant, Name.parse(entry['pool']), ObjectKind.parse(entry['object_kind']), Name.parse(entry['id'])
    )


@pytest.mark.parametrize('entry', IDENTIFIERS['construction']['accepted'], ids=_text)
def test_a_constructor_makes_what_the_parser_reads(entry: Dict[str, Any]) -> None:
    made = _construct(entry)
    assert str(made) == entry['text']
    assert PermguardId.parse(entry['text']) == made


@pytest.mark.parametrize('entry', IDENTIFIERS['construction']['refused'], ids=lambda entry: entry['why'])
def test_a_constructor_refuses_what_the_parser_refuses(entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: _construct(entry))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


def test_a_part_is_read_in_its_spelling_before_a_constructor_takes_it() -> None:
    """Every constructor takes a Tenant, a Kind, an ObjectKind and a Name, each read in its one
    spelling first: a name that holds `/` never makes another identifier, and a text that was never
    read is refused by type, never written."""
    for parse, text, reason in (
        (Name.parse, 'default/identity/mario', 'name'),
        (Tenant.parse, 'application', 'tenant'),
        (Tenant.parse, '0048293746102938', 'tenant'),
        (Kind.parse, 'database', 'kind'),
        (ObjectKind.parse, 'client', 'object_kind'),
    ):
        refusal = _refused(partial(parse, text))
        assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', 'invalid_argument', reason), text
    assert _refused(lambda: Scope('acme.com', 'Global', 'eu-west-1')).reason == 'partition'
    platform, pool = Tenant.PLATFORM, Name.parse('default')
    authority = PermguardId.parse('permguard://acme.com/global/eu-west-1/platform/authority-plane')
    for build in (
        lambda: PermguardId.singleton(SCOPE, 'authority-plane'),  # type: ignore[arg-type]
        lambda: PermguardId.instance(SCOPE, 'platform', Kind.DATA_PLANE, Name.parse('billing')),  # type: ignore[arg-type]
        lambda: PermguardId.instance(SCOPE, platform, Kind.DATA_PLANE, 'billing'),  # type: ignore[arg-type]
        lambda: PermguardId.identity_pool(SCOPE, platform, 'default'),  # type: ignore[arg-type]
        lambda: PermguardId.pool_object(SCOPE, platform, pool, 'workload', Name.parse('ci')),  # type: ignore[arg-type]
        lambda: PermguardIdPrefix.for_tenant(SCOPE, 'platform'),  # type: ignore[arg-type]
        lambda: PermguardIdPrefix.for_instances(SCOPE, platform, 'control-plane'),  # type: ignore[arg-type]
        lambda: PermguardIdPrefix.for_pool(SCOPE, platform, 'default'),  # type: ignore[arg-type]
        lambda: PermguardIdPrefix.for_pool_objects(SCOPE, platform, pool, 'workload'),  # type: ignore[arg-type]
        lambda: Reference(authority, 'platform'),  # type: ignore[arg-type]
    ):
        with pytest.raises(TypeError):
            build()


def _construct_prefix(entry: Dict[str, Any]) -> PermguardIdPrefix:
    constructor = entry['constructor']
    if constructor == 'for_scope':
        return PermguardIdPrefix.for_scope(PREFIX_SCOPE)
    tenant = Tenant.parse(entry['tenant'])
    if constructor == 'for_tenant':
        return PermguardIdPrefix.for_tenant(PREFIX_SCOPE, tenant)
    if constructor == 'for_instances':
        return PermguardIdPrefix.for_instances(PREFIX_SCOPE, tenant, Kind.parse(entry['kind']))
    pool = Name.parse(entry['pool'])
    if constructor == 'for_pool':
        return PermguardIdPrefix.for_pool(PREFIX_SCOPE, tenant, pool)
    assert constructor == 'for_pool_objects', constructor
    return PermguardIdPrefix.for_pool_objects(PREFIX_SCOPE, tenant, pool, ObjectKind.parse(entry['object_kind']))


@pytest.mark.parametrize('entry', IDENTIFIERS['prefix_construction']['accepted'], ids=_text)
def test_a_prefix_constructor_makes_what_the_parser_reads(entry: Dict[str, Any]) -> None:
    made = _construct_prefix(entry)
    assert str(made) == entry['text']
    assert PermguardIdPrefix.parse(entry['text']) == made
    # Its accessors answer the parts it was made of, and nothing below them.
    kind = entry.get('kind', 'identity-pool' if 'pool' in entry else None)
    expected = (PREFIX_SCOPE.region, entry.get('tenant'), kind)
    assert (made.region, made.tenant, made.kind) == expected
    assert (made.pool, made.object_kind) == (entry.get('pool'), entry.get('object_kind'))


@pytest.mark.parametrize('entry', IDENTIFIERS['prefix_construction']['refused'], ids=lambda entry: entry['why'])
def test_a_prefix_constructor_refuses_what_the_crate_refuses(entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: _construct_prefix(entry))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


@pytest.mark.parametrize('entry', SELECTORS['resources']['accepted'], ids=_text)
def test_a_resource_reads_as_its_parts_and_writes_back(entry: Dict[str, Any]) -> None:
    resource = Resource.parse(entry['text'])
    assert resource.type == entry['type']
    assert (resource.plane, resource.tenant, resource.zone, resource.ledger) == (
        entry['plane'],
        entry['tenant'],
        entry['zone'],
        entry['ledger'],
    )
    assert str(resource) == entry['text']
    assert Resource(entry['plane'], entry['tenant'], entry['zone'], entry['ledger']) == resource


@pytest.mark.parametrize('entry', SELECTORS['selectors']['accepted'], ids=_text)
def test_a_selector_covers_exactly_its_resources(entry: Dict[str, Any]) -> None:
    selector = Selector.parse(entry['text'])
    assert (selector.form, selector.plane, selector.tenant, selector.zone, selector.ledger) == (
        entry['form'],
        entry['plane'],
        entry['tenant'],
        entry['zone'],
        entry['ledger'],
    )
    assert str(selector) == entry['text']
    assert Selector(entry['form'], entry['plane'], entry['tenant'], entry['zone'], entry['ledger']) == selector
    for covered in entry['covers']:
        assert selector.covers(Resource.parse(covered)), covered
    for outside in entry['covers_not']:
        assert not selector.covers(Resource.parse(outside)), outside


@pytest.mark.parametrize(
    ('parse', 'entry'),
    [(Resource.parse, entry) for entry in SELECTORS['resources']['refused']]
    + [(Selector.parse, entry) for entry in SELECTORS['selectors']['refused']],
    ids=lambda value: value['text'] if isinstance(value, dict) else '',
)
def test_sec_048_a_resource_or_selector_other_than_native_is_refused(
    parse: Callable[[str], object], entry: Dict[str, Any]
) -> None:
    """SEC-048: another profile, none where a zone follows, or `profile/*` is refused with the
    vector's code and never read as `native`."""
    refusal = _refused(lambda: parse(entry['text']))
    assert (refusal.error_class, refusal.code) == ('validation', entry['code'])


def test_a_value_built_by_hand_is_its_canonical_form_or_refused() -> None:
    """ARCH-010: the profile is a namespace, never a field: a value names no profile and writes the
    `native` segment itself; a value that no canonical text reads as is refused."""
    zone = Resource('control', 'platform', 'delivery')
    assert str(zone) == 'plane/control/tenant/platform/profile/native/zone/delivery'
    assert not hasattr(zone, 'profile')
    platform, billing = Tenant.PLATFORM, Name.parse('billing')
    for build, reason in (
        (lambda: PermguardId('acme.com', 'global', 'eu-west-1', platform, Kind.DATA_PLANE), 'name_required'),
        (lambda: PermguardId('ACME.com', 'global', 'eu-west-1', platform, Kind.CONTROL_PLANE, billing), 'org'),
        (lambda: PermguardId('acme.com', 'global', 'EU-west-1', platform, Kind.DATA_PLANE, billing), 'segment'),
        (lambda: Resource('authority', 'platform', 'delivery'), None),
        (lambda: Resource(None, 'platform'), None),
        (
            lambda: PermguardIdPrefix('acme.com', 'global', ('eu-west-1', 'platform', 'platform-plane')),
            'covers_nothing',
        ),
    ):
        refusal = _refused(build)
        assert (refusal.code, refusal.reason) == ('invalid_argument', reason)
    assert _refused(lambda: Selector('sideways', 'control')).code == 'invalid_selector'
