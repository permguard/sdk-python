# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The shared vectors of Permguard IDs, prefixes, references, names, SPIFFE IDs, resources and
selectors, read as the server reads them (D-025, SEC-048, ARCH-010): every accepted text writes back
unchanged with its parts, every refusal is the vector's code with its reason, a prefix or a selector
covers exactly what the vector says, and a constructor makes what the parser reads."""

import json
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict

import pytest

from permguard import Name, PermguardId, PermguardIdPrefix, Reference, Refusal, Resource, Scope, Selector
from permguard.identifiers import COMMUNITY_OBJECT_KINDS, KINDS, MAX_BYTES, OBJECT_KINDS, TENANT_KINDS

VECTORS = Path(__file__).resolve().parent.parent / 'contracts' / 'vectors'
IDENTIFIERS: Dict[str, Any] = json.loads((VECTORS / 'identifiers.json').read_text(encoding='utf-8'))
SELECTORS: Dict[str, Any] = json.loads((VECTORS / 'selectors.json').read_text(encoding='utf-8'))
PARSERS: Dict[str, Callable[[str], object]] = {
    'identifiers': PermguardId.parse,
    'prefixes': PermguardIdPrefix.parse,
    'references': Reference.parse,
}
SCOPE = Scope(**IDENTIFIERS['construction']['scope'])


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


@pytest.mark.parametrize('entry', IDENTIFIERS['names']['accepted'], ids=_text)
def test_a_name_reads_in_its_form_and_writes_back(entry: Dict[str, Any]) -> None:
    name = Name.parse(entry['text'])
    assert (str(name), name.is_uuid) == (entry['text'], entry['uuid'])
    assert name == entry['text']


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
    assert PermguardId(**{key: entry[key] for key in held}) == identifier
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
        Reference(PermguardId.parse(entry['identifier']), entry['tenant'], entry['zone'], entry['ledger'], entry['ref'])
        == reference
    )


def _construct(entry: Dict[str, Any]) -> PermguardId:
    tenant = entry.get('tenant', 'platform')
    constructor = entry['constructor']
    if constructor == 'singleton':
        return PermguardId.singleton(SCOPE, entry['kind'])
    if constructor == 'instance':
        return PermguardId.instance(SCOPE, tenant, entry['kind'], entry['name'])
    if constructor == 'identity_pool':
        return PermguardId.identity_pool(SCOPE, tenant, Name.parse(entry['pool']))
    assert constructor == 'pool_object', constructor
    return PermguardId.pool_object(SCOPE, tenant, entry['pool'], entry['object_kind'], Name.parse(entry['id']))


@pytest.mark.parametrize('entry', IDENTIFIERS['construction']['accepted'], ids=_text)
def test_a_constructor_makes_what_the_parser_reads(entry: Dict[str, Any]) -> None:
    made = _construct(entry)
    assert str(made) == entry['text']
    assert PermguardId.parse(entry['text']) == made


@pytest.mark.parametrize('entry', IDENTIFIERS['construction']['refused'], ids=lambda entry: entry['why'])
def test_a_constructor_refuses_what_the_parser_refuses(entry: Dict[str, Any]) -> None:
    refusal = _refused(lambda: _construct(entry))
    assert (refusal.error_class, refusal.code, refusal.reason) == ('validation', entry['code'], entry['reason'])


def test_a_constructor_refuses_a_part_of_no_spelling() -> None:
    """A part given as text is read in its one spelling before the identifier is written: a name
    that holds `/` never makes another identifier."""
    assert _refused(lambda: PermguardId.identity_pool(SCOPE, 'platform', 'default/identity/mario')).reason == 'name'
    assert _refused(lambda: PermguardId.instance(SCOPE, 'application', 'data-plane', 'default')).reason == 'tenant'
    assert _refused(lambda: PermguardId.instance(SCOPE, 'platform', 'database', 'default')).reason == 'kind'
    assert (
        _refused(lambda: PermguardId.pool_object(SCOPE, 'platform', 'default', 'client', 'ci')).reason == 'object_kind'
    )
    assert _refused(lambda: Scope('acme.com', 'Global', 'eu-west-1')).reason == 'partition'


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
    for build, reason in (
        (lambda: PermguardId('acme.com', 'global', 'eu-west-1', 'platform', 'data-plane'), 'name_required'),
        (lambda: PermguardId('ACME.com', 'global', 'eu-west-1', 'platform', 'control-plane', 'billing'), 'org'),
        (lambda: PermguardId('acme.com', 'global', 'eu-west-1', 'platform', 'data-plane', 'a/b'), 'shape'),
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
