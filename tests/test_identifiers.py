# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The shared vectors of Permguard's identifiers, references, resources and selectors, read as the
server reads them (SEC-048, ARCH-010): every accepted text writes back unchanged, every refusal is
the vector's code, and a prefix or a selector covers exactly what the vector says."""

import json
from pathlib import Path
from typing import Any, Callable, Dict

import pytest

from permguard import Identifier, Prefix, Reference, Refusal, Resource, Selector
from permguard.identifiers import KINDS, MAX_BYTES

VECTORS = Path(__file__).resolve().parent.parent / 'contracts' / 'vectors'
IDENTIFIERS: Dict[str, Any] = json.loads((VECTORS / 'identifiers.json').read_text(encoding='utf-8'))
SELECTORS: Dict[str, Any] = json.loads((VECTORS / 'selectors.json').read_text(encoding='utf-8'))
PARSERS: Dict[str, Callable[[str], object]] = {
    'identifiers': Identifier.parse,
    'prefixes': Prefix.parse,
    'references': Reference.parse,
}


def _refused(parse: Callable[[str], object], text: str) -> Refusal:
    with pytest.raises(Refusal) as refused:
        parse(text)
    return refused.value


def test_the_kinds_and_the_bound_are_the_vectors() -> None:
    assert IDENTIFIERS['max_bytes'] == MAX_BYTES
    assert {entry['kind']: entry['naming'] for entry in IDENTIFIERS['kinds']} == KINDS


@pytest.mark.parametrize('entry', IDENTIFIERS['identifiers']['accepted'], ids=lambda entry: entry['text'])
def test_an_identifier_reads_as_its_parts_and_writes_back(entry: Dict[str, Any]) -> None:
    identifier = Identifier.parse(entry['text'])
    parts = {key: getattr(identifier, key) for key in ('org', 'partition', 'region', 'kind', 'tenant', 'principal')}
    assert parts == {key: entry[key] for key in parts}
    assert identifier.name == entry['name']
    assert str(identifier) == entry['text']
    assert Identifier(**{key: entry[key] for key in (*parts, 'name')}) == identifier


@pytest.mark.parametrize('entry', IDENTIFIERS['prefixes']['accepted'], ids=lambda entry: entry['text'])
def test_a_prefix_covers_segment_by_segment(entry: Dict[str, Any]) -> None:
    prefix = Prefix.parse(entry['text'])
    assert (prefix.org, prefix.partition, list(prefix.segments)) == (
        entry['org'],
        entry['partition'],
        entry['segments'],
    )
    assert str(prefix) == entry['text']
    for covered in entry['covers']:
        assert prefix.covers(Identifier.parse(covered)), covered
    for outside in entry['covers_not']:
        assert not prefix.covers(Identifier.parse(outside)), outside


@pytest.mark.parametrize('entry', IDENTIFIERS['references']['accepted'], ids=lambda entry: entry['text'])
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
        Reference(Identifier.parse(entry['identifier']), entry['tenant'], entry['zone'], entry['ledger'], entry['ref'])
        == reference
    )


@pytest.mark.parametrize(
    ('section', 'entry'),
    [(section, entry) for section in PARSERS for entry in IDENTIFIERS[section]['refused']],
    ids=lambda value: value['text'] if isinstance(value, dict) else value,
)
def test_every_other_spelling_is_refused_never_normalised(section: str, entry: Dict[str, Any]) -> None:
    refusal = _refused(PARSERS[section], entry['text'])
    assert (refusal.error_class, refusal.code) == ('validation', entry['code'])


@pytest.mark.parametrize(
    ('section', 'other'), [(section, other) for section in PARSERS for other in PARSERS if other != section]
)
def test_a_text_of_one_form_is_refused_as_the_others(section: str, other: str) -> None:
    for entry in IDENTIFIERS[section]['accepted']:
        assert _refused(PARSERS[other], entry['text']).code == 'invalid_argument', entry['text']


@pytest.mark.parametrize('entry', SELECTORS['resources']['accepted'], ids=lambda entry: entry['text'])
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


@pytest.mark.parametrize('entry', SELECTORS['selectors']['accepted'], ids=lambda entry: entry['text'])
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
    refusal = _refused(parse, entry['text'])
    assert (refusal.error_class, refusal.code) == ('validation', entry['code'])


def test_a_value_built_by_hand_is_its_canonical_form_or_refused() -> None:
    """ARCH-010: the profile is a namespace, never a field: a value names no profile and writes the
    `native` segment itself; a value that no canonical text reads as is refused."""
    zone = Resource('control', 'application', 'delivery')
    assert str(zone) == 'plane/control/tenant/application/profile/native/zone/delivery'
    assert not hasattr(zone, 'profile')
    for build in (
        lambda: Identifier('acme.com', 'global', 'eu-west-1', 'data-plane'),
        lambda: Identifier('ACME.com', 'global', 'eu-west-1', 'control-plane', name='billing'),
        lambda: Resource('authority', 'application', 'delivery'),
        lambda: Resource(None, 'application'),
        lambda: Prefix('acme.com', 'global', ('eu-west-1', 'platform-plane')),
    ):
        with pytest.raises(Refusal) as refused:
            build()
        assert refused.value.code == 'invalid_argument'
    with pytest.raises(Refusal) as refused:
        Selector('sideways', 'control')
    assert refused.value.code == 'invalid_selector'
