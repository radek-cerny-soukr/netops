"""Linux bonds in the interface table: real captures through the engine with only the SSH transport replaced."""
from dataclasses import replace
import json
from pathlib import Path

import pytest

from conftest import _target
from netops_helper import engine, tables
from netops_helper.query_catalog import READ_QUERIES
from support.replay_capture import load

FIXTURE = Path(__file__).parent / 'fixtures/real/linux-bond-20261204'
IDENTITY = load(Path(__file__).parent / 'fixtures/real/scenarios/linux_ubuntu_24.04.5.json')['environment']['version']['stdout']
JSON_LINKS = (FIXTURE / 'ip-s-d-j-link-show.json').read_text()
DERIVED_LINKS = (FIXTURE / 'ip-s-d-j-link-show-vlan-bridge.json').read_text()  # derived, see PROVENANCE.md
BRIEF_LINKS = (FIXTURE / 'ip-brief-link.txt').read_text()
LINK_JSON = 'overview_link_statistics'
BOND_KEYS = {'kind', 'bond_mode', 'members'}
MEMBER_KEYS = {'master', 'member_state', 'member_mii_status'}


def target(*queries, interfaces=()):
    return replace(_target('linux', queries[0]), enabled_queries=queries, read_inventory={'interfaces': interfaces})


def fake_transport(monkeypatch, answers):
    calls = []

    def read(auth, profile, command):
        assert profile == 'linux'
        calls.append(command)
        if command == 'uname -a':
            return 0, IDENTITY
        return 0, answers[command]

    monkeypatch.setattr(engine, 'read_from_device', read)
    monkeypatch.setattr(engine, 'record', lambda *a, **k: None)
    return calls


def by_name(result):
    return {row['name']: row for row in result['records']}


def test_enrolled_json_link_query_returns_bonds_members_and_member_state(monkeypatch):
    command = READ_QUERIES['linux'][LINK_JSON].command
    calls = fake_transport(monkeypatch, {command: JSON_LINKS})
    result = engine.switch_read(target('links', LINK_JSON), 'interface')

    assert calls == ['uname -a', 'ip -s -d -j link show']
    assert result['sources'][0]['query'] == LINK_JSON
    assert result['status'] == 'ok' and result['unparsed'] == [] and result['coverage']['complete']
    rows = by_name(result)
    assert list(rows) == ['lo', 'ens18', 'bond7', 'bdum0', 'bdum1', 'bond8', 'bdum2', 'bond9']
    assert {key: rows['bond7'][key] for key in BOND_KEYS} == {
        'kind': 'bond', 'bond_mode': 'active-backup', 'members': ['bdum0', 'bdum1']}
    assert {key: rows['bond8'][key] for key in BOND_KEYS} == {'kind': 'bond', 'bond_mode': '802.3ad', 'members': ['bdum2']}
    assert {key: rows['bond9'][key] for key in BOND_KEYS} == {'kind': 'bond', 'bond_mode': 'balance-rr', 'members': []}
    assert {key: rows['bdum0'][key] for key in MEMBER_KEYS} == {
        'master': 'bond7', 'member_state': 'active', 'member_mii_status': 'up'}
    assert {key: rows['bdum1'][key] for key in MEMBER_KEYS} == {
        'master': 'bond7', 'member_state': 'backup', 'member_mii_status': 'down'}
    assert {key: rows['bdum2'][key] for key in MEMBER_KEYS} == {
        'master': 'bond8', 'member_state': 'active', 'member_mii_status': 'up'}
    assert (rows['bdum1']['admin_status'], rows['bdum1']['oper_status']) == ('down', 'down')
    assert (rows['bond9']['admin_status'], rows['bond9']['oper_status']) == ('down', 'down')
    assert (rows['bond7']['mac'], rows['bond7']['mtu']) == ('00:00:5e:00:53:02', 1500)
    for name in ('lo', 'ens18'):
        assert set(rows[name]) == set(tables.FIELDS['interface'])


def test_json_and_brief_reads_agree_on_the_shared_fields(monkeypatch):
    """The JSON read adds MTU and bond fields; names, states and MACs match the brief read of the same moment."""
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: JSON_LINKS, 'ip -brief link': BRIEF_LINKS})
    detailed = engine.switch_read(target('links', LINK_JSON), 'interface')
    brief = engine.switch_read(target('links'), 'interface')
    shared = ('name', 'admin_status', 'oper_status', 'mac')
    assert [tuple(row[key] for key in shared) for row in detailed['records']] == [
        tuple(row[key] for key in shared) for row in brief['records']]
    assert all(set(row) == set(tables.FIELDS['interface']) for row in brief['records'])


def test_without_the_json_query_the_brief_links_read_stays_the_source(monkeypatch):
    calls = fake_transport(monkeypatch, {'ip -brief link': BRIEF_LINKS})
    result = engine.switch_read(target('links'), 'interface')
    assert calls == ['uname -a', 'ip -brief link'] and result['status'] == 'ok'
    assert tables.request('linux', 'interface') == ('links', {}, {})
    assert tables.request('linux', 'interface', enabled_queries=('links',)) == ('links', {}, {})
    assert tables.request('linux', 'interface', enabled_queries=(LINK_JSON,)) == (LINK_JSON, {}, {})
    # The inventory-bound detail of one interface keeps its own query.
    assert tables.request('linux', 'interface', interface='bond7', enabled_queries=(LINK_JSON, 'interface_link')) == (
        'interface_link', {'interface': 'bond7'}, {})


@pytest.mark.parametrize(('name', 'expected'), [
    ('bond7', {'kind': 'bond', 'bond_mode': 'active-backup'}),
    ('bond8', {'kind': 'bond', 'bond_mode': '802.3ad'}),
    ('bond9', {'kind': 'bond', 'bond_mode': 'balance-rr'}),
    ('bdum0', {'master': 'bond7', 'member_state': 'active', 'member_mii_status': 'up'}),
    ('bdum1', {'master': 'bond7', 'member_state': 'backup', 'member_mii_status': 'down'}),
    ('bdum2', {'master': 'bond8', 'member_state': 'active', 'member_mii_status': 'up'}),
    ('ens18', {}),
])
def test_interface_detail_recognizes_bond_and_member_lines(monkeypatch, name, expected):
    text = (FIXTURE / f'ip-details-link-show-dev-{name}.txt').read_text()
    calls = fake_transport(monkeypatch, {f'ip -details link show dev {name}': text})
    result = engine.switch_read(target('interface_link', interfaces=(name,)), 'interface', interface=name)

    assert calls == ['uname -a', f'ip -details link show dev {name}']
    assert result['status'] == 'ok' and result['unparsed'] == [] and result['coverage']['complete']
    row, = result['records']
    assert row['name'] == name and row['mtu'] == 1500
    assert {key: row[key] for key in set(row) - set(tables.FIELDS['interface'])} == expected


def _json_variant(edit):
    rows = json.loads(JSON_LINKS)
    edit({row['ifname']: row for row in rows})
    return json.dumps(rows)


@pytest.mark.parametrize(('edit', 'reasons', 'missing'), [
    # In-memory edits of the real capture. A bond that is unparsed takes its members with it.
    (lambda rows: rows['bond8']['linkinfo']['info_data'].pop('mode'),
     ['bond member of an absent bond', 'bond without a mode'], {'bond8', 'bdum2'}),
    (lambda rows: rows['bdum1']['linkinfo']['info_slave_data'].update(state='SOMETHING'),
     ['bond member without a known state'], {'bdum1'}),
    (lambda rows: rows['bdum2'].pop('master'), ['bond member without its bond'], {'bdum2'}),
    (lambda rows: rows['bdum2'].update(master='bond6'), ['bond member of an absent bond'], {'bdum2'}),
    (lambda rows: rows['bond9'].update(operstate='SLEEPING'), ['unknown Linux link state'], {'bond9'}),
])
def test_unrecognized_bond_shapes_are_unparsed_and_never_silently_dropped(monkeypatch, edit, reasons, missing):
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: _json_variant(edit)})
    result = engine.switch_read(target(LINK_JSON), 'interface')

    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert sorted(line['text'].split(': ', 1)[1] for line in result['unparsed']) == reasons
    rows = by_name(result)
    assert not missing & set(rows) and len(rows) == 8 - len(missing)
    if missing == {'bdum2'}:
        assert rows['bond8']['members'] == []


def test_vlan_over_a_bond_and_a_bond_in_a_bridge_are_not_bond_members(monkeypatch):
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: DERIVED_LINKS})
    result = engine.switch_read(target(LINK_JSON), 'interface')

    assert result['status'] == 'ok' and result['unparsed'] == [] and result['coverage']['complete']
    rows = by_name(result)
    assert list(rows)[-2:] == ['bond7.100', 'br0']
    for name in ('bond7.100', 'br0'):
        assert not (BOND_KEYS | MEMBER_KEYS) & set(rows[name])
    # bond8 sits in a bridge: it stays a bond with its member, and the bridge is not its master.
    assert {key: rows['bond8'][key] for key in BOND_KEYS} == {'kind': 'bond', 'bond_mode': '802.3ad', 'members': ['bdum2']}
    assert not MEMBER_KEYS & set(rows['bond8'])
    assert rows['bond7']['members'] == ['bdum0', 'bdum1']


@pytest.mark.parametrize('edit', [
    lambda rows: rows['bond8']['linkinfo'].update(info_data='active-backup'),
    lambda rows: rows['bond8']['linkinfo'].update(info_data=['mode']),
    lambda rows: rows['bond8'].update(linkinfo='bond'),
])
def test_non_object_bond_info_is_unparsed_and_the_other_links_remain(monkeypatch, edit):
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: _json_variant(edit)})
    result = engine.switch_read(target(LINK_JSON), 'interface')

    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert len(result['unparsed']) >= 1
    rows = by_name(result)
    assert {'lo', 'ens18', 'bond7', 'bdum0', 'bdum1', 'bond9'} <= set(rows) and 'bond8' not in rows
    assert rows['bond7']['members'] == ['bdum0', 'bdum1']


@pytest.mark.parametrize('text', [JSON_LINKS[:200], '{"ifname": "bond7"}', '[]x', '[{"a": 1, "a": 2}]'])
def test_truncated_or_malformed_json_is_unparsed(monkeypatch, text):
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: text})
    result = engine.switch_read(target(LINK_JSON), 'interface')
    assert result['status'] == 'unparsed' and result['records'] == [] and not result['coverage']['complete']


def test_duplicate_link_names_are_unparsed(monkeypatch):
    rows = json.loads(JSON_LINKS)
    rows.append(dict(rows[2]))
    command = READ_QUERIES['linux'][LINK_JSON].command
    fake_transport(monkeypatch, {command: json.dumps(rows)})
    result = engine.switch_read(target(LINK_JSON), 'interface')
    assert result['status'] == 'unparsed'
    # Both bond7 objects are ambiguous, so its members cannot be attributed either.
    assert sorted(line['text'].split(': ', 1)[1] for line in result['unparsed']) == [
        'bond member of an absent bond', 'bond member of an absent bond',
        'duplicate interface name', 'duplicate interface name']
    assert list(by_name(result)) == ['lo', 'ens18', 'bond8', 'bdum2', 'bond9']


def test_unknown_bond_detail_line_is_unparsed(monkeypatch):
    text = (FIXTURE / 'ip-details-link-show-dev-bdum1.txt').read_text().replace('state BACKUP', 'state DORMANT')
    fake_transport(monkeypatch, {'ip -details link show dev bdum1': text})
    result = engine.switch_read(target('interface_link', interfaces=('bdum1',)), 'interface', interface='bdum1')
    assert result['status'] == 'unparsed' and len(result['unparsed']) == 1
    assert result['unparsed'][0]['text'].strip().startswith('bond_slave state DORMANT')


def test_switch_read_authorizes_the_enrolled_json_query(tmp_path, monkeypatch):
    from netops_helper import proxy as p
    import test_proxy_contracts as c

    for attribute in ('INVENTORY', 'VAULT', 'EGRESS_POLICY', 'RUNNER'):
        monkeypatch.setattr(p, attribute, getattr(p, attribute))
    inventory, _, _, _ = c._configure(p, tmp_path)
    section = c._section()
    section.update(ssh_platform='linux', enabled_queries=['links', LINK_JSON])
    c._write(inventory, c._inventory(c._device(section, 'linux')))
    proxy = p.Proxy()
    args = proxy._validate_tool_arguments('switch_read', {'target': 'device-a', 'table': 'interface'})
    entry, section, _ = proxy._target('device-a')
    authorized = []
    original = p.Proxy._authorize_tool.__func__

    def spy(cls, tool, arguments, *rest, **kwargs):
        if tool == 'ssh_read':
            authorized.append(arguments['query'])
        return original(cls, tool, arguments, *rest, **kwargs)

    monkeypatch.setattr(p.Proxy, '_authorize_tool', classmethod(spy))
    proxy._authorize_tool('switch_read', args, entry, section)
    assert authorized == [LINK_JSON]
    authorized.clear()
    proxy._authorize_tool('switch_read', args, entry, replace(section, enabled_queries=('links',)))
    assert authorized == ['links']
