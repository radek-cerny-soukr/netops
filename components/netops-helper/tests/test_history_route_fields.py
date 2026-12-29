"""Route attributes at the boundary between the table parsers and normalized responses."""
from hashlib import sha256
from pathlib import Path

import pytest

from netops_helper import tables, tables_families

REAL = Path(__file__).parent / 'fixtures/real'
BASE = ('prefix', 'next_hop', 'interface', 'protocol', 'vrf')
ATTRIBUTES = ('preference', 'metric', 'best', 'selected')


def test_route_registry_and_empty_record():
    assert tables.FIELDS['route'] == BASE + ATTRIBUTES
    assert tables.OPTIONAL_FIELDS['route'] == {'next_hop', 'interface', 'vrf', *ATTRIBUTES}
    assert tables.record('route') == dict.fromkeys(BASE)


def test_existing_lookup_keeps_its_shape_and_source():
    text = (REAL / 'cisco_xe/iolxe_17.18.2/route_lookup_ospf.txt').read_text()
    result = tables.parse('cisco_xe', 'route', 'route_lookup', text)
    assert result['records'] == [dict(prefix='203.0.113.1/32', next_hop='192.0.2.1', interface='Ethernet0/1.10',
                                      protocol='ospf', vrf=None, preference=110, metric=11)]
    assert result['sources'] == [dict(query='route_lookup', content_sha256=sha256(text.encode()).hexdigest(), status='ok')]
    assert result['coverage'] == dict(complete=True, parsed_records=1, unparsed_lines=0, missing_fields=[])
    assert result['warnings'] == []


@pytest.mark.parametrize('bad', [None, -1, True, False, 1.0, '0'])
def test_invalid_route_numbers_are_omitted(bad):
    assert tables.record('route', preference=bad, metric=bad, best=True) == dict(dict.fromkeys(BASE), best=True)


@pytest.mark.parametrize('bad', [None, 0, 1, 'false'])
def test_route_flags_require_booleans(bad):
    assert tables.record('route', best=bad, selected=bad, metric=11) == dict(dict.fromkeys(BASE), metric=11)


def test_path_attributes_stay_on_their_own_row(monkeypatch):
    common = dict(prefix='203.0.113.0/24', interface='irb.10', protocol='ospf', vrf=None)
    paths = {
        '192.0.2.1': dict(preference=0, metric=0, best=True, selected=False),
        '192.0.2.2': dict(best=False),
        '192.0.2.3': dict(selected=True),
        '192.0.2.4': {},
    }

    def parser(table, text):
        def path(hop):
            if hop in paths:
                return tables.record(table, **common, next_hop=hop, **paths[hop])
        return tables.lines(text, path)

    key = ('juniper_junos', 'route', 'route_lookup')
    monkeypatch.setitem(tables.QUERY_PARSERS, key, parser)
    # Exercise the stricter coverage rule where even one absent value counts as missing.
    monkeypatch.setattr(tables_families.OtherFamilies, 'partial_rows', lambda self, s, ctx: True)
    text = '\n'.join(paths)
    result = tables.parse(*key, text)
    assert result['records'] == [dict(common, next_hop=hop, **attrs) for hop, attrs in paths.items()]
    first, second, third, _ = result['records']
    assert type(first['preference']) is type(first['metric']) is int
    assert first['best'] is True and first['selected'] is False
    assert second['best'] is False and third['selected'] is True
    assert result['coverage'] == dict(complete=True, parsed_records=4, unparsed_lines=0, missing_fields=[])
    assert result['warnings'] == []

    broken = tables.parse(*key, text + '\nbad path', filters={'next_hop': '192.0.2.2'})
    assert broken['status'] == 'unparsed'
    assert broken['records'] == [second]
    assert broken['unparsed'] == [dict(line=5, text='bad path')]
    assert broken['coverage'] == dict(complete=False, parsed_records=4, unparsed_lines=1, missing_fields=[])
    assert broken['warnings'] == ['unrecognized_output_lines']


def test_missing_protocol_still_affects_coverage(monkeypatch):
    key = ('juniper_junos', 'route', 'route_lookup')
    monkeypatch.setitem(tables.QUERY_PARSERS, key, lambda table, text: ([tables.record(table, prefix=text)], []))
    result = tables.parse(*key, '203.0.113.0/24')
    assert result['coverage'] == dict(complete=False, parsed_records=1, unparsed_lines=0, missing_fields=['protocol'])
    assert result['warnings'] == ['fields_absent_in_catalogue_output']


def test_route_fields_do_not_change_lldp_subtype_presence():
    expected = dict(local_port='Et1', neighbor=None, neighbor_port=None, management_ip=None, capabilities=None)
    assert tables.record('lldp_neighbor', local_port='Et1', metric=0, best=False) == expected
    assert tables.record('lldp_neighbor', **expected, neighbor_port_subtype=None) == dict(expected, neighbor_port_subtype=None)


@pytest.mark.parametrize('flags', ['', ' linkdown dead'])
def test_linux_keeps_its_own_route_shape(flags):
    text = (REAL / 'linux-route-attributes/routes-ipv4.txt').read_text()
    if flags:
        text = text.replace('metric 100', 'metric 100' + flags)
    base = dict(interface='dummy0', vrf=None, linkdown=False, dead=False, metric=None)
    expected = [
        dict(base, prefix='0.0.0.0/0', next_hop='192.0.2.1', protocol='static', metric=100,
             linkdown=bool(flags), dead=bool(flags)),
        dict(base, prefix='192.0.2.0/24', next_hop=None, protocol='kernel'),
        dict(base, prefix='198.51.100.0/24', next_hop='192.0.2.3', protocol='static'),
    ]
    assert tables.services().linux_tables.routes(text, tables=tables) == (expected, [])
    result = tables.parse('linux', 'route', 'routes', text)
    assert result['records'] == expected
    assert result['coverage'] == dict(complete=True, parsed_records=3, unparsed_lines=0, missing_fields=[])
    assert result['warnings'] == []
