"""#23 N1: rows of one port that state one counter differently are no evidence (EXOS, EOS, IOS/IOS XE).

The device text is a real capture (EXOS x435, cEOS) or the documented Cisco layout, read through the engine with
the fake transport (engine.read_from_device). A conflicting row is the same table with one more row of a port.
"""
import inspect
from pathlib import Path
import re

import pytest

from netops_core.read import counter_join
from netops_helper import engine, plugin_host, port_errors, tables
from test_port_errors_delta import EXOS, exos_bodies, set_exos_crc, setup_reads

REAL = Path(__file__).parent / 'fixtures/real'
EOS = (REAL / 'arista_eos/ceos_4.36.1F/port_errors_capture_show-interfaces-counters-errors.txt').read_text()
IOS = ('Port Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards\n'
       'Gi1/0/1 0 0 0 0 0 0\n'
       'Gi1/0/2 0 0 0 0 0 0\n'
       'Port Single-Col Multi-Col Late-Col Excess-Col Carri-Sen Runts Giants\n'
       'Gi1/0/1 0 0 0 0 0 0 0\n'
       'Gi1/0/2 0 0 0 0 0 0 0\n')
EXOS_RX = (EXOS / 'ports_rx_errors.txt').read_text()


def exos_rx(line, before):
    """The real rx table with one more port 3 row, before row 1 or after row 12."""
    anchor = '1         A        0       0        0        0        0          0          0\n'
    last = '12        R        0       0        0        0        0          0          0\n'
    assert anchor in EXOS_RX and last in EXOS_RX
    return EXOS_RX.replace(anchor, line + anchor) if before else EXOS_RX.replace(last, last + line)


def eos_errors(line, before):
    header = re.search(r'(?m)^Port +FCS.*\n', EOS)[0]
    return EOS.replace(header, header + line) if before else EOS.rstrip('\n') + '\n' + line


def ios_errors(line, before):
    first = 'Gi1/0/1 0 0 0 0 0 0\n'
    return IOS.replace(first, line + first) if before else IOS.replace('Gi1/0/2 0 0 0 0 0 0\n',
                                                                       'Gi1/0/2 0 0 0 0 0 0\n' + line)


EXOS_ROW = '3         R        %s       0        0        0        0          0          0\n'
CASES = {
    'exos': (lambda line, before: exos_bodies(rx=exos_rx(line, before)), EXOS_ROW, '3', 'crc'),
    'arista_eos': (lambda line, before: {'interfaces_counters_errors': eos_errors(line, before)},
                   'Et3                  %s        0        0        0        0        0        0\n', 'Ethernet3', 'crc'),
    'cisco_ios': (lambda line, before: {'interfaces_counters_errors': ios_errors(line, before)},
                  'Gi1/0/2 0 %s 0 0 0 0\n', port_errors.record('Gi1/0/2')['port'], 'crc'),
    'cisco_xe': (lambda line, before: {'interfaces_counters_errors': ios_errors(line, before)},
                 'Gi1/0/2 0 %s 0 0 0 0\n', port_errors.record('Gi1/0/2')['port'], 'crc'),
}


def read(monkeypatch, profile, outputs, **arguments):
    auth, _ = setup_reads(monkeypatch, profile, outputs)
    return engine.switch_read(auth, 'interface_errors', **arguments)


def plain(profile):
    return {'exos': exos_bodies(), 'arista_eos': {'interfaces_counters_errors': EOS},
            'cisco_ios': {'interfaces_counters_errors': IOS}, 'cisco_xe': {'interfaces_counters_errors': IOS}}[profile]


def by_port(result):
    return {row['port']: row for row in result['records']}


@pytest.mark.parametrize('before', [True, False], ids=['conflict-first', 'conflict-last'])
@pytest.mark.parametrize('profile', sorted(CASES))
def test_conflicting_rows_are_no_evidence_in_either_order(monkeypatch, profile, before):
    bodies, line, port, counter = CASES[profile]
    good = read(monkeypatch, profile, plain(profile))
    assert good['coverage']['complete'] and good['counter_baseline'], good
    # A later zero would hide 9 errors, an earlier one would be hidden by them: either way neither is evidence.
    result = read(monkeypatch, profile, bodies(line % 9, before))
    assert result['status'] == 'ok' and result['coverage']['complete'] is False, result
    assert by_port(result)[port][counter] is None
    assert result['warnings'].count(f'conflicting_counter_values: port {port} counter {counter}') == 1
    # No new baseline, and no trend against an earlier one.
    assert result['counter_baseline'] is None
    trend = read(monkeypatch, profile, bodies(line % 9, before), baseline=good['counter_baseline'])
    assert by_port(trend)[port]['delta'][counter] is None
    assert trend['summary']['baseline']['increased_ports_by_counter'][counter] == 0
    assert trend['summary']['baseline']['missing_ports'] is None
    # The other ports and counters keep their values.
    others = {key: row for key, row in by_port(result).items() if key != port}
    assert others == {key: row for key, row in by_port(good).items() if key != port}


@pytest.mark.parametrize('profile', sorted(CASES))
def test_equal_repeated_rows_keep_the_previous_result(monkeypatch, profile):
    bodies, line, _, _ = CASES[profile]
    good = read(monkeypatch, profile, plain(profile))
    for before in (True, False):
        result = read(monkeypatch, profile, bodies(line % 0, before))
        assert by_port(result) == by_port(good) and result['status'] == 'ok'
        assert result['coverage']['complete'] is True and result['warnings'] == good['warnings']
        assert result['counter_baseline']


@pytest.mark.parametrize('before', [True, False])
@pytest.mark.parametrize('profile', ['arista_eos', 'cisco_ios', 'cisco_xe'])
def test_unknown_value_against_zero_is_a_conflict(monkeypatch, profile, before):
    bodies, line, port, counter = CASES[profile]
    result = read(monkeypatch, profile, bodies(line.replace('%s', '-', 1), before))
    assert by_port(result)[port][counter] is None
    assert f'conflicting_counter_values: port {port} counter {counter}' in result['warnings']
    assert result['coverage']['complete'] is False and result['counter_baseline'] is None


def test_exos_unknown_value_is_never_a_complete_read(monkeypatch):
    # The EXOS table has no dash form: the row is unrecognized, so the read is incomplete and issues no baseline.
    result = read(monkeypatch, 'exos', exos_bodies(rx=exos_rx(EXOS_ROW % '-', False)))
    assert result['status'] == 'unparsed' and result['coverage']['complete'] is False
    assert result['counter_baseline'] is None and by_port(result)['3']['crc'] == 0


def test_complementary_tables_and_sections_join_without_conflict(monkeypatch):
    # EXOS: rx states CRC, tx states Tx errors.
    result = read(monkeypatch, 'exos', exos_bodies(rx=set_exos_crc(EXOS_RX, '3', 4)))
    row = by_port(result)['3']
    assert (row['crc'], row['tx_errors']) == (4, 0) and result['coverage']['complete'] and result['counter_baseline']
    # EOS: the discard table has no FCS column and states nothing about it.
    result = read(monkeypatch, 'arista_eos', {'interfaces_counters_errors': EOS,
                                              'interfaces_counters_discards': 'Port InDiscards OutDiscards\nEt3 31 41\n'})
    row = by_port(result)['Ethernet3']
    assert (row['crc'], row['discards_in'], row['discards_out']) == (0, 31, 41)
    assert result['coverage']['complete'] and result['counter_baseline'] and len(result['sources']) == 2
    assert not any(w.startswith('conflicting_counter_values') for w in result['warnings'])
    # IOS: the second section has no mapped column; the dash of an ignored column is no counter value.
    for profile in ('cisco_ios', 'cisco_xe'):
        result = read(monkeypatch, profile, {'interfaces_counters_errors': IOS.replace(
            'Gi1/0/2 0 0 0 0 0 0 0\n', 'Gi1/0/2 - 0 0 0 0 0 0\n')})
        row = by_port(result)[port_errors.record('Gi1/0/2')['port']]
        assert (row['crc'], row['tx_errors'], row['rx_errors'], row['discards_out']) == (0, 0, 0, 0)
        assert result['coverage']['complete'] and result['counter_baseline']


def test_overview_tabular_keeps_its_signature_and_hides_a_conflict():
    rows, unknown = port_errors.tabular('arista_eos', eos_errors(CASES['arista_eos'][1] % 9, True))
    assert unknown == [] and next(row for row in rows if row['port'] == 'Ethernet3')['crc'] is None
    assert all(set(row) == set(port_errors.FIELDS) for row in rows)


def test_helper_keeps_no_copy_of_the_join(monkeypatch):
    # The join lives in Core (netops_core.read.counter_join); other functions named _merge elsewhere are unrelated.
    assert not hasattr(port_errors, '_merge')
    source = inspect.getsource(port_errors) + inspect.getsource(plugin_host.cs_layer('read.hport'))
    assert 'def _merge' not in source and source.count('counter_join.merge(') == 2  # IOS/XE and EOS

    # Observe the actual EXOS read through the registry, including both tables and the Core join.
    ports = plugin_host.xt_layer('read.exos_ports')
    read_errors = ports.read_errors
    calls = []

    def observe(rx, fetch, counters):
        calls.append(rx['status'])
        return read_errors(rx, fetch, counters)

    monkeypatch.setattr(ports, 'read_errors', observe)
    result = read(monkeypatch, 'exos', exos_bodies(rx=exos_rx(EXOS_ROW % 9, False)))
    assert calls == ['ok']
    assert by_port(result)['3']['crc'] is None


@pytest.mark.parametrize('profile,folder,port', [
    ('cisco_ios', 'iosv_15.9.3M12', 'GigabitEthernet0/1'),
    ('cisco_xe', 'iolxe_17.18.2', 'Ethernet0/1'),
])
def test_successive_ios_samples_keep_increasing_crc(profile, folder, port):
    # Captured detail with raised counters, followed by the documented IOS table layout.
    body = (REAL / profile / folder / 'interface_details.txt').read_text()
    detail = tables.parse(profile, 'interface_errors', 'interface_details',
                          body.replace('0 input errors, 0 CRC', '100 input errors, 100 CRC'),
                          command=f'show interfaces {port}')
    errors = tables.parse(profile, 'interface_errors', 'interfaces_counters_errors',
                          IOS.splitlines()[0] + f'\n{port} 0 101 0 101 0 0\n')
    assert detail['records'][0]['crc'] == 100 and errors['records'][0]['crc'] == 101
    merged = counter_join.merge([detail, errors], port_errors.COUNTERS + port_errors.TRAFFIC_FIELDS)
    result = port_errors.shape(port_errors.finalize(merged), port_errors._key('sw', profile, None))
    row, = result['records']
    assert row['crc'] == 101 and result['coverage']['complete'] and result['counter_baseline']


def test_eos_conflicts_from_both_tables_are_reported(monkeypatch):
    result = read(monkeypatch, 'arista_eos', {
        'interfaces_counters_errors': eos_errors(CASES['arista_eos'][1] % 9, True),
        'interfaces_counters_discards': 'Port InDiscards OutDiscards\nEt3 31 41\nEt3 32 41\n',
    })
    for name in ('crc', 'discards_in'):
        assert by_port(result)['Ethernet3'][name] is None
        assert result['warnings'].count(f'conflicting_counter_values: port Ethernet3 counter {name}') == 1
    assert not result['coverage']['complete'] and result['counter_baseline'] is None


def test_eos_conflicts_survive_join_before_finalize():
    join = counter_join.Join()
    for text in (eos_errors(CASES['arista_eos'][1] % 9, True),
                 'Port InDiscards OutDiscards\nEt3 31 41\nEt3 32 41\n'):
        rows, unknown = port_errors.parse('arista_eos', text)
        assert not unknown
        for row in rows:
            join.add(row, [(name, row[name]) for name in port_errors.COUNTERS if row[name] is not None])
    result = port_errors.finalize({'records': list(join.rows.values()), 'coverage': {'complete': True},
                                   'status': 'ok', 'warnings': []})
    assert result['warnings'] == ['conflicting_counter_values: port Ethernet3 counter crc',
                                  'conflicting_counter_values: port Ethernet3 counter discards_in']
