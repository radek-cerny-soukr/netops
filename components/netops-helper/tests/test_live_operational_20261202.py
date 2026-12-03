"""Live Cisco, Arista and ExtremeXOS operational reads of 2026-12-02 through the engine.

Every capture in ``fixtures/live_20261202/captures.json`` is real device output (see its PROVENANCE.md).  The reads go
through catalogue authorization, the identity check, the read classification and the table parser; only the
physical SSH transport is replaced.  Cases with an ``_privilege1``, ``_network_operator`` or ``_fixed_system``
scenario are the measured negative answers of the read-only accounts and platforms.
"""
import json
from pathlib import Path

import pytest

from netops_helper import engine, tables
from test_cisco_operational import setup_read

CAPTURES = json.loads((Path(__file__).parent / 'fixtures/live_20261202/captures.json').read_text())


def capture(key):
    item = CAPTURES[key]
    return item['command'], item['output'], item['rc']


SWITCH_READS = (
    # key, table, status, complete, expected rows (subset of fields)
    ('cisco_ios/boot_variables/iosv_15.9.3M12_unset', 'boot_variables', 'ok', True,
     [{'variable': 'boot', 'value': None}, {'variable': 'configuration_register', 'value': '0x0'}]),
    ('cisco_ios/boot_switch/iosvl2_15.2.20200924_unset', 'boot_switch', 'ok', True,
     [{'variable': 'boot', 'value': None}, {'variable': 'configuration_register', 'value': '0x101'}]),
    ('cisco_ios/redundancy_states/iosv_15.9.3M12_simplex', 'redundancy_states', 'ok', True,
     [{'local_state': 'ACTIVE', 'peer_state': 'DISABLED', 'hardware_mode': 'Simplex', 'configured_mode': None}]),
    ('cisco_ios/flash_capacity/iosv_15.9.3M12_privilege15', 'flash_capacity', 'ok', True,
     [{'filesystem': 'flash0:', 'total_bytes': 2142715904, 'free_bytes': 1987416064}]),
    ('cisco_ios/flash_capacity/iosv_15.9.3M12_privilege1', 'flash_capacity', 'permission_denied', False, []),
    ('cisco_ios/multicast_routes/iosv_15.9.3M12_forwarding_disabled', 'multicast_routes', 'empty', True, []),
    ('cisco_ios/igmp_snooping_groups/iosvl2_15.2.20200924_none', 'igmp_snooping_groups', 'empty', True, []),
    ('cisco_ios/igmp_snooping_querier/iosvl2_15.2.20200924_none', 'igmp_snooping_querier', 'empty', True, []),
    ('cisco_ios/span_sessions/iosvl2_15.2.20200924_none', 'span_sessions', 'empty', True, []),
    ('cisco_ios/eigrp_neighbors/iosv_15.9.3M12_not_configured', 'eigrp_neighbors', 'empty', True, []),
    ('cisco_xe/boot_variables/iol_xe_17.18.2_unset', 'boot_variables', 'ok', True,
     [{'variable': 'boot', 'value': None}, {'variable': 'configuration_register', 'value': '0x0'}]),
    ('cisco_xe/flash_capacity/iol_xe_17.18.2_privilege15', 'flash_capacity', 'ok', True,
     [{'filesystem': 'unix:', 'total_bytes': 2147479552, 'used_bytes': 0}]),
    ('cisco_xe/multicast_routes/iol_xe_17.18.2_forwarding_disabled', 'multicast_routes', 'empty', True, []),
    ('cisco_xe/igmp_snooping_groups/iol_l2_xe_17.18.2_none', 'igmp_snooping_groups', 'empty', True, []),
    ('cisco_xe/span_sessions/iol_l2_xe_17.18.2_none', 'span_sessions', 'empty', True, []),
    ('cisco_nxos/boot_variables/nexus9300v_9.3.12_network_operator', 'boot_variables', 'permission_denied', False, []),
    ('cisco_nxos/boot_variables/nexus9300v_9.3.12_network_admin', 'boot_variables', 'ok', True,
     [{'phase': 'current', 'supervisor': 'sup-1', 'variable': 'nxos', 'value': 'bootflash:/nxos.9.3.12.bin'},
      {'phase': 'current', 'variable': 'poap', 'value': 'disabled'},
      {'phase': 'next_reload', 'supervisor': 'sup-1', 'variable': 'nxos', 'value': 'bootflash:/nxos.9.3.12.bin'},
      {'phase': 'next_reload', 'variable': 'poap', 'value': 'disabled'}]),
    ('cisco_nxos/flash_capacity/nexus9300v_9.3.12_live', 'flash_capacity', 'ok', True,
     [{'used_bytes': 1991225344, 'free_bytes': 2262593536, 'total_bytes': 4253818880}]),
    ('cisco_nxos/eigrp_neighbors/nexus9300v_9.3.12_feature_off', 'eigrp_neighbors', 'unsupported', False, []),
    ('cisco_nxos/multicast_routes/nexus9300v_9.3.12_initializing', 'multicast_routes', 'unparsed', False, []),
    ('cisco_nxos/multicast_routes/nexus9300v_9.3.12_none', 'multicast_routes', 'empty', True, []),
    ('cisco_nxos/igmp_snooping_querier/nexus9300v_9.3.12_none', 'igmp_snooping_querier', 'empty', True, []),
    ('cisco_nxos/span_sessions/nexus9300v_9.3.12_none', 'span_sessions', 'empty', True, []),
)


@pytest.mark.parametrize('key,table,status,complete,rows', SWITCH_READS, ids=[case[0] for case in SWITCH_READS])
def test_live_cisco_reads_through_switch_read(monkeypatch, key, table, status, complete, rows):
    profile = key.split('/')[0]
    command, output, rc = capture(key)
    query = tables.BINDINGS[profile].get(table, table)
    auth, calls = setup_read(monkeypatch, profile, query, command, output, rc=rc)
    result = engine.switch_read(auth, table)
    assert result['status'] == status, result
    assert result['coverage']['complete'] is complete, result
    if not rows:
        assert result['records'] == [], result
    for expected in rows:
        assert any(expected.items() <= row.items() for row in result['records']), (expected, result['records'])
    assert calls == ['show version', command]


def test_live_nxos_single_supervisor_redundancy_with_reset_history(monkeypatch):
    command, output, rc = capture('cisco_nxos/redundancy_status/nexus9300v_9.3.12_single_supervisor')
    reset_command, reset_output, reset_rc = capture('cisco_nxos/reset_reason/nexus9300v_9.3.12_single_supervisor')
    auth, calls = setup_read(monkeypatch, 'cisco_nxos', 'redundancy_status', command, output, rc=rc,
                             extras={'reset_reason': (reset_command, (reset_rc, reset_output))})
    result = engine.switch_read(auth, 'redundancy_status')
    assert result['status'] == 'ok' and result['coverage']['complete'], result
    [row] = result['records']
    assert (row['local_supervisor'], row['local_state'], row['peer_supervisor'], row['peer_state']) == (
        'sup-27', 'Active', 'sup-28', 'N/A')
    assert row['local_internal_state'] == 'Active with no standby'
    assert calls[:2] == ['show version', command] and calls[-1] == reset_command


@pytest.mark.parametrize('scenario,ok,complete', (
    ('same_image', True, True),
    ('modules_not_ready', False, False),        # rc 1 after the start line; the reason is on stderr
    ('network_operator', False, False),         # % Permission denied for the role, rc 30
))
def test_live_nxos_upgrade_impact(monkeypatch, scenario, ok, complete):
    command, output, rc = capture('cisco_nxos/upgrade_impact/nexus9300v_9.3.12_' + scenario)
    auth, calls = setup_read(monkeypatch, 'cisco_nxos', 'upgrade_impact', command, output, rc=rc)
    result = engine.ssh_read(auth, 'cisco_nxos', 'upgrade_impact', {'image': 'nxos.9.3.12.bin'}, 0, 16000)
    assert result['ok'] is ok and result.get('complete') is complete, result
    if ok:
        assert 'Compatibility check is done:' in result['untrusted_device_output']
    else:
        assert result['error_code'] == 'device_cli_error' and 'untrusted_device_output' not in result
    assert calls == ['show version', command]


@pytest.mark.parametrize('key,ok,status', (
    ('arista_eos/supervisor_redundancy/ceos_4.36.1F_fixed_system', False, 'unsupported'),
    ('arista_eos/chassis_modules/ceos_4.36.1F_fixed_system', False, 'unsupported'),
    ('arista_eos/supervisor_file_replication/ceos_4.36.1F_fixed_system', True, 'ok'),
    ('extreme_exos/stacking_detail/exos_vm_33.6.1.14_standalone', False, None),
    ('extreme_exos/stacking_ports/exos_vm_33.6.1.14_standalone', False, 'unsupported'),
    ('extreme_exos/stack_slot_detail/exos_vm_33.6.1.14_standalone', False, 'unsupported'),
))
def test_live_chassis_reads_on_virtual_platforms(monkeypatch, key, ok, status):
    profile, query, _ = key.split('/')
    command, output, rc = capture(key)
    auth, calls = setup_read(monkeypatch, profile, query, command, output, rc=rc)
    result = engine.ssh_read(auth, profile, query, {}, 0, 16000)
    assert result['ok'] is ok, result
    if status is not None:
        assert result['status'] == status, result
    if ok:
        records = result['chassis']['records']
        assert result['complete'] and result['chassis']['complete']
        assert len(records) == 7 and {row['status'] for row in records} == {'Unsynchronized'}
    else:
        # A refused or failed chassis read publishes no chassis records.
        assert 'chassis' not in result
        assert result['rc'] == rc
    assert calls == ['show version', command]
