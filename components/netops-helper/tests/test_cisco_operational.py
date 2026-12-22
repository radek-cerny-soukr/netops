"""Cisco operational replay through catalogue authorization, identity and fake SSH transport."""
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import IDENTITY_FIXTURES, _target
from netops_helper import engine, tables


FIXTURES = Path(__file__).parent / 'fixtures'
DOC = FIXTURES / 'docs/cisco/operational'
REAL = FIXTURES / 'real/cisco_nxos'
NEXUS = REAL / 'nexus9300v_9.3.12'

IOS, XE, NX = 'cisco_ios', 'cisco_xe', 'cisco_nxos'
SWITCH = ('switch',)


def setup_read(monkeypatch, profile, query, command, output, *, extras=None, vrfs=(), rc=0):
    calls = []
    auth = replace(_target(profile, query), enabled_queries=(query, *(extras or {})), device_types=SWITCH,
                   read_inventory={'vrfs': vrfs})
    version = (FIXTURES / 'identity' / IDENTITY_FIXTURES.get(profile, profile + '.txt')).read_text()
    replies = {'show version': (0, version), command: (rc, output)}
    replies.update(value for value in (extras or {}).values())

    def transport(_auth, actual_profile, actual_command):
        assert actual_profile == profile
        calls.append(actual_command)
        return replies[actual_command]

    monkeypatch.setattr(engine, 'read_from_device', transport)
    monkeypatch.setattr(engine, 'record', lambda *args, **kwargs: None)
    return auth, calls


CASES = (
    (IOS, 'boot_variables', 'show bootvar', 'ios-boot', {'variable': 'configuration_register', 'value': '0x0'}),
    (IOS, 'boot_switch', 'show boot', 'ios-switch-boot', {'variable': 'boot', 'value': 'flash:/image'}),
    (XE, 'boot_switch', 'show boot', 'xe-boot', {'variable': 'manual_boot', 'phase': 'next_reload', 'value': 'no'}),
    (NX, 'boot_variables', 'show boot', 'nxos-boot', {'phase': 'next_reload', 'supervisor': 'sup-1', 'variable': 'nxos'}),
    (IOS, 'flash_capacity', 'show file systems', 'ios-flash', {'filesystem': 'bootflash:', 'free_bytes': 19811932}),
    (XE, 'flash_capacity', 'show file systems', 'ios-flash', {'total_bytes': 65536000, 'used_bytes': 45724068}),
    (NX, 'flash_capacity', 'dir bootflash:', 'nxos-flash', {'used_bytes': 1324871680, 'free_bytes': 323751936}),
    (IOS, 'license_detail', 'show license detail', 'ios-license', {'feature': 'DS_License', 'license_type': 'Permanent'}),
    (XE, 'license_detail', 'show license detail', 'xe-license', {'feature': 'appxk9', 'remaining': 'Not Activated'}),
    (XE, 'license_summary', 'show license summary', 'xe-license-summary', {'entitlement': 'NWSTACK_T2_A', 'state': 'IN USE', 'count': 1}),
    (IOS, 'redundancy_states', 'show redundancy states', 'ios-redundancy', {'peer_state': 'DISABLED'}),
    (XE, 'redundancy_states', 'show redundancy states', 'xe-redundancy', {'peer_state': 'STANDBY HOT', 'operational_mode': 'sso'}),
    (IOS, 'stack_power_detail', 'show stack-power detail', 'ios-stack-power', {'name': 'Powerstack-1', 'power_supplies': 1}),
    (XE, 'stackwise_virtual_links', 'show stackwise-virtual link', 'xe-stackwise-virtual', {'switch': 2, 'link_state': 'up', 'protocol_status': 'R'}),
    (IOS, 'eigrp_neighbors', 'show ip eigrp neighbors', 'ios-eigrp-neighbor', {'neighbor': '192.0.2.2', 'queue': 0}),
    (XE, 'eigrp_topology', 'show ip eigrp topology', 'ios-eigrp-topology', {'prefix': '192.0.2.0/24', 'state': 'passive'}),
    (NX, 'eigrp_neighbors', 'show ip eigrp neighbors', 'nxos-eigrp-neighbor', {'neighbor': '192.0.2.3', 'vrf': 'default', 'process': '65535'}),
    (IOS, 'igmp_groups', 'show ip igmp groups', 'ios-igmp', {'group': '224.0.1.40', 'last_reporter': '198.51.100.1'}),
    (NX, 'igmp_groups', 'show ip igmp groups', 'nxos-igmp', {'group': '224.0.1.40', 'vrf': 'default', 'type': 'L'}),
    (IOS, 'multicast_routes', 'show ip mroute', 'ios-mroute', {'source': None, 'flags': 'SJC', 'outgoing_interfaces': ['Ethernet1/0']}),
    (NX, 'multicast_routes', 'show ip mroute', 'nxos-mroute', {'group_prefix_length': 8, 'incoming_interface': 'Null', 'outgoing_interfaces': []}),
    (IOS, 'igmp_snooping_groups', 'show ip igmp snooping groups', 'ios-snooping', {'vlan_id': 104, 'version': 'v2'}),
    (NX, 'igmp_snooping_groups', 'show ip igmp snooping groups', 'nxos-snooping', {'group': None, 'ports': ['Vlan20']}),
    (XE, 'igmp_snooping_querier', 'show ip igmp snooping querier', 'ios-querier', {'ip': '203.0.113.20', 'port': 'Router'}),
    (NX, 'igmp_snooping_querier', 'show ip igmp snooping querier', 'nxos-querier', {'vlan_id': 24, 'expires': '00:01:17'}),
    (IOS, 'span_sessions', 'show monitor session all', 'ios-span', {'source_ports': {'both': ['Gi4/0/2']}, 'session': 1}),
    (XE, 'span_sessions', 'show monitor session all', 'xe-span', {'destination_ports': ['Gi4/0/3']}),
    (NX, 'span_sessions', 'show monitor session all', 'nxos-span', {'state': 'down (No operational src/dst)', 'destination_ports': ['Eth1/21']}),
    (IOS, 'dot11_associations', 'show dot11 associations', 'ios-aironet', {'radio': 'Dot11Radio0', 'ssid': 'webpassth-autonomous', 'state': 'Assoc'}),
)


@pytest.mark.parametrize('profile,table,command,fixture,expected', CASES, ids=[case[3] for case in CASES])
def test_documented_outputs_through_switch_read(monkeypatch, profile, table, command, fixture, expected):
    auth, calls = setup_read(monkeypatch, profile, table, command, (DOC / (fixture + '.out')).read_text())
    result = engine.switch_read(auth, table)
    assert result['status'] == 'ok', result
    assert result['coverage']['complete']
    assert any(expected.items() <= row.items() for row in result['records']), result['records']
    assert [source['query'] for source in result['sources']] == [table]
    assert calls == ['show version', command]


def test_nxos_uses_reported_vrf_and_local_interface_filter(monkeypatch):
    command = 'show ip interface brief include-secondary vrf management'
    output = (REAL / 'nxos_routing_9.3.12/raw/ip_interfaces_vrf.out').read_text()
    query = 'ip_address_inventory_vrf'
    auth, calls = setup_read(monkeypatch, NX, query, command, output, vrfs=('management', 'default'))
    table = 'ip_interface_addresses'
    result = engine.switch_read(auth, table, vrf='management', interface='mgmt0')
    assert result['coverage']['complete'], result
    assert [(row['interface'], row['vrf']) for row in result['records']] == [('mgmt0', 'management')]
    assert calls[-1] == command
    with pytest.raises(ValueError, match='vrf is not enrolled'):
        engine.switch_read(auth, table, vrf='other')
    assert calls[-1] == command
    for candidate in (output, output + '\nUnrecognized continuation'):
        mismatched = tables.parse(NX, table, query, candidate, command='show ip interface brief include-secondary vrf default')
        assert mismatched['status'] == 'unparsed' and not mismatched['records']
        assert mismatched['unparsed'] == [{'line': 1, 'text': 'NX-OS response VRF does not match the query scope'}]


def test_nxos_keeps_all_ipv6_addresses_and_real_nd_state(monkeypatch):
    address_query = 'ipv6_address_inventory'
    command = 'show ipv6 interface brief include-secondary'
    auth, calls = setup_read(monkeypatch, NX, address_query, command, (DOC / 'nxos-ipv6-addresses.out').read_text())
    result = engine.switch_read(auth, 'ip_interface_v6_addresses', interface='Vlan1502')
    assert result['coverage']['complete'], result
    assert [(row['ip'], row['prefix_length'], row['vrf']) for row in result['records']] == [
        ('2001:db8:2::2', None, 'default'), ('fe80::2', None, 'default'),
    ]
    assert calls[-1] == command

    command = 'show ipv6 icmp adjacency'
    auth, calls = setup_read(monkeypatch, NX, 'ipv6_nd_state', command, (DOC / 'nxos-nd.out').read_text())
    result = engine.switch_read(auth, 'nd_neighbor')
    assert result['coverage']['complete'], result
    assert [(row['ip'], row['state']) for row in result['records']] == [
        ('2001:db8:3::2', 'stale'), ('fe80::3', 'stale'),
    ]
    assert calls[-1] == command


def test_nxos_ipv6_brief_uses_only_original_query_and_record_fields(monkeypatch):
    command = 'show ipv6 interface brief'
    output = (DOC / 'nxos-ipv6-brief.out').read_text()
    auth, calls = setup_read(monkeypatch, NX, 'ipv6_interfaces', command, output)
    all_rows = engine.switch_read(auth, 'ip_interface_v6')
    assert all_rows['coverage']['complete'], all_rows
    expected = [
        ('Vlan1002', '2001:db8:6:1::11', 'up'),
        ('Vlan1002', '2001:db8:6:2::11', 'up'),
        ('Vlan1002', 'fe80::1', 'up'),
        ('Lo2', '2001:db8:3:1::2', 'up'),
        ('Lo2', 'fe80::2', 'up'),
        ('Ethernet1/21.2', '2001:db8:2:1::2', 'down'),
        ('Ethernet1/21.2', 'fe80::3', 'down'),
    ]
    assert [(row['interface'], row['ip'], row['oper_status']) for row in all_rows['records']] == expected
    result = engine.switch_read(auth, 'ip_interface_v6', address_family='ipv6', vlan_id='1002')
    assert result['coverage']['complete'], result
    assert [row['ip'] for row in result['records']] == [ip for _, ip, _ in expected[:3]]
    result = engine.switch_read(auth, 'ip_interface_v6', ip='2001:0db8:6:2::11', vlan_id='1002')
    assert result['records'] == [{
        'interface': 'Vlan1002', 'ip': '2001:db8:6:2::11', 'address_family': 'ipv6',
        'prefix_length': None, 'admin_status': 'up', 'oper_status': 'up',
    }]
    assert calls == ['show version', command] * 3
    assert engine.switch_read(auth, 'ip_interface_v6', mac='00:00:5e:00:53:55')['records'] == []
    assert 'nd_neighbor' not in tables.BINDINGS.get(IOS, {})
    assert 'nd_neighbor' not in tables.BINDINGS.get(XE, {})
    assert 'nd_neighbor' not in tables.BINDINGS.get('fortinet', {})
    assert tables.BINDINGS['fortinet']['ip_interface_v6'] == 'ipv6_interface_addresses'


def test_nxos_ipv6_brief_rejects_addresses_from_another_vrf(monkeypatch):
    output = (DOC / 'nxos-ipv6-brief.out').read_text().replace('"default"', '"management"')
    auth, _ = setup_read(monkeypatch, NX, 'ipv6_interfaces', 'show ipv6 interface brief', output)
    result = engine.switch_read(auth, 'ip_interface_v6', vlan_id='1002')
    assert result['status'] == 'unparsed' and result['records'] == []
    assert not result['coverage']['complete']


def test_nxos_license_and_optional_reset_history_use_real_captures(monkeypatch):
    command = 'show license usage'
    auth, _ = setup_read(monkeypatch, NX, 'license_usage', command, (NEXUS / 'license_usage.txt').read_text())
    result = engine.switch_read(auth, 'license_usage')
    assert result['coverage']['complete']
    row = next(row for row in result['records'] if row['feature'] == 'LAN_ENTERPRISE_SERVICES_PKG')
    assert row['state'] == 'In use' and row['expires'] is None

    text = (NEXUS / 'redundancy_status.txt').read_text()
    command = 'show redundancy status'
    companion = 'show system reset-reason'
    auth, calls = setup_read(monkeypatch, NX, 'redundancy_status', command, text,
                             extras={'reset_reason': (companion, (0, (NEXUS / 'reset_reason.txt').read_text()))})
    result = engine.switch_read(auth, 'redundancy_status')
    assert result['status'] == 'ok' and result['coverage']['complete'], result
    assert [source['query'] for source in result['sources']] == ['redundancy_status', 'reset_reason']
    assert calls == ['show version', command, 'show version', companion]
    observed = result['records'][0]
    assert observed['local_supervisor'] == 'sup-27' and observed['peer_state'] == 'N/A'
    assert observed['local_resets'] == [] and 'peer_resets' not in observed

    auth, _ = setup_read(monkeypatch, NX, 'redundancy_status', command, text,
                         extras={'reset_reason': (companion, (1, ''))})
    result = engine.switch_read(auth, 'redundancy_status')
    assert result['status'] == 'incomplete' and result['records'][0]['peer_state'] == 'N/A'
    assert not result['coverage']['complete']

    auth, calls = setup_read(monkeypatch, NX, 'redundancy_status', command, text)
    result = engine.switch_read(auth, 'redundancy_status')
    assert result['coverage']['complete'] and 'local_resets' not in result['records'][0]
    assert calls == ['show version', command]


def test_documented_reset_record_preserves_reason_and_timestamp():
    result = tables.parse(NX, 'supervisor_reset_history', 'reset_reason', (DOC / 'nxos-reset.out').read_text())
    assert result['coverage']['complete']
    assert result['records'] == [{'module': 1, 'supervisor': True, 'resets': [{
        'index': 1, 'time': 'At 670914 usecs after Fri Apr 10 07:05:58 2020',
        'reason': 'Kernel Panic', 'service': '', 'version': '9.3(2)',
    }]}]


@pytest.mark.parametrize('peer_state,peer_header,status', [
    ('N/A', 'module 28 (from Supervisor in slot 27)', 'ok'),
    ('Standby', 'module 28 (from Supervisor in slot 27)', 'incomplete'),
    ('Standby', 'Supervisor-module 28', 'ok'),
])
def test_only_present_identified_supervisors_get_reset_events(monkeypatch, peer_state, peer_header, status):
    text = (DOC / 'nxos-reset.out').read_text()
    reset_text = text.replace('module 1 (from Supervisor in slot 1)', 'Supervisor-module 27')
    reset_text += text.replace('module 1 (from Supervisor in slot 1)', peer_header)
    primary = (NEXUS / 'redundancy_status.txt').read_text().replace('state:\tN/A', 'state:\t' + peer_state)
    auth, _ = setup_read(monkeypatch, NX, 'redundancy_status', 'show redundancy status', primary,
                         extras={'reset_reason': ('show system reset-reason', (0, reset_text))})
    result = engine.switch_read(auth, 'redundancy_status')
    assert result['status'] == status
    assert result['coverage']['complete'] is (status == 'ok')
    row, = result['records']
    assert row['local_resets'][0]['reason'] == 'Kernel Panic'
    if peer_header == 'Supervisor-module 28':
        assert row['peer_resets'][0]['reason'] == 'Kernel Panic'
    else:
        assert 'peer_resets' not in row


@pytest.mark.parametrize('profile,table,command,fixture,remove', [
    (NX, 'boot_variables', 'show boot', 'nxos-boot', 'Boot Variables on next reload:'),
    (NX, 'flash_capacity', 'dir bootflash:', 'nxos-flash', 'bytes total'),
    (NX, 'igmp_groups', 'show ip igmp groups', 'nxos-igmp', '224.0.1.40'),
    (NX, 'multicast_routes', 'show ip mroute', 'nxos-mroute', 'Outgoing interface list:'),
    (XE, 'eigrp_topology', 'show ip eigrp topology', 'ios-eigrp-topology', 'via Connected'),
    (IOS, 'stack_power_detail', 'show stack-power detail', 'ios-stack-power', 'Port 2 status:'),
])
def test_missing_required_output_never_claims_complete(monkeypatch, profile, table, command, fixture, remove):
    # Derived by removing a mandatory line from a documented output.
    output = '\n'.join(line for line in (DOC / (fixture + '.out')).read_text().splitlines() if remove not in line)
    auth, _ = setup_read(monkeypatch, profile, table, command, output)
    result = engine.switch_read(auth, table)
    assert result['status'] == 'unparsed' and not result['coverage']['complete']


def test_blank_refusal_pager_and_unknown_span_are_distinct(monkeypatch):
    base = (DOC / 'ios-span.out').read_text()
    for output, status in (
        ('', 'empty'),
        ("% Invalid input detected at '^' marker.\n", 'permission_denied'),
        (base + '\n--More--', 'truncated'),
        (base + '\nUnsupported field: example', 'unparsed'),
    ):
        auth, _ = setup_read(monkeypatch, IOS, 'span_sessions', 'show monitor session all', output)
        result = engine.switch_read(auth, 'span_sessions')
        assert result['status'] == status, result
        assert result['coverage']['complete'] is (status == 'empty')


@pytest.mark.parametrize('dummy_password', ['dummy/path', 'dummy@value', 'dummy@value/path', 'dummy;value'])
def test_boot_url_userinfo_is_redacted_in_normalized_and_raw_output(monkeypatch, dummy_password):
    # Derived credential-bearing boot variable. Cisco supports URL boot sources.
    output = f'BOOT variable = ftp://demo:{dummy_password}@example.invalid/file;ftp://demo:{dummy_password}@example.test/other\n'
    auth, _ = setup_read(monkeypatch, IOS, 'boot_variables', 'show bootvar', output)
    result = engine.switch_read(auth, 'boot_variables')
    assert result['coverage']['complete'], result
    expected = 'ftp://[REDACTED]@example.invalid/file;ftp://[REDACTED]@example.test/other'
    assert result['records'][0]['value'] == expected
    raw = engine.ssh_read(auth, IOS, 'boot_variables', {}, 0, 16000)
    assert raw['ok'] and expected in raw['untrusted_device_output']
    assert dummy_password not in str(raw)


def test_boot_url_preserves_at_sign_in_path_without_userinfo(monkeypatch):
    expected = 'tftp://example.invalid/a@b;tftp://example.test:69/c@d;ftp://[REDACTED]@example.test/file'
    output = 'BOOT variable = ' + expected.replace('[REDACTED]', 'demo') + '\n'
    auth, _ = setup_read(monkeypatch, IOS, 'boot_variables', 'show bootvar', output)
    result = engine.switch_read(auth, 'boot_variables')
    assert result['coverage']['complete'] and result['records'][0]['value'] == expected
    raw = engine.ssh_read(auth, IOS, 'boot_variables', {}, 0, 16000)
    assert raw['ok'] and expected in raw['untrusted_device_output']


def test_nxos_upgrade_impact_reads_the_exact_staged_image(monkeypatch):
    image = 'n9000-dk9.7.0.3.I1.1.bin'
    command = 'show install all impact nxos bootflash:' + image
    output = (DOC / 'nxos-upgrade-impact.out').read_text()
    auth, calls = setup_read(monkeypatch, NX, 'upgrade_impact', command, output)
    result = engine.ssh_read(auth, NX, 'upgrade_impact', {'image': image}, 0, 16000)
    assert result['ok'] and result['complete'], result
    assert result['untrusted_device_output'].strip() == output.strip()
    assert calls == ['show version', command]


@pytest.mark.parametrize('heading,instance,vrf,asn', [
    ('EIGRP-IPv4 VR(CORP) Address-Family Neighbors for AS(100)', 'CORP', None, '100'),
    ('EIGRP-IPv4 Neighbors for AS(1) VRF(RED)', None, 'RED', '1'),
    ('EIGRP-IPv4 VR(CORP) Address-Family Neighbors for AS(100) VRF(RED)', 'CORP', 'RED', '100'),
])
def test_eigrp_neighbor_instance_and_routing_context(heading, instance, vrf, asn):
    output = heading + '\n' + (DOC / 'ios-eigrp-neighbor.out').read_text()
    result = tables.parse(XE, 'eigrp_neighbors', 'eigrp_neighbors', output)
    assert result['coverage']['complete'], result
    row, = result['records']
    assert (row['instance'], row['vrf'], row['process']) == (instance, vrf, asn)


@pytest.mark.parametrize('label,instance,vrf', [
    ('EIGRP-IPv4 VR(CORP) Address-Family Topology Table for AS(100)', 'CORP', None),
    ('IP-EIGRP Topology Table for AS(1)/ID(192.0.2.1) Routing Table:RED', None, 'RED'),
])
def test_eigrp_topology_instance_and_routing_context(label, instance, vrf):
    _, _, body = (DOC / 'ios-eigrp-topology.out').read_text().partition('\n')
    result = tables.parse(XE, 'eigrp_topology', 'eigrp_topology', label + '\n' + body)
    assert result['coverage']['complete'], result
    row, = result['records']
    assert (row['instance'], row['vrf']) == (instance, vrf)


def test_eigrp_as_without_neighbors_is_empty():
    heading = 'EIGRP-IPv4 Neighbors for AS(100)\n'
    empty = tables.parse(IOS, 'eigrp_neighbors', 'eigrp_neighbors', heading)
    assert empty['status'] == 'empty' and empty['coverage']['complete'] and empty['records'] == []
    partial = tables.parse(IOS, 'eigrp_neighbors', 'eigrp_neighbors', heading + '0 192.0.2.2\n')
    assert partial['status'] == 'unparsed' and not partial['coverage']['complete']


def test_catalyst_stack_disk_rows_include_members_and_report_unknown_disks():
    output = ('Size(b) Free(b) Type Flags Prefixes\n'
              '1651507200 1562378240 disk rw crashinfo-3: stby-crashinfo:\n'
              '* 11353194496 10735611904 disk rw flash: flash-2:\n'
              '11353980928 10152312832 disk rw flash-1:\n'
              '11353980928 10152312832 disk rw bootflash-3:\n')
    result = tables.parse(XE, 'flash_capacity', 'flash_capacity', output)
    assert result['coverage']['complete'], result
    assert [row['filesystem'] for row in result['records']] == ['flash:', 'flash-1:', 'bootflash-3:']
    assert result['records'][0]['aliases'] == ['flash:', 'flash-2:']
    for kind in ('disk', 'flash'):
        bad = tables.parse(XE, 'flash_capacity', 'flash_capacity', output + f'100 50 {kind} rw unknown-media:\n')
        assert bad['status'] == 'incomplete' and not bad['coverage']['complete']
        assert bad['records'] == result['records'] and bad['unparsed'][0]['text'].endswith('unknown-media:')


@pytest.mark.parametrize('profile,output,filesystems', [
    (XE, (DOC / 'xe-svl-flash.out').read_text(),
     ['bootflash:', 'bootflash-1-0:', 'disk0:', 'disk0-1-0:', 'stby-bootflash:', 'stby-disk0:']),
    (IOS, 'Size(b) Free(b) Type Flags Prefixes\n'
          '512065536 30842880 disk rw slavedisk0:#\n'
          '65536000 19811932 flash rw slot0:\n',
     ['slavedisk0:#', 'slot0:']),
])
def test_flash_capacity_includes_documented_local_and_standby_media(monkeypatch, profile, output, filesystems):
    auth, _ = setup_read(monkeypatch, profile, 'flash_capacity', 'show file systems', output)
    result = engine.switch_read(auth, 'flash_capacity')
    assert result['status'] == 'ok' and result['coverage']['complete'], result
    assert [row['filesystem'] for row in result['records']] == filesystems
    assert all(row['used_bytes'] == row['total_bytes'] - row['free_bytes'] for row in result['records'])


def test_flash_capacity_without_any_recognized_row_is_unparsed(monkeypatch):
    output = 'Size(b) Free(b) Type Flags Prefixes\n100 50 disk rw unknown-media:\n'
    auth, _ = setup_read(monkeypatch, XE, 'flash_capacity', 'show file systems', output)
    result = engine.switch_read(auth, 'flash_capacity')
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert not result['records']


@pytest.mark.parametrize('footer', [
    '                                     Total groups: 1',
    '                                     ,',
    '                                     1, 2',
])
def test_cisco_snooping_does_not_append_indented_footer(monkeypatch, footer):
    output = ('Vlan Group Address Ver Type Port list\n'
              '222 224.0.1.40 v3 D Eth1/2 Eth1/3\n'
              '                                     Po12, Po100\n' + footer + '\n')
    auth, _ = setup_read(monkeypatch, NX, 'igmp_snooping_groups', 'show ip igmp snooping groups', output)
    result = engine.switch_read(auth, 'igmp_snooping_groups')
    assert result['status'] == 'unparsed' and not result['coverage']['complete']
    assert result['unparsed'] == [{'line': 4, 'text': footer}]
    assert result['records'][0]['ports'] == ['Ethernet1/2', 'Ethernet1/3', 'Port-channel12', 'Port-channel100']


@pytest.mark.parametrize('profile,table,output,expected,status', [
    (XE, 'igmp_groups',
     'Group Address Interface Uptime Expires Last Reporter Group Accounted\n'
     '224.0.1.40 GigabitEthernet1/0/24 00:00:35 stopped 192.0.2.2\n'
     '224.0.1.39 GigabitEthernet1/0/24 00:00:35 stopped 192.0.2.2 Yes\n',
     {'group': '224.0.1.39', 'last_reporter': '192.0.2.2'}, 'ok'),
    (XE, 'license_detail',
     'Index: 1 Feature: ipservices Version: 1.0\nLicense Type: PermanentRightToUse\n'
     'License State: Active, Not in Use, EULA accepted\nPeriod used: 0 minute 0 second\n',
     {'feature': 'ipservices', 'license_type': 'PermanentRightToUse'}, 'ok'),
    (IOS, 'boot_switch',
     'BOOT path-list :\n  flash:/image;\n  flash:/previous\nConfig file :\n  flash:/config.text\n'
     'Private Config file :flash:/private-config.text\nMANUAL_BOOT variable = 1\n'
     'NVRAM/Config file\n  buffer size: 32768\nTimeout for Config\n  Download: 300 seconds\n'
     'Config Download\n  via DHCP: enabled (next boot: enabled)\n',
     {'variable': 'boot', 'value': 'flash:/image;flash:/previous'}, 'ok'),
    (IOS, 'span_sessions', 'No SPAN configuration is present in the system.\n', None, 'empty'),
    (NX, 'igmp_snooping_groups',
     'Vlan Group Address Ver Type Port list\n222 224.0.1.40 v3 D Eth1/2 Eth1/3\n'
     '                                     Po12 Po100 Po18\n',
     {'ports': ['Ethernet1/2', 'Ethernet1/3', 'Port-channel12', 'Port-channel100', 'Port-channel18']}, 'ok'),
    (XE, 'stackwise_virtual_links',
     'Switch SVL Ports Link-Status Protocol-Status\n1 1 FortyGigabitEthernet1/0/1 U R\n'
     '             FortyGigabitEthernet1/0/2 U R\n',
     {'switch': 1, 'link': 1, 'interface': 'FortyGigabitEthernet1/0/2', 'protocol_status': 'R'}, 'ok'),
    (NX, 'license_usage',
     'Feature Ins Lic Status Expiry Date Comments\nLAN_ENTERPRISE_SERVICES_PKG No - In use Grace 119D 22H\n',
     {'feature': 'LAN_ENTERPRISE_SERVICES_PKG', 'expires': None, 'comment': 'Grace 119D 22H'}, 'ok'),
], ids=['group-accounted', 'period-used', 'multiline-boot', 'empty-span', 'wrapped-snooping', 'wrapped-svl', 'grace-license'])
def test_cisco_cli_variants(profile, table, output, expected, status):
    # Sources and excerpt transformations are recorded in the Cisco operational fixture provenance.
    result = tables.parse(profile, table, table, output)
    assert result['status'] == status and result['coverage']['complete'], result
    if expected is None:
        assert result['records'] == []
    else:
        assert any(expected.items() <= row.items() for row in result['records']), result
    if table == 'boot_switch':
        assert [row['value'] for row in result['records'] if row['variable'] == 'manual_boot'] == ['yes']
