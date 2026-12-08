"""Replay vendor chassis output through the Helper proxy and SSH transport."""
import asyncio
from pathlib import Path

import pytest

from netops_helper import engine, server
from test_network_overview import device, setup  # noqa: F401

FIXTURES = Path(__file__).parent / 'fixtures'
CAPTURES = FIXTURES / 'docs/platform-redundancy'
VJUNOS = FIXTURES / 'real/juniper_junos_els/vjunosswitch_26.2R1.7'
VJUNOS_REFUSALS = [
    ('virtual_chassis', 'show virtual-chassis status | no-more'),
    ('virtual_chassis_ports', 'show virtual-chassis vc-port | no-more'),
    ('routing_engine_switchover', 'show system switchover | no-more'),
]

CASES = (
    ('extreme_exos', 'stacking_detail', 'show stacking detail', 'exos-stacking-detail.out',
     ('current', 'Role'), 'Master'),
    ('extreme_exos', 'stacking_ports', 'show stacking stack-ports', 'exos-stack-ports.out',
     ('speed',), '10G'),
    ('extreme_exos', 'stack_slot_detail', 'show slot detail', 'exos-slot-detail.out',
     ('Image Booted',), 'secondary'),
    ('arista_eos', 'supervisor_redundancy', 'show redundancy status', 'eos-supervisor.out',
     ('peer_state',), 'STANDBY WARM'),
    ('arista_eos', 'supervisor_file_replication', 'show redundancy file-replication', 'eos-replication.out',
     ('status',), 'Synchronized'),
    ('arista_eos', 'chassis_modules', 'show module', 'eos-modules.out',
     ('status',), 'Active'),
    ('juniper_junos', 'routing_engine_switchover', 'show system switchover | no-more', 'junos-switchover.out',
     ('switchover_status',), 'Not Ready'),
    ('juniper_junos_els', 'mclag_iccp', 'show iccp | no-more', 'junos-iccp.out',
     ('tcp_connection',), 'Established'),
    ('juniper_junos_els', 'mclag_interfaces', 'show interfaces mc-ae | no-more', 'junos-mcae.out',
     ('consistency',), 'Failed (redundancy group id mismatch)'),
)


@pytest.fixture
def read(setup, monkeypatch):
    engine._SSH_PAGE_CACHE.clear()
    monkeypatch.setattr(engine, '_SSH_READ_TIMEOUT_SECONDS', 10)

    def invoke(platform, query, command, output, *, enabled=True, max_bytes=16000, continuation=None,
               identity_fixture=None):
        enrolled = ('version', query) if enabled else ('version',)
        entry = device('edge', 10, enabled=enrolled)
        entry['helper']['ssh_platform'] = 'exos' if platform == 'extreme_exos' else platform
        if continuation is None:
            setup.configure(entry)
        version = {'extreme_exos': 'show version', 'arista_eos': 'show version'}.get(
            platform, 'show version | no-more')
        identity = (identity_fixture or (FIXTURES / 'identity' / f'{platform}.txt')).read_text()
        answers = {version: identity, command: output}
        # An untested EXOS image (the identity fixture prints 21.1.2.6): ssh_read reads the model for the
        # firmware_untested warning from show switch.
        model_read = platform == 'extreme_exos' and query != 'switch'
        if model_read:
            answers['show switch'] = (FIXTURES / 'real/exos/x440g2-12p-10g4_33.7.1.6/switch.txt').read_text()
        setup.handlers['192.0.2.10'] = lambda read, _: answers[read]
        request = {
            'target': 'edge', 'platform': platform, 'query': query, 'max_bytes': max_bytes,
        }
        if continuation is not None:
            request.update(offset=continuation['next_offset'], content_sha256=continuation['content_sha256'])
        reply = asyncio.run(setup.bridge.call(server.mcp, 'ssh_read', request))
        expected = [('192.0.2.10', version)] + ([('192.0.2.10', 'show switch')] if model_read else [])
        assert setup.calls == (expected + [('192.0.2.10', command)] if enabled else []), reply
        return reply

    yield invoke
    engine._SSH_PAGE_CACHE.clear()


@pytest.mark.parametrize('platform,query,command,capture,path,expected', CASES)
def test_chassis_query(read, platform, query, command, capture, path, expected):
    reply = read(platform, query, command, (CAPTURES / capture).read_text())
    assert not reply['isError'], reply
    result = reply['structuredContent']
    assert result['status'] == 'ok' and result['complete'], result
    value = result['chassis']['records'][0]
    for key in path:
        value = value[key]
    assert value == expected


@pytest.mark.parametrize('mode', ['unknown', 'count', 'page', 'not-enrolled'])
def test_replication_reports_only_complete_captures(read, mode):
    output = (CAPTURES / 'eos-replication.out').read_text()
    if mode == 'unknown':
        output += '\nunrecognized extra line\n'
    if mode == 'count':
        output = output.rsplit('\n', 2)[0] + '\n'
    if mode == 'page':
        output += '\n' + output * 5
    reply = read('arista_eos', 'supervisor_file_replication', 'show redundancy file-replication', output,
                 max_bytes=1000 if mode == 'page' else 16000, enabled=mode != 'not-enrolled')
    if mode == 'not-enrolled':
        assert reply['isError']
    else:
        assert not reply['isError'], reply
        assert reply['structuredContent']['status'] == 'unparsed', reply
        assert not reply['structuredContent']['complete']


def test_exos_slot_without_boot_details_is_incomplete(read):
    output = (CAPTURES / 'exos-slot-detail.out').read_text().split('Image Selected:', 1)[0]
    reply = read('extreme_exos', 'stack_slot_detail', 'show slot detail', output)
    assert not reply['isError'], reply
    result = reply['structuredContent']
    assert result['status'] == 'unparsed' and not result['complete']
    assert result['chassis']['records'][0]['State'] == 'Operational'


def test_exos_slot_pages_keep_records_from_the_same_snapshot(read):
    slot = (CAPTURES / 'exos-slot-detail.out').read_text()
    slot += 'Description:        Příložný přepínač\n'
    output = ''.join(slot.replace('Slot-1', f'Slot-{number}') for number in range(1, 7))
    args = ('extreme_exos', 'stack_slot_detail', 'show slot detail')
    records = []
    previous = None
    while True:
        reply = read(*args, output, max_bytes=1000, continuation=previous)
        assert not reply['isError'], reply
        result = reply['structuredContent']
        assert result['status'] == 'incomplete'
        assert not result['complete'] and not result['chassis']['complete']
        records.extend(result['chassis']['records'])
        if previous is not None:
            assert result['pagination_source'] == 'cached'
            assert result['content_sha256'] == previous['content_sha256']
            assert result['offset'] == previous['next_offset']
        if result['next_offset'] is None:
            break
        previous = result
    assert [row['slot'] for row in records] == list(range(1, 7))
    assert {row['Config Selected'] for row in records} == {'primary.cfg'}
    assert {row['Description'] for row in records} == {'Příložný přepínač'}


def test_exos_stack_ports_report_a_down_link_in_a_daisy_chain(read):
    output = (CAPTURES / 'exos-stack-ports.out').read_text().replace('a Ring', 'a Daisy-Chain')
    output = output.replace('Operational C-', 'Link Down   --', 1)
    output = output.replace('*1 ', '*- ')
    reply = read('extreme_exos', 'stacking_ports', 'show stacking stack-ports', output)
    result = reply['structuredContent']
    assert result['status'] == 'ok' and result['complete'], reply
    assert [(row['slot'], row['state']) for row in result['chassis']['records'][:2]] == [
        (None, 'Link Down'), (None, 'Operational')]


def test_iccp_reports_backup_liveness_and_all_joined_groups(read):
    output = (CAPTURES / 'junos-iccp.out').read_text()
    output = output.replace('Liveliness Detection : Up', 'Liveliness Detection : Up\nBackup liveness peer status: Down')
    output = output.replace('Client Application: eswd', 'Client Application: eswd\nRedundancy Group IDs Joined: 1, 20 300')
    reply = read('juniper_junos_els', 'mclag_iccp', 'show iccp | no-more', output)
    result = reply['structuredContent']
    assert result['status'] == 'ok' and result['complete'], reply
    peer, _, eswd = result['chassis']['records']
    assert peer['backup_liveness_peer_status'] == 'Down'
    assert eswd['joined_groups'] == [1, 20, 300]


@pytest.mark.parametrize(('query', 'command', 'fixture', 'expected'), [
    ('virtual_chassis', 'show virtual-chassis status | no-more', 'virtual-chassis.out', 'ex4200-48p'),
    ('virtual_chassis_ports', 'show virtual-chassis vc-port | no-more', 'virtual-chassis-ports.out', 'vcp-1'),
])
def test_common_junos_virtual_chassis_reads(read, query, command, fixture, expected):
    source = FIXTURES / 'docs/juniper_junos/overview-redundancy'
    reply = read('juniper_junos', query, command, (source / fixture).read_text())
    result = reply['structuredContent']
    assert result['ok'] and result['complete'], reply
    assert expected in result['untrusted_device_output']


@pytest.mark.parametrize(('platform', 'query', 'command'), [
    ('arista_eos', 'supervisor_file_replication', 'show redundancy file-replication'),
    ('juniper_junos_els', 'mclag_iccp', 'show iccp | no-more'),
    ('juniper_junos', 'mclag_interfaces', 'show interfaces mc-ae | no-more'),
])
def test_empty_chassis_query(read, platform, query, command):
    reply = read(platform, query, command, '')
    assert not reply['isError'], reply
    result = reply['structuredContent']
    assert result['ok'] and result['status'] == 'empty' and result['complete']
    assert result['chassis'] == {'records': [], 'status': 'empty', 'complete': True}


def test_blank_failed_chassis_read_remains_an_error(read):
    reply = read('arista_eos', 'supervisor_file_replication', 'show redundancy file-replication', (1, ''))
    result = reply['structuredContent']
    assert not result['ok'] and result['error_code'] == 'device_cli_error'


@pytest.mark.parametrize(('query', 'command'), VJUNOS_REFUSALS)
def test_live_vjunos_feature_unavailable(read, query, command):
    output = (VJUNOS / f'{query}.txt').read_text()
    reply = read('juniper_junos_els', query, command, output, identity_fixture=VJUNOS / 'version.txt')
    result = reply['structuredContent']
    assert not reply['isError'] and result['ok'] and result['status'] == 'not_applicable', reply
    assert 'error_code' not in result
    assert result['untrusted_device_output'] == output


@pytest.mark.parametrize('variant', ['physical', 'failed', 'extra-error'])
def test_live_vjunos_refusal_requires_verified_simulation_and_exact_successful_capture(read, variant):
    query, command = VJUNOS_REFUSALS[0]
    output = (VJUNOS / f'{query}.txt').read_text()
    if variant == 'failed':
        output = (1, output)
    if variant == 'extra-error':
        output += 'error: request failed\n'
    identity = None if variant == 'physical' else VJUNOS / 'version.txt'
    result = read('juniper_junos_els', query, command, output, identity_fixture=identity)['structuredContent']
    assert not result['ok'] and result['error_code'] == 'device_cli_error'


@pytest.mark.parametrize(('query', 'command', 'status', 'complete'), [
    ('mclag_iccp', 'show iccp | no-more', 'empty', True),
    ('mclag_interfaces', 'show interfaces mc-ae | no-more', 'not_applicable', False),
])
def test_live_vjunos_empty_mclag(read, query, command, status, complete):
    reply = read('juniper_junos_els', query, command, (VJUNOS / f'{query}.txt').read_text(),
                 identity_fixture=VJUNOS / 'version.txt')
    result = reply['structuredContent']
    assert not reply['isError'] and result['ok'] and result['status'] == status, reply
    assert result['chassis'] == {'records': [], 'status': status, 'complete': complete}


@pytest.mark.parametrize('variant', ['missing-group', 'active-group', 'unknown-row'])
def test_live_vjunos_iccp_partial_matches_are_unparsed(read, variant):
    output = (VJUNOS / 'mclag_iccp.txt').read_text()
    if variant == 'missing-group':
        output = output.replace('  Redundancy Group IDs Joined: 0\n', '')
    elif variant == 'active-group':
        output = output.replace('Joined: 0', 'Joined: 1')
    else:
        output += 'Additional line\n'
    reply = read('juniper_junos_els', 'mclag_iccp', 'show iccp | no-more', output,
                 identity_fixture=VJUNOS / 'version.txt')
    result = reply['structuredContent']
    assert result['status'] == 'unparsed' and not result['complete'], reply
