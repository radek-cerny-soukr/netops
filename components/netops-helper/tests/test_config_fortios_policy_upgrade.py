"""Refuse 1.0.17 records while preserving current LLDP reads, backups and baselines."""
from netops_helper import configuration as config_host
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.disclosure import config_fortios
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import (archive_paths, backup, call, capture_specs, drift, read, restart,  # noqa: F401
                                small_store)

FIXTURE = Path(__file__).parent / 'fixtures' / 'fortios_policy_1_0_17'
LLDP = ('config switch-controller lldp-profile\n'
        '    edit "default"\n'
        '        set med-tlvs inventory-management network-policy location-identification\n'
        '%s'
        '        set auto-isl disable\n'
        '    next\n'
        'end\n')
SCENARIOS = {
    'plain': LLDP % '',
    # set values FortiOS offers for the fields (tests/test_config_fortios_lldp_profile_fields.py, DERIVED)
    'tlvs': LLDP % '        set 802.1-tlvs port-vlan-id\n        set 802.3-tlvs max-frame-size\n',
}
FIRMWARE = {'7.6.8': ('FortiGate-60F', '7.6.8', '3744'), '8.0.2': ('FortiGate-80F', '8.0.2', '0251')}
# the identifiers of the 1.0.17 policies, as 1.0.17 computed them
RECORDED = json.loads((FIXTURE / 'identifiers.json').read_text())


@pytest.fixture
def baselines(tmp_path, monkeypatch):
    directory = tmp_path / 'baselines'
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(directory))
    return directory


def install(scenario, archive_paths, baselines):
    """Copy the 1.0.17 artefacts into the private stores of this Helper, as an upgrade finds them."""
    source = FIXTURE / scenario
    installed = {}
    for root, part in ((archive_paths[0], 'config-history'), (baselines, 'config-baselines')):
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        root.chmod(0o700)
        for path in sorted((source / part).rglob('*.json')):
            target = root / path.relative_to(source / part)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.parent.chmod(0o700)
            target.write_bytes(path.read_bytes())
            target.chmod(0o600)
            installed[target] = path.read_bytes()
    return json.loads((source / 'ids.json').read_text()), installed


def assert_history_refused(reply):
    assert reply['isError'] is True
    assert reply['structuredContent']['error_code'] == 'config_snapshot_redaction_changed'
    assert 'take a new config_read capture' in reply['structuredContent']['error']
    assert 'untrusted_device_output' not in reply['structuredContent']


def assert_baseline_refused(reply):
    assert reply['isError'] is True
    assert reply['structuredContent']['error_code'] == 'config_baseline_unavailable'
    assert reply['structuredContent']['error'] == 'configuration baseline is invalid or unavailable; output withheld'
    assert 'untrusted_device_output' not in reply['structuredContent']


def baseline_diff(env, other):
    return call(env, 'config_diff', base_snapshot='baseline', other_snapshot=other)


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_current_policy_only(env, archive_paths, baselines, monkeypatch, scenario):
    ids, installed = install(scenario, archive_paths, baselines)
    env['wire'].config += SCENARIOS[scenario]
    env['bridge'] = restart(monkeypatch)
    for origin in ('backup', 'read'):
        assert_history_refused(read(env, snapshot_id=ids[origin]))
    current = read(env)['structuredContent']
    assert current['redaction_profile'] == config_fortios.policy_for(FIRMWARE['7.6.8'], configuration=config_host).identifier
    assert current['redaction_version'] == 2
    if scenario == 'tlvs':
        assert 'set 802.1-tlvs port-vlan-id' in current['untrusted_device_output']
    assert_baseline_refused(baseline_diff(env, current['snapshot_id']))
    fresh = backup(env)
    env['bridge'] = restart(monkeypatch)
    assert not read(env, snapshot_id=fresh['snapshot_id'])['isError']
    assert all(path.read_bytes() == data for path, data in installed.items())
