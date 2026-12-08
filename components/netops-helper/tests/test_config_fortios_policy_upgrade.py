"""Upgrade from 1.0.17: FortiOS records of the field policy before the LLDP TLV fields stay readable.

1.0.18 lists the switch-controller lldp-profile fields 802.1-tlvs and 802.3-tlvs instead of the field "802", which
changes the identifier of both FortiOS field policies (it is a hash of the policy). The stored artefacts in
fixtures/fortios_policy_1_0_17 were written by the Helper of 1.0.17 itself (make_fixture.py, PROVENANCE.md): a
retained ordinary read, its approved baseline and a backup of the 60F configuration, once with an LLDP profile that
sets none of the two fields ("plain") and once with both set ("tlvs"), where 1.0.17 hid them as unverified.
They are installed unchanged into the private stores and read by the current bridge, proxy, engine and stores.
"""
import hashlib
import json
from pathlib import Path

import pytest

from netops_helper import config_fortios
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


def baseline_diff(env, other):
    return call(env, 'config_diff', base_snapshot='baseline', other_snapshot=other)


def test_the_predecessor_identifiers_are_those_of_the_1_0_17_policies():
    for version, firmware in FIRMWARE.items():
        for origin, backup_policy in (('read', False), ('backup', True)):
            earlier = config_fortios.predecessor_identifier(firmware, backup=backup_policy)
            assert earlier == RECORDED[version][origin]
            assert earlier != config_fortios.policy_for(firmware, backup=backup_policy).identifier


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
def test_plain_backup_read_and_baseline_of_1_0_17_compare_with_new_captures(env, archive_paths, baselines,
                                                                             monkeypatch):
    ids, installed = install('plain', archive_paths, baselines)
    env['wire'].config += SCENARIOS['plain']
    env['bridge'] = restart(monkeypatch)
    assert ids['read_profile'] == RECORDED['7.6.8']['read'] != config_fortios.policy_for(FIRMWARE['7.6.8']).identifier

    # readable after the upgrade: the backup and the ordinary read page from disk as stored, redaction version 1
    # (docs/security/redaction-versions.md, rule 1), under the 1.0.17 policy of the same firmware
    for origin in ('backup', 'read'):
        page = read(env, snapshot_id=ids[origin])
        assert not page['isError'], page
        content = page['structuredContent']
        assert content['capture_complete'] and 'set auto-isl disable' in content['untrusted_device_output']
        assert content['redaction_version'] == 1
        assert content['redaction_profile'] == config_fortios.legacy_identifier(
            FIRMWARE['7.6.8'], backup=origin == 'backup')

    # the approved baseline of 1.0.17 loads, but a capture of version 2 is not compared with it: rebase
    current = read(env)['structuredContent']
    assert current['redaction_version'] == 2
    refused = baseline_diff(env, current['snapshot_id'])
    assert refused['isError'] and refused['structuredContent']['error_code'] == 'redaction_version_changed'

    # drift does not pair the backup of 1.0.17 with a backup of 1.0.18 and names the reason
    fresh = backup(env)
    result = drift(env)
    assert result['error_code'] == 'no_comparable_pair' and 'unreadable' not in result, result
    reasons = {item['snapshot_id']: item['reason'] for item in result['recent_backups']}
    assert reasons == {fresh['snapshot_id']: 'no_earlier_comparable_backup', ids['backup']: 'redaction_version_changed'}
    # an explicit pair is refused with the same code
    explicit = drift(env, base_snapshot=ids['backup'], other_snapshot=fresh['snapshot_id'])
    assert explicit['error_code'] == 'redaction_version_changed', explicit

    # nothing was rewritten
    assert all(path.read_bytes() == data for path, data in installed.items())


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
def test_tlv_records_of_1_0_17_stay_readable_under_their_own_identifier(env, archive_paths, baselines, monkeypatch):
    ids, installed = install('tlvs', archive_paths, baselines)
    env['wire'].config += SCENARIOS['tlvs']
    env['bridge'] = restart(monkeypatch)
    old = RECORDED['7.6.8']['backup']

    # the policy of 1.0.17 hid the two fields as unverified; the record reads as stored, under its own identifier
    page = read(env, snapshot_id=ids['backup'])
    assert not page['isError'], page
    content = page['structuredContent']
    assert content['redaction_profile'] == old
    assert 'set 802.1-tlvs <UNVERIFIED:unclassified-field>' in content['untrusted_device_output']
    assert 'port-vlan-id' not in content['untrusted_device_output']
    assert not read(env, snapshot_id=ids['read'])['isError']

    # a 1.0.18 capture shows the fields; the old text differs only by the policy, so it is not compared with it
    current = read(env)['structuredContent']
    assert 'set 802.1-tlvs port-vlan-id' in current['untrusted_device_output']
    refused = baseline_diff(env, current['snapshot_id'])
    # the baseline itself loads (an invalid one is refused as config_baseline_unavailable, see the last test)
    assert refused['isError'] and refused['structuredContent']['error_code'] == 'redaction_version_changed'
    assert 'config_baseline_unavailable' not in json.dumps(refused)
    assert 'invalid or unavailable' not in json.dumps(refused)
    fresh = backup(env)
    result = drift(env)
    assert result['error_code'] == 'no_comparable_pair' and 'unreadable' not in result, result
    reasons = {item['snapshot_id']: item['reason'] for item in result['recent_backups']}
    assert reasons == {fresh['snapshot_id']: 'no_earlier_comparable_backup', ids['backup']: 'redaction_version_changed'}
    assert all(path.read_bytes() == data for path, data in installed.items())


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
def test_a_predecessor_record_showing_the_field_802_is_not_taken_as_current(env, archive_paths, baselines,
                                                                           monkeypatch):
    ids, installed = install('plain', archive_paths, baselines)
    path = next(path for path in installed if path.name.startswith(ids['backup']))
    record = json.loads(path.read_bytes())
    # 1.0.17 showed a field "802" of the LLDP profile; the current policy would hide it as unverified
    text = record['text'].replace('    set auto-isl disable\n', '    set 802 enable\n    set auto-isl disable\n', 1)
    assert text != record['text']
    record.update(text=text, content_sha256=hashlib.sha256(text.encode()).hexdigest())
    path.write_text(json.dumps(record))
    env['bridge'] = restart(monkeypatch)
    page = read(env, snapshot_id=ids['backup'])
    assert not page['isError'], page
    assert page['structuredContent']['redaction_profile'] == RECORDED['7.6.8']['backup']


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
def test_another_earlier_identifier_is_still_refused(env, archive_paths, baselines, monkeypatch):
    ids, installed = install('plain', archive_paths, baselines)
    path = next(path for path in installed if path.name.startswith(ids['backup']))
    record = json.loads(path.read_bytes())
    record['profile'] = 'fortios-full-2:' + '0' * 64
    path.write_text(json.dumps(record))
    baseline = next(path for path in installed if path.parent == baselines)
    stored = json.loads(baseline.read_bytes())
    stored['profile'] = 'fortios-full-2:' + '0' * 64
    baseline.write_text(json.dumps(stored))
    env['bridge'] = restart(monkeypatch)
    assert read(env, snapshot_id=ids['backup'])['isError']
    assert drift(env)['unreadable'] == [{'snapshot_id': ids['backup'], 'reason': 'store_unreadable'}]
    current = read(env)['structuredContent']
    assert 'invalid or unavailable' in json.dumps(baseline_diff(env, current['snapshot_id']))
