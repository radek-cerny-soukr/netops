"""Writes the stored artefacts of tests/test_config_fortios_values_upgrade.py with the Helper of 1.0.18.

Run with the Helper, Core and `src` sources of the released 1.0.18 tree (commit 953dee64, value rules
`secret-class-values-2`), in the engine image of the tree, with this file mounted as a test module and
NETOPS_FIXTURE_OUT pointing to a writable directory (see PROVENANCE.md). The bridge, proxy, engine, redaction and
stores are the real ones of that release; only the SSH transport answers the configuration of the scenario.
"""
import json
import os
import shutil
from pathlib import Path

import pytest

from netops_helper import config_fortiadc, config_fortios
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import archive_paths, backup, call, capture_specs, read, small_store  # noqa: F401
from test_config_fortios_values_upgrade import SCENARIOS

OUT = Path(os.environ.get('NETOPS_FIXTURE_OUT', '/nonexistent'))


def test_policy_identifiers_of_1_0_18():
    identifiers = {}
    for version in ('7.6.8', '8.0.2'):
        policy = config_fortios._policy(version)
        assert (('user fortitoken',), 'activation-code') in policy.public_fields
        identifiers[version] = {'read': policy.identifier,
                                'backup': config_fortios.policy_for(('FortiGate-60F', version, '0000'),
                                                                    backup=True).identifier}
    # FortiADC: one field policy (config_fortiadc.SUPPORTED) for every firmware; the identifier of the archives it
    # wrote and the 1.0.17 identifier that it read as well
    firmware = config_fortiadc.SUPPORTED
    archive = config_fortiadc.policy_for(firmware).identifier
    earlier, = config_fortiadc.readable_identifiers(firmware) - {archive}
    identifiers['fortiadc'] = {config_fortiadc.policy_firmware(firmware): {'archive': archive, 'version_1': earlier}}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'identifiers.json').write_text(json.dumps(identifiers, indent=1, sort_keys=True) + '\n')


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_backup_read_and_baseline_of_1_0_18(env, archive_paths, tmp_path, monkeypatch, scenario):
    baselines = tmp_path / 'baselines'
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(baselines))
    env['wire'].config += SCENARIOS[scenario]
    first = read(env)['structuredContent']
    assert first['redaction_version'] == 2
    approved = read(env, snapshot_id=first['snapshot_id'], content_sha256=first['snapshot_sha256'],
                    approve_baseline=True)['structuredContent']
    assert approved['baseline_approved'] is True
    saved = backup(env)
    assert saved['history_retained'] is True, json.dumps(saved)
    out = OUT / scenario
    shutil.rmtree(out, ignore_errors=True)
    for path in archive_paths[0].glob('*/cfg_*.json'):
        (out / 'config-history' / path.parent.name).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, out / 'config-history' / path.parent.name / path.name)
    (out / 'config-baselines').mkdir(parents=True)
    for path in baselines.glob('*.json'):
        shutil.copyfile(path, out / 'config-baselines' / path.name)
    (out / 'ids.json').write_text(json.dumps({'read': first['snapshot_id'], 'backup': saved['snapshot_id'],
                                              'read_profile': first['redaction_profile']}, indent=1) + '\n')
