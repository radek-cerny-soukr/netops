"""Writes the stored artefacts of tests/test_config_fortios_policy_upgrade.py with the Helper of 1.0.17.

Run once with the Helper sources before the LLDP field change (commit af00a6a3, field policies with "802"), in the
engine image of the tree, with this file mounted as a test module and NETOPS_FIXTURE_OUT pointing to a writable
directory (see PROVENANCE.md). The bridge, proxy, engine, redaction and stores are the real ones of that release;
only the SSH transport answers the configuration of the scenario.
"""
import json
import os
import shutil
from pathlib import Path

import pytest

from netops_helper import config_fortios
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import archive_paths, backup, call, capture_specs, read, small_store  # noqa: F401
from test_config_fortios_policy_upgrade import SCENARIOS

OUT = Path(os.environ.get('NETOPS_FIXTURE_OUT', '/nonexistent'))


def test_policy_identifiers_of_1_0_17():
    identifiers = {}
    for version in ('7.6.8', '8.0.2'):
        policy = config_fortios._policy(version)
        assert (('switch-controller lldp-profile',), '802') in policy.public_fields
        identifiers[version] = {'read': policy.identifier,
                                'backup': config_fortios._policy(version, backup=True).identifier}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'identifiers.json').write_text(json.dumps(identifiers, indent=1, sort_keys=True) + '\n')


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_backup_read_and_baseline_of_1_0_17(env, archive_paths, tmp_path, monkeypatch, scenario):
    baselines = tmp_path / 'baselines'
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(baselines))
    env['wire'].config += SCENARIOS[scenario]
    first = read(env)['structuredContent']
    approved = read(env, snapshot_id=first['snapshot_id'], content_sha256=first['snapshot_sha256'],
                    approve_baseline=True)['structuredContent']
    assert approved['baseline_approved'] is True
    saved = backup(env)
    assert saved['history_retained'] is True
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
