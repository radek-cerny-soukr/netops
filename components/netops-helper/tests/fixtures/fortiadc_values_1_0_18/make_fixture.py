"""Writes the stored FortiADC record of tests/test_config_fortiadc_credential_attribute.py with the Helper of 1.0.18.

Run with the Helper, Core and `src` sources of the released 1.0.18 tree (commit 953dee64), in the engine image of the
tree, with this file and the test module mounted as test modules of the 1.0.19 tests and NETOPS_FIXTURE_OUT pointing
to a writable directory (see PROVENANCE.md). The bridge, proxy, engine, redaction and the encrypted FortiADC archive
store are the real ones of that release; only the SSH transport answers the configuration.
"""
import importlib.util
import json
import os
from pathlib import Path
import shutil

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netops_helper import configuration
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import archive_paths, capture_specs, read, small_store  # noqa: F401
from test_config_fortiadc_credential_attribute import VALUE, scenario

OUT = Path(os.environ.get('NETOPS_FIXTURE_OUT', '/nonexistent'))


@pytest.mark.parametrize('env', ['fortiadc'], indirect=True)
def test_fortiadc_read_of_1_0_18(env, archive_paths):
    # the sources of 1.0.18: no class credential-attribute
    assert importlib.util.find_spec('netops_core.credential_attributes') is None
    env['wire'].config = scenario(env['wire'].config)
    first = read(env)
    assert not first['isError'], first
    first = first['structuredContent']
    assert first['redaction_version'] == 2
    archive, = archive_paths[0].glob('*/*.aesgcm')
    key, magic = configuration._fortiadc_archive_key(), configuration._ADC_ARCHIVE_MAGIC
    raw = archive.read_bytes()
    record = json.loads(AESGCM(key).decrypt(raw[len(magic):len(magic) + 12], raw[len(magic) + 12:], magic))
    # 1.0.18 stored the value of the unlisted credential field in clear
    assert VALUE in record['text']
    out = OUT
    shutil.rmtree(out / 'config-history', ignore_errors=True)
    (out / 'config-history' / archive.parent.name).mkdir(parents=True)
    shutil.copyfile(archive, out / 'config-history' / archive.parent.name / archive.name)
    (out / 'ids.json').write_text(json.dumps({'read': first['snapshot_id'], 'read_profile': first['redaction_profile'],
                                              'profile': record['profile']}, indent=1) + '\n')
