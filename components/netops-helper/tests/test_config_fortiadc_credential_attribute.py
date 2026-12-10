"""Class credential-attribute (1.0.19) on the FortiADC full capture, its stored records and its field policy.

A newer firmware adds a field named like a credential that the FortiADC 7.6.7 field policy does not list (DERIVED:
`cookie-signing-key` of a load-balance persistence entry; no real FortiADC capture of the fixtures holds such a
value, docs/security/credential-attribute-hits.json). 1.0.18 stored it in clear in the encrypted archive; the capture
now masks it (StreamRedactor._set). The archive in fixtures/fortiadc_values_1_0_18 was written by the Helper of 1.0.18
itself (make_fixture.py, PROVENANCE.md) under the identifier that 1.0.18 computed (the released identifier). It is
installed unchanged and read through the read projection (configuration.project_released,
docs/security/redaction-versions.md) as the record of the current capture: no redaction_profile_changed, an identical
comparison with a new capture, and the value reaches no answer.

The public fields of the FortiADC policy named like a credential (credential_name) are reviewed one by one (§83): their
values are a column name or a setting, which the class leaves visible.
"""
import json
from pathlib import Path
import re

import pytest

from netops_helper import config_fortiadc, configuration
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import archive_paths, call, capture_specs, read, restart, small_store  # noqa: F401

FIXTURE = Path(__file__).parent / 'fixtures' / 'fortiadc_values_1_0_18'
ROOT = Path(__file__).resolve().parents[3]
VALUE = 'PrbAdc18Attr7Kq2Lw9Xc4Vn8Bz1Hf3'
HEAD = 'config load-balance persistence\n'
BLOCK = ('  edit "prb-cookie"\n'
         '    set type insert-cookie\n'
         '    set cookie-signing-key "%s"\n'
         '  next\n') % VALUE
KEPT = ('prb-cookie', 'set type insert-cookie')
# The public fields of the FortiADC 7.6.7 policy (fields, unverified and inline header fields) whose name credential_name
# reads as a credential, with the reason their value stays visible.
REVIEWED = {
    'key': 'load-balance profile mysql-sharding: a column name; the bare Fortinet key is not read '
           '(FORTINET_NAME_EXCEPTIONS)',
    'allowed-credentials': 'security waf cors-protection cors-rule-list: enable or disable',
    'insert-allowed-credentials': 'security waf cors-protection cors-rule-list: enable or disable',
    'secure-private-key': 'system global: enable or disable (the encryption of stored private keys)',
}


def scenario(config):
    """The FortiADC configuration of the tests with the persistence entry of the newer firmware."""
    assert config.count(HEAD) == 1
    return config.replace(HEAD, HEAD + BLOCK, 1)


def test_the_public_fields_of_the_fortiadc_policy_named_like_a_credential_are_reviewed():
    from netops_core import credential_attributes
    from netops_core.secret_classes import credential_name

    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED)
    public = policy.public_fields | policy.unverified_fields | policy.inline_header_fields
    named = {name for _, name in public if credential_name(name)}
    assert named == set(REVIEWED)
    assert not any(item in policy.secret_fields for item in public)
    # their values in the real FortiADC 7.6.7 export and the settings they take stay visible
    export = (ROOT / 'tests' / 'v1' / 'fixtures' / 'fortiadc_7_6_7_full_export.conf').read_text()
    seen = 0
    for match in re.finditer(r'(?m)^[ \t]*set (%s) (.+)$' % '|'.join(map(re.escape, REVIEWED)), export):
        seen += 1
        assert not credential_attributes.attribute_masked(match.group(1), match.group(2).split(), fortinet=True)
    assert seen >= 1
    for name in REVIEWED:
        for value in ('enable', 'disable'):
            assert not credential_attributes.attribute_masked(name, [value], fortinet=True), (name, value)
    assert not credential_attributes.attribute_masked('key', ['account_id'], fortinet=True)


def test_the_capture_masks_the_unlisted_fortiadc_credential_field_and_keeps_the_facts():
    policy = config_fortiadc.policy_for(config_fortiadc.SUPPORTED)
    redactor = configuration.StreamRedactor((), 'all', policy=policy)
    try:
        redactor.feed((HEAD + BLOCK + 'end\n').encode())
        text, _, _ = redactor.finish()
        text = text.page(0, text.total)[0]
    finally:
        redactor.close()
    assert VALUE not in text and all(fact in text for fact in KEPT)
    assert re.search(r'    set cookie-signing-key <REDACTED:credential#[0-9]+>\n', text)
    assert configuration.project_released(text, 'fortiadc', released=False) == (text, 0, 0)


@pytest.mark.parametrize('env', ['fortiadc'], indirect=True)
def test_a_fortiadc_record_of_1_0_18_with_such_a_value_reads_as_the_current_capture(env, archive_paths, monkeypatch):
    ids = json.loads((FIXTURE / 'ids.json').read_text())
    firmware = config_fortiadc.SUPPORTED
    current_profile = config_fortiadc.policy_for(firmware).identifier
    released = json.loads((Path(__file__).parent / 'fixtures' / 'fortios_values_1_0_18' / 'identifiers.json')
                          .read_text())['fortiadc'][config_fortiadc.policy_firmware(firmware)]['archive']
    assert ids['profile'] == ids['read_profile'] == released == config_fortiadc.released_identifier(firmware)
    assert released != current_profile
    root, installed = archive_paths[0], {}
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path in sorted((FIXTURE / 'config-history').rglob('*.aesgcm')):
        target = root / path.relative_to(FIXTURE / 'config-history')
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        target.chmod(0o600)
        installed[target] = path.read_bytes()
    assert len(installed) == 1
    env['wire'].config = scenario(env['wire'].config)
    env['bridge'] = restart(monkeypatch)

    fresh = read(env)
    assert not fresh['isError'], fresh
    fresh = fresh['structuredContent']
    assert fresh['redaction_profile'] == current_profile and fresh['snapshot_id'] != ids['read']
    assert all(fact in fresh['untrusted_device_output'] for fact in KEPT)

    # the stored read of 1.0.18 is paged as the projected text under the current profile
    page = read(env, snapshot_id=ids['read'])
    assert not page['isError'], page
    content = page['structuredContent']
    assert content['redaction_version'] == 2 and content['redaction_profile'] == current_profile
    assert content['untrusted_device_output'] == fresh['untrusted_device_output']
    assert content['snapshot_sha256'] == fresh['snapshot_sha256']
    assert content['redacted_count'] == fresh['redacted_count']

    compared = call(env, 'config_diff', base_snapshot=ids['read'], other_snapshot=fresh['snapshot_id'])
    assert not compared['isError'], compared
    assert compared['structuredContent']['identical'] is True
    assert compared['structuredContent']['base_capture']['redaction_profile'] == current_profile
    assert 'redaction_profile_changed' not in json.dumps(compared)
    assert VALUE not in json.dumps([fresh, page, compared])
    assert all(path.read_bytes() == data for path, data in installed.items())
