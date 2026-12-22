"""The FortiOS full redaction policies name the LLDP profile TLV fields as FortiOS shows them.

Up to 1.0.17 both policies listed one field "802" in switch-controller lldp-profile, an artifact of the field
grammar; FortiOS names the fields 802.1-tlvs and 802.3-tlvs (live `show full-configuration switch-controller
lldp-profile` on the FortiGate 80F 8.0.3 build0253, 2026-12-05, fixtures/real/fortinet/fortigate80f_8.0.3_build0253).
The real capture goes through the real engine.config_read (full redaction, defaults included); only the OpenSSH
client is the substituted one of tests/conftest.py (``wire``).
"""
from netops_helper import configuration as config_host
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.disclosure import config_fortios
from netops_helper import configuration
import netops_helper.engine as engine
from test_error_branches_helper_config_read import _device, _fortios

FIXTURES = Path(__file__).parent / 'fixtures'
KUFR = FIXTURES / 'real/fortinet/fortigate80f_8.0.3_build0253'
CONFIG = (KUFR / 'lldp_profile_full.txt').read_text(encoding='utf-8')
STATUS_803 = (KUFR / 'status.txt').read_text(encoding='utf-8')
# the real get system status of the 60F 7.6.8 build3744, projected to the same two lines
STATUS_768 = '\n'.join(
    line for line in json.loads((FIXTURES / 'firewall_health_fortios_60f_768.json').read_text())
    ['members']['probe']['responses']['get system status'].splitlines()
    if line.startswith(('Version:', 'Virtual domain configuration:'))) + '\n'
TLVS = ('802.1-tlvs', '802.3-tlvs')
# DERIVED: the real capture with the TLVs of profile "default" set to an option FortiOS offers for each field
# (FortiOS CLI reference, config switch-controller lldp-profile:
# https://docs.fortinet.com/document/fortigate/7.4.0/cli-reference/185620); the capture itself only unsets them
SET = {'802.1-tlvs': 'port-vlan-id', '802.3-tlvs': 'max-frame-size'}
DERIVED = CONFIG.replace('        unset 802.1-tlvs\n', '        set 802.1-tlvs port-vlan-id\n', 1).replace(
    '        unset 802.3-tlvs\n', '        set 802.3-tlvs max-frame-size\n', 1)


@pytest.fixture(autouse=True)
def _clean():
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    yield
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()


@pytest.mark.parametrize('version', ['7.6.8', '8.0.2'])
def test_both_policies_list_the_two_tlv_fields_and_not_the_artifact(version):
    policy = config_fortios._policy(version, policy_type=config_host.FullConfigPolicy)
    for prefix in ((), ('global',), ('vdom',)):
        path = prefix + ('switch-controller lldp-profile',)
        assert all((path, field) in policy.public_fields for field in TLVS)
        assert (path, '802') not in policy.public_fields


@pytest.mark.parametrize(('status', 'policy'), [(STATUS_803, '8.0.2'), (STATUS_768, '7.6.8')], ids=['803', '768'])
def test_the_real_lldp_profile_reads_without_unverified_tlv_fields(wire, status, policy):
    _device(wire, {'get system status': [0, status], 'show full-configuration': [0, CONFIG]})
    result = engine.config_read(_fortios(), 'fortios', 'all', True, redaction='full', include_defaults=True)
    assert result['ok'] is True and result['redaction'] == 'full', result
    assert result['redaction_profile'] == config_fortios._policy(policy, policy_type=config_host.FullConfigPolicy).identifier
    output = result['untrusted_device_output']
    rows = [line.strip() for line in output.splitlines()]
    assert all(rows.count('unset ' + field) == 4 for field in TLVS), output
    assert '<UNVERIFIED' not in output and result['unverified_count'] == 0, result.get('unverified_fields')


@pytest.mark.parametrize(('status', 'policy'), [(STATUS_803, '8.0.2'), (STATUS_768, '7.6.8')], ids=['803', '768'])
def test_set_tlv_fields_are_public_in_the_full_redaction(wire, status, policy):
    assert DERIVED != CONFIG
    _device(wire, {'get system status': [0, status], 'show full-configuration': [0, DERIVED]})
    result = engine.config_read(_fortios(), 'fortios', 'all', True, redaction='full', include_defaults=True)
    assert result['ok'] is True and result['redaction_profile'] == config_fortios._policy(policy, policy_type=config_host.FullConfigPolicy).identifier
    rows = [line.strip() for line in result['untrusted_device_output'].splitlines()]
    assert all(rows.count('set %s %s' % item) == 1 and rows.count('unset ' + item[0]) == 3 for item in SET.items())
    assert result['unverified_count'] == 0, result.get('unverified_fields')
