"""Junos config_read/config_diff/config_backup paths with the Junos dialect rules of secret values
(netops_core.plugins.ju.disclosure.disclosure.secret_syntax_junos).

The comparison cases are synthetic; the chain tests run the REAL vJunos-switch capture
(``config_display_set_admin.out``) plus DERIVED statements through the real bridge, proxy, server, engine, adapter
and stores (only the SSH exec backend is replaced, ``test_config_junos_junos_config.Wire``).  Every Junos syntax of
``netops_core.secret_classes`` must disappear from the answer, the snapshot cache, the text behind
``content_sha256``, the audit file, the approved baseline and the backup record; the network facts of the same
capture must stay byte for byte.  Every value is synthetic (documentation addresses, invented names).
The dialect rules themselves are tested in the Core suite (test_secret_syntax_junos.py).
"""
import hashlib
import json

import pytest

from netops_core.plugins.ju.disclosure.disclosure import secret_syntax_junos as junos
from netops_core.plugins.ju.read import config_junos_adapter as adapter
from netops_core.secret_classes import CLASSES
from netops_helper import configuration, engine
from netops_helper.history import store
from test_config_junos_junos_config import CONFIG, _call, _ok, _read_args, env  # noqa: F401
from test_secret_canaries import canary_forms

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'

M = junos.MASK


def test_compare_lines_masks_the_snmp_community_of_a_header_and_a_block():
    output = ('[edit snmp community public]\n'
              '+    clients 192.0.2.0/24;\n'
              '[edit snmp]\n'
              '+   community private {\n'
              '+       authorization read-write;\n'
              '+   }\n'
              '[edit policy-options]\n'
              '+   community BGP-COMM members 65000:100;\n'
              '[edit system]\n'
              '+  /* changed by the change window */\n')
    lines, counts = adapter.compare_lines(output)
    assert lines == ['[edit snmp community <REDACTED>]', '+    clients 192.0.2.0/24;', '[edit snmp]',
                     '+   community <REDACTED> {', '+       authorization read-write;', '+   }',
                     '[edit policy-options]', '+   community BGP-COMM members 65000:100;',
                     '[edit system]', '+  /* changed by the change window */']
    assert counts == {'added_lines': 6, 'removed_lines': 0, 'hidden_added_lines': 1, 'hidden_removed_lines': 0,
                      'unparsed_lines': 0}


def test_compare_lines_never_returns_a_private_key_that_spans_lines():
    output = ('[edit security certificates local]\n'
              f'+    LOCAL "{_PEM_BEGIN} RSA PRIVATE KEY-----\n'
              'MIIFAKEpemBodyNOTREAL\n'
              '+abc/def\n'
              '-----END RSA PRIVATE KEY-----\n'
              '"; ## SECRET-DATA\n')
    lines, counts = adapter.compare_lines(output)
    text = '\n'.join(lines)
    assert 'MIIFAKE' not in text and 'abc/def' not in text and 'BEGIN' not in text
    assert counts['unparsed_lines'] > 0   # the engine reports such a comparison as incomplete


def _pending(syntax):
    """A form the taxonomy still assigns to a package (strict xfail in test_secret_class_canaries.py)."""
    return bool(syntax.package)



# ------------------------------------------------------------------------- the public chain over real fixtures

def _forms():
    """Every configuration syntax of the platform junos in secret_classes, with a unique synthetic value."""
    found = []
    for item in CLASSES:
        for syntax in item.syntax:
            if (syntax.platform != 'junos' or '{secret}' not in syntax.form or _pending(syntax)
                    or item.id in ('ipsec-sa-key', 'known-target-secret')):
                continue
            value = 'Kc%sJ%02dQv' % (item.id.replace('-', '')[:8], len(found))
            found.append((value, syntax.form.replace('{secret}', value)))
    return found


FORMS = _forms()
# DERIVED network facts next to the secrets (documentation addresses, invented names).
FACTS = (
    'set security zones security-zone trust interfaces ge-0/0/1.0',
    'set security policies from-zone trust to-zone untrust policy allow-web match source-address any',
    'set security policies from-zone trust to-zone untrust policy allow-web match destination-address any',
    'set security policies from-zone trust to-zone untrust policy allow-web then permit',
    'set security ike gateway GW-1 address 203.0.113.9',
    'set interfaces ge-0/0/3 unit 0 family inet address 198.51.100.1/30',
    'set interfaces ge-0/0/1 description "uplink to core-sw2 port 1/3"',
    'set interfaces lo0 unit 0 family iso address 49.0001.1920.0000.2001.00',
    'set routing-instances blue-vrf instance-type virtual-router',
    'set routing-instances blue-vrf interface ge-0/0/3.0',
    'set routing-instances blue-vrf routing-options static route 198.51.100.128/25 next-hop 198.51.100.2',
    'set policy-options policy-statement EXPORT-BGP term t1 from route-filter 198.51.100.0/24 exact',
    'set policy-options policy-statement EXPORT-BGP term t1 then accept',
    'set protocols bgp group ebgp neighbor 192.0.2.2 peer-as 65001',
    'set protocols bgp group ebgp export EXPORT-BGP',
    'set protocols isis interface ge-0/0/3.0',
    'set system ntp server 192.0.2.123 key 10',
    'set system syslog host 192.0.2.55 any notice',
    'set system name-server 192.0.2.53',
    'set system radius-server 192.0.2.50 port 1812',
    'set system login message "Authorized access only"',
    'set snmp location "rack 4 room 2"',
    'set snmp trap-options source-address lo0',
    'set vlans D30 vlan-id 30',
    'set forwarding-options enhanced-hash-key family inet layer-3',
    'set policy-options prefix-list api-key 192.0.2.10/32',
)
# `ENC` is FortiOS syntax; on Junos it is a name or a word of a description (review W4 2).
ENC_FACTS = (
    'set security address-book global address ENC 192.0.2.5/32',
    'set vlans ENC vlan-id 30',
    'set interfaces ge-0/0/1 description "ENC uplink"',
)


def _expected(text):
    return junos.mask_text(text)[0]


@pytest.fixture
def stores(env, tmp_path, monkeypatch):
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(tmp_path / 'baselines'))
    monkeypatch.setenv('NETOPS_CONFIG_HISTORY_DIR', str(tmp_path / 'config-history'))
    monkeypatch.setenv('NETOPS_HISTORY_DIR', str(tmp_path / 'history'))
    monkeypatch.setattr(store, 'BUDGET_BYTES', 64 * 1024 * 1024)
    monkeypatch.setattr(store, 'FREE_MINIMUM_BYTES', 4 * 1024 * 1024)
    monkeypatch.setattr(store, '_filesystem', lambda _: (512 * 1024 * 1024, 256 * 1024 * 1024))
    wire = env['wire']
    # config_backup runs under the cancellable read budget; the replayed exec backend has no use for it.
    monkeypatch.setattr(engine.core_ssh, 'run_command', lambda *args, cancelled=None, **kwargs: wire(*args, **kwargs))
    return tmp_path


def _leaks(sinks, values):
    return ['%s in %s as %s' % (value, name, form) for name, data in sorted(sinks.items()) for value in values
            for form, needle in canary_forms(value) if needle and needle in data]


def _pages(env, first):
    text, page = first['untrusted_device_output'], first
    answers = [json.dumps(first)]
    while page['next_offset'] is not None:
        page = _ok(_call(env, 'config_read', _read_args(snapshot_id=first['snapshot_id'], offset=page['next_offset'],
                                                        limit=4000, content_sha256=first['content_sha256'])))
        text += page['untrusted_device_output']
        answers.append(json.dumps(page))
    return text, answers


def test_every_junos_secret_syntax_leaves_no_sink_and_the_network_facts_stay(env, stores):
    capture = CONFIG + ''.join(form + '\n' for _, form in FORMS) + ''.join(fact + '\n' for fact in FACTS)
    env['wire'].config = capture
    first = _ok(_call(env, 'config_read', _read_args(limit=4000)))
    text, answers = _pages(env, first)
    # the client receives the capture line by line, only the secret values masked; the response chain keeps the
    # format word and `cak` after pre-shared-key (test_pre_shared_key_format_word_reaches_the_client)
    assert text.split('\n') == _expected(capture).split('\n')
    assert first['content_sha256'] == hashlib.sha256(text.encode('ascii')).hexdigest()
    assert first['redaction_profile'] == adapter.PROFILE and adapter.PROFILE.startswith('juniper_junos-full-2:')
    for fact in FACTS:
        assert fact + '\n' in text, fact
    assert first['redacted_count'] == first['credential_redactions'] == 3 + len(FORMS)
    approval = _ok(_call(env, 'config_read', _read_args(snapshot_id=first['snapshot_id'],
                                                        content_sha256=first['content_sha256'],
                                                        approve_baseline=True)))
    assert approval['baseline_approved'] is True
    backup = _call(env, 'config_backup', {'target': 'sw-b', 'platform': 'juniper_junos_els'})['structuredContent']
    assert backup['history_retained'] is True, {key: backup.get(key) for key in ('error_code', 'error', 'status')}
    cache = repr([snapshot.text.page(0, snapshot.text.total)[0] for snapshot in configuration._SNAPSHOTS.values()])
    baseline, = (stores / 'baselines').glob('*.json')
    archived, = (stores / 'config-history').glob('*/*.json')
    audit = stores / 'state' / 'helper' / 'operations.jsonl'
    sinks = {'answer': '\n'.join(answers).encode(), 'cache': cache.encode(), 'content_sha256-input': text.encode(),
             'audit': audit.read_bytes(), 'baseline': baseline.read_bytes(), 'backup': archived.read_bytes()}
    assert not _leaks(sinks, [value for value, _ in FORMS])
    for name in ('baseline', 'backup'):
        record = json.loads(sinks[name])
        assert record['text'] == text and record['profile'] == adapter.PROFILE, name
        assert all(fact in record['text'] for fact in FACTS), name


def test_pre_shared_key_format_word_reaches_the_client(env):
    env['wire'].config = CONFIG + 'set security ike policy IKE-POL pre-shared-key ascii-text "$9$abcdef"\n'
    first = _ok(_call(env, 'config_read', _read_args()))
    assert first['untrusted_device_output'].endswith('pre-shared-key ascii-text "<REDACTED>"\n')


def test_config_diff_of_two_snapshots_shows_a_changed_security_policy_and_snmp_target(env):
    base = _ok(_call(env, 'config_read', _read_args()))
    env['wire'].config = CONFIG + ('set snmp community Kcsnmpdiff1Qv clients 192.0.2.0/24\n'
                                   'set security policies from-zone trust to-zone untrust policy allow-dns then permit\n')
    other = _ok(_call(env, 'config_read', _read_args()))
    diff = _ok(_call(env, 'config_diff', {'target': 'sw-b', 'platform': 'juniper_junos_els',
                                          'base_snapshot': base['snapshot_id'],
                                          'other_snapshot': other['snapshot_id']}))
    assert diff['untrusted_device_output'] == (
        '--- base\n+++ other\n+set snmp community <REDACTED> clients 192.0.2.0/24\n'
        '+set security policies from-zone trust to-zone untrust policy allow-dns then permit\n')
    assert 'Kcsnmpdiff1Qv' not in json.dumps(diff)


def test_a_version_1_baseline_is_never_compared_with_a_version_2_capture(env, stores):
    # A baseline approved before W4 names the allowlist profile and holds its markers.
    first = _ok(_call(env, 'config_read', _read_args()))
    _ok(_call(env, 'config_read', _read_args(snapshot_id=first['snapshot_id'], content_sha256=first['content_sha256'],
                                             approve_baseline=True)))
    path, = (stores / 'baselines').glob('*.json')
    record = json.loads(path.read_text())
    legacy = '\n'.join('<UNVERIFIED:juniper-junos-opaque-line>' if M in line else line
                       for line in record['text'].split('\n'))
    record.update(profile=adapter.LEGACY_PROFILES[0], text=legacy,
                  content_sha256=hashlib.sha256(legacy.encode('ascii')).hexdigest())
    path.write_text(json.dumps(record))
    configuration._SNAPSHOTS.clear()
    current = _ok(_call(env, 'config_read', _read_args()))
    result = _call(env, 'config_diff', {'target': 'sw-b', 'platform': 'juniper_junos_els',
                                        'base_snapshot': 'baseline', 'other_snapshot': current['snapshot_id']})
    shown = json.dumps(result)
    assert result['isError'] is True or result['structuredContent'].get('ok') is False, result
    assert 'config_baseline_unavailable' in shown and '"identical"' not in shown
    assert adapter.LEGACY_PROFILES[0] != adapter.PROFILE


def test_an_enc_word_neither_refuses_the_capture_nor_is_masked_by_the_dialect(env, stores):
    capture = CONFIG + ''.join(fact + '\n' for fact in ENC_FACTS)
    env['wire'].config = capture
    first = _ok(_call(env, 'config_read', _read_args(limit=4000)))
    text, _ = _pages(env, first)
    assert len(text.split('\n')) == len(capture.split('\n'))
    assert [junos.mask_line(fact) for fact in ENC_FACTS] == [(fact, 0) for fact in ENC_FACTS]


def test_an_enc_word_reaches_the_client(env, stores):
    env['wire'].config = CONFIG + ''.join(fact + '\n' for fact in ENC_FACTS)
    text, _ = _pages(env, _ok(_call(env, 'config_read', _read_args(limit=4000))))
    for fact in ENC_FACTS:
        assert fact + '\n' in text, fact
