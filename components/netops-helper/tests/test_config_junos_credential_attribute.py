"""Class credential-attribute (1.0.19) on the Junos display-set capture, its stored records and the live comparison.

The capture is the real vJunos-switch display set (fixtures/real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7)
with derived lines in the same syntax: an API token of a statement that the Junos dialect does not list (DERIVED, as a
newer release would print it: `set system services telemetry-agent api-token "<v>"`; no other class masks it) and
the load-balancing statements `hash-key` and `enhanced-hash-key` and a prefix list named `vpn-key`, which are no
credentials. A record that a
Helper wrote before the class (1.0.18 or an earlier 1.0.19) holds the value in clear; it is read through the read
projection (netops_core.credential_attributes) as the record of the current capture, without a new profile.
"""
import hashlib
import json

from netops.files import write_private
from netops_core.plugins.ju.read import config_junos_adapter as adapter
from netops_helper import configuration
from test_config_junos_junos_config import (B_SECRET, COMPARE_SECRET, CONFIG, M, _call, _ok, _read_args, _redact,
                                            env)  # noqa: F401 (pytest fixture)

TOKEN = 'PrbJnsTok7Kq2Lw9Xc4Vn8Bz1Hf3'
LINE = 'set system services telemetry-agent api-token "%s"'
EXTRA = (LINE % TOKEN + '\n' +
         'set forwarding-options enhanced-hash-key symmetric\n'
         'set forwarding-options hash-key family inet layer-3\n'
         'set policy-options prefix-list vpn-key 192.0.2.0/24\n')


def test_capture_masks_the_token_and_keeps_hash_key_statements_and_prefix_lists():
    text, count, summary = _redact(CONFIG + EXTRA)
    assert TOKEN not in text
    assert text.splitlines()[-4:] == [
        LINE % M, 'set forwarding-options enhanced-hash-key symmetric',
        'set forwarding-options hash-key family inet layer-3', 'set policy-options prefix-list vpn-key 192.0.2.0/24']
    assert count == summary['credential_redactions'] == 3 + 1
    # The stored text is a fixed point of the read projection.
    assert adapter.project_credential_attributes(text) == (text, 0, 0)


def test_a_stored_record_without_the_class_is_compared_as_the_current_capture(env, tmp_path):
    baselines = tmp_path / 'baselines'
    env['monkeypatch'].setenv('NETOPS_CONFIG_BASELINE_DIR', str(baselines))
    env['wire'].config = CONFIG + EXTRA
    initial = _ok(_call(env, 'config_read', _read_args()))
    approval = _ok(_call(env, 'config_read', _read_args(
        snapshot_id=initial['snapshot_id'], content_sha256=initial['content_sha256'], approve_baseline=True)))
    assert approval['baseline_approved'] is True
    saved = next(baselines.glob('*.json'))
    record = json.loads(saved.read_text())
    masked_line = LINE % M
    assert masked_line in record['text'] and TOKEN not in record['text']
    # The record as a Helper without the class stored it: the value in clear, one hidden value less.
    record['text'] = record['text'].replace(masked_line, LINE % TOKEN, 1)
    record['content_sha256'] = hashlib.sha256(record['text'].encode('ascii')).hexdigest()
    record['redacted_count'] -= 1
    if 'credential_redactions' in record['metadata']:
        record['metadata']['credential_redactions'] -= 1
    write_private(saved, json.dumps(record).encode('ascii'), replace=True)
    stored = saved.read_bytes()
    configuration._SNAPSHOTS.clear()

    projected, withheld, masks = adapter.project_credential_attributes(record['text'])
    assert (withheld, masks) == (1, 1) and TOKEN not in projected

    current = _ok(_call(env, 'config_read', _read_args()))
    assert current['untrusted_device_output'] == projected
    diff = _ok(_call(env, 'config_diff', {'target': 'sw-b', 'platform': 'juniper_junos_els',
                                          'base_snapshot': 'baseline', 'other_snapshot': current['snapshot_id']}))
    assert diff['identical'] is True and diff['untrusted_device_output'] == ''
    assert diff['baseline_snapshot'] == initial['snapshot_id']
    assert TOKEN not in json.dumps([current, diff]) and B_SECRET not in json.dumps([current, diff])
    assert saved.read_bytes() == stored   # the file stays as stored


def test_hierarchical_comparison_masks_the_leaf_of_the_same_configuration():
    compare = COMPARE_SECRET + ('[edit system services telemetry-agent]\n'
                                '-  api-token "PrbJnsTokOld7Kq2Lw9";\n'
                                '+  api-token "%s";\n'
                                '[edit forwarding-options]\n'
                                '+  enhanced-hash-key symmetric;\n' % TOKEN)
    lines, counts = adapter.compare_lines(compare)
    shown = '\n'.join(lines)
    assert TOKEN not in shown and 'PrbJnsTokOld' not in shown
    assert '-  api-token "' + M + '";' in lines and '+  api-token "' + M + '";' in lines
    assert '+  enhanced-hash-key symmetric;' in lines
    assert counts['unparsed_lines'] == 0
    assert counts['hidden_added_lines'] >= 1 and counts['hidden_removed_lines'] >= 1
