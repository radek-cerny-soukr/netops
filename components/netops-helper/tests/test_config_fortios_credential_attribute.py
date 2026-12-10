"""Class credential-attribute (1.0.19) on the FortiOS full capture and its stored records.

A newer firmware adds a field named like a credential that the field policy does not list (DERIVED in the syntax of
the FortiOS 7.6.8 SDN connector, netops-core/tests/fixtures/secret_value_probes.py `fos-sdn-kubernetes-secret-token`):
1.0.18 and the earlier 1.0.19 builds published it, the capture now masks its value (StreamRedactor._set). A record
written before holds the value in clear. It is read through the read projection (configuration.project_released,
docs/security/redaction-versions.md) as the record of the current capture: the same profile identifier for a record
of an earlier 1.0.19, the projection of 1.0.18 for a record of 1.0.18, no redaction_profile_changed and an identical
comparison with a new capture. The stored files stay as stored.
"""
import hashlib
import json
import re

import pytest

from netops_helper import config_fortios, configuration
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import archive_paths, call, capture_specs, read, restart, small_store  # noqa: F401
from test_config_fortios_values_upgrade import FIRMWARE, snapshot_text

SECRET = 'PrbAttrKey7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'
SCENARIO = ('config system sdn-connector\n'
            '    edit "k8s-prb"\n'
            '        set type kubernetes\n'
            '        set server "192.0.2.80"\n'
            '        set server-port 6443\n'
            '        set service-account-key "%s"\n'
            '        set secret-token ENC PrbAttrENC7Kq2Lw9Xc4Vn8\n'
            '    next\n'
            'end\n' % SECRET)
# The facts as the store writes them (a word without characters to escape is unquoted) and as the device prints them.
KEPT = ('k8s-prb', 'set type kubernetes', '192.0.2.80', 'set server-port 6443')
KEPT_RAW = ('edit "k8s-prb"', 'set type kubernetes', 'set server "192.0.2.80"', 'set server-port 6443')
_MARKER = re.compile(r'<REDACTED:credential#([0-9]+)>')


def _without_class(text):
    """The text that a Helper without the class stored for the same capture: the value in clear, the later
    placeholders numbered one lower."""
    line = re.search(r'    set service-account-key (<REDACTED:credential#([0-9]+)>)', text)
    assert line is not None
    removed = int(line.group(2))
    text = text[:line.start(1)] + SECRET + text[line.end(1):]
    return _MARKER.sub(lambda match: '<REDACTED:credential#%d>' % (int(match.group(1)) - (int(match.group(1)) > removed)),
                       text)


def test_the_capture_masks_the_unlisted_credential_field_and_keeps_the_facts():
    redactor = configuration.StreamRedactor((), 'all', policy=config_fortios.policy_for(FIRMWARE['7.6.8']))
    try:
        redactor.feed(SCENARIO.encode())
        text, _, count = redactor.finish()
        text = text.page(0, text.total)[0]
    finally:
        redactor.close()
    assert SECRET not in text and 'PrbAttrENC' not in text
    assert re.search(r'    set service-account-key <REDACTED:credential#[0-9]+>\n', text)
    assert all(fact in text for fact in KEPT)
    assert configuration.project_released(text, 'fortios', released=False) == (text, 0, 0)
    projected, withheld, masks = configuration.project_released(_without_class(text), 'fortios', released=False)
    assert (projected, withheld, masks) == (text, 1, 1)


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('origin', ['1.0.18', '1.0.19'])
def test_a_record_written_before_the_class_reads_as_the_current_capture(env, archive_paths, monkeypatch, origin):
    env['wire'].config += SCENARIO
    env['bridge'] = restart(monkeypatch)
    first = read(env)
    assert not first['isError'], first
    first = first['structuredContent']
    identity, current_profile = first['snapshot_id'], first['redaction_profile']
    assert current_profile == config_fortios.policy_for(FIRMWARE['7.6.8']).identifier
    fresh_text = snapshot_text(identity)
    assert SECRET not in fresh_text and all(fact in fresh_text for fact in KEPT)
    path, = archive_paths[0].glob('*/%s-*.json' % identity)
    record = json.loads(path.read_text())
    assert record['text'] == fresh_text

    # The record of the same capture as a Helper without the class stored it.
    old_text = _without_class(record['text'])
    profile = current_profile if origin == '1.0.19' else config_fortios.released_identifier(FIRMWARE['7.6.8'])
    old = dict(record, text=old_text, profile=profile, redacted_count=record['redacted_count'] - 1,
               content_sha256=hashlib.sha256(old_text.encode()).hexdigest(),
               metadata=dict(record['metadata'],
                             credential_redactions=record['metadata']['credential_redactions'] - 1))
    target = path
    if origin == '1.0.18':
        shape = configuration._history_shape(configuration._SNAPSHOTS[identity], profile=profile)
        target = path.parent / ('%s-%s.json' % (identity, shape))
        path.unlink()
    target.write_text(json.dumps(old))
    target.chmod(0o600)
    stored = target.read_bytes()
    env['bridge'] = restart(monkeypatch)

    page = read(env, snapshot_id=identity)
    assert not page['isError'], page
    content = page['structuredContent']
    assert content['redaction_version'] == 2 and content['redaction_profile'] == current_profile
    assert content['untrusted_device_output'] == first['untrusted_device_output']
    assert content['snapshot_sha256'] == first['snapshot_sha256']
    assert content['redacted_count'] == first['redacted_count']

    second = read(env)
    assert not second['isError'], second
    compared = call(env, 'config_diff', base_snapshot=identity,
                    other_snapshot=second['structuredContent']['snapshot_id'])
    assert not compared['isError'], compared
    assert compared['structuredContent']['identical'] is True
    assert compared['structuredContent']['base_capture']['redaction_profile'] == current_profile
    assert 'redaction_profile_changed' not in json.dumps(compared)
    assert SECRET not in json.dumps([page, second, compared])
    assert target.read_bytes() == stored


def test_the_response_chain_masks_it_as_its_last_step_and_only_in_set_syntax():
    from netops_helper import sanitize

    shown = sanitize.redact_response(SCENARIO, ())
    assert SECRET not in shown and 'PrbAttrENC' not in shown
    assert '        set service-account-key "<REDACTED>"' in shown
    assert all(fact in shown for fact in KEPT_RAW)
    assert sanitize.redact_response(shown, ()) == shown
    # Positional CLI, a log line and a JSON document are not read by this class.
    for text in ('route-map RM permit 10\n set community 65000:100\n',
                 'Dec  8 10:00:01 fw1 app[1]: operator will set api-key rotation\n'):
        assert sanitize.redact_response(text, ()) == text
