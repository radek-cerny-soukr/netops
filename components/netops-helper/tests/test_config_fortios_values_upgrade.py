"""Upgrade from 1.0.18: FortiOS and FortiADC records of the value rules `secret-class-values-2`.

1.0.19 masks the token in the path of an incoming webhook URL, FortiToken activation codes and PagerDuty integration
keys (docs/security/secret-classes.md). The value rules and the field policy are part of the policy identifier, so the
identifier of 1.0.18 records differs from the current one. The stored artefacts in fixtures/fortios_values_1_0_18 were
written by the Helper of 1.0.18 itself (make_fixture.py, PROVENANCE.md): a retained ordinary read, its approved
baseline and a backup of one configuration per scenario, and the identifiers that 1.0.18 computed. They are installed
unchanged into the private stores and read by the current bridge, proxy, engine and stores.

A record of 1.0.18 is read through the projection of the current value rules (configuration.project_released,
docs/security/redaction-versions.md rule 1): it is the record that 1.0.19 writes for the same capture, byte for byte,
with the placeholders numbered as a capture numbers them. The baseline and the backups of 1.0.18 stay usable, no value
that 1.0.19 masks reaches an answer, and the files stay as stored.

A full record keeps no digest of a hidden value: configuration.store refuses hidden records for a full profile, the
stored metadata has a closed set of keys (configuration._capture_metadata) and a comparison with a retained record never
compares hidden records. The scenario `visible` proves it for an account with full visibility (drift `complete`,
`identical`, no `secrets_changed`); the scenario `vdom` places the activation codes inside `config vdom` / `edit <vdom>`
and a webhook inside `config global` (the shape of the multi-VDOM captures in
fixtures/real/fortinet/fortigate60f_7.6.8_multivdom).
"""
import hashlib
import json
from pathlib import Path

import pytest

from netops_helper import config_fortiadc, config_fortios, configuration
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import (archive_paths, backup, call, capture_specs, drift, read, restart,  # noqa: F401
                                small_store)

FIXTURE = Path(__file__).parent / 'fixtures' / 'fortios_values_1_0_18'
WEBHOOK = ('config system automation-action\n'
           '    edit "%s"\n'
           '        set action-type webhook\n'
           '        set protocol https\n'
           '        set uri "%s"\n'
           '        set port 443\n'
           '    next\n'
           'end\n')
TOKEN = 'PrbUpg-k3Lq8Wz2Xv7Nc5Bt9Hd4Jf6Mg1Rs0Ya2E_kPq7Lm3Wx9Vc4Nb8Tz1Hd6Jf2Mg5R'
DISCORD_PATH = 'discord.com/api/webhooks/1187364520918273645/'
# A second Discord webhook (the fixtures hold only documentation and allowed public domains, release/check_source.py).
HOOK_PATH = 'discord.com/api/webhooks/1187364520918273646/'
# Invented values of the scenario "values"; 1.0.18 stored all but JSON_TOKEN and PASSWORD in clear.
HOOK_TOKEN = 'Pr0bUpgX7qLm2Wv9Nc4Tz8Hd'
JSON_TOKEN = 'PrbTok7Kq2Lw9Xc4Vn8Bz1Hf3Jd6Mt0R'
ROUTING_KEY = 'e93facc04764012d7bfb002500d5d1a6'
ACTIVATION_CODE = 'PRB7Q2LM9XC4VN8B'
VDOM_ACTIVATION_CODE = 'PRB3K8NW5YT1RJ6D'
PASSWORD = 'PrbUpgENC7Kq2Lw9Xc4Vn8Bz1Hf3Jd6'
FORTITOKEN = ('config user fortitoken\n'
              '    edit "%s"\n'
              '        set activation-code "%s"\n'
              '    next\n'
              'end\n')
# The groups of an access profile that proves full visibility (config_fortios.assess).
READ_GROUPS = ('authgrp', 'ftviewgrp', 'fwgrp', 'loggrp', 'netgrp', 'secfabgrp', 'sysgrp', 'utmgrp', 'vpngrp',
               'wanoptgrp', 'wifi')
SCENARIOS = {
    'plain': WEBHOOK % ('notify-generic', 'hooks.example.net/notify'),
    'webhook': WEBHOOK % ('discord-ops', DISCORD_PATH + TOKEN),
    # A JSON body with a member that 1.0.18 masked (token) before one it did not (routing_key), a webhook URL, a
    # FortiToken Mobile activation code next to an empty one and a secret field that 1.0.18 masked after them: the
    # projection adds three placeholders between two of 1.0.18 and renumbers the later one.
    'values': ('config system automation-action\n'
               '    edit "pagerduty"\n'
               '        set action-type webhook\n'
               '        set protocol https\n'
               '        set uri "events.example.net/v2/enqueue"\n'
               '        set port 443\n'
               '        set http-body "{\\"token\\": \\"%s\\", \\"routing_key\\": \\"%s\\", '
               '\\"event_action\\": \\"trigger\\"}"\n'
               '    next\n'
               '    edit "discord-alerts"\n'
               '        set action-type webhook\n'
               '        set protocol https\n'
               '        set uri "https://%s%s"\n'
               '    next\n'
               'end\n'
               'config user fortitoken\n'
               '    edit "FTKMOB1234567890"\n'
               '        set activation-code "%s"\n'
               '    next\n'
               '    edit "FTKMOB1234567891"\n'
               "        set activation-code ''\n"
               '    next\n'
               'end\n'
               'config user local\n'
               '    edit "prb-upgrade"\n'
               '        set type password\n'
               '        set passwd ENC %s\n'
               '    next\n'
               'end\n') % (JSON_TOKEN, ROUTING_KEY, HOOK_PATH, HOOK_TOKEN, ACTIVATION_CODE, PASSWORD),
    # N1: the account of the target (b-user) with an access profile of full visibility, a webhook URL and an
    # activation code: the capture is complete.
    'visible': ('config system admin\n'
                '    edit "b-user"\n'
                '        set accprofile "fixture-read"\n'
                '    next\n'
                'end\n'
                'config system accprofile\n'
                '    edit "fixture-read"\n'
                '        set scope global\n'
                '        set cli-show enable\n' +
                ''.join('        set %s read\n' % group for group in READ_GROUPS) +
                '    next\n'
                'end\n' + WEBHOOK % ('discord-ops', DISCORD_PATH + TOKEN) +
                FORTITOKEN % ('FTKMOB1234567890', ACTIVATION_CODE)),
    # N2: multi-VDOM: a webhook inside config global, an activation code in each of two VDOMs (config vdom /
    # edit <vdom> / config user fortitoken, the VDOM names of the measured multi-VDOM 60F).
    'vdom': ('config global\n' + (WEBHOOK % ('discord-global', 'https://' + HOOK_PATH + HOOK_TOKEN)) + 'end\n'
             'config vdom\n'
             'edit root\n' + FORTITOKEN % ('FTKMOB1234567892', ACTIVATION_CODE) + 'next\n'
             'edit fixture-vdom\n' + FORTITOKEN % ('FTKMOB1234567893', VDOM_ACTIVATION_CODE) + 'next\n'
             'end\n'),
}
# The values of each scenario that 1.0.19 masks (none may reach an answer) and the facts that stay visible.
HIDDEN = {'plain': (), 'webhook': (TOKEN,), 'values': (HOOK_TOKEN, JSON_TOKEN, ROUTING_KEY, ACTIVATION_CODE, PASSWORD),
          'visible': (TOKEN, ACTIVATION_CODE), 'vdom': (HOOK_TOKEN, ACTIVATION_CODE, VDOM_ACTIVATION_CODE)}
KEPT = {'plain': ('hooks.example.net/notify',), 'webhook': (DISCORD_PATH + '<REDACTED:credential#',),
        'values': (HOOK_PATH + '<REDACTED:credential#', 'set activation-code ""', 'FTKMOB1234567890',
                   'events.example.net/v2/enqueue'),
        'visible': (DISCORD_PATH + '<REDACTED:credential#', 'set accprofile fixture-read', 'FTKMOB1234567890'),
        'vdom': (HOOK_PATH + '<REDACTED:credential#', 'config vdom', 'FTKMOB1234567892', 'FTKMOB1234567893')}
FIRMWARE = {'7.6.8': ('FortiGate-60F', '7.6.8', '3744'), '8.0.2': ('FortiGate-80F', '8.0.2', '0251')}
ADC_FIRMWARE = (config_fortiadc.SUPPORTED,)


def recorded():
    """The identifiers of the 1.0.18 policies, as 1.0.18 computed them."""
    return json.loads((FIXTURE / 'identifiers.json').read_text())


def project(text, platform='fortios', firmware=FIRMWARE['7.6.8']):
    """configuration.project_released with the moved fields of the current policy of this firmware."""
    policy = (config_fortios.policy_for(firmware) if platform == 'fortios' else config_fortiadc.policy_for(firmware))
    return configuration.project_released(text, platform, empty_public_fields=policy.empty_public_fields)


@pytest.fixture
def baselines(tmp_path, monkeypatch):
    directory = tmp_path / 'baselines'
    monkeypatch.setenv('NETOPS_CONFIG_BASELINE_DIR', str(directory))
    return directory


def install(scenario, archive_paths, baselines):
    """Copy the 1.0.18 artefacts into the private stores of this Helper, as an upgrade finds them."""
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


def snapshot_text(identity):
    snapshot = configuration._SNAPSHOTS[identity]
    return snapshot.text.page(0, snapshot.text.total)[0]


def test_the_released_identifiers_are_those_of_the_1_0_18_policies():
    identifiers = recorded()
    for version, firmware in FIRMWARE.items():
        for origin, backup_policy in (('read', False), ('backup', True)):
            released = config_fortios.released_identifier(firmware, backup=backup_policy)
            assert released == identifiers[version][origin]
            assert released != config_fortios.policy_for(firmware, backup=backup_policy).identifier
            assert released.startswith('fortios-full-3:')


def test_the_released_fortiadc_identifiers_are_those_that_1_0_18_computed():
    identifiers = recorded()['fortiadc']
    assert set(identifiers) == {config_fortiadc.SUPPORTED[1]}
    for firmware in ADC_FIRMWARE:
        version = config_fortiadc.policy_firmware(firmware)
        released = config_fortiadc.released_identifier(firmware)
        assert released == identifiers[version]['archive']
        assert released != config_fortiadc.policy_for(firmware).identifier and released.startswith('fortiadc-full-3:')
        # the 1.0.17 identifier that 1.0.18 read is still read
        assert identifiers[version]['version_1'] in config_fortiadc.readable_identifiers(firmware)


@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_the_projection_is_idempotent_and_keeps_a_record_of_the_current_rules(scenario):
    for path in sorted(path for path in (FIXTURE / scenario).rglob('*.json') if path.name != 'ids.json'):
        stored = json.loads(path.read_text())['text']
        projected, withheld, masks = project(stored)
        assert (projected == stored) is (masks == 0) is (scenario == 'plain')
        assert project(projected) == (projected, 0, 0)
        assert all(value not in projected for value in HIDDEN[scenario])
        assert all(fact in projected for fact in KEPT[scenario])
    # an empty value and the placeholders of the current rules stay
    current = '    set activation-code ""\n    set http-body "{\\"routing_key\\": \\"<REDACTED:credential#2>\\"}"\n'
    assert project('config user fortitoken\n' + current) == ('config user fortitoken\n' + current, 0, 0)


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_records_of_1_0_18_are_read_as_the_records_of_the_current_rules(env, archive_paths, baselines, monkeypatch,
                                                                        scenario):
    ids, installed = install(scenario, archive_paths, baselines)
    assert all(any(value.encode() in data for data in installed.values()) for value in HIDDEN[scenario]
               if value not in (JSON_TOKEN, PASSWORD))
    env['wire'].config += SCENARIOS[scenario]
    env['bridge'] = restart(monkeypatch)
    current_profile = config_fortios.policy_for(FIRMWARE['7.6.8']).identifier
    assert ids['read_profile'] == recorded()['7.6.8']['read'] != current_profile
    answers = []

    # a fresh capture of the same configuration: the record that 1.0.19 writes
    current = read(env)
    answers.append(current)
    assert not current['isError'], current
    current = current['structuredContent']
    assert current['redaction_profile'] == current_profile
    fresh_text = snapshot_text(current['snapshot_id'])
    fresh_record = json.loads(next(archive_paths[0].glob('*/%s-*.json' % current['snapshot_id'])).read_text())
    for fact in KEPT[scenario]:
        assert fact in fresh_text

    # the projection of every stored 1.0.18 record is that record, byte for byte, with its counts
    for path, data in installed.items():
        stored = json.loads(data)
        projected, withheld, masks = project(stored['text'])
        assert projected == fresh_text == fresh_record['text'], path
        assert stored['redacted_count'] + withheld == fresh_record['redacted_count']
        assert (stored['metadata']['credential_redactions'] + masks ==
                fresh_record['metadata']['credential_redactions'])
        assert {key: value for key, value in stored['metadata'].items() if key != 'credential_redactions'} == {
            key: value for key, value in fresh_record['metadata'].items() if key != 'credential_redactions'}

    # the stored read and backup are paged as the projected text under the current profile
    for origin in ('backup', 'read'):
        page = read(env, snapshot_id=ids[origin])
        answers.append(page)
        assert not page['isError'], page
        content = page['structuredContent']
        assert content['redaction_version'] == 2 and content['redaction_profile'] == current_profile
        assert content['untrusted_device_output'] == current['untrusted_device_output']
        assert content['snapshot_sha256'] == current['snapshot_sha256']
        assert content['redacted_count'] == current['redacted_count']

    # the approved baseline of 1.0.18 is compared with the new capture: the same configuration, no change
    compared = baseline_diff(env, current['snapshot_id'])
    answers.append(compared)
    assert not compared['isError'], compared
    assert compared['structuredContent']['ok'] and compared['structuredContent']['identical'] is True

    # drift pairs the backup of 1.0.18 with a new backup of the same configuration
    fresh = backup(env)
    result = drift(env)
    answers.extend((fresh, result))
    assert 'error_code' not in result and 'unreadable' not in result, result
    assert (result['base_snapshot'], result['other_snapshot']) == (ids['backup'], fresh['snapshot_id']), result
    # the same configuration: no line differs, both captures under the current policy
    assert result['untrusted_device_output'] == '' and result['secrets_changed'] == [], result
    assert result['secrets_changed_count'] == 0 and result['hidden_lines_compared'] is False, result
    assert result['base_capture']['redaction_profile'] == result['other_capture']['redaction_profile'] == current_profile
    if scenario == 'visible':
        # N1: an account with full visibility; the record of 1.0.18 and the new one are complete and identical, and
        # no digest of a hidden value (webhook token, activation code) reports a changed secret
        assert all(json.loads(data)['metadata']['configuration_complete'] is True for data in installed.values())
        assert fresh_record['metadata']['configuration_complete'] is True
        assert result['status'] == 'complete' and result['identical'] is True and 'reason' not in result, result
    else:
        # the fixture account proves no full visibility: drift reports the status incomplete and no `identical`
        assert result['status'] == 'incomplete' and 'identical' not in result, result

    # no value that 1.0.19 masks reaches an answer, and nothing was rewritten
    published = json.dumps(answers)
    assert all(value not in published for value in HIDDEN[scenario])
    assert all(path.read_bytes() == data for path, data in installed.items())


@pytest.mark.parametrize('env', ['fortiadc'], indirect=True)
def test_fortiadc_archives_of_1_0_18(env, archive_paths, monkeypatch):
    """A FortiADC archive of 1.0.18: the text of a capture as 1.0.18 stored it, under the identifier that 1.0.18
    computed (identifiers.json). Without a value that 1.0.19 masks it is the current text; with a webhook URL its token
    is in clear and the archive is read through the projection."""
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    first = read(env)
    assert not first['isError'], first
    identity = first['structuredContent']['snapshot_id']
    archive, = archive_paths[0].glob('*/*.aesgcm')
    key, magic = configuration._fortiadc_archive_key(), configuration._ADC_ARCHIVE_MAGIC
    raw = archive.read_bytes()
    record = json.loads(AESGCM(key).decrypt(raw[len(magic):len(magic) + 12], raw[len(magic) + 12:], magic))
    firmware = tuple(record['firmware'])
    released = recorded()['fortiadc'][config_fortiadc.policy_firmware(firmware)]['archive']
    assert config_fortiadc.released_identifier(firmware) == released
    current = config_fortiadc.policy_for(firmware).identifier
    assert record['profile'] == current != released
    shape = configuration._history_shape(configuration._SNAPSHOTS[identity], profile=released)

    def install(text):
        for old in archive_paths[0].glob('*/*.aesgcm'):
            old.unlink()
        data = json.dumps(dict(record, profile=released, text=text,
                               content_sha256=hashlib.sha256(text.encode()).hexdigest())).encode()
        nonce = os.urandom(12)
        path = archive.parent / ('%s-%s.aesgcm' % (identity, shape))
        path.write_bytes(magic + nonce + AESGCM(key).encrypt(nonce, data, magic))
        path.chmod(0o600)
        return restart(monkeypatch), path

    env['bridge'], _ = install(record['text'])
    second = read(env)
    assert not second['isError'], second
    other = second['structuredContent']['snapshot_id']
    compared = call(env, 'config_diff', base_snapshot=identity, other_snapshot=other)
    assert not compared['isError'], compared
    assert compared['structuredContent']['identical'] is True
    assert compared['structuredContent']['base_capture']['redaction_profile'] == current

    # the same configuration with a webhook URL: 1.0.18 stored its token in clear
    url = 'https://' + HOOK_PATH + HOOK_TOKEN
    head = 'config system global\n'
    assert record['text'].startswith(head) and env['wire'].config.count('# config system global\n') == 1
    stored = record['text'].replace(head, head + '    set comments ' + url + '\n', 1)
    env['wire'].config = env['wire'].config.replace('# config system global\n',
                                                    '# config system global\n    set comments "%s"\n' % url, 1)
    env['bridge'], path = install(stored)
    before = path.read_bytes()
    third = read(env)
    assert not third['isError'], third
    fresh = third['structuredContent']['snapshot_id']
    fresh_text = snapshot_text(fresh)
    assert HOOK_PATH + '<REDACTED:credential#' in fresh_text and HOOK_TOKEN not in fresh_text
    projected, withheld, masks = project(stored, 'fortiadc', firmware)
    assert projected == fresh_text and (withheld, masks) == (1, 1)
    assert project(projected, 'fortiadc', firmware) == (projected, 0, 0)
    compared = call(env, 'config_diff', base_snapshot=identity, other_snapshot=fresh)
    assert not compared['isError'], compared
    assert compared['structuredContent']['identical'] is True
    assert compared['structuredContent']['base_capture']['redaction_profile'] == current
    assert HOOK_TOKEN not in json.dumps([third, compared])
    assert path.read_bytes() == before


def test_a_capture_refuses_the_policy_of_the_1_0_18_value_rules():
    """N3: the value rules of 1.0.18 (RELEASED_VALUE_RULES) only name an identifier in the Helper. A capture never
    accepts a policy of those rules (it would publish webhook path tokens and integration keys); only an explicit
    request for the public text of 1.0.18 (StreamRedactor(released=True), Admin netops_admin.fortios_redact) does,
    and that request with no other policy."""
    import dataclasses

    current = config_fortios.policy_for(FIRMWARE['7.6.8'])
    released = dataclasses.replace(current, value_rules=configuration.RELEASED_VALUE_RULES)
    assert released.identifier != current.identifier
    raw = SCENARIOS['webhook'] + SCENARIOS['values']
    for policy, flag in ((released, False), (current, True), (released, 1)):
        with pytest.raises(ValueError, match='invalid full configuration policy'):
            configuration.StreamRedactor((), 'all', policy=policy, released=flag)
    with pytest.raises(ValueError, match='invalid full configuration policy'):
        configuration.redact(raw, (), 'all', policy=released)
    # the capture of the current policy masks every value; the explicit request gives the text of 1.0.18
    text = configuration.redact(raw, (), 'all', policy=current)[0]
    published = text.page(0, text.total)[0]
    assert all(value not in published for value in (TOKEN, HOOK_TOKEN, ROUTING_KEY, JSON_TOKEN, PASSWORD))
    capture = configuration.StreamRedactor((), 'all', policy=released, released=True)
    try:
        capture.feed(raw.encode())
        earlier = capture.finish()[0]
    finally:
        capture.close()
    earlier = earlier.page(0, earlier.total)[0]
    assert all(value in earlier for value in (TOKEN, HOOK_TOKEN, ROUTING_KEY))
    assert all(value not in earlier for value in (JSON_TOKEN, PASSWORD))
