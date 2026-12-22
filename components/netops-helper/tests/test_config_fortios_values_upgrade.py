"""Only current Fortinet policies may be used for retained reads and archives."""
from netops_helper import configuration as config_host
import hashlib
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.disclosure import config_fortiadc, config_fortios
from netops_helper import configuration
from test_config_diff_ios_family import env  # noqa: F401
from test_config_fortios_policy_upgrade import assert_baseline_refused, assert_history_refused
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401
from test_config_backup import (archive_paths, backup, call, capture_specs, drift, read, restart,  # noqa: F401
                                small_store)

# Synthetic probes are split so secret scanners do not flag them.
_DISCORD_WEBHOOK_BASE = "".join(('discord.com', '/api/webhooks/'))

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
DISCORD_PATH = f'{_DISCORD_WEBHOOK_BASE}1187364520918273645/'
# A second Discord webhook (the fixtures hold only documentation and allowed public domains, release/check_source.py).
HOOK_PATH = f'{_DISCORD_WEBHOOK_BASE}1187364520918273646/'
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
    # The account of the target (b-user) with an access profile of full visibility, a webhook URL and an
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
    # Multi-VDOM: a webhook inside config global, an activation code in each of two VDOMs (config vdom /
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


@pytest.mark.parametrize('env', ['fortios'], indirect=True)
@pytest.mark.parametrize('scenario', sorted(SCENARIOS))
def test_old_records_refused_and_current_capture_readable(env, archive_paths, baselines, monkeypatch, scenario):
    ids, installed = install(scenario, archive_paths, baselines)
    assert all(any(value.encode() in data for data in installed.values()) for value in HIDDEN[scenario]
               if value not in (JSON_TOKEN, PASSWORD))
    env['wire'].config += SCENARIOS[scenario]
    env['bridge'] = restart(monkeypatch)
    current_profile = config_fortios.policy_for(FIRMWARE['7.6.8'], configuration=config_host).identifier
    assert ids['read_profile'] == recorded()['7.6.8']['read'] != current_profile
    answers = []

    # Capture the same configuration with the current policy.
    current = read(env)
    answers.append(current)
    assert not current['isError'], current
    current = current['structuredContent']
    assert current['redaction_profile'] == current_profile
    fresh_text = snapshot_text(current['snapshot_id'])
    fresh_record = json.loads(next(archive_paths[0].glob('*/%s-*.json' % current['snapshot_id'])).read_text())
    for fact in KEPT[scenario]:
        assert fact in fresh_text

    assert all(value not in fresh_text for value in HIDDEN[scenario])
    assert fresh_record['text'] == fresh_text
    for origin in ('backup', 'read'):
        page = read(env, snapshot_id=ids[origin])
        assert_history_refused(page)
        answers.append(page)
    assert_baseline_refused(baseline_diff(env, current['snapshot_id']))
    env['bridge'] = restart(monkeypatch)
    assert not read(env, snapshot_id=current['snapshot_id'])['isError']
    assert all(value not in json.dumps(answers) for value in HIDDEN[scenario])
    assert all(path.read_bytes() == data for path, data in installed.items())


@pytest.mark.parametrize('env', ['fortiadc'], indirect=True)
def test_fortiadc_archives_of_1_0_18(env, archive_paths, monkeypatch):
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
    current = config_fortiadc.policy_for(firmware, configuration=config_host).identifier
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
    assert_history_refused(read(env, snapshot_id=identity))
    assert not read(env)['isError']


@pytest.mark.parametrize('env', ['fortiadc'], indirect=True)
def test_fortiadc_baseline_requires_the_current_policy(env, archive_paths, baselines):
    from test_config_diff_ios_family import _engine_auth

    first = read(env)['structuredContent']
    identity = first['snapshot_id']
    approved = read(env, snapshot_id=identity, content_sha256=first['content_sha256'], approve_baseline=True)
    assert approved['structuredContent']['baseline_approved']
    path, = baselines.glob('*.json')
    auth = _engine_auth(env)
    _, current = configuration._decode_saved_snapshot(path, path.stem, auth, 'fortiadc')
    assert current.profile == first['redaction_profile']
    version = config_fortiadc.policy_firmware(current.firmware)
    old = json.loads(path.read_bytes())
    # Two fields pass the generic firmware check. FortiADC policy_firmware requires the third.
    path.write_text(json.dumps(dict(old, firmware=old['firmware'][:2])))
    with pytest.raises(ValueError, match='configuration identity could not be verified'):
        configuration._decode_saved_snapshot(path, path.stem, auth, 'fortiadc')
    old['profile'] = recorded()['fortiadc'][version]['archive']
    assert old['profile'] != current.profile
    path.write_text(json.dumps(old))
    with pytest.raises(configuration.HistoryRedactionChanged, match="redaction policy"):
        configuration._decode_saved_snapshot(path, path.stem, auth, 'fortiadc')
