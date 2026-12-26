"""Radio context and source time must not masquerade as client signal measurements."""
import hashlib

import pytest

from netops_helper.engine import _wifi_services
from netops_helper import triage_wifi as t, wifi_parse
from netops_core.plugins.ft.read import wifi_rest as r
from support.wifi_plugin import RestError as PluginRestError, clear_rates, patch_get, patch_transport  # noqa: F401
from test_wifi_diagnostic import triage, live_answer
from test_wifi_rest import auth, fixture
from test_triage_wifi import fixture as cli_fixture


def test_radio_findings_name_sharing_source_and_known_or_unknown_interval():
    live = live_answer()
    radio = live['records'][0]['ap_detail']['radio'][1]
    radio.update(client_count=2, channel_utilization_percent=87, tx_retries_percent=30)
    result = triage(live=live)
    for view in (result, t.overview(result)):
        findings = [f for f in view['findings'] if f['id'] in ('F-WIFI-RADIO-BUSY', 'F-WIFI-RADIO-RETRIES')]
        assert len(findings) == 2
        for finding in findings:
            assert 'radio-wide, shared by 2 clients, not specific to this client' in finding['text']
            assert r.MONITOR + 'managed_ap' in finding['text']
            assert 'interval unknown' in finding['text']
        context = view['chain']['radio_context']
        assert context['client_count'] == 2 and context['tx_retries_interval_seconds'] is None
        assert view['chain']['client_state']['rssi_dbm'] == -45
    parsed = wifi_parse.parse_wtp_status(cli_fixture('wtp_status'))
    radio = parsed['records'][1]['radios'][1]
    assert radio['chutil_interval_seconds'] == 15  # measured CLI text supplies this interval


def test_fetch_time_does_not_establish_measurement_age(monkeypatch):
    from netops_helper import engine
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    def get(a, path):
        return fixture('device_query' if path == r.DEVICES else 'monitor_wifi_' + path.rsplit('/', 1)[-1])
    patch_get(monkeypatch, get)
    client = engine.wifi_clients(auth())['records'][0]
    assert client['fetched_at'] == client['captured_at']
    assert client['measurement_age_seconds'] is None
    assert 'no RSSI/SNR measurement timestamp' in client['measurement_age_note']
    result = triage()
    for view in (result, t.overview(result)):
        observation = view['chain']['observation']
        assert observation['fetched_at'] is not None
        assert observation['measurement_age_seconds'] is None
        assert observation['radio_measurement_age_seconds'] is None
        assert observation['channel_utilization_age_seconds'] == 0
        assert view['chain']['radio_context']['tx_retries_measurement_age_seconds'] is None
    doc = fixture('monitor_wifi_managed_ap')
    for radio in doc['results'][0]['radio']:
        radio.pop('channel_utilization_timestamp', None)
    ap = r.ap_overview(r.parse(r.MONITOR + 'managed_ap', doc, services=_wifi_services(None))[0])
    assert all(radio['measurement_age_seconds'] is None for radio in ap['radios'])
    assert 'measurement_age_note' in ap


def test_serialized_target_blocking_and_sampling_are_documented():
    from pathlib import Path
    root = Path(__file__).resolve().parents[3]
    for path in (root / 'docs/fortios-wifi-rest.md', root / 'components/netops-helper/docs/tools.md'):
        text = path.read_text()
        assert 'serialized' in text and '25–30 seconds' in text
        assert 'blocks' in text and '15' in text


def test_ap_engine_keeps_utilization_age_separate_in_full_and_summary(monkeypatch):
    from netops_helper import engine
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    def get(a, path):
        return fixture('monitor_wifi_' + path.rsplit('/', 1)[-1])
    patch_get(monkeypatch, get)
    for summary in (False, True):
        result = engine.wifi_aps_live(auth(), summary=summary)
        assert result['ok']
        for access in result['records']:
            for radio in access['radios' if summary else 'radio']:
                assert radio['measurement_age_seconds'] is None
                assert radio['channel_utilization_age_seconds'] >= 0


def read_radio_2(monkeypatch, *, cli=None, token=True, client=(), **radio):
    """wifi_triage through the engine; the station sits on radio 2 of AP2 and both raw answers can be changed."""
    from netops_helper import engine
    from test_triage_wifi import outputs, CLIENT, AP2
    texts = outputs() if cli is None else outputs(wifi_ap_status=cli)
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    monkeypatch.setattr(engine, 'triage_wifi_read', lambda target, platform, query, parameters=None: {
        'ok': True, 'text': texts[query], 'content_sha256': hashlib.sha256(texts[query].encode()).hexdigest()})

    def get(target, path, **options):
        doc = fixture('device_query' if path == r.DEVICES else 'wireless_log' if path.startswith(r.WIRELESS_LOG)
                      else 'monitor_wifi_' + path.rsplit('/', 1)[-1])
        if path.endswith('/client'):
            doc['results'][0].update(mac=CLIENT, wtp_id=AP2, wtp_name='current AP', wtp_radio=2, **dict(client))
        if path.endswith('/managed_ap'):
            doc['results'][0].update(serial=AP2, wtp_id=AP2)
            doc['results'][0]['radio'][1].update(radio)
        return doc
    clear_rates()
    patch_get(monkeypatch, get)
    return engine.triage_wifi(auth() if token else auth(fortios_rest_token=None), CLIENT)


def cli_retries(value):
    first, second = cli_fixture('wtp_status').split('WTP: FAPEXAMPLE0000002')
    before, radio = second.split('  Radio 2 ')
    return first + 'WTP: FAPEXAMPLE0000002' + before + '  Radio 2 ' + radio.replace(
        'tx-retries       : 0%', 'tx-retries       : ' + value, 1)


def retry_finding(result):
    return next(f for f in result['findings'] if f['id'] == 'F-WIFI-RADIO-RETRIES')


def rf_gap(result):
    return next(m for m in result['missing'] if m['step'] == 'rf_data')


# 125 is derived: the tests put it into recorded answers. The CLI of FortiOS 8.0.3 showed 125 % in a live run
# (2026-12-25), but that output was not stored; no REST answer above 100 was captured.
def test_rest_retries_above_100_percent_are_a_finding_with_the_device_value(monkeypatch):
    result = read_radio_2(monkeypatch, tx_retries_percent=125)
    assert result['chain']['observation']['tx_retries_percent'] == 125
    assert result['rf_verdict'] == result['verdict'] == 'rf_concern_found'
    assert not [m for m in result['missing'] if m['step'] == 'rf_data']
    fact = retry_finding(result)['fact']
    assert fact.startswith('tx-retries 125% as reported by the device, not a share of all frames (Helper threshold 20%); ')
    result = read_radio_2(monkeypatch, tx_retries_percent=100)
    assert retry_finding(result)['fact'].startswith('tx-retries 100% (Helper threshold 20%); ')


def test_cli_retries_above_100_percent_give_the_same_finding(monkeypatch):
    result = read_radio_2(monkeypatch, cli=cli_retries('125%'), token=False)
    assert result['chain']['observation']['tx_retries_percent'] == 125
    assert retry_finding(result)['fact'].startswith(
        'tx-retries 125% as reported by the device, not a share of all frames (Helper threshold 20%); ')
    assert result['verdict'] == 'incomplete'  # without REST the signal is still missing


@pytest.mark.parametrize('value, expected', [
    (125, 125), (2**32 - 1, 2**32 - 1), (2**32, None), (-1, None), ('125', None), (True, None), (None, None)])
def test_rest_and_cli_share_the_range_of_the_retry_value(monkeypatch, value, expected):
    from netops_helper import engine
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)

    def get(target, path, **options):
        doc = fixture('monitor_wifi_' + path.rsplit('/', 1)[-1])
        if path.endswith('/managed_ap'):
            doc['results'][0]['radio'][0]['tx_retries_percent'] = value
        if path.endswith('/client'):
            doc['results'][0].update(tx_retry_percentage=value, tx_discard_percentage=125)
        return doc
    clear_rates()
    patch_get(monkeypatch, get)
    for summary in (False, True):
        access = engine.wifi_aps_live(auth(), summary=summary)['records'][0]
        assert access['radios' if summary else 'radio'][0]['tx_retries_percent'] == expected
    client = engine.wifi_clients(auth())['records'][0]
    assert client['tx_retry_percentage'] == expected and client['tx_discard_percentage'] is None
    parsed = wifi_parse.parse_wtp_status(cli_retries('%s%%' % value if type(value) is int else 'n/a'))
    assert parsed['records'][1]['radios'][1]['tx_retries_percent'] == expected
    assert parsed['unparsed_count'] == (expected is None)


@pytest.mark.parametrize('sent, named', [
    ({'tx_retries_percent': None}, 'tx_retries_percent'), ({'tx_retries_percent': -1}, 'tx_retries_percent'),
    ({'noise_floor': 0, 'interfering_aps': 'x'}, 'noise_dbm, interfering_aps')])
def test_incomplete_rf_data_names_the_field_and_the_radio(monkeypatch, sent, named):
    result = read_radio_2(monkeypatch, **sent)
    assert result['rf_verdict'] == result['verdict'] == 'incomplete'
    for view in (result, t.overview(result)):
        gap = rf_gap(view)
        assert gap['reason'] == 'dependency_missing'
        assert gap['detail'].endswith('; missing from radio:FAPEXAMPLE0000002/2: ' + named)


def test_incomplete_rf_data_separates_client_values_from_the_radio(monkeypatch):
    gap = rf_gap(read_radio_2(monkeypatch, client={'snr': None}))
    assert gap['detail'].endswith('in observation; missing from client: snr_db')
    gap = rf_gap(read_radio_2(monkeypatch, token=False))
    assert gap['detail'].endswith('; missing from radio:FAPEXAMPLE0000002/2: band, channel_width_mhz, noise_dbm, '
                                  'radio_measured_at; missing from client: rssi_dbm, snr_db')


def test_differing_channels_alone_name_no_missing_field(monkeypatch):
    live = live_answer()
    live['records'][0]['channel'] = 124
    result = triage(live=live)
    assert result['rf_verdict'] == 'incomplete'
    assert 'missing from' not in rf_gap(result)['detail']
