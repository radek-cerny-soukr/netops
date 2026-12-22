from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import _target
from netops_core.plugins.ft.read import fortios_monitoring
from netops_helper import engine, proxy
from test_firewall_routing_fortigate_routing import _fake, _read


FIXTURES = Path(__file__).parent / 'fixtures/real/fortinet/fortios_7.6.8_operational'
FIRMWARE = FIXTURES.parent / 'fortios_7.6.8_firmware'


def fixture(name):
    return (FIXTURES / (name + '.txt')).read_text()


@pytest.mark.parametrize(('query', 'name', 'command', 'count'), [
    ('firmware_image_list', 'images', 'diagnose fdsm image-list', 95),
    ('firmware_upgrade_matrix', 'matrix', 'diagnose fdsm image-upgrade-matrix', 294),
])
def test_fortiguard_firmware_metadata_through_proxy_and_engine(monkeypatch, query, name, command, count):
    sent = []
    body = (FIRMWARE / (name + '.out')).read_text()
    status = ('Version: FortiGate-60F v7.6.8,build3744,260929 (GA.M)\n'
              'Virtual domain configuration: disable\n')

    def device(auth, profile, cli, **options):
        sent.append(cli)
        return 0, status if cli == 'get system status' else body

    monkeypatch.setattr(engine, 'read_from_device', device)
    monkeypatch.setattr(engine, 'record', lambda *args, **fields: None)
    auth = _target('fortinet', query)
    scope = SimpleNamespace(egress={'tcp_ports': [22], 'tcp_port_ranges': []}, ssh_platform='fortinet',
                            catalog_platform=lambda: 'fortinet', enabled_queries=(query,), read_inventory={})
    args = proxy.Proxy._validate_tool_arguments('ssh_read', {'target': auth.alias, 'platform': 'fortinet', 'query': query})
    proxy.Proxy._authorize_tool('ssh_read', args, SimpleNamespace(port=22), scope)
    reply = engine.ssh_read(auth, args['platform'], args['query'], None, 0, 16000)
    assert sent == ['get system status', command]
    assert reply['ok'] and reply['coverage']['complete']
    assert reply['coverage']['parsed_records'] == reply['device_reported_records'] == count
    if name == 'images':
        records = [json.loads(row) for row in reply['untrusted_device_output'].splitlines()]
        assert [row['version'] for row in records if row['direction'] == 'upgrade'] == ['8.0.2', '8.0.1', '8.0.0']
        assert records[0]['image_id'] == '08000000FIMG0024200002'
    else:
        assert reply['firmware_upgrade_paths'] == {
            'current_version': '7.6.8', 'current_build': '3744',
            'paths': [{'target_version': '8.0.2', 'target_build': '0251',
                       'steps': [{'version': '8.0.2', 'build': '0251', 'image_id': '08000000FIMG0024200002'}]}]}
    body = body.rsplit('\n', 2)[0] + '\n'
    reply = engine.ssh_read(auth, args['platform'], args['query'], None, 0, 16000)
    assert reply['status'] == 'unparsed' and not reply['coverage']['complete']
    assert 'firmware_upgrade_paths' not in reply


def test_firmware_matrix_refuses_failed_identity_and_requires_running_build(monkeypatch):
    query = 'firmware_upgrade_matrix'
    body = (FIRMWARE / 'matrix.out').read_text()
    sent = []

    def device(auth, profile, cli, **options):
        sent.append(cli)
        return 0, 'Unknown action 0\n' if cli == 'get system status' else body

    monkeypatch.setattr(engine, 'read_from_device', device)
    monkeypatch.setattr(engine, 'record', lambda *args, **fields: None)
    result = engine.ssh_read(_target('fortinet', query), 'fortinet', query, None, 0, 16000)
    assert sent == ['get system status']
    assert not result['ok'] and result['reason'] == 'identity_refused'

    _, projected = fortios_monitoring.project(query, body, identity=True)
    assert projected['status'] == 'unparsed' and not projected['coverage']['complete']
    assert 'firmware_upgrade_paths' not in projected


@pytest.mark.parametrize(('query', 'name', 'command', 'count'), [
    ('admin_sessions', 'admin', 'get system admin list', 1),
    ('banned_ip_list', 'banned_ip', 'diagnose user banned-ip list', 0),
    ('banned_ip_list', 'banned_ip_documented', 'diagnose user banned-ip list', 2),
    ('firmware_partitions', 'flash', 'diagnose sys flash list', 3),
    ('certificate_inventory', 'certs', 'get vpn certificate local details', 17),
    ('lldp_details', 'lldp', 'diagnose lldp rx neighbor details', 3),
    ('dns_proxy_status', 'dns_proxy_documented', 'diagnose test application dnsproxy 3', 6),
    ('dns_proxy_status', 'dns_proxy_live', 'diagnose test application dnsproxy 3', 4),
    ('configuration_revisions', 'revisions_live', 'execute revision list config', 6),
    ('log_pipeline_stats', 'miglogd_live', 'diagnose test application miglogd 6', 2),
    ('fortianalyzer_delivery_stats', 'fgtlogd_live', 'diagnose test application fgtlogd 4', 3),
    ('syslog_delivery_stats', 'syslogd_live', 'diagnose test application syslogd 4', 2),
    ('fortiguard_service_expiries', 'licenses_live', 'get system fortiguard-service status', 17),
    ('forticare_contract_expiries', 'contract_live', 'diagnose test update info contract', 1),
    ('local_transceivers', 'transceivers_documented', 'get system interface transceiver', 3),
])
def test_fortios_projected_reads(monkeypatch, query, name, command, count):
    sent = _fake(monkeypatch, fixture(name))
    result = _read(query)
    assert sent == ['get system status', command]
    assert result['ok'] and result['complete']
    assert result['status'] == ('ok' if count else 'empty')
    assert result['coverage']['parsed_records'] == count
    records = [json.loads(row) for row in result['untrusted_device_output'].splitlines()]
    assert len(records) == count
    if query == 'admin_sessions':
        assert result['coverage']['session_visibility'] == 'account-visible'
        assert not result['coverage']['device_wide_visibility_verified']
        assert records[0]['username'] == 'operator1'
        assert records[0]['transport'] == 'ssh'
        assert 'remote' not in records[0]
    elif query == 'firmware_partitions':
        assert [row['partition'] for row in records if row['active']] == [2]
    elif query == 'certificate_inventory':
        assert records[0]['valid_to'] == '2036-09-23T18:43:39+00:00'
        assert set(records[0]) == {'name', 'valid_from', 'valid_to'}
    elif query == 'lldp_details':
        assert records[0]['management_ip'] == '192.0.2.3'
        assert records[0]['system_description'] == 'network device'
        assert records[0]['port_description'] == 'uplink'
        assert records[1]['management_ip'] is None
    elif query == 'dns_proxy_status' and name == 'dns_proxy_documented':
        assert records[1]['rtt_ms'] == 24 and records[2]['timeouts'] == 139
    elif query == 'dns_proxy_status':
        assert records[2]['encryption'] == 'dot' and records[2]['timeouts'] == 132
        assert [row['rtt_ms'] for row in records] == [2, 1, 1, 2]
    elif query == 'configuration_revisions':
        assert records[0] == {'revision_id': 1, 'created_at_device_local': '2026-10-27T11:16:56'}
        assert 'operator' not in result['untrusted_device_output']
    elif query == 'log_pipeline_stats':
        assert records[0]['faz'] > 0 and records[1]['missed'] == 2
    elif query == 'fortianalyzer_delivery_stats':
        assert records[0]['current'] == 37 and records[2]['sent'] > 0
    elif query == 'syslog_delivery_stats':
        assert records[0]['syslog'] == 0 and records[1]['kind'] == 'localout-ioc'
    elif query == 'fortiguard_service_expiries':
        assert records[0]['service'] == 'AV Engine' and records[0]['expires_at_device_local']
    elif query == 'forticare_contract_expiries':
        assert records == [{'contract': 'FMWR', 'expires_on': '2027-11-23'}]
    elif query == 'local_transceivers':
        assert records[0]['present'] is False
        assert records[1]['rx_power_dbm'] == -40.0 and records[1]['alarm_flags'] == {'rx_power_dbm': '--'}
        assert records[2]['temperature_c'] is None
    elif count:
        assert records[0]['expires_at'] == '2022-07-05T18:21:05'
        assert records[1]['expires_at'] is None


@pytest.mark.parametrize(('query', 'name'), [
    ('certificate_inventory', 'certs'), ('dns_proxy_status', 'dns_proxy_documented'),
    ('fortiguard_service_expiries', 'licenses_live'),
])
def test_other_fortios_projections_are_paged_in_whole_json_lines(monkeypatch, query, name):
    # The whole-record paging of the engine applies to every FortiOS projection, not only to the DHCP servers.
    _fake(monkeypatch, fixture(name))
    whole = _read(query, max_bytes=48_000)
    full = whole['untrusted_device_output']
    assert whole['complete'] and len(full.encode()) > 1_000
    pages, offset = [], 0
    while True:
        page = _read(query, offset=offset, max_bytes=1_000, digest=whole['content_sha256'] if offset else None)
        pages.append(page)
        assert page['untrusted_device_output'].endswith('\n') and page['returned_bytes'] <= 1_000
        assert [json.loads(row) for row in page['untrusted_device_output'].splitlines()]
        if page['next_offset'] is None:
            break
        assert page['complete'] is False and page['next_offset'] == offset + page['returned_bytes']
        offset = page['next_offset']
    assert len(pages) > 1 and pages[-1]['complete'] is True
    assert ''.join(page['untrusted_device_output'] for page in pages) == full
    assert {page['content_sha256'] for page in pages} == {whole['content_sha256']}


def test_certificate_projection_keeps_private_diagnostic_text_out_of_response(monkeypatch):
    body = fixture('certs').replace('Subject: <anonymized>', 'Subject: CN=fixture-private-value', 1)
    body = body + 'unrecognized-field: another-private-value\n'
    _fake(monkeypatch, body)
    result = _read('certificate_inventory')
    assert result['status'] == 'unparsed' and not result['complete']
    assert 'fixture-private-value' not in json.dumps(result)
    assert result['coverage']['unparsed_lines_text'] == ['unrecognized-field: another-private-value']


def test_fortios_projected_refusal_withholds_device_reply(monkeypatch):
    _fake(monkeypatch, "command parse error before 'private-value'\nCommand fail. Return code -61\n")
    result = _read('banned_ip_list')
    assert not result['ok'] and not result['complete']
    assert 'private-value' not in json.dumps(result)


@pytest.mark.parametrize(('family', 'query', 'prefix', 'count', 'best'), [
    (4, 'bgp_prefix_paths', '192.0.2.0/24', 2, 2),
    (6, 'ipv6_bgp_prefix_paths', '2001:db8:1::/64', 1, 1),
])
def test_bgp_prefix_reads_check_device_best_path(monkeypatch, family, query, prefix, count, best):
    body = fixture(f'bgp_prefix{family}_documented')
    sent = _fake(monkeypatch, body)
    arguments = dict(parameters={'prefix': prefix}, inventory={'lookup_prefixes': (prefix,)})
    result = _read(query, **arguments)
    family_command = 'info' if family == 4 else 'info6'
    assert sent[-1] == f'get router {family_command} bgp network {prefix}'
    assert result['ok'] and result['complete']
    entry, = result['bgp_paths']['entries']
    assert entry['prefix'] == prefix and entry['best_path'] == best
    assert len(entry['paths']) == count
    assert [index for index, row in enumerate(entry['paths'], 1) if row['best']] == [best]

    _fake(monkeypatch, body.replace(f'{count} available', f'{count + 1} available'))
    result = _read(query, **arguments)
    assert not result['complete'] and result['bgp_paths']['status'] == 'unparsed'
    entry, = result['bgp_paths']['entries']
    assert entry['best_path'] is None and all(row['best'] is None for row in entry['paths'])


def test_bgp_confirmed_absence_for_one_enrolled_address(monkeypatch):
    address = "2001:db8:1::1"
    sent = _fake(monkeypatch, "% Network not in table\n")
    result = _read("ipv6_bgp_prefix_paths", {"prefix": address}, {"addresses": (address,)})
    assert sent[-1] == f"get router info6 bgp network {address}"
    assert result["bgp_paths"] == {"status": "empty", "complete": True, "entries": []}


@pytest.mark.parametrize(("link_local_text", "accepted"), [
    ("(fe80::1)", True), (" (fe80::1)", True), ("(2001:db8::1)", False),
])
def test_ipv6_bgp_link_local_next_hop(monkeypatch, link_local_text, accepted):
    prefix = "2001:db8:1::/64"
    body = fixture("bgp_prefix6_linklocal_derived").replace("(fe80::1)", link_local_text)
    sent = _fake(monkeypatch, body)
    result = _read("ipv6_bgp_prefix_paths", {"prefix": prefix}, {"lookup_prefixes": ("2001:db8::/32",)})
    assert sent[-1] == f"get router info6 bgp network {prefix}"
    assert result["complete"] is accepted
    entry, = result["bgp_paths"]["entries"]
    if accepted:
        path, = entry["paths"]
        assert path["next_hop"] == "2001:db8:2::10"
        assert path["link_local_next_hop"] == "fe80::1" and path["best"]
    else:
        assert entry["best_path"] is None and entry["paths"] == []


def test_unknown_ban_reason_is_incomplete_and_visible_in_coverage(monkeypatch):
    body = fixture("banned_ip_documented").replace(" APP", " UNVERIFIED-CAUSE")
    _fake(monkeypatch, body)
    result = _read("banned_ip_list")
    assert result["status"] == "unparsed" and not result["complete"]
    assert "UNVERIFIED-CAUSE" not in result["untrusted_device_output"]
    assert result["coverage"]["unparsed_lines_text"] == [line for line in body.splitlines() if "UNVERIFIED-CAUSE" in line]


def test_lldp_details_assigns_projected_rows_using_the_same_session_membership(monkeypatch):
    query = "lldp_details"
    auth = replace(_target("fortinet", query),
                   enabled_queries=(query, "interface_vlan_ids"),
                   read_inventory={"diagnostic_vdoms": ("root",)})
    body = fixture("lldp")
    owners = '''config system interface
    edit "port-a"
        set vdom "root"
    next
    edit "port-b"
        set vdom "tenant-b"
    next
end
'''
    body = body.replace("lan1", "port-a").replace("wan1", "port-b").replace("wan2", "port-b")

    def read_context(auth, platform, vdom, commands, *, sequence, extra):
        assert vdom == "root" and commands == ("diagnose lldp rx neighbor details",)
        assert extra == ("show system interface",)
        return 0, body, 0, (owners,)

    _fake(monkeypatch, body)
    monkeypatch.setattr(engine, "_session_scope", lambda *args: set_multi_vdom())
    monkeypatch.setattr(engine, "_vdom_context_read", read_context)
    result = engine.ssh_read(auth, "fortinet", query, None, 0, 16000)
    assert result["ok"] and result["complete"]
    assert result["data_scope"] == "vdom"
    assert result["other_vdom_records"] == 2
    rows = [json.loads(row) for row in result["untrusted_device_output"].splitlines()]
    assert [(row["local_port"], row["vdom"]) for row in rows] == [("port-a", "root")]


def set_multi_vdom():
    found = {"vdom": "root", "vdom_mode": "multiple"}
    engine._READ_SCOPE.get()["scope"] = found
    return found


@pytest.mark.parametrize(("query", "name"), [
    ("certificate_inventory", "certs"), ("banned_ip_list", "banned_ip_documented"),
    ("dns_proxy_status", "dns_proxy_live"), ("log_pipeline_stats", "miglogd_live"),
    ("fortianalyzer_delivery_stats", "fgtlogd_live"), ("syslog_delivery_stats", "syslogd_live"),
])
def test_operational_source_without_owner_evidence_is_withheld_in_multi_vdom(monkeypatch, query, name):
    sent = _fake(monkeypatch, fixture(name))
    monkeypatch.setattr(engine, "_session_scope", lambda *args: set_multi_vdom())
    result = _read(query)
    assert sent == ["get system status"]
    assert not result["ok"] and not result["complete"] and result["data_scope"] == "unverified"
    assert result["error_code"] == "vdom_operational_scope_unverified"
    assert result["status"] == "incomplete" and "untrusted_device_output" not in result


STATION_PARAMS = {"mac": "00:00:5e:00:53:01"}
STATION_INVENTORY = {"wireless_clients": (STATION_PARAMS["mac"],)}
SWITCH_PARAMS = {"managed_switch": "S224EPTF00000000"}
SWITCH_INVENTORY = {"managed_switches": (SWITCH_PARAMS["managed_switch"],), "managed_switch_ports": ("port1",)}


@pytest.mark.parametrize(("query", "branch"), [
    ("configuration_revisions", "revision"),
    ("log_pipeline_stats", "application"),
    ("fortianalyzer_delivery_stats", "application"),
    ("syslog_delivery_stats", "application"),
    ("wifi_client_signal", "wireless-controller"),
    ("wifi_access_points", "wireless-controller"),
    ("dns_proxy_status", "application"),
])
def test_admin_only_read_refusal_is_a_permission_gap(monkeypatch, query, branch):
    sent = _fake(monkeypatch, f"private-diagnostic\ncommand parse error before '{branch}'\nCommand fail. Return code -61\n")
    args = (STATION_PARAMS, STATION_INVENTORY) if query == "wifi_client_signal" else ()
    result = _read(query, *args)
    assert len(sent) == 2
    assert not result["ok"] and not result["complete"]
    assert result["status"] == result["error_code"] == "permission_denied"
    assert result["reason"] == "administrator_profile_required"
    assert "private-diagnostic" not in json.dumps(result)


@pytest.mark.parametrize(("query", "name", "parameters", "inventory"), [
    ("fortiguard_service_expiries", "licenses_live", None, None),
    ("forticare_contract_expiries", "contract_live", None, None),
    ("switch_module_dom", "fortilink_dom_documented", {**SWITCH_PARAMS, "port": "port1"}, SWITCH_INVENTORY),
    ("sdwan_health", "wan_health_live", None, None),
])
def test_operational_source_accepted_by_the_read_only_profile(monkeypatch, query, name, parameters, inventory):
    from netops_helper.query_catalog import READ_QUERIES

    body = fixture(name).replace("port25", "port1")
    sent = _fake(monkeypatch, body)
    result = _read(query, parameters, inventory)
    assert len(sent) == 2
    assert result["ok"]
    assert "read-only profile accepted this command" in READ_QUERIES["fortinet"][query].description


def test_poe_temperature_device_failure_is_not_an_administrator_permission_gap(monkeypatch):
    from netops_helper.query_catalog import READ_QUERIES

    sent = _fake(monkeypatch, "Command fail. Return code -7622\n")
    result = _read("switch_poe_unit_temperature", SWITCH_PARAMS, SWITCH_INVENTORY)
    assert len(sent) == 2
    assert not result["ok"]
    assert result["error_code"] == "device_cli_error"
    assert "read-only profile accepted this command" in READ_QUERIES["fortinet"]["switch_poe_unit_temperature"].description


def test_wlac_query_permissions_match_the_measured_grants():
    from netops_helper.query_catalog import READ_QUERIES

    catalog = READ_QUERIES["fortinet"]
    signal, detail, wtp = (catalog[name] for name in
                           ("wifi_client_signal", "wifi_client_detail", "wifi_access_points"))
    assert signal.command == detail.command
    for query in (signal, detail, wtp):
        assert query.requires_device_permission == "wifi read-write"
        assert query.read_only_account == "refused"
        assert "administrative profile" not in query.description


@pytest.mark.parametrize(("name", "count"), [("wtp_empty_documented", 0), ("wtp_populated_documented", 1)])
def test_wifi_access_points_controller_count_is_verified_over_ssh(monkeypatch, name, count):
    sent = _fake(monkeypatch, fixture(name))
    result = _read("wifi_access_points")
    assert result["ok"] and result["status"] == ("ok" if count else "empty")
    assert result["access_point_count"] == count
    assert sent == ["get system status", "diagnose wireless-controller wlac -c wtp"]


def test_wifi_enrolled_station_signal_only_projects_matching_measurements(monkeypatch):
    mac = "00:00:5e:00:53:01"
    arguments = dict(parameters={"mac": mac}, inventory={"wireless_clients": (mac,)})
    body = fixture("station_signal_documented") + "    mpsk: CANARY-SITE-CREDENTIAL\n"
    command = f"diagnose wireless-controller wlac -d sta {mac}"
    sent = _fake(monkeypatch, body)
    result = _read("wifi_client_signal", **arguments)
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"]
    assert json.loads(result["untrusted_device_output"]) == {
        "mac": mac, "online": True, "signal_dbm": -26, "noise_dbm": -77, "rssi_db": 51}
    assert "CANARY-SITE-CREDENTIAL" not in json.dumps(result)

    _fake(monkeypatch, body.replace(mac, "00:00:5e:00:53:02"))
    mismatch = _read("wifi_client_signal", **arguments)
    assert not mismatch["complete"]
    assert mismatch["untrusted_device_output"] == ""

    _fake(monkeypatch, "Command fail. Return code -61\n")
    denied = _read("wifi_client_signal", **arguments)
    assert denied["error_code"] == "permission_denied"


@pytest.mark.parametrize(("query", "name", "serial", "extra_params", "command", "temperature"), [
    ("switch_module_dom", "fortilink_dom_documented", "S224EPTF00000000", {"port": "port25"},
     "diagnose switch-controller switch-info modules status S224EPTF00000000 port25", 18.792969),
    ("switch_poe_unit_temperature", "fortilink_poe_temperature_documented", "S108EPTF00000000", {},
     "diagnose switch-controller switch-info poe summary S108EPTF00000000", 50.0),
])
def test_fortilink_temperatures_use_only_the_named_switch(
        monkeypatch, query, name, serial, extra_params, command, temperature):
    body = fixture(name)
    sent = _fake(monkeypatch, body)
    parameters = {"managed_switch": serial, **extra_params}
    inventory = {"managed_switches": (serial,), "managed_switch_ports": ("port25",)}
    result = _read(query, parameters=parameters, inventory=inventory)
    assert sent == ["get system status", command]
    assert result["complete"]
    record = json.loads(result["untrusted_device_output"])
    assert record["switch"] == serial and record["temperature_c"] == temperature
    if extra_params:
        assert record["channels"] == [{"lane": 0, "tx_power_dbm": -2.502637, "rx_power_dbm": -40.0}]
    else:
        assert record["source"] == "poe_unit"

    _fake(monkeypatch, body.replace(serial, "S224EPTF99999999"))
    mismatch = _read(query, parameters=parameters, inventory=inventory)
    assert not mismatch["complete"]
    assert mismatch["untrusted_device_output"] == ""


def test_poe_projections_share_the_same_volume_advisory():
    from netops_helper.query_catalog import READ_QUERIES

    catalog = READ_QUERIES["fortinet"]
    temperature, summary = catalog["switch_poe_unit_temperature"], catalog["managed_switch_poe"]
    assert temperature.command == summary.command
    assert temperature.high_volume == summary.high_volume


def test_forticare_projection_exposes_only_the_verified_contract_code(monkeypatch):
    _fake(monkeypatch, fixture("contract_live") + "SPRT,Tue Nov 23 2027\nAccount: fixture-private-value\n")
    result = _read("forticare_contract_expiries")
    assert result["ok"] and result["complete"]
    assert json.loads(result["untrusted_device_output"]) == {"contract": "FMWR", "expires_on": "2027-11-23"}


def test_sdwan_health_reads_current_status_without_starting_a_measurement(monkeypatch):
    sent = _fake(monkeypatch, fixture("wan_health_live"))
    result = _read("sdwan_health")
    assert result["ok"] and result["status"] == "not_applicable"
    assert sent == ["get system status", "diagnose sys sdwan health-check"]


def test_sdwan_health_returns_configured_members_from_the_current_sample(monkeypatch):
    body = fixture("wan_health_documented")
    sent = _fake(monkeypatch, body)
    result = _read("sdwan_health")
    assert result["ok"] and result["complete"] and result.get("status", "ok") == "ok"
    assert result["untrusted_device_output"].strip() == body.strip()
    assert sent == ["get system status", "diagnose sys sdwan health-check"]


def test_fortios_scoped_sections_keep_platform_redaction_rules():

    base = {"target": "gateway", "section": "system snmp user", "redaction": "full"}
    validate = proxy.Proxy._validate_tool_arguments
    for platform in ("fortios", "fortinet"):
        assert validate("config_read", {**base, "platform": platform})["section"] == base["section"]
    for platform in ("fortiadc", "cisco_ios"):
        with pytest.raises(proxy.ToolArgumentsError) as exc:
            validate("config_read", {**base, "platform": platform, "redaction": "minimal"})
        assert exc.value.data["field"] == "redaction"
    with pytest.raises(proxy.ToolArgumentsError) as exc:
        validate("config_read", {**base, "platform": "cisco_ios", "redaction": "full"})
    assert exc.value.data["field"] == "section"
    cisco = {**base, "platform": "cisco_ios", "redaction": "full", "section": "interface GigabitEthernet0/1"}
    assert validate("config_read", cisco)["section"] == cisco["section"]


# ---------------------------------------------------------------- FortiOS 8.0.2 live captures (E04 on HA 80F)

CAPTURES_802 = json.loads((Path(__file__).parent / 'fixtures/real/fortinet/fortios_8.0.2_operational/captures.json').read_text())
SWITCH_802 = "S000SSSS00000002"
SWITCH_802_INVENTORY = {"managed_switches": (SWITCH_802,), "managed_switch_ports": ("port25",)}


def capture_802(name):
    return CAPTURES_802[name]["command"], CAPTURES_802[name]["output"]


def test_802_empty_sfp_slot_is_a_complete_absent_module(monkeypatch):
    command, body = capture_802("switch_module_empty")
    sent = _fake(monkeypatch, body)
    result = _read("switch_module_dom", {"managed_switch": SWITCH_802, "port": "port25"}, SWITCH_802_INVENTORY)
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    assert json.loads(result["untrusted_device_output"]) == {
        "switch": SWITCH_802, "port": "port25", "present": False, "channels": []}

    _fake(monkeypatch, body.replace(" Empty", " Empty\ntemperature 30.000000 C"))
    mixed = _read("switch_module_dom", {"managed_switch": SWITCH_802, "port": "port25"}, SWITCH_802_INVENTORY)
    assert not mixed["complete"] and mixed["status"] == "unparsed"


def test_802_poe_summary_without_unit_temperature_says_it_is_not_reported(monkeypatch):
    command, body = capture_802("switch_poe_summary_224e")
    sent = _fake(monkeypatch, body)
    result = _read("switch_poe_unit_temperature", {"managed_switch": SWITCH_802}, SWITCH_802_INVENTORY)
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    assert json.loads(result["untrusted_device_output"]) == {
        "switch": SWITCH_802, "temperature_c": None, "temperature_reported": False, "source": "poe_unit"}

    _fake(monkeypatch, body.replace("Unit Power Budget: 180.00W\n", ""))
    unknown = _read("switch_poe_unit_temperature", {"managed_switch": SWITCH_802}, SWITCH_802_INVENTORY)
    assert not unknown["complete"] and unknown["untrusted_device_output"] == ""


@pytest.mark.parametrize(("line", "complete", "reported"), [
    (None, True, False),
    ("Unit Temperature: 45.000000 Centigrade", True, True),
    ("Unit Temperature: 45 Centigrade", False, None),
    ("Unit Temperature: 45.0 Fahrenheit", False, None),
    ("Unit Temperature: N/A", False, None),
    ("Unit Temperature : 45.000000 Centigrade", False, None),
])
def test_poe_unit_temperature_not_reported_only_when_the_line_is_absent(monkeypatch, line, complete, reported):
    # Only a summary without any 'Unit Temperature' line is temperature_reported false; a present line in an
    # unrecognised form is unparsed.
    command, body = capture_802("switch_poe_summary_224e")
    if line is not None:
        body = body.replace("Unit Power Budget: 180.00W\n", f"Unit Power Budget: 180.00W\n{line}\n")
    _fake(monkeypatch, body)
    result = _read("switch_poe_unit_temperature", {"managed_switch": SWITCH_802}, SWITCH_802_INVENTORY)
    assert result["complete"] is complete
    if complete:
        record = json.loads(result["untrusted_device_output"])
        assert record["temperature_reported"] is reported
        assert record["temperature_c"] == (45.0 if reported else None)
    else:
        assert result["status"] == "unparsed" and result["untrusted_device_output"] == ""


def test_802_lldp_details_use_the_config_port_fields(monkeypatch):
    command, body = capture_802("lldp_details")
    _fake(monkeypatch, body)
    result = _read("lldp_details")
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    records = [json.loads(row) for row in result["untrusted_device_output"].splitlines()]
    assert [(row["local_port"], row["neighbor_port"]) for row in records] == [("a", "port2"), ("b", "port1")]
    assert [row["management_ip"] for row in records] == ["203.0.113.252", "203.0.113.251"]

    _fake(monkeypatch, body.replace("lldp.neighbor.0.config.port.txt: a\n",
                                    "lldp.neighbor.0.config.port.txt: a\nlldp.neighbor.0.port.txt: a\n"))
    duplicate = _read("lldp_details")
    assert not duplicate["complete"] and duplicate["status"] == "unparsed"


def test_802_dns_proxy_reads_upstreams_from_the_vdom_list(monkeypatch):
    command, body = capture_802("dns_proxy")
    _fake(monkeypatch, body)
    result = _read("dns_proxy_status")
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    records = [json.loads(row) for row in result["untrusted_device_output"].splitlines()]
    assert [(row["address"], row["port"], row["requests"], row["ready"]) for row in records] == [
        ("192.0.2.1", 853, 82, True), ("198.51.100.1", 853, 83, True),
        ("203.0.113.53", 853, 0, True), ("203.0.113.254", 853, 0, True)]
    assert [row["rtt_ms"] for row in records] == [2, 2, 4, 4]
    assert {row["group"] for row in records} == {row["encryption"] for row in records} == {None}
    assert "SSS00SSS00000001" not in result["untrusted_device_output"]

    _fake(monkeypatch, body.replace("rdy=1 timer=0 probe=0 fail=0", "rdy=1 timer=0 probe=0 failed=0", 1))
    changed = _read("dns_proxy_status")
    assert not changed["complete"] and changed["status"] == "unparsed"
    _fake(monkeypatch, body.replace("DNS INTF SVR:\n", ""))
    unterminated = _read("dns_proxy_status")
    assert not unterminated["complete"]


def test_802_wtp_list_counts_padded_headers(monkeypatch):
    command, body = capture_802("wtp_list")
    sent = _fake(monkeypatch, body)
    result = _read("wifi_access_points")
    assert sent == ["get system status", command]
    assert result["ok"] and result["status"] == "ok" and result["access_point_count"] == 3

    _fake(monkeypatch, body.replace("Total    3 WTPs", "Total    4 WTPs"))
    miscounted = _read("wifi_access_points")
    assert "access_point_count" not in miscounted


NO_VDOMS = "Virtual domain configuration: disable\n"
STATUS_802 = "Version: FortiGate-80F v8.0.2,build0251,260928 (GA.F)\n" + NO_VDOMS


def _fake_status(monkeypatch, status, body):
    sent = []

    def fake_read(auth, platform, command, **_):
        sent.append(command)
        return (0, status) if command == engine._IDENTITY_COMMAND else (0, body)

    monkeypatch.setattr(engine, "read_from_device", fake_read)
    monkeypatch.setattr(engine, "record", lambda event, **fields: None)
    return sent


def test_802_configuration_revisions_are_unavailable_not_a_profile_gap(monkeypatch):
    command, body = capture_802("revision_list_config_super_admin")
    sent = _fake_status(monkeypatch, STATUS_802, body)
    result = _read("configuration_revisions")
    assert sent == ["get system status", command]
    assert not result["ok"] and not result["complete"]
    assert result["status"] == "unsupported" and result["reason"] == "command_not_available_on_firmware"
    assert result["error_code"] == "device_cli_error"

    # The read-only profile refusal of 7.6.8 names the command branch and stays a permission gap.
    _fake_status(monkeypatch, STATUS_802, "command parse error before 'revision'\nCommand fail. Return code -61\n")
    refused = _read("configuration_revisions")
    assert refused["status"] == "permission_denied" and refused["reason"] == "administrator_profile_required"


def test_803_configuration_revisions_are_unavailable_like_802(monkeypatch):
    # super_admin on FortiGate-80F 8.0.3 build0253 was rejected at 'config' as on 8.0.2 build0251 (2026-12-05).
    command, body = capture_802("revision_list_config_super_admin")
    sent = _fake_status(monkeypatch, "Version: FortiGate-80F v8.0.3,build0253,261125 (GA.F)\n" + NO_VDOMS, body)
    result = _read("configuration_revisions")
    assert sent == ["get system status", command]
    assert result["status"] == "unsupported" and result["reason"] == "command_not_available_on_firmware"


@pytest.mark.parametrize(("status", "query", "body"), [
    # The same rejection on a build where the command form was not measured as absent.
    ("Version: FortiGate-80F v8.0.2,build0252,260601 (GA.F)\n" + NO_VDOMS, "configuration_revisions", None),
    ("Version: FortiGate-80F v8.0.3,build0300,260701 (GA.F)\n" + NO_VDOMS, "configuration_revisions", None),
    ("Version: FortiGate-60F v7.6.8,build3744,260310 (GA.M)\n" + NO_VDOMS, "configuration_revisions", None),
    # The measured build, but another rejected token of the same command.
    (STATUS_802, "configuration_revisions", "command parse error before 'list'\nCommand fail. Return code -61\n"),
    # A late token of another command on the measured build: the position alone proves nothing.
    (STATUS_802, "dns_proxy_status", "command parse error before '3'\nCommand fail. Return code -61\n"),
    (STATUS_802, "log_pipeline_stats", "command parse error before '6'\nCommand fail. Return code -61\n"),
])
def test_late_parse_error_is_unsupported_only_for_the_measured_command_and_build(monkeypatch, status, query, body):
    body = body or capture_802("revision_list_config_super_admin")[1]
    _fake_status(monkeypatch, status, body)
    result = _read(query)
    assert not result["ok"] and not result["complete"]
    assert result["status"] == "permission_denied" and result["reason"] == "administrator_profile_required"
    assert result["status"] != "unsupported" and "command_not_available_on_firmware" not in json.dumps(result)


def test_802_transceivers_absent_on_both_wan_ports(monkeypatch):
    command, body = capture_802("transceivers_absent")
    _fake(monkeypatch, body)
    result = _read("local_transceivers")
    assert result["ok"] and result["complete"] and result["status"] == "ok"
    records = [json.loads(row) for row in result["untrusted_device_output"].splitlines()]
    assert records == [{"port": "wan1", "present": False}, {"port": "wan2", "present": False}]


def test_802_station_that_is_not_associated_is_an_empty_result(monkeypatch):
    command, body = capture_802("station_absent")
    sent = _fake(monkeypatch, body)
    result = _read("wifi_client_signal", STATION_PARAMS, STATION_INVENTORY)
    assert sent == ["get system status", command]
    assert result["ok"] and result["complete"] and result["status"] == "empty"
    assert result["untrusted_device_output"] == ""


def test_upgrade_matrix_without_build_keeps_paths_unverified(monkeypatch):
    query = "firmware_upgrade_matrix"
    body = (FIRMWARE / "matrix.out").read_text()
    status = "Version: FortiGate-80F v8.0.3\nVirtual domain configuration: disable\n"
    sent = []

    def device(auth, profile, cli, **options):
        sent.append(cli)
        return 0, status if cli == "get system status" else body

    monkeypatch.setattr(engine, "read_from_device", device)
    monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
    result = engine.ssh_read(_target("fortinet", query), "fortinet", query, None, 0, 16000)
    assert sent == ["get system status", "diagnose fdsm image-upgrade-matrix"]
    assert result["status"] == "unparsed" and not result["coverage"]["complete"]
    assert "firmware_upgrade_paths" not in result
