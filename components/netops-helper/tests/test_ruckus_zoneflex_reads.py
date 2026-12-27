"""Helper reads through the real Core terminal with substituted OpenSSH."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import re

import pytest

from conftest import HOST_KEY_BLOB, LOGIN, PASSWORD, PORT, _relay_tool_result, _target, _write_client
from netops_core.firmware_warnings import firmware_result
from netops_core.plugins.ru.read import ssh_ruckus
from netops_helper import engine, read_policy

TESTS = Path(__file__).parent
CORE_FRAME = TESTS.parents[1] / "netops-core/tests/fixtures/ruckus-zoneflex/pty.json"
Z1 = json.loads(CORE_FRAME.read_text())
Z2 = json.loads((TESTS / "fixtures/ruckus-zoneflex/pty.json").read_text())
AUDITOR_BASELINE = TESTS.parents[1] / "netops-auditor/tests/fixtures/ruckus-zoneflex/baseline.json"
SECURITY_FRAMES = {
    command: frame for command, frame in json.loads(AUDITOR_BASELINE.read_text()).items()
    if command.startswith(("get encryption ", "get pmf ")) or command in ("get snmpv3", "get telnet", "get http")
}
COMMANDS = Z1["commands"]
ACTIVE = ("wlan0", "wlan102", "wlan8", "wlan103")
AP_WLANS = (*[f"wlan{i}" for i in range(8)], "wlan102",
            *[f"wlan{i}" for i in range(8, 16)], "wlan103")
RECIPES = {
    "system_info": ["get uptime", "get device-name"],
    "ethernet_info": ["get eth", "get interface"],
    "management_ip": ["get ipaddr wan", "get ipaddr mgmt"],
    "wlans": ["get wlanlist", "get interface",
              *(f"get {field} {wlan}" for wlan in AP_WLANS for field in ("ssid", "encryption", "pmf"))],
    "clients": ["get wlanlist", *(f"get station {wlan} list all" for wlan in ACTIVE)],
    "radios": ["get countrycode", "get channel wifi0", "get txpower wifi0", "get channel wifi1", "get txpower wifi1"],
    "syslog": ["get syslog info"],
    "snmp": ["get snmp", "get snmpv3"],
    "ntp": ["get ntp"],
    "management_access": ["get telnet", "get http"],
}

FAKE_AP = r"""
import os
import sys
import tty
from pathlib import Path

options = [sys.argv[i + 1] for i, value in enumerate(sys.argv[:-1]) if value == "-o"]
assert "-tt" in sys.argv and "StrictHostKeyChecking=yes" in options
assert "SSH_ASKPASS" not in os.environ and PASSWORD not in repr((sys.argv, dict(os.environ)))

def output(text):
    os.write(1, text.replace("\n", "\r\n").encode())

if DIAGNOSTIC:
    Path(sys.argv[sys.argv.index("-E") + 1]).write_text(DIAGNOSTIC + "\n")
    sys.exit(255)

tty.setraw(0)
output(LOGIN_PROMPT)
assert sys.stdin.buffer.readline().rstrip() == LOGIN.encode()
output(PASSWORD_PROMPT)
assert sys.stdin.buffer.readline().rstrip() == PASSWORD.encode()
if REFUSE:
    output(LOGIN_PROMPT)
    assert not sys.stdin.buffer.readline()
    sys.exit(0)
output(BANNER)
with Path(TRANSCRIPT).open("a") as log:
    for command, frame in STEPS:
        sent = sys.stdin.buffer.readline().decode().rstrip("\n")
        log.write(sent + "\n")
        assert sent == command
        if frame is None:
            sys.exit(0)
        output(frame)
    if LOGOUT:
        assert sys.stdin.buffer.readline() == b"exit\n"
        log.write("exit\n")
        output(GOODBYE)
    else:
        assert not sys.stdin.buffer.readline()
"""


def _ap(wire, query, *, replacements=None, stop=None, diagnostic=None, refuse=False):
    updates = replacements or {}
    recipe = ["get version", *RECIPES[query]]
    if stop is not None:
        recipe = recipe[:recipe.index(stop) + 1]
    frames = {**COMMANDS, **Z2, **SECURITY_FRAMES, **updates}
    data = {"LOGIN_PROMPT": Z1["login"], "PASSWORD_PROMPT": Z1["password"].replace("super", LOGIN),
            "BANNER": Z1["banner"], "GOODBYE": Z1["logout"], "LOGIN": LOGIN, "PASSWORD": PASSWORD,
            "TRANSCRIPT": str(wire["transcript"]), "STEPS": [(command, frames[command]) for command in recipe],
            "LOGOUT": stop is None, "DIAGNOSTIC": diagnostic, "REFUSE": refuse}
    _write_client(wire["binaries"], "ssh",
                  "#!/usr/bin/env python3\n" + "".join(f"{key} = {value!r}\n" for key, value in data.items()) + FAKE_AP)
    auth = _target("ruckus_zoneflex", query)
    return replace(auth, host_key="ssh-ed25519 " + HOST_KEY_BLOB, egress=replace(auth.egress, tcp_ports=(PORT,)))


def _read(auth, query, *, parameters=None, offset=0, size=48_000, digest=None):
    return engine.ssh_read(auth, "ruckus_zoneflex", query, parameters, offset, size, digest)


def test_shared_transcripts_match_the_helper_capture():
    supplement = {command for recipe in RECIPES.values() for command in recipe}
    supplement.difference_update(SECURITY_FRAMES)
    shared = supplement & COMMANDS.keys() & Z2.keys()
    assert shared
    assert (supplement & Z2.keys()) <= COMMANDS.keys()
    for command in shared:
        assert COMMANDS[command] == Z2[command], command


def test_zoneflex_continuation_keeps_cached_metadata(monkeypatch):
    text = "status detail\n" * 100
    envelope = {"status": "ok", "coverage": {"complete": True}}
    labels = {"firmware_warning": "fixture warning"}
    calls = []

    def capture(auth, query, command, *, services):
        calls.append(query)
        return text, envelope, labels

    monkeypatch.setattr(ssh_ruckus, "_zoneflex_capture", capture)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    auth = _target("ruckus_zoneflex", "syslog")
    first = _read(auth, "syslog", size=1000)
    assert first["ok"] and first["next_offset"] is not None
    rest = _read(auth, "syslog", size=1000, offset=first["next_offset"], digest=first["content_sha256"])
    assert rest["ok"] and rest["complete"] and rest["pagination_source"] == "cached"
    assert first["untrusted_device_output"] + rest["untrusted_device_output"] == text
    assert rest["normalized"] == first["normalized"] == envelope
    assert rest["firmware_warning"] == first["firmware_warning"] == labels["firmware_warning"]
    assert calls == ["syslog"]


@pytest.mark.parametrize(("diagnostic", "refuse", "code"), [
    (None, True, "auth"),
    ("Host key verification failed.", False, "host_key_mismatch"),
    ("Unable to negotiate with 192.0.2.10: no matching host key type found.", False, "negotiation"),
])
def test_login_failure_has_a_session_source_and_classified_error(wire, diagnostic, refuse, code):
    auth = _ap(wire, "system_info", diagnostic=diagnostic, refuse=refuse)
    result = _read(auth, "system_info")
    assert result["status"] == "transport_error" and not result["complete"]
    assert result["error_code"] == code
    source, = result["normalized"]["sources"]
    assert (source["command"], source["status"], source["error_code"]) == ("login", "transport_error", code)
    assert not wire["transcript"].exists()
    assert PASSWORD not in repr(result)
    if diagnostic:
        assert diagnostic not in repr(result)


def test_connection_loss_during_identity_read_names_the_command(wire):
    auth = _ap(wire, "system_info", replacements={"get version": None})
    result = _read(auth, "system_info")
    source, = result["normalized"]["sources"]
    assert (source["command"], source["status"], source["error_code"]) == (
        "get version", "transport_error", "disconnected",
    )
    assert wire["transcript"].read_text().splitlines() == ["get version"]


def test_connection_loss_during_uptime_read_preserves_verified_identity(wire):
    auth = _ap(wire, "system_info", replacements={"get uptime": None}, stop="get uptime")

    result = _read(auth, "system_info")

    assert result["status"] == "incomplete" and not result["complete"]
    normalized = result["normalized"]
    assert normalized["identity"]["model"] == "7055"
    assert normalized["identity"]["uptime"] is None
    version, failure = normalized["sources"]
    assert (version["command"], version["status"]) == ("get version", "ok")
    assert (failure["command"], failure["status"], failure["error_code"]) == (
        "get uptime", "transport_error", "disconnected",
    )
    assert wire["transcript"].read_text().splitlines() == ["get version", "get uptime"]


@pytest.mark.parametrize("build", ["104.0.0.0.1347", "104.0.0.0.1348"])
def test_firmware_warning_uses_existing_version_read(wire, build):
    # Derive the untested build by changing only the version in the captured reply.
    verified = "104.0.0.0.1347"
    query = "system_info"
    auth = _ap(wire, query, replacements={"get version": COMMANDS["get version"].replace(verified, build)})
    with firmware_result() as finish:
        result = finish(_read(auth, query))

    assert result["ok"] and result["complete"]
    assert wire["transcript"].read_text().splitlines() == ["get version", *RECIPES[query], "exit"]
    if build == verified:
        assert "warnings" not in result
    else:
        warning, = result.get("warnings", ())
        assert (warning["code"], warning["target"], warning["platform"], warning["model"], warning["device_version"]) == (
            "firmware_untested", auth.alias, "ruckus_zoneflex", "7055", build,
        )


@pytest.mark.parametrize("query", RECIPES)
def test_normalized_query_from_captured_pty(wire, query):
    auth = _ap(wire, query)
    auth = replace(auth, egress=replace(auth.egress, tcp_ports=()))
    result = _read(auth, query)
    normalized = result["normalized"]
    assert result["ok"] and result["complete"], normalized
    assert normalized["coverage"]["complete"]
    assert wire["transcript"].read_text().splitlines() == ["get version", *RECIPES[query], "exit"]
    assert normalized["firmware_support"]["status"] == "tested"
    assert PASSWORD not in repr(result)
    if query == "system_info":
        assert normalized["identity"] == {
            "hostname": "host01", "model": "7055", "serial_number": "000000000001",
            "os_version": "104.0.0.0.1347", "uptime": "1 day 5 hrs 16 mins 57 secs",
        }
        return
    rows = normalized["records"]
    if query == "ethernet_info":
        assert [(row["interface"], row["oper_status"], row["speed"], row["vlan_id"]) for row in rows] == [
            ("eth0", "up", "1000Mbps", 1), *[(f"eth{i}", "down", None, 1) for i in range(1, 5)],
        ]
        assert rows[0]["zoneflex"]["vlans"] == "1-4094"
    elif query == "management_ip":
        assert [(row["interface"], row["ip"], row["prefix_length"]) for row in rows] == [("wan", "192.0.2.1", 24)]
        assert normalized["sources"][-1]["status"] == "not_applicable"
    elif query == "wlans":
        assert len(rows) == 20
        assert all(row["authentication"] is None and row["encryption"] is None
                   for row in rows if row["type"] != "AP")
        for row in (item for item in rows if item["type"] == "AP"):
            assert (row["authentication"], row["pmf"], row["pmf_mode"]) == ("Open", "disabled", "0")
            if row["id"] in {"wlan102", "wlan103"}:
                assert (row["security"], row["wpa_version"], row["encryption"], row["cipher"]) == (
                    "WPA", "WPA2", "WPA2", "AES-CCMP",
                )
            else:
                assert (row["security"], row["wpa_version"], row["encryption"], row["cipher"]) == (
                    "Open (plain-text)", None, "disabled", None,
                )
        assert [(row["id"], row["ssid"], row["vlan_id"]) for row in rows if row["service_enabled"]] == [
            ("wlan0", "ssid01", 1), ("wlan102", "ssid09", None),
            ("wlan8", "ssid10", 1), ("wlan103", "ssid09", None),
        ]
    elif query == "clients":
        assert result["status"] == "empty" and rows == []
        assert [row["status"] for row in normalized["sources"]] == ["ok", "ok", *["empty"] * 4]
    elif query == "radios":
        assert [(row["radio"], row["channel"], row["country"], row["tx_power"]) for row in rows] == [
            ("wifi0", 12, "CZ", "max"), ("wifi1", 108, "CZ", "max"),
        ]
    elif query == "syslog":
        assert rows == [{"enabled": True, "host": None, "port": 514, "protocol": "udp",
                         "zoneflex": {"network_log_level": 3, "local_log_level": 7, "daemon_running": True}}]
    elif query == "snmp":
        assert rows == [{"version": "v2c", "enabled": False, "trap_enabled": True, "host": None,
                         "notification_type": None, "zoneflex": {"configured_versions": "v2c and v3"}},
                        {"version": "v3", "enabled": False, "trap_enabled": False, "host": None,
                         "notification_type": None, "users": [],
                         "zoneflex": {"configured_versions": "v2c and v3"}}]
    elif query == "ntp":
        assert rows == [{"server": "host01.example", "backup_server": "host01.example", "enabled": True,
                         "sync_interval_minutes": 60, "zoneflex": {"device_time": "Tue Oct 17 22:44:49 2023"}}]
    elif query == "management_access":
        assert rows == [{"service": "telnet", "enabled": False}, {"service": "http", "enabled": False}]


def _frame(command, output, status="OK\n"):
    return f"{command}\n{output}{status}\r\x1b[Jrkscli: "


def _check_read(result, status, *unparsed):
    normalized = result["normalized"]
    assert result["status"] == normalized["status"] == status
    complete = status in {"ok", "empty"}
    assert result["complete"] is normalized["coverage"]["complete"] is complete
    assert normalized["warnings"] == list(unparsed)
    assert [s["command"] for s in normalized["sources"] if s["status"] == "unparsed"] == list(unparsed)


SYSLOG_COMMAND = "get syslog info"
SYSLOG_LINES = COMMANDS[SYSLOG_COMMAND].partition("\nOK\n")[0].splitlines()[1:]
SYSLOG_ROW = {"enabled": True, "host": None, "port": 514, "protocol": "udp",
              "zoneflex": {"network_log_level": 3, "local_log_level": 7, "daemon_running": True}}


def _read_syslog(wire, lines):
    frame = _frame(SYSLOG_COMMAND, "\n".join(lines) + "\n")
    return _read(_ap(wire, "syslog", replacements={SYSLOG_COMMAND: frame}), "syslog")


@pytest.mark.parametrize(("prefix", "other", "field"), [
    ("Syslog is", "Syslog is disabled", "enabled"),
    ("Server IP", "Server IP: 192.0.2.10", "host"),
    ("Server Port", "Server Port: 515", "port"),
    ("Server Protocol", "Server Protocol: TCP", "protocol"),
    ("Network Log Level", "Network Log Level: 4", "network_log_level"),
    ("Local Log Level", "Local Log Level: 8", "local_log_level"),
    ("Busybox", "Busybox syslog daemon is not running", "daemon_running"),
    ("Syslog is", "Syslog is unknown", "enabled"),
    ("Busybox", "Busybox syslog daemon is unknown", "daemon_running"),
    ("Server Port", "Server Port: x", "port"),
])
@pytest.mark.parametrize("order", ["before", "after", "third"])
def test_syslog_conflicts_remain_null(wire, prefix, other, field, order):
    lines = SYSLOG_LINES.copy()
    index = next(i for i, line in enumerate(lines) if line.strip().startswith(prefix))
    original = lines[index]
    lines[index:index + 1] = {"before": [other, original], "after": [original, other],
                              "third": [original, other, original]}[order]
    result = _read_syslog(wire, lines)
    expected = {**SYSLOG_ROW, "zoneflex": dict(SYSLOG_ROW["zoneflex"])}
    (expected if field in expected else expected["zoneflex"])[field] = None
    assert result["normalized"]["records"] == [expected]
    _check_read(result, "incomplete", SYSLOG_COMMAND)


def test_syslog_equivalent_values_include_an_explicit_empty_destination(wire):
    result = _read_syslog(wire, [*SYSLOG_LINES, "Syslog is ENABLED", "Server IP: <not specified>",
                                 "Server Port: 00514", "Server Protocol: udp", "Network Log Level: 3",
                                 "Local Log Level: 7", "Busybox syslog daemon is running [177]"])
    assert result["normalized"]["records"] == [SYSLOG_ROW]
    _check_read(result, "ok")


@pytest.mark.parametrize(("prefix", "field"), [
    ("Syslog is", "enabled"), ("Server IP", "host"), ("Server Port", "port"), ("Server Protocol", "protocol"),
])
def test_syslog_missing_required_setting(wire, prefix, field):
    result = _read_syslog(wire, [line for line in SYSLOG_LINES if not line.strip().startswith(prefix)])
    assert result["normalized"]["records"] == [{k: v for k, v in SYSLOG_ROW.items() if k != field}]
    _check_read(result, "incomplete", SYSLOG_COMMAND)


@pytest.mark.parametrize(("port", "expected"), [
    ("0", None), ("1", 1), ("65535", 65535), ("65536", None), ("99999", None), ("x", None),
])
def test_syslog_port_range(wire, port, expected):
    result = _read_syslog(wire, [line.replace("514", port) for line in SYSLOG_LINES])
    assert result["normalized"]["records"] == [{**SYSLOG_ROW, "port": expected}]
    if expected is None:
        _check_read(result, "incomplete", SYSLOG_COMMAND)
    else:
        _check_read(result, "ok")


@pytest.mark.parametrize(("lines", "row", "status"), [
    (["Syslog is enabled"], {"enabled": True}, "incomplete"),
    (["Syslog is disabled"], {"enabled": False}, "ok"),
    (["Syslog is disabled", "Server Port: 0"], {"enabled": False, "port": None}, "incomplete"),
    (["Server Port: x"], None, "unparsed"),
])
def test_syslog_state_and_partial_settings(wire, lines, row, status):
    result = _read_syslog(wire, lines)
    assert result["normalized"]["records"] == ([{**row, "zoneflex": {}}] if row else [])
    _check_read(result, status, *([SYSLOG_COMMAND] if status != "ok" else []))


NTP_ROW = {"server": "host01.example", "backup_server": "host01.example", "enabled": True,
           "sync_interval_minutes": 60, "zoneflex": {"device_time": "Tue Oct 17 22:44:49 2023"}}
NTP_LINES = {"Device GMT time": "device_time", "Active NTP Server": "server", "Backup NTP Server": "backup_server",
             "NTP Sync Interval": "sync_interval_minutes", "NTP enabled": "enabled"}


@pytest.mark.parametrize(("stamp", "valid"), [
    ("Tue Oct 17 22:44:49 2023", True), ("Mon Oct 17 22:44:49 2023", False),
    ("Thu Feb 29 23:59:59 2024", True), ("Wed Feb 29 23:59:59 2024", False),
    ("Fri Mar  1 00:00:00 2024", True), ("Thu Mar  1 00:00:00 2024", False),
    ("fRi mAR 1 00:00:00 2024", True), ("Wed Feb 29 12:00:00 2023", False),
    ("Tue Oct 17 24:00:00 2023", False), ("Tue Oct 32 12:00:00 2023", False),
    ("Tue Xxx 17 22:44:49 2023", False), ("Xxx Oct 17 22:44:49 2023", False),
])
def test_ntp_weekday_must_match_device_date(wire, stamp, valid):
    frame = COMMANDS["get ntp"].replace(NTP_ROW["zoneflex"]["device_time"], stamp)
    result = _read(_ap(wire, "ntp", replacements={"get ntp": frame}), "ntp")
    assert result["normalized"]["records"] == [{**NTP_ROW, "zoneflex": {"device_time": stamp if valid else None}}]
    if valid:
        _check_read(result, "ok")
    else:
        _check_read(result, "incomplete", "get ntp")


@pytest.mark.parametrize("change", ["missing", "repeated", "invalid"])
@pytest.mark.parametrize("label", NTP_LINES)
def test_an_ntp_field_without_one_valid_value_is_null_and_incomplete(wire, label, change):
    if (label, change) in {("Device GMT time", "invalid"), ("Active NTP Server", "invalid"),
                           ("Backup NTP Server", "invalid")}:
        replacement = lambda line: line.partition(":")[0] + ":"  # noqa: E731
    else:
        replacement = {"missing": lambda line: "", "repeated": lambda line: line + "\n" + line,
                       "invalid": lambda line: line.partition(":")[0] + ": example"}[change]
    lines = [replacement(line) if line.startswith(label) else line for line in COMMANDS["get ntp"].split("\n")]
    result = _read(_ap(wire, "ntp", replacements={"get ntp": "\n".join(line for line in lines if line)}), "ntp")

    expected = {**NTP_ROW, "zoneflex": dict(NTP_ROW["zoneflex"])}
    field = NTP_LINES[label]
    (expected["zoneflex"] if field == "device_time" else expected)[field] = None
    assert result["normalized"]["records"] == [expected]
    _check_read(result, "incomplete", "get ntp")


@pytest.mark.parametrize(("label", "value"), [
    *[(label, value) for label in ("Active NTP Server", "Backup NTP Server")
      for value in ("N/A", "-", "192.0.2.999", "host_01.example", "-host.example", "host..example")],
    *[("Device GMT time", value) for value in ("N/A", "unknown", "Mon Oct 16 25:55:34 2023", "Mon Oct 16 2023",
                                               "2023-10-16 23:55:34")],
])
def test_an_unrecognized_ntp_value_is_null_and_incomplete(wire, label, value):
    frame = "\n".join(line.partition(":")[0] + ": " + value if line.startswith(label) else line
                      for line in COMMANDS["get ntp"].split("\n"))
    result = _read(_ap(wire, "ntp", replacements={"get ntp": frame}), "ntp")

    expected = {**NTP_ROW, "zoneflex": dict(NTP_ROW["zoneflex"])}
    field = NTP_LINES[label]
    (expected["zoneflex"] if field == "device_time" else expected)[field] = None
    assert result["normalized"]["records"] == [expected]
    assert result["status"] == "incomplete" and not result["complete"]
    assert result["normalized"]["sources"][-1]["status"] == "unparsed"


@pytest.mark.parametrize("value", ["192.0.2.10", "2001:db8::10", "0.0.0.0", "ntp1", "0.pool.ntp.example"])
def test_an_address_or_a_name_is_an_ntp_server(wire, value):
    frame = COMMANDS["get ntp"].replace("host01.example", value)
    result = _read(_ap(wire, "ntp", replacements={"get ntp": frame}), "ntp")
    assert result["normalized"]["records"] == [{**NTP_ROW, "server": value, "backup_server": value}]
    assert result["ok"] and result["complete"]


def test_an_unknown_ntp_line_is_reported_without_losing_the_row(wire):
    frame = COMMANDS["get ntp"].replace("NTP enabled:", "NTP key: example\nNTP enabled:")
    result = _read(_ap(wire, "ntp", replacements={"get ntp": frame}), "ntp")
    assert result["normalized"]["records"] == [NTP_ROW] and result["status"] == "incomplete"


@pytest.mark.parametrize(("command", "output", "left"), [
    ("get telnet", "Telnet Service is unknown\n", "http"),
    ("get http", "HTTP access is disabled\nHTTP access is disabled\n", "telnet"),
])
def test_an_unreadable_service_gets_no_row(wire, command, output, left):
    result = _read(_ap(wire, "management_access", replacements={command: _frame(command, output)}), "management_access")
    assert result["normalized"]["records"] == [{"service": left, "enabled": False}]
    assert result["status"] == "incomplete" and not result["complete"]
    assert {source["command"]: source["status"] for source in result["normalized"]["sources"]}[command] == "unparsed"


@pytest.mark.parametrize("query", ["ntp", "management_access"])
def test_the_new_reads_in_both_disclosure_modes(wire, monkeypatch, query):
    from netops_helper import disclosure, read_visibility

    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    pages = {}
    for mode in ("standard", "strict"):
        engine._SSH_PAGE_CACHE.clear()
        read_visibility._VIEWS.clear()
        with disclosure.use(disclosure.Input({"schema": "netops-security-modes-1", "disclosure": mode})):
            pages[mode] = read_visibility.ssh_read(_ap(wire, query), "wire-test", "ruckus_zoneflex", query, None, 0,
                                                   48_000, None)
    standard, strict = pages["standard"], pages["strict"]
    assert standard["ok"] and strict["ok"]
    if query == "management_access":
        assert strict["strict_coverage"] == "facts"
        assert strict["untrusted_device_output"] == standard["untrusted_device_output"]
        # the AP prints enabled or disabled, never true or false; the state belongs to the service the page names
        assert strict["normalized"]["records"] == standard["normalized"]["records"] == [
            {"service": "telnet", "enabled": False}, {"service": "http", "enabled": False}]
        assert "Telnet Service is disabled" in strict["untrusted_device_output"]
        assert "HTTP access is disabled" in strict["untrusted_device_output"]
    else:
        assert "host01.example" in standard["untrusted_device_output"]
        assert strict["strict_coverage"] != "facts" and "host01.example" not in repr(strict)


@pytest.mark.parametrize("mode", ["standard", "strict"])
@pytest.mark.parametrize("command", RECIPES["management_access"])
def test_a_password_line_of_a_service_read_is_masked(wire, monkeypatch, mode, command):
    from netops_helper import disclosure, read_visibility

    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    engine._SSH_PAGE_CACHE.clear()
    read_visibility._VIEWS.clear()
    # derived: the captured reply with one more line
    frame = SECURITY_FRAMES[command].replace("disabled\n", "disabled\npassword : canary-7Qx\n", 1)
    assert "canary-7Qx" in frame
    with disclosure.use(disclosure.Input({"schema": "netops-security-modes-1", "disclosure": mode})):
        result = read_visibility.ssh_read(_ap(wire, "management_access", replacements={command: frame}), "wire-test",
                                          "ruckus_zoneflex", "management_access", None, 0, 48_000, None)
    assert "canary-7Qx" not in repr(result)
    text = result["untrusted_device_output"]
    assert "password <REDACTED>" in text
    assert "Telnet Service is disabled" in text and "HTTP access is disabled" in text


def test_invalid_wan_address_preserves_the_management_record(wire):
    wan, mgmt = RECIPES["management_ip"]
    # Keep the captured WAN layout and derive a valid management frame with a different address.
    address = next(line for line in COMMANDS[wan].splitlines() if line.startswith("IP Address:"))
    auth = _ap(wire, "management_ip", replacements={
        wan: COMMANDS[wan].replace("192.0.2.1", "192.0.2.999"),
        mgmt: _frame(mgmt, "Network mgmt: " + address.replace("192.0.2.1", "192.0.2.2") + "\n"),
    })

    result = _read(auth, "management_ip")

    assert result["status"] == "incomplete" and not result["complete"]
    row, = result["normalized"]["records"]
    assert (row["interface"], row["ip"], row["prefix_length"]) == ("mgmt", "192.0.2.2", 24)
    assert [(source["command"], source["status"]) for source in result["normalized"]["sources"][-2:]] == [
        (wan, "unparsed"), (mgmt, "ok"),
    ]


@pytest.mark.parametrize(("header", "template"), [
    ("ADDR VLAN CHAN RSSI", "{vlan} {channel} -48"),
    ("ADDR AID VLAN CHAN RSSI IDLE CAPS STATE HTCAPS/VHTCAPS ADMITTEDBW",
     "1Y {vlan} {channel} 85 0 ESS Normal 0"),
    *((f"ADDR {ip} VLAN CHAN RSSI", "192.0.2.10 {vlan} {channel} -48") for ip in ("IP", "IPADDR", "IP-ADDRESS")),
])
@pytest.mark.parametrize(("vlan", "channel", "valid"), [
    (None, "1", True), ("-", "1", True), ("N/A", "0", True), ("None", "1", True),
    ("1", "1", True), ("4094", "1", True), ("0", "1", False), ("4095", "1", False),
    ("bad", "1", False), ("10", "-1", False), ("10", "bad", False),
])
def test_station_vlan_and_channel(wire, header, template, vlan, channel, valid):
    command, other = RECIPES["clients"][1:3]
    if vlan is None:
        header = header.replace("VLAN ", "")
        template = template.replace("{vlan} ", "")
    output = (header + "\n00:00:5e:00:53:06 " + template.format(vlan=vlan, channel=channel)
              + "\n00:00:5e:00:53:07 " + template.format(vlan="1", channel="1") + "\n")
    result = _read(_ap(wire, "clients", replacements={
        command: _frame(command, output),
        other: _frame(other, "ADDR CHAN RSSI\n00:00:5e:00:53:08 6 -51\n"),
    }), "clients")
    ip = "192.0.2.10" if "IP" in header else None
    expected = [("wlan0", "00:00:5e:00:53:07", ip, 1 if vlan is not None else None, 1),
                ("wlan102", "00:00:5e:00:53:08", None, None, 6)]
    if valid:
        vlan_id = int(vlan) if vlan in {"1", "4094"} else None
        expected.insert(0, ("wlan0", "00:00:5e:00:53:06", ip, vlan_id, int(channel)))
    assert [(r["wlan"], r["mac"], r["ip"], r["vlan_id"], r["channel"])
            for r in result["normalized"]["records"]] == expected
    assert result["normalized"]["sources"][3]["status"] == "ok"
    if valid:
        _check_read(result, "ok")
    else:
        _check_read(result, "incomplete", command)


@pytest.mark.parametrize(("output", "status"), [
    ("ADDR CHAN RSSI\n", "empty"),
    ("ADDR RSSI\n00:00:5e:00:53:06 -48\n", "unparsed"),
    ("ADDR RSSI CHAN\n00:00:5e:00:53:06 -48\n", "unparsed"),
    ("ADDR VLAN CHAN RSSI\n00:00:5e:00:53:06 4095 1 -48\n", "unparsed"),
    ("ADDR CHAN RSSI\n00:00:5e:00:53:06 -1 -48\n", "unparsed"),
])
def test_station_table_without_usable_rows(wire, output, status):
    command = RECIPES["clients"][1]
    result = _read(_ap(wire, "clients", replacements={command: _frame(command, output)}), "clients")
    assert result["normalized"]["records"] == []
    _check_read(result, status, *([command] if status == "unparsed" else []))


def test_invalid_station_signal_does_not_discard_the_other_station(wire):
    command = RECIPES["clients"][1]
    # The layout is the same as the derived populated station fixture.
    output = ("ADDR AID VLAN CHAN RSSI IDLE CAPS STATE HTCAPS/VHTCAPS ADMITTEDBW\n"
              "00:00:5e:00:53:06 1Y 1 1 85 0 ESS Normal 0\n"
              "00:00:5e:00:53:07 2Y 1 1 ? 0 ESS Normal 0\n")
    auth = _ap(wire, "clients", replacements={command: _frame(command, output)})

    result = _read(auth, "clients")

    assert result["status"] == "incomplete" and not result["complete"]
    row, = result["normalized"]["records"]
    assert (row["mac"], row["signal"]) == ("00:00:5e:00:53:06", 85)
    assert [source["status"] for source in result["normalized"]["sources"] if source["command"] == command] == [
        "unparsed",
    ]


def test_populated_station_rows_and_a_refused_wlan_are_distinct(wire):
    # Derived from the Ruckus Support KB command layout. The live WLAN had no stations.
    populated, refused = "get station wlan0 list all", "get station wlan8 list all"
    auth = _ap(wire, "clients", replacements={
        populated: _frame(populated, "ADDR AID VLAN CHAN RSSI IDLE CAPS STATE HTCAPS/VHTCAPS ADMITTEDBW\n"
                          "00:00:5e:00:53:06 1Y 1 1 85 0 ESS Normal 0\n"),
        refused: _frame(refused, f"Command is not recognized: {refused}\n", status=""),
    })
    result = _read(auth, "clients")
    assert result["status"] == "incomplete" and not result["complete"]
    assert result["normalized"]["records"] == [
        {"mac": "00:00:5e:00:53:06", "ip": None, "signal": 85, "channel": 1, "vlan_id": 1,
         "wlan": "wlan0", "ssid": "ssid01", "radio": 0, "bssid": "00:00:5e:00:53:01"},
    ]
    assert [source["status"] for source in result["normalized"]["sources"] if source["command"] == refused] == ["unsupported"]


def test_unsealed_station_output_never_yields_empty_success(wire):
    command = RECIPES["clients"][2]
    auth = _ap(wire, "clients", replacements={command: _frame(command, "--More--\n", status="")}, stop=command)
    result = _read(auth, "clients")
    assert result["status"] == "truncated"
    assert not result["complete"] and not result["ok"]
    assert "wlan8" not in wire["transcript"].read_text()


def test_snmp_masks_communities_and_returns_contact_and_location(wire):
    from netops_core.plugins.ru.read.zoneflex_reads import project_snmp

    command = "get snmp"
    communities = {"SNMPv2 ro community": "xz", "SNMPv2 rw community": "qj" * 550}
    fields = {**communities, "SNMPv2 sys contact": "Network Operations",
              "SNMPv2 sys location": "Office 2"}
    lines = []
    for line in COMMANDS[command].split("\n"):
        label = line.partition(":")[0].strip()
        lines.append(f"{label}: {fields[label]}" if label in fields else line)
    capture = "\n".join(lines)
    projected, _ = project_snmp(capture)
    assert all(projected[label.lower()] == "<REDACTED>" for label in communities)
    auth = _ap(wire, "snmp", replacements={command: capture})
    result = _read(auth, "snmp", size=2000)
    assert result["ok"] and result["complete"] and result["next_offset"] is None
    assert all(secret[:2] not in repr(result) for secret in communities.values())
    text = result["untrusted_device_output"]
    assert "snmpv2 sys contact: Network Operations" in text
    assert "snmpv2 sys location: Office 2" in text
    assert text.count("<REDACTED>") == len(communities)
    for label in communities:
        # The label form of the projection reaches the response unchanged.
        assert re.search(rf"(?m)^{label.lower()}: <REDACTED>$", text), label
    assert result["redaction_version"] == 2
    assert wire["transcript"].read_text().splitlines() == ["get version", *RECIPES["snmp"], "exit"]


@pytest.mark.parametrize("spelling", ["ruckus_zoneflex", " Ruckus_ZoneFlex "])
def test_snmp_from_the_engine_crosses_the_proxy_unchanged(wire, spelling):
    """End to end: a real ZoneFlex `snmp` read goes through `Proxy.response` with its labels intact."""
    command = "get snmp"
    communities = {"SNMPv2 ro community": "synthetic-e2e-ro", "SNMPv2 rw community": "synthetic-e2e-rw"}
    fields = {**communities, "SNMPv2 sys contact": "Network Operations", "SNMPv2 sys location": "Office 2"}
    lines = []
    for line in COMMANDS[command].split("\n"):
        label = line.partition(":")[0].strip()
        lines.append(f"{label}: {fields[label]}" if label in fields else line)
    auth = _ap(wire, "snmp", replacements={command: "\n".join(lines)})
    result = engine.ssh_read(auth, spelling, "snmp", None, 0, 48_000, None)
    assert result["ok"] and result["complete"] and result["next_offset"] is None
    assert result["platform"] == "ruckus_zoneflex" and result["query"] == "snmp"
    assert result["redaction_version"] == 2
    text = result["untrusted_device_output"]
    assert "snmpv2 sys contact: Network Operations" in text and "snmpv2 sys location: Office 2" in text
    for label in communities:
        assert re.search(rf"(?m)^{label.lower()}: <REDACTED>$", text), label
    for form in _relay_tool_result("ssh_read", result, known=tuple(communities.values())):
        assert form["platform"] == "ruckus_zoneflex"
        assert form["untrusted_device_output"] == text
    aliased = {**result, "platform": spelling.strip().upper()}
    for form in _relay_tool_result("ssh_read", aliased):
        assert form["platform"] == aliased["platform"]
        assert form["redaction_version"] == 2 and form["untrusted_device_output"] == text


def _snmp_frame(fields):
    lines = []
    for line in COMMANDS["get snmp"].split("\n"):
        label = line.partition(":")[0].strip()
        lines.append(f"{label}: {fields[label]}" if label in fields else line)
    return "\n".join(lines)


_MASK = "<REDACTED>"


def test_snmp_masks_a_session_secret_in_contact_and_location(wire):
    """A session secret in a public SNMP text field is masked; the label and the rest of the value stay."""
    frame = _snmp_frame({"SNMPv2 ro community": "synthetic-zf-ro",
                         "SNMPv2 sys contact": "Network Operations synthetic-zf-contact",
                         "SNMPv2 sys location": "synthetic-zf-location"})
    auth = _ap(wire, "snmp", replacements={"get snmp": frame})
    auth = replace(auth, output_secrets=("synthetic-zf-contact", "synthetic-zf-location"))
    result = _read(auth, "snmp")
    assert result["ok"] and result["complete"] and result["redaction_version"] == 2
    text = result["untrusted_device_output"]
    assert "synthetic-zf" not in repr(result)
    assert re.search(rf"(?m)^snmpv2 sys contact: Network Operations {_MASK}$", text), text
    assert re.search(rf"(?m)^snmpv2 sys location: {_MASK}$", text), text
    assert re.search(r"(?m)^snmpv2 ro community: <REDACTED>$", text)
    assert re.search(r"(?m)^snmp enable: disable$", text) and re.search(r"(?m)^snmp version: v2c and v3$", text)
    assert result["normalized"]["records"][0] == {"version": "v2c", "enabled": False, "trap_enabled": True,
                                                "host": None, "notification_type": None,
                                                "zoneflex": {"configured_versions": "v2c and v3"}}


def _paged_snmp(wire, location):
    frame = _snmp_frame({"SNMPv2 sys contact": "Network Operations synthetic-zf-contact",
                         "SNMPv2 sys location": location})
    auth = _ap(wire, "snmp", replacements={"get snmp": frame})
    return replace(auth, output_secrets=("synthetic-zf-contact",))


@pytest.mark.parametrize("spelling", ["ruckus_zoneflex", " Ruckus_ZoneFlex "])
def test_snmp_continuation_is_served_when_the_session_learns_an_absent_secret(wire, spelling):
    location = "Office 2 " + "corridor-" * 150
    auth = _paged_snmp(wire, location)
    whole = _read(auth, "snmp")["untrusted_device_output"]
    engine._SSH_PAGE_CACHE.clear()
    first = _read(auth, "snmp", size=1000)
    assert first["ok"] and first["next_offset"] is not None
    later = replace(auth, output_secrets=(*auth.output_secrets, "synthetic-zf-later"))
    pages = [first]
    while pages[-1]["next_offset"] is not None:
        # The audit's continuation check and the read see the normalized platform of any spelling.
        pages.append(engine.ssh_read(later, spelling, "snmp", None, pages[-1]["next_offset"], 1000,
                                     first["content_sha256"]))
        assert pages[-1]["ok"] and pages[-1]["pagination_source"] == "cached", pages[-1]
    text = "".join(page["untrusted_device_output"] for page in pages)
    assert text == whole
    assert re.search(rf"(?m)^snmpv2 sys contact: Network Operations {_MASK}$", text)
    assert f"snmpv2 sys location: {location}\n" in text
    assert all(page["redaction_version"] == 2 for page in pages)
    assert "synthetic-zf-contact" not in repr(pages)
    stored = repr([(entry[2], entry[4], entry[5]) for entry in engine._SSH_PAGE_CACHE.values()])
    assert "synthetic-zf-contact" not in stored


def test_snmp_continuation_expires_when_a_later_secret_is_in_the_stored_text(wire):
    location = "Office 2 synthetic-zf-later " + "corridor-" * 150
    auth = _paged_snmp(wire, location)
    first = _read(auth, "snmp", size=1000)
    assert first["ok"] and first["next_offset"] is not None
    later = replace(auth, output_secrets=(*auth.output_secrets, "synthetic-zf-later"))
    with pytest.raises(engine.PaginationRefused) as refused:
        _read(later, "snmp", offset=first["next_offset"], size=1000, digest=first["content_sha256"])
    assert str(refused.value) == engine._SSH_SNAPSHOT_EXPIRED
    assert refused.value.restartable is True
    # A fresh read under the session's current secrets masks the value and keeps the label.
    engine._SSH_PAGE_CACHE.clear()
    fresh = _read(later, "snmp")
    assert "synthetic-zf-later" not in repr(fresh)
    assert re.search(rf"(?m)^snmpv2 sys location: Office 2 {_MASK} corridor-", fresh["untrusted_device_output"])


def test_invalid_snmp_trap_address_is_omitted_from_records_and_evidence(wire):
    command = "get snmp"
    invalid = "192.0.2.999"
    frame = "\n".join(line.rstrip() + " " + invalid if line.startswith("SNMPv2 trap server") else line
                      for line in COMMANDS[command].split("\n"))
    auth = _ap(wire, "snmp", replacements={command: frame})

    result = _read(auth, "snmp")

    assert result["status"] == "incomplete" and not result["complete"]
    row, v3 = result["normalized"]["records"]
    assert row["trap_enabled"] and row["host"] is None
    assert v3["version"] == "v3"
    assert result["normalized"]["sources"][-2]["status"] == "unparsed"
    assert invalid not in repr(result)


def _read_paged_security(auth, query, secrets):
    first = _read(auth, query, size=1000)
    assert first["ok"] and first["next_offset"] and first["redaction_version"] == 2
    pages = [first]
    while (offset := pages[-1]["next_offset"]) is not None:
        page = _read(auth, query, offset=offset, size=1000, digest=first["content_sha256"])
        assert page["ok"] and page["pagination_source"] == "cached"
        assert page["normalized"] == first["normalized"]
        pages.append(page)
    assert pages[-1]["complete"]
    snapshot = "".join(page["untrusted_device_output"] for page in pages)
    assert sha256(snapshot.encode()).hexdigest() == first["content_sha256"]
    assert any(entry[2] == snapshot for entry in engine._SSH_PAGE_CACHE.values())
    for secret in secrets:
        assert secret not in repr(pages)
        assert secret not in repr(engine._SSH_PAGE_CACHE)
        assert secret not in snapshot
    return first, snapshot


def test_wlan_security_values_are_masked_before_paging_and_preserved_by_proxy(wire):
    wpa, wep = "get encryption wlan102", "get encryption wlan0"
    passphrase, psk, key, radius = "synthetic-wpa-phrase", "synthetic-wpa-psk", "synthetic-wep-key", "synthetic-radius"
    wpa_frame = SECURITY_FRAMES[wpa].replace("[REDACTED]", passphrase).replace(
        "\nOK\n", f"\nWPA PSK: {psk}\nRADIUS Shared Secret: {radius}\nRADIUS Server: 192.0.2.90\nOK\n",
    )
    wep_body = ("SSID: ssid01\nNet Security: WEP\nAuthentication: Shared Key\nWEP Key Index: 1\n"
                f"WEP Key [1]: {key}\nWEP Key [2]: \t\nWEP Key Type: Hex\n")
    auth = _ap(wire, "wlans", replacements={wpa: wpa_frame, wep: _frame(wep, wep_body)})

    first, snapshot = _read_paged_security(auth, "wlans", (passphrase, psk, key, radius))

    for label in ("WPA PassPhrase", "WPA PSK", "RADIUS Shared Secret", "WEP Key [1]"):
        assert re.search(rf"(?m)^{re.escape(label)}[ \t]*:[ \t]*<REDACTED>$", snapshot)
    assert "WEP Key [2]: \t\nWEP Key Type: Hex\n" in snapshot
    assert "WEP Key Index: 1\n" in snapshot and "RADIUS Server: 192.0.2.90\n" in snapshot
    assert "PMF mode: 0\n\tAssociation Comeback Time: 1200 milliseconds\n" in snapshot
    rows = {row["id"]: row for row in first["normalized"]["records"]}
    assert (rows["wlan0"]["security"], rows["wlan0"]["authentication"]) == ("WEP", "Shared Key")
    assert (rows["wlan102"]["wpa_version"], rows["wlan102"]["cipher"]) == ("WPA2", "AES-CCMP")
    assert first["normalized"]["records"] == _relay_tool_result("ssh_read", first)[0]["normalized"]["records"]
    whole = _read(auth, "wlans")
    assert whole["untrusted_device_output"] == snapshot
    for relayed in _relay_tool_result("ssh_read", whole):
        assert relayed["untrusted_device_output"] == snapshot
        assert relayed["content_sha256"] == first["content_sha256"]


def test_snmpv3_values_are_masked_before_paging_and_preserved_by_proxy(wire):
    command = "get snmpv3"
    keys = ("a", "synthetic-snmpv3-ro-private", "synthetic-snmpv3-rw-auth", "synthetic-snmpv3-trap-private")
    fields = {
        "SNMPv3 ro username": "observer", "SNMPv3 ro auth type": "SHA",
        "SNMPv3 ro auth key": keys[0], "SNMPv3 ro privacy type": "AES",
        "SNMPv3 ro privacy key": keys[1],
        "SNMPv3 rw username": "operator", "SNMPv3 rw auth type": "MD5",
        "SNMPv3 rw auth key": keys[2], "SNMPv3 rw privacy type": "None",
        "SNMPv3 trap username": "receiver", "SNMPv3 trap privacy key": keys[3],
        "SNMPv3 trap Svr Ip": "192.0.2.100",
    }
    frame = "\n".join(f"{line.partition(':')[0]}: {fields[label]}"
                      if (label := line.partition(":")[0].strip()) in fields else line
                      for line in SECURITY_FRAMES[command].split("\n"))
    v2 = _snmp_frame({"SNMPv2 sys location": "Office " + "corridor-" * 130})
    auth = _ap(wire, "snmp", replacements={command: frame, "get snmp": v2})

    first, snapshot = _read_paged_security(auth, "snmp", keys[1:])

    expected_body = frame.partition("\n")[2].rpartition("\nOK\n")[0] + "\n"
    expected_body = re.sub(r"(?m)^(SNMPv3 [^\n]+ key[ \t]*:[ \t]*)(\S[^\n]*)$", r"\1<REDACTED>", expected_body)
    assert snapshot.endswith(command + "\n" + expected_body)
    assert first["normalized"]["records"][1]["users"] == [
        {"username": "observer", "access": "ro", "auth_type": "SHA", "privacy_type": "AES"},
        {"username": "operator", "access": "rw", "auth_type": "MD5", "privacy_type": "None"},
        {"username": "receiver", "access": "trap", "auth_type": None, "privacy_type": None},
    ]
    assert first["normalized"]["records"][1]["host"] == "192.0.2.100"
    whole = _read(auth, "snmp")
    assert whole["untrusted_device_output"] == snapshot
    for relayed in _relay_tool_result("ssh_read", whole):
        assert relayed["untrusted_device_output"] == snapshot
        assert relayed["normalized"] == whole["normalized"]


def test_caller_cannot_supply_a_wlan_selector_or_another_command(wire):
    auth = _ap(wire, "wlans")
    with pytest.raises(ValueError):
        _read(auth, "wlans", parameters={"wlan": "wlan0"})
    for command in ("get passphrase wlan0", "get encryption wlan0", "get snmpv3"):
        with pytest.raises(RuntimeError, match="outside the reviewed read commands"):
            read_policy._validate_query_command("ruckus_zoneflex", command)
    assert not wire["transcript"].exists()


LIVE_SECURITY = json.loads((TESTS / "fixtures/ruckus-zoneflex/security-live.json").read_text())["shapes"]


def _live_security_frame(shape, values):
    """Captured frame of the shape; each fixture marker gets the synthetic value of its line label."""
    lines = []
    for line in LIVE_SECURITY[shape]["get encryption wlan1"].split("\n"):
        if "[REDACTED]" in line:
            label = line.split(":", 1)[0].strip()
            line = line.replace("[REDACTED]", values[label])
        lines.append(line)
    return "\n".join(lines)


@pytest.mark.parametrize(("shape", "values", "kept", "row"), [
    ("wpa2-psk", {"WPA PassPhrase": "synthetic-zf-passphrase"},
     ["WPA PassPhrase   : <REDACTED>", "Protocol Version : WPA2", "Cipher Algorithm : AES-CCMP"],
     ("WPA", "WPA2", "Open", "AES-CCMP")),
    ("wpa2-eap", {"Auth(P) Secret": "synthetic-zf-auth-secret", "Acct(P) Secret": "synthetic-zf-acct-secret"},
     ["Authentication   : 802.1X EAP (Radius)", "(Radius) NAS-ID  : ssid01",
      "Auth(P) IP       : 192.0.2.137", "Auth(P) Port     : 1812", "Auth(P) Secret   : <REDACTED>",
      "Acct(P) IP       : 192.0.2.137", "Acct(P) Port     : 1813", "Acct(P) Secret   : <REDACTED>"],
     ("WPA", "WPA2", "802.1X EAP (Radius)", "AES-CCMP")),
    ("wep", {"Key 1": "0123456789abcdef0123456789"},
     ['\tKey 1:128-bit HEX   "<REDACTED>"', "\tdefault transmit key: 1", "Cipher Algorithm : WEP"],
     ("WEP", None, "Open", "WEP")),
])
def test_live_wlan_security_shapes_mask_only_the_value(wire, shape, values, kept, row):
    # Frames captured on the ZoneFlex 7055 (Solo 104.0.0.0.1347) after configuring a down test WLAN.
    command = "get encryption wlan1"
    assert LIVE_SECURITY[shape][command].count("[REDACTED]") == len(values)
    auth = _ap(wire, "wlans", replacements={command: _live_security_frame(shape, values)})

    first, snapshot = _read_paged_security(auth, "wlans", tuple(values.values()))

    body = snapshot.split(command + "\n", 1)[1]
    for line in kept:
        assert "\n" + line + "\n" in "\n" + body
    record = {item["id"]: item for item in first["normalized"]["records"]}["wlan1"]
    assert (record["security"], record["wpa_version"], record["authentication"], record["cipher"]) == row
    whole = _read(auth, "wlans")
    assert whole["untrusted_device_output"] == snapshot
    for relayed in _relay_tool_result("ssh_read", whole):
        assert relayed["untrusted_device_output"] == snapshot
        for value in values.values():
            assert value not in repr(relayed)
