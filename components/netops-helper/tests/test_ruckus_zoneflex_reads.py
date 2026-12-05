"""Helper reads through the real Core terminal with substituted OpenSSH."""

from dataclasses import replace
import json
from pathlib import Path

import pytest

from conftest import HOST_KEY_BLOB, LOGIN, PASSWORD, PORT, _target, _write_client
from netops_core.firmware_warnings import firmware_result
from netops_helper import engine, read_policy

TESTS = Path(__file__).parent
CORE_FRAME = TESTS.parents[1] / "netops-core/tests/fixtures/ruckus-zoneflex/pty.json"
Z1 = json.loads(CORE_FRAME.read_text())
Z2 = json.loads((TESTS / "fixtures/ruckus-zoneflex/pty.json").read_text())
COMMANDS = Z1["commands"]
ACTIVE = ("wlan0", "wlan102", "wlan8", "wlan103")
AP_WLANS = (*[f"wlan{i}" for i in range(8)], "wlan102",
            *[f"wlan{i}" for i in range(8, 16)], "wlan103")
RECIPES = {
    "system_info": ["get uptime", "get device-name"],
    "ethernet_info": ["get eth", "get interface"],
    "management_ip": ["get ipaddr wan", "get ipaddr mgmt"],
    "wlans": ["get wlanlist", "get interface", *(f"get ssid {wlan}" for wlan in AP_WLANS)],
    "clients": ["get wlanlist", *(f"get station {wlan} list all" for wlan in ACTIVE)],
    "radios": ["get countrycode", "get channel wifi0", "get txpower wifi0", "get channel wifi1", "get txpower wifi1"],
    "syslog": ["get syslog info"],
    "snmp": ["get snmp"],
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
    frames = {**COMMANDS, **Z2, **updates}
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
    shared = supplement & COMMANDS.keys() & Z2.keys()
    assert shared
    assert (supplement & Z2.keys()) <= COMMANDS.keys()
    for command in shared:
        assert COMMANDS[command] == Z2[command], command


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
        assert all(row["authentication"] is None and row["encryption"] is None for row in rows)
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
                         "notification_type": None, "zoneflex": {"configured_versions": "v2c and v3"}}]


def _frame(command, output, status="OK\n"):
    return f"{command}\n{output}{status}\r\x1b[Jrkscli: "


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


def test_snmp_private_fields_are_projected_before_paging_and_evidence(wire):
    command = "get snmp"
    private = {"SNMPv2 ro community": "xz", "SNMPv2 rw community": "qj" * 550,
               "SNMPv2 sys contact": "mz", "SNMPv2 sys location": "vj"}
    lines = []
    for line in COMMANDS[command].split("\n"):
        label = line.partition(":")[0].strip()
        lines.append(f"{label}: {private[label]}" if label in private else line)
    auth = _ap(wire, "snmp", replacements={command: "\n".join(lines)})
    result = _read(auth, "snmp", size=1000)
    assert result["ok"] and result["complete"] and result["next_offset"] is None
    assert all(secret[:2] not in repr(result) for secret in private.values())
    assert wire["transcript"].read_text().splitlines() == ["get version", "get snmp", "exit"]


def test_invalid_snmp_trap_address_is_omitted_from_records_and_evidence(wire):
    command = "get snmp"
    invalid = "192.0.2.999"
    frame = "\n".join(line.rstrip() + " " + invalid if line.startswith("SNMPv2 trap server") else line
                      for line in COMMANDS[command].split("\n"))
    auth = _ap(wire, "snmp", replacements={command: frame})

    result = _read(auth, "snmp")

    assert result["status"] == "incomplete" and not result["complete"]
    row, = result["normalized"]["records"]
    assert row["trap_enabled"] and row["host"] is None
    assert result["normalized"]["sources"][-1]["status"] == "unparsed"
    assert invalid not in repr(result)


def test_caller_cannot_supply_a_wlan_selector_or_another_command(wire):
    auth = _ap(wire, "wlans")
    with pytest.raises(ValueError):
        _read(auth, "wlans", parameters={"wlan": "wlan0"})
    for command in ("get passphrase wlan0", "get encryption wlan0", "get snmpv3"):
        with pytest.raises(RuntimeError, match="outside the reviewed read commands"):
            read_policy._validate_query_command("ruckus_zoneflex", command)
    assert not wire["transcript"].exists()
