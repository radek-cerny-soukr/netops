"""Since 1.0.18, Cisco IOS XE, NX-OS and Arista EOS logs stay whole; only credential values are masked.

The reads go through the MCP server, the production proxy and `engine.ssh_read` with a fake SSH transport that
answers from real captures (IOL XE 17.18.2, Nexus 9300v 9.3.12, cEOS 4.36.1F). The coverage field `unparsed_lines_text` lists omitted lines after redaction.
All credential values below are synthetic. Values in the coverage fields use `key 7 X` and `api-key=X`; the Proxy and
the worker return the field as the Helper wrote it also for `password=X` (see `test_log_unparsed_k1.py`).
"""

import asyncio
import json
from pathlib import Path

import pytest

from netops import worker
from netops_helper import engine, proxy, server
from test_proxy_contracts import _device, _egress, _inventory, _write


FIXTURES = Path(__file__).parent / "fixtures/real"
XE = FIXTURES / "cisco_xe/iolxe_17.18.2_xe_health"
NXOS = FIXTURES / "cisco_nxos/nxos_health_9.3.12"
EOS = json.loads((FIXTURES / "arista_eos/eos_health_ceos_4.36.1F/index.json").read_text())
XE_LOG = "show logging"
NXOS_LOG = "show logging last 40"
MASK = "<REDACTED>"


@pytest.fixture(autouse=True)
def _empty_page_cache():
    engine._SSH_PAGE_CACHE.clear()
    yield
    engine._SSH_PAGE_CACHE.clear()


@pytest.fixture
def device(tmp_path, monkeypatch):
    """ask(profile, replies, query, parameters, **section) -> the public ssh_read result."""
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "reader", "value": "fixture-password"},
    }}, 0o600)
    path = tmp_path / "inventory.json"
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", path)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    bridge = worker.HelperBridge()
    calls = []

    def ask(profile, replies, query, parameters, *, enabled, admin=False, interfaces=(), device_type="switch"):
        def transport(auth, platform, cli, **kwargs):
            assert platform == profile
            calls.append(cli)
            return 0, replies[cli]

        monkeypatch.setattr(engine, "_exec_read", transport)
        section = {
            "account_role": "admin-bounded" if admin else "read-only", "ssh_platform": profile,
            "device_types": [device_type], "enabled_queries": list(enabled),
            "read_inventory": {"interfaces": list(interfaces)},
            "egress": {**_egress(), "tcp_ports": [22]},
            "rate_limit": {"requests": 60, "window_seconds": 60},
        }
        if admin:
            section["role_boundary"] = "catalogue"
        _write(path, _inventory(_device(section, profile)))
        result = asyncio.run(bridge.call(server.mcp, "ssh_read", {
            "target": "device-a", "platform": profile, "query": query, "parameters": parameters}))
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])

    ask.calls = calls
    return ask


# --- IOS XE log_history -------------------------------------------------------------------------------

def xe_read(device, body):
    replies = {
        "show version": (XE / "iol-xe-router-ro-version.out").read_text(),
        "show clock": (XE / "iol-xe-router-ro-clock.out").read_text(),
        XE_LOG: (XE / "iol-xe-router-admin-log_messages.out").read_text().rstrip("\n") + "\n" + body,
    }
    window = {"begin_date": "2026-11-19", "begin_time": "00:00:00", "end_date": "2026-11-19",
              "end_time": "23:59:59", "severity": "notifications"}
    result = device("cisco_xe", replies, "log_history", window, enabled=("clock", "log_history"), admin=True,
                    interfaces=("Ethernet0/1",), device_type="router")
    assert result["ok"], result
    return result


LOGGED = "*Nov 19 22:00:01.500: %PARSER-5-CFGLOG_LOGGEDCMD: User:reader logged command:"


@pytest.mark.parametrize("command,masked", [
    ("crypto key generate rsa modulus 2048", "crypto key generate rsa modulus 2048"),
    ("snmp-server user U G v3 auth sha synthetic-X1 priv aes 128 synthetic-Y1",
     f"snmp-server user U G v3 auth sha {MASK} priv aes 128 {MASK}"),
    ("standby 1 authentication text synthetic-X2", f"standby 1 authentication text {MASK}"),
    ("tacacs-server key 7 synthetic-X3", f"tacacs-server key 7 {MASK}"),
])
def test_xe_logged_commands_mask_only_the_secret_value(device, command, masked):
    result = xe_read(device, LOGGED + command + "\n")
    output = result["untrusted_device_output"].splitlines()
    assert LOGGED + masked in output
    assert "synthetic-" not in json.dumps(result)
    assert not any("logged command" in line for line in result["log_history"]["unparsed_lines_text"])


def test_xe_continuation_rows_follow_their_event(device):
    selected = "*Nov 19 22:00:02.000: %SYS-5-CONFIG_I: Configured from console by reader on vty0"
    dropped = "*Nov 19 22:00:03.000: %SYS-6-LOGOUT: User reader has exited tty session 2(192.0.2.33)"
    body = (f"{selected}\n  first continuation password=synthetic-C1\n 2d ago retry\n"
            f"{dropped}\n  continuation of an informational event\n")
    result = xe_read(device, body)
    output = result["untrusted_device_output"].splitlines()
    index = output.index(selected)
    assert output[index + 1:index + 3] == [f"  first continuation password={MASK}", " 2d ago retry"]
    assert dropped not in output and "  continuation of an informational event" not in output
    coverage = result["log_history"]
    assert coverage["continuation_lines"] >= 3
    assert not any("continuation" in line for line in coverage["unparsed_lines_text"])
    assert "synthetic-C1" not in json.dumps(result)


def test_xe_unreadable_rows_are_listed_with_masked_values(device):
    plain = (XE / "iol-xe-router-admin-log_messages.out").read_text()
    baseline = xe_read(device, "")["log_history"]
    unreadable = (f"*Nov 39 22:00:04.000: %PARSER-5-CFGLOG_LOGGEDCMD: User:reader logged command:"
                  f"tacacs-server key 7 synthetic-U1")
    body = f"{unreadable}\n  its continuation api-key=synthetic-U2\n"
    result = xe_read(device, body)
    coverage = result["log_history"]
    assert coverage["unparsed_lines_text"] == [*baseline["unparsed_lines_text"],
                                               unreadable.replace("synthetic-U1", MASK),
                                               f"  its continuation api-key={MASK}"]
    assert coverage["unreadable_lines"] == baseline["unreadable_lines"] + 2
    assert coverage["unreadable_lines"] == len(coverage["unparsed_lines_text"])
    assert not coverage["complete"] and coverage["status"] == "incomplete"
    assert not set(coverage["unparsed_lines_text"]) & set(result["untrusted_device_output"].splitlines())
    # The cut first row of the wrapped real buffer is listed, not dropped.
    first = plain.split("\n", 2)[1]
    assert baseline["unparsed_lines_text"][0] == first
    assert "synthetic-U" not in json.dumps(result)


# --- NX-OS log_history ---------------------------------------------------------------------------------

NXOS_PREFIX = "2026 Nov 20 06:59:40 host01 "


def nxos_read(device, extra, parameters):
    replies = {"show version": (NXOS / "version.txt").read_text(),
               NXOS_LOG: (NXOS / "log.txt").read_text() + extra}
    result = device("cisco_nxos", replies, "log_history", {"count": "40", **parameters}, enabled=("log_history",),
                    interfaces=("Ethernet1/3",))
    assert result["ok"], result
    return result


def test_nxos_snmpd_error_and_auth_method_stay_visible(device):
    lines = [
        NXOS_PREFIX + "%SNMPD-3-ERROR: SNMP log error : Received SNMP request with wrong community/user name "
                      "from host 192.0.2.5",
        NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: radius, retry in 10 seconds on port 22",
        NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: tacacs+ server group AAA",
        NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: none",
    ]
    secret = NXOS_PREFIX + "%VSHD-5-VSHD_SYSLOG_CONFIG_I: auth: synthetic-A1 priv: synthetic-P1"
    result = nxos_read(device, "".join(line + "\n" for line in [*lines, secret]), {})
    output = result["untrusted_device_output"].splitlines()
    assert all(line in output for line in lines)
    assert secret.replace("synthetic-A1", MASK).replace("synthetic-P1", MASK) in output
    assert "synthetic-" not in json.dumps(result)
    assert result["log_history"]["unparsed_lines_text"] == []


def test_nxos_filtered_read_lists_unparsed_lines(device):
    unparsed = "  orphan diagnostic api-key=synthetic-N1"
    extra = f"{unparsed}\n{NXOS_PREFIX}%ETHPORT-3-IF_DOWN_LINK_FAILURE: Interface Ethernet1/3 is down\n"
    unfiltered = nxos_read(device, extra, {})
    assert f"  orphan diagnostic api-key={MASK}" in unfiltered["untrusted_device_output"].splitlines()
    assert unfiltered["log_history"]["unparsed_lines_text"] == []
    unparsed_count = unfiltered["log_history"]["unparsed_lines"]
    assert unparsed_count >= 1

    filtered = nxos_read(device, extra, {"severity": "errors", "interface": "Ethernet1/3"})
    coverage = filtered["log_history"]
    assert f"  orphan diagnostic api-key={MASK}" in coverage["unparsed_lines_text"]
    assert len(coverage["unparsed_lines_text"]) == coverage["unparsed_lines"] == unparsed_count
    assert "orphan diagnostic" not in filtered["untrusted_device_output"]
    assert "Ethernet1/3 is down" in filtered["untrusted_device_output"]
    assert not filtered["complete"]
    assert "synthetic-N1" not in json.dumps(filtered) + json.dumps(unfiltered)


# --- Arista EOS log windows ----------------------------------------------------------------------------

def eos_read(device, text, interface=None):
    row = EOS["log_messages_range_ro"]
    replies = {"show version": EOS["version_ro"]["text"], row["command"]: text}
    parameters = {**row["parameters"], **({"interface": interface} if interface else {})}
    result = device("arista_eos", replies, row["query"], parameters, enabled=(row["query"],),
                    interfaces=("Ethernet12",))
    assert result["ok"], result
    return result


def test_eos_interface_filter_lists_unreadable_lines_in_the_summary(device):
    text = EOS["log_messages_range_ro"]["text"] + "unrecognized log line naming Ethernet12 api-key=synthetic-E1\n"
    result = eos_read(device, text, "Ethernet12")
    summary = result["log_summary"]
    assert summary["state"] == "incomplete" and summary["unreadable_lines"] == 1
    assert summary["unparsed_lines_text"] == [f"unrecognized log line naming Ethernet12 api-key={MASK}"]
    assert "unrecognized log line" not in result["untrusted_device_output"]
    assert summary["total_messages"] == 6
    assert "synthetic-E1" not in json.dumps(result)


def test_eos_unfiltered_unreadable_line_stays_in_the_text_only(device):
    lines = EOS["log_messages_range_ro"]["text"].splitlines()
    text = "\n".join(lines[:3] + ["   continuation password=synthetic-E2"] + lines[3:]) + "\n"
    result = eos_read(device, text)
    summary = result["log_summary"]
    assert f"   continuation password={MASK}" in result["untrusted_device_output"].splitlines()
    assert summary["unreadable_lines"] == 1 and summary["unparsed_lines_text"] == []
    assert summary["state"] == "incomplete"
    assert "synthetic-E2" not in json.dumps(result)


def test_eos_filter_keeps_the_engine_signature():
    from functools import partial
    from netops_core.plugins.ar.read import hcfg
    from netops_core.plugins.cs.read.log_cisco import EOS_SEVERITIES, _HELPER_NOTE

    eos_log_summary = partial(hcfg.eos_log_summary, EOS_SEVERITIES=EOS_SEVERITIES, _HELPER_NOTE=_HELPER_NOTE)

    text, unreadable = hcfg.eos_filter_log_interface("odd line\n" + EOS["log_messages_range_ro"]["text"], "Ethernet12")
    assert isinstance(text, str) and isinstance(unreadable, int) and unreadable == 1
    assert eos_log_summary(text, 0, len(text), unreadable=unreadable)["unparsed_lines_text"] == ["odd line"]
    assert eos_log_summary(text, 0, len(text), unreadable=2)["unparsed_lines_text"] == []
