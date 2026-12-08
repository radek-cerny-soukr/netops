"""Management CLI captures replayed through ssh_read and the response proxy."""

import json
from dataclasses import replace
from pathlib import Path

import pytest

from conftest import _relay_tool_result, _target
from netops_helper import engine
from netops_helper.proxy_sanitize import sanitize_text
from netops_helper.sanitize import redact


FIXTURES = Path(__file__).parent / "fixtures"
NXOS = "real/cisco_nxos/nx490_9.3.12"
XE = "real/cisco_xe"
XE_SECURITY = f"{XE}/iolxe_17.18.2_xe_security"
EOS = "real/arista_eos"
EXOS = "real/switch_services_exos_20261117/x435"


def capture(path):
    return (FIXTURES / path).read_text()


def replay(monkeypatch, platform, query, command, body, *, parameters=None, interfaces=()):
    versions = {
        "cisco_xe": f"{XE_SECURITY}/l2-version.out",
        "cisco_nxos": "identity/cisco_nxos.txt",
        "arista_eos": f"{EOS}/eos_ports_ceos_4.36.1F/version_ro.out",
        "extreme_exos": f"{EXOS}/version.out",
    }

    def exec_read(_auth, actual_platform, actual_command, **_kwargs):
        assert actual_platform == platform
        if actual_command == "show version":
            return 0, capture(versions[platform])
        assert actual_command == command
        return 0, body

    monkeypatch.setattr(engine, "_exec_read", exec_read)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    auth = replace(_target(platform, query), read_inventory={"interfaces": interfaces})
    result = engine.ssh_read(auth, platform, query, parameters or {}, 0, 48000)
    structured, rendered = _relay_tool_result("ssh_read", result)
    assert structured == rendered
    return structured


@pytest.mark.parametrize("sanitize", [redact, sanitize_text], ids=["helper", "proxy"])
@pytest.mark.parametrize("before,after", [
    ("&portal={portal}&action=cwa", ""),
    ("", "&portal={portal}&action=cwa"),
    ("&portal={portal}&action=cwa", "#login"),
    ("&portal={portal}&action=cwa", " redirect"),
    ("&portal={portal}&action=cwa", '"'),
    ("&portal={portal}&action=cwa", "'"),
], ids=["last", "middle", "fragment", "space", "double-quote", "single-quote"])
def test_ios_xe_redirect_url_masks_only_the_token(sanitize, before, after):
    session = "0A0B0C0D000000123456789A"
    portal = "11111111-2222-3333-4444-555555555555"
    prefix = f"URL Redirect: https://ise.example.test:8443/portal/gateway?sessionId={session}"
    prefix += before.format(portal=portal) + "&token="
    suffix = after.format(portal=portal)
    assert sanitize(prefix + "synthetic-token" + suffix) == prefix + "<REDACTED>" + suffix


def test_ios_management_keeps_counters_target_columns_and_pager(monkeypatch):
    body = capture(f"{XE}/xe-management/snmp_statistics.out")
    body += "\nDestination: 192.0.2.80, V2C community: qZ\n--More--\n"
    result = replay(monkeypatch, "cisco_xe", "snmp_statistics", "show snmp", body)
    assert result["status"] == "truncated"
    assert result["untrusted_device_output"] == body.replace("qZ", "<REDACTED>")


def test_nxos_management_keeps_status_and_notification_columns(monkeypatch):
    body = capture(f"{NXOS}/raw/snmp_statistics_admin.out")
    hosts = (
        "Host               Port Version Level  Type SecName\n"
        "192.0.2.80          162 v2c     noauth trap qZ\n"
        "192.0.2.81          162 v1      noauth trap qZ\n"
        "2001:db8::80        162 v3      auth   trap monitoring\n\n"
    )
    body = body.replace("SNMP Tcp Authentication Flag", hosts + "SNMP Tcp Authentication Flag")
    result = replay(monkeypatch, "cisco_nxos", "snmp_statistics", "show snmp", body)
    assert result["untrusted_device_output"] == body.replace("qZ", "<REDACTED>")


@pytest.mark.parametrize("shape", ["raw/snmp_statistics_populated", "derived/snmp_statistics_known_canary",
                                   "derived/snmp_statistics_unknown_header"])
def test_nxos_masks_community_values_and_keeps_table_columns(monkeypatch, shape):
    body = capture(f"{NXOS}/{shape}.out")
    result = replay(monkeypatch, "cisco_nxos", "snmp_statistics", "show snmp", body)
    output = result["untrusted_device_output"]
    assert "network-operator" in output and "nx490-" not in output
    values = [line for line in output.splitlines() if "<REDACTED>" in line]
    assert values and all("network-" in line or "Community name:" in line for line in values)


def test_eos_keeps_dhcp_options_without_url_password(monkeypatch):
    rows = json.loads(capture(f"{EOS}/eos_management_ceos_4.36.1F/index.json"))
    row = rows["dhcp_server_admin"]
    body = row["text"] + "Default gateway address: 192.0.2.1\nTFTP file: https://boot:qZ@example.invalid/image\n"
    result = replay(monkeypatch, "arista_eos", "dhcp_server", "show dhcp server", body)
    assert result["untrusted_device_output"] == body.replace("qZ", "<REDACTED>")


def test_exos_keeps_all_lines_from_the_live_receiver_capture(monkeypatch):
    body = capture("real/switch_services_exos_20261117/exos-vm-33.6.1.14/management.out")
    result = replay(monkeypatch, "extreme_exos", "management", "show management", body)
    assert result["complete"]
    assert result["untrusted_device_output"] == body


def test_exos_keeps_the_compact_receiver_table_without_a_community_column(monkeypatch):
    body = ("SNMP Notification Receivers     :\n"
            "        Destination           Source IP Address   Flags\n"
            "        192.0.2.80     /162                       2E\n"
            "        192.0.2.81     /162    198.51.100.54        2E\n")
    result = replay(monkeypatch, "extreme_exos", "management", "show management", body)
    assert result["complete"]
    assert result["untrusted_device_output"] == body


def test_exos_marks_unrecognized_receiver_rows_incomplete(monkeypatch):
    heading = "SNMP Notification Receivers  :\n"
    body = heading + "    192.0.2.80  162  qZ  v2c\n"
    result = replay(monkeypatch, "extreme_exos", "management", "show management", body)
    assert not result["complete"] and result["status"] == "unparsed"
    assert result["untrusted_device_output"] == heading


def test_exos_keeps_snmp_receiver_columns_and_community_counts(monkeypatch):
    original = capture(f"{EXOS}/management.out")
    body = original.replace(
        "SNMP Notification Receivers  : None",
        "SNMP Notification Receivers  :\n    IP Address   Port  Community  Version\n"
        "    192.0.2.80   162   qZ         v2c",
    ).replace("Total Read Only Communities\t : [REDACTED]", "Total Read Only Communities\t : 1\n    aZ")
    result = replay(monkeypatch, "extreme_exos", "management", "show management", body)
    output = result["untrusted_device_output"]
    assert result["complete"]
    assert output == body.replace("qZ", "<REDACTED>").replace("aZ", "<REDACTED>")


@pytest.mark.parametrize("authentication", [
    'Authentication MD5, key-chain "HSRP-KC"',
    'Authentication text "qZ"',
    'Authentication string "qZ"',
    'Authentication MD5, key-string qZ',
])
def test_fhrp_keeps_method_and_continuation_of_authentication(monkeypatch, authentication):
    body = capture("docs/cisco_xe/xe-health/hsrp_detail.out").replace(
        "Authentication MD5, key-string", authentication,
    )
    result = replay(monkeypatch, "cisco_xe", "hsrp_detail", "show standby", body)
    assert result["untrusted_device_output"] == body.replace("qZ", "<REDACTED>")


def test_redirect_keeps_url_with_only_session_values_masked(monkeypatch):
    body = capture("docs/cisco_xe/xe-security/access_session.out").replace(
        "URL Redirect: <REDACTED>",
        "URL Redirect: https://ise.example:8443/portal/gateway?sessionId=qZ&token=z&flow=guest#login",
    )
    interface = "TenGigabitEthernet1/0/23"
    result = replay(monkeypatch, "cisco_xe", "authentication_sessions_interface",
                    f"show access-session interface {interface} details", body,
                    parameters={"interface": interface}, interfaces=(interface,))
    assert result["untrusted_device_output"] == body.replace("sessionId=qZ&token=z",
                                                               "sessionId=<REDACTED>&token=<REDACTED>")
