"""A function that Cisco or Arista does not have configured is an empty snapshot, through the Helper MCP and the store."""

from pathlib import Path

import pytest

from history_support import HOST_KEY_PIN, history, structured  # noqa: F401
from netops_helper import normalization, tables
from netops_helper.history import store
from netops_helper.query_catalog import READ_QUERIES
from test_cisco_qualification import body
from test_proxy_contracts import _device, _egress

REAL = Path(__file__).parent / "fixtures/real"
NXOS = "cisco_nxos/nxos_routing_9.3.12/raw/"
JUNOS = "juniper_junos_els/junos_switching_vjunosswitch_26.2R1.7/"
IDENTITY = {"cisco_ios": lambda: body("iosv-identity"), "cisco_xe": lambda: body("iol-xe-identity"),
            "cisco_nxos": lambda: body("nxos-identity"),
            "arista_eos": lambda: (REAL / "arista_eos/eos_routing_ceos_4.36.1F/version_ro.out").read_text(),
            "juniper_junos_els": lambda: (REAL / JUNOS / "version.out").read_text()}


def real(path):
    return (REAL / path).read_text()


# (platform, kind, query, exit status, whole reply). Every reply is a recorded one except the OSPFv2 refusal of NX-OS,
# which is derived from the recorded OSPFv3 refusal by its command.
CASES = {
    "ios-bgp4": ("cisco_ios", "bgp4", "bgp_summary", 0, real("cisco_ios/iosv_15.9.3M12/bgp_summary.txt")),
    "xe-bgp4": ("cisco_xe", "bgp4", "bgp_summary", 0, real("cisco_xe/iolxe_17.18.2_xe_routing/bgp_routes.out")),
    "eos-bgp4": ("arista_eos", "bgp4", "bgp_summary", 1, real("arista_eos/ceos_4.36.1F/bgp_summary.txt")),
    "eos-bgp6": ("arista_eos", "bgp6", "ipv6_bgp_summary", 1,
                 real("arista_eos/eos_ports_ceos_4.36.1F/ipv6_bgp_summary_ro.out")),
    "nxos-bgp4": ("cisco_nxos", "bgp4", "bgp_summary", 16, real(NXOS + "bgp_summary.out")),
    "nxos-bgp6": ("cisco_nxos", "bgp6", "bgp_ipv6_summary", 16, real(NXOS + "bgp_ipv6_summary.out")),
    "nxos-ospf4": ("cisco_nxos", "ospf4", "ospf_neighbors", 16,
                   real(NXOS + "ospfv3_neighbors_plan.out").replace("show ipv6 ospfv3", "show ip ospf")),
    "nxos-ospf6": ("cisco_nxos", "ospf6", "ospfv3_neighbors", 16, real(NXOS + "ospfv3_neighbors_plan.out")),
    "nxos-dhcp": ("cisco_nxos", "dhcp_binding", "dhcp_snooping_binding", 16,
                  real("cisco_nxos/nexus9300v_9.3.12/dhcp_snooping_binding.txt")),
}
JUNOS_CASES = {
    "junos-lag": ("juniper_junos_els", "lag", "lacp_interfaces", 0, real(JUNOS + "lacp.out")),
    "junos-ospf4": ("juniper_junos_els", "ospf4", "ospf_neighbors", 0, real(JUNOS + "ospf3.out")),
    "junos-ospf6": ("juniper_junos_els", "ospf6", "ospfv3_neighbors", 0, real(JUNOS + "ospf3.out")),
    "junos-bgp4": ("juniper_junos_els", "bgp4", "bgp_summary", 0, real(JUNOS + "bgp.out")),
    "junos-bgp6": ("juniper_junos_els", "bgp6", "bgp_summary", 0, real(JUNOS + "bgp.out")),
}
EOS_DISABLED = {"eos-disabled": ("arista_eos", "bgp4", "bgp_summary", 0, "BGP is disabled for VRF default\n")}
STATEMENTS = CASES | JUNOS_CASES | EOS_DISABLED
every_case = pytest.mark.parametrize("case", CASES.values(), ids=CASES)
# IOS and IOS XE answer without the command, so only the other replies can name another one.
NAMING = {name: case for name, case in CASES.items() if READ_QUERIES[case[0]][case[2]].command in case[4]}
OTHER_REPLIES = [pytest.param(case, change, id=f"{name}-{change}")
                 for change in ("text-after", "text-before", "clipped", "exit-status", "other-command", "pager")
                 for name, case in (NAMING if change == "other-command" else CASES).items()]


def answer(history, platform, query, rc, text, stderr=""):
    device = _device({
        "ssh_platform": platform, "account_role": "read-only", "enabled_queries": ["version", query],
        "device_types": ["switch"], "egress": dict(_egress(), addresses=["192.0.2.10"], tcp_ports=[22]),
    }, platform=platform)
    device.update(name="switch-a", address="192.0.2.10", credential="reader-1", host_key_fingerprint=HOST_KEY_PIN)
    history.configure(device)
    history.answers[READ_QUERIES[platform]["version"].command] = (0, IDENTITY[platform]())
    history.answers[READ_QUERIES[platform][query].command] = (rc, text, stderr)


def captured(history, kind):
    history.clock.advance(60)
    result = structured(history.call("history_capture", {"targets": ["switch-a"], "kinds": [kind]}))
    unit, = result["devices"][0]["units"]
    history.clock.advance(60)
    return unit


def changes(history, kind, since):
    return structured(history.call("history_changes", {
        "targets": ["switch-a"], "kinds": [kind], "since": store.utc_text(since),
        "until": store.utc_text(history.clock.now)}))


@every_case
def test_a_function_that_is_not_configured_is_stored_as_empty(history, case):
    platform, kind, query, rc, text = case
    answer(history, platform, query, rc, text)
    first = captured(history, kind)
    since = history.clock.now
    second = captured(history, kind)
    for unit in (first, second):
        assert (unit["status"], unit["row_count"]) == ("empty", 0) and "reason" not in unit, unit
    report = changes(history, kind, since)
    assert report["status"] == "complete" and report["changes"] == [] and report["unknown"] == []
    assert [item["state"] for item in report["coverage"]] == ["unchanged"]


@every_case
def test_an_older_incomplete_snapshot_never_becomes_a_change(history, monkeypatch, case):
    platform, kind, query, rc, text = case
    answer(history, platform, query, rc, text)
    with monkeypatch.context() as older:  # 1.0.28 did not recognize the reply as a complete answer.
        older.setattr(tables.services(), "confirmed_not_configured", lambda *args: False)
        assert captured(history, kind)["status"] == ("failed" if platform == "cisco_nxos" else "partial")
    before = history.clock.now
    assert captured(history, kind)["status"] == "empty"
    between = history.clock.now
    report = changes(history, kind, before)
    assert report["total"] == 0 and report["changes"] == []
    assert [item["reason"] for item in report["unknown"]] == ["no_baseline"]
    assert captured(history, kind)["status"] == "empty"
    report = changes(history, kind, between)
    assert report["status"] == "complete" and report["changes"] == []


@pytest.mark.parametrize("case, change", OTHER_REPLIES)
def test_any_other_reply_stays_incomplete(history, case, change):
    platform, kind, query, rc, text = case
    command = READ_QUERIES[platform][query].command
    rc, text = {
        "text-after": (rc, text.rstrip() + "\n% Another warning\n"),
        "text-before": (rc, "% Another warning\n" + text),
        "clipped": (rc, text.rstrip()[:-3]),
        "exit-status": (rc + 2, text),
        "other-command": (rc, text.replace(command, command + " vrf blue")),
        "pager": (rc, text.rstrip() + "\n--More--"),
    }[change]
    answer(history, platform, query, rc, text)
    unit = captured(history, kind)
    assert unit["status"] in {"partial", "failed"} and unit["reason"], unit


@pytest.mark.parametrize("name", sorted(CASES.keys() - NAMING.keys()))
def test_a_reply_that_does_not_name_its_command_counts_only_for_its_query(name):
    platform, _, query, rc, text = CASES[name]
    command = READ_QUERIES[platform][query].command
    assert platform in {"cisco_ios", "cisco_xe"}
    assert normalization.confirmed_not_configured(text, platform, command, rc)
    for other in (command + " vrf blue", "show bgp ipv6 unicast summary", "show ip route", None):
        assert not normalization.confirmed_not_configured(text, platform, other, rc), other


@pytest.mark.parametrize("stderr", ["error: permission denied: show\n", "Timeout, server not responding.\n", "\n"],
                         ids=["refusal", "diagnostic", "blank"])
@pytest.mark.parametrize("case", STATEMENTS.values(), ids=STATEMENTS)
def test_the_statement_with_an_error_on_stderr_stays_incomplete(history, case, stderr):
    platform, kind, query, rc, text = case
    answer(history, platform, query, rc, text, stderr)
    unit = captured(history, kind)
    assert (unit["status"], unit["reason"]) == ("failed", "device_cli_error"), unit


CLIENT_NOTICE = "Warning: Permanently added '192.0.2.10' (ED25519) to the list of known hosts.\r\n"
CLOSED = "Connection to 192.0.2.10 closed by remote host.\r\n"


@pytest.mark.parametrize("case", STATEMENTS.values(), ids=STATEMENTS)
def test_the_notices_that_the_product_expects_keep_the_statement(history, case):
    platform, kind, query, rc, text = case
    answer(history, platform, query, rc, text, CLIENT_NOTICE)
    assert captured(history, kind)["status"] == "empty"
    # IOS XE alone closes the connection after a successful read.
    answer(history, platform, query, rc, text, CLOSED)
    assert captured(history, kind)["status"] == ("empty" if platform == "cisco_xe" else "failed")


def test_an_error_on_stderr_never_removes_a_row(history):
    platform, kind, query, rc, text = JUNOS_CASES["junos-lag"]
    lacp = (REAL.parent / "docs/juniper_junos_els/lacp_interfaces.txt").read_text()
    answer(history, platform, query, 0, lacp)
    assert captured(history, kind)["status"] == "ok"
    since = history.clock.now
    answer(history, platform, query, rc, text, "error: permission denied: show\n")
    captured(history, kind)
    report = changes(history, kind, since)
    assert report["changes"] == [] and [item["reason"] for item in report["unknown"]] == ["end_not_measured"]


@pytest.mark.parametrize("kind", ["bgp4", "bgp6"])
def test_the_junos_license_warning_alone_is_not_an_empty_table(history, kind):
    warning = "Warning: License key missing; requires 'BGP' license\n"
    assert warning in JUNOS_CASES["junos-bgp4"][4]
    answer(history, "juniper_junos_els", "bgp_summary", 0, "\n" + warning)
    unit = captured(history, kind)
    assert unit["status"] in {"partial", "failed"} and unit["reason"], unit


def test_eos_routes_that_the_reply_counts_but_does_not_list_stay_incomplete(history):
    text = real("arista_eos/eos_routing_ceos_4.36.1F/ipv6_route_table_ro.out")
    assert "Displaying 0 of 3 IPv6 routing table entries" in text and "! IPv6 routing not enabled" in text
    answer(history, "arista_eos", "ipv6_route_table", 0, text)
    unit = captured(history, "route6")
    assert (unit["status"], unit["reason"]) == ("partial", "incomplete")


def test_a_refused_role_or_an_unlisted_nxos_command_is_not_an_empty_table():
    refused = "% Permission denied for the role\n\nCmd exec error.\n"
    result = tables.parse("cisco_nxos", "bgp_peer", "bgp_summary", refused, rc=30)
    assert result["status"] == "permission_denied" and not result["ok"]
    unknown = real(NXOS + "bgp_summary.out").replace("show bgp ipv4 unicast summary", "show interface status")
    result = tables.parse("cisco_nxos", "interface", "interfaces", unknown, rc=16)
    assert result["status"] == "unsupported" and not result["ok"]
