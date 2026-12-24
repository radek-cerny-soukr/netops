from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import _calls, _fortinet_wire, _target
from netops_helper import engine, proxy

FIXTURES = Path(__file__).parent / "fixtures/real/fortiadc/operational-7.6.7"
STATUS = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"
STATUS_COMMAND = "get system status"
ND = "diagnose netlink neighbor6 list"
PROCESS_LIST = "diagnose system ps"
DISPLAY = "execute ping-option view-settings"
SOURCE = "192.0.2.81"
DESTINATION = "192.0.2.83"


def captured(name):
    return (FIXTURES / f"{name}.out").read_text()


def enrollment(*recipes):
    auth = _target("fortiadc", "system_status")
    return replace(auth, read_inventory={
        "diagnostic_recipes": recipes, "interfaces": ("port1",), "addresses": (SOURCE, DESTINATION),
    }, egress=replace(auth.egress, allow_icmp=True))


@pytest.mark.parametrize(("fixture", "status", "max_bytes"), [
    ("traffic-groups-detail-empty", "empty", 48_000),
    ("traffic-groups-detail-vendor", "ok", 48_000),
    ("traffic-groups-detail-vendor", "incomplete", 1000),
])
def test_traffic_group_detail_through_enrolled_query(wire, fixture, status, max_bytes):
    query = "traffic_group_detail"
    command = "get system traffic-group-status detail"
    auth = _target("fortiadc", query)
    text = captured(fixture)
    if status == "incomplete":
        text = "\n".join(text.replace("default", f"group-{i}") for i in range(10))
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, command: text}, fallback=STATUS)
    section = SimpleNamespace(egress={}, account_role="read-only", ssh_platform="fortiadc",
                              catalog_platform=lambda: "fortiadc", enabled_queries=(query,), read_inventory={})
    args = proxy.Proxy._validate_tool_arguments("ssh_read", {
        "target": auth.alias, "platform": "fortiadc", "query": query, "parameters": {},
        "max_bytes": max_bytes,
    })
    proxy.Proxy._authorize_tool("ssh_read", args, auth, section)
    result = engine.ssh_read(auth, args["platform"], args["query"], {}, 0, args["max_bytes"])
    assert result["ok"] and result["transport"] == "pty", result
    detail = result["traffic_groups"]
    assert detail["status"] == status
    assert result["complete"] == detail["complete"] == (status != "incomplete")
    if status == "ok":
        assert detail["records"] == [
            {"name": "default", "current_node": 0, "next_node": 1, "preempt": False,
             "floating_ips": [{"interface": "vlan101", "address": "192.0.2.110"}]},
            {"name": "example", "current_node": 0, "next_node": 1, "preempt": True,
             "floating_ips": [{"interface": "port5", "address": "198.51.100.76"}]},
        ]
    else:
        assert not detail["records"]


def test_unrecognized_floating_ip_marks_traffic_group_data_incomplete(wire):
    command = "get system traffic-group-status detail"
    text = captured("traffic-groups-detail-vendor").replace("198.51.100.76", "unknown")
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, command: text}, fallback=STATUS)
    result = engine.ssh_read(_target("fortiadc", "traffic_group_detail"), "fortiadc", "traffic_group_detail", {}, 0, 48_000)
    assert not result["complete"]
    assert result["traffic_groups"]["status"] == "unparsed"
    assert [row["name"] for row in result["traffic_groups"]["records"]] == ["default"]


@pytest.mark.parametrize(("offset", "status"), [(0, "ok"), (1, "incomplete")])
def test_indented_floating_ip_pairs_are_part_of_the_current_group(wire, offset, status):
    command = "get system traffic-group-status detail"
    text = captured("traffic-groups-detail-vendor").replace(
        "vlan101 192.0.2.110", "vlan101 192.0.2.110\n    port2 2001:db8::1")
    if offset:
        text = "\n".join(text.replace("default", f"first-{i}").replace("example", f"second-{i}") for i in range(10))
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, command: text}, fallback=STATUS)
    auth = _target("fortiadc", "traffic_group_detail")
    if offset:
        first = engine.ssh_read(auth, "fortiadc", "traffic_group_detail", {}, 0, 1000)
        assert first["next_offset"] > 0
        result = engine.ssh_read(auth, "fortiadc", "traffic_group_detail", {}, first["next_offset"],
                                 48_000, first["content_sha256"])
    else:
        result = engine.ssh_read(auth, "fortiadc", "traffic_group_detail", {}, 0, 48_000)
    detail = result["traffic_groups"]
    assert detail["status"] == status
    assert result["complete"] == detail["complete"] == (offset == 0)
    if offset == 0:
        assert detail["records"][0]["floating_ips"] == [
            {"interface": "vlan101", "address": "192.0.2.110"},
            {"interface": "port2", "address": "2001:db8::1"},
        ]
    else:
        assert detail["records"] == []


def test_ping_follows_enrolled_interface_and_restores_options(wire):
    baseline, selected = captured("ping-options-auto"), captured("ping-options-source")
    _fortinet_wire(wire, {
        STATUS_COMMAND: STATUS, "get system interface": captured("interfaces"),
        DISPLAY: [baseline, selected, selected, baseline],
        f"execute ping-option source {SOURCE}": "\n",
        f"execute ping {DESTINATION}": captured("ping").replace(SOURCE, DESTINATION),
        "execute ping-option source auto": "\n",
    })
    result = engine.fortios_diagnostics(enrollment("ping"), "ping", DESTINATION, "port1")
    assert result["ok"] and result["complete"] and result["cleanup"] == "verified"
    assert "5 packets transmitted, 5 packets received" in result["untrusted_device_output"]
    commands = wire["transcript"].read_text().splitlines()
    assert f"execute ping {DESTINATION}" in commands
    assert commands[-2:] == ["execute ping-option source auto", DISPLAY]
    assert len(_calls(wire)) == 1


@pytest.mark.parametrize("interface,status", [("", "tested"), ("port1", "untested")])
def test_ping_with_a_source_is_not_covered_by_the_plain_ping_of_a_build(wire, interface, status):
    baseline, selected = captured("ping-options-auto"), captured("ping-options-source")
    system = STATUS.replace("v7.6.7,build0676", "v7.6.8,build0711")
    _fortinet_wire(wire, {
        STATUS_COMMAND: system, "get system interface": captured("interfaces"),
        DISPLAY: [baseline, selected, selected, baseline],
        f"execute ping-option source {SOURCE}": "\n",
        f"execute ping {DESTINATION}": captured("ping").replace(SOURCE, DESTINATION),
        "execute ping-option source auto": "\n",
    })
    result = engine.fortios_diagnostics(enrollment("ping"), "ping", DESTINATION, interface)
    assert result["ok"] and result["complete"]
    assert (result["firmware_support"]["status"], result["firmware_support"]["device_version"]) == (
        status, "7.6.8 build0711")


def test_ping_rejects_source_on_other_interface_before_changing_options(wire):
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, "get system interface": captured("interfaces")})
    result = engine.fortios_diagnostics(enrollment("ping"), "ping", SOURCE, "port1", source_address=DESTINATION)
    assert result["error_code"] == "source_not_local"
    assert wire["transcript"].read_text().splitlines() == [STATUS_COMMAND, "get system interface"]


def test_traceroute_keeps_partial_data_after_interrupt(wire):
    partial = captured("traceroute-deadline").replace("^C\n", "")
    _fortinet_wire(wire, {
        STATUS_COMMAND: STATUS, "get system interface": captured("interfaces"),
        f"diagnose system traceroute -i port1 -s {SOURCE} {DESTINATION}": {"deadline": partial},
    })
    result = engine.fortios_diagnostics(enrollment("traceroute"), "traceroute", DESTINATION, "port1",
                                        source_address=SOURCE, timeout=1)
    assert result["ok"] and result["deadline_reached"] and not result["complete"]
    assert result["cleanup"] == "not_required"
    assert f"from {SOURCE}," in result["untrusted_device_output"]
    assert "^C" not in result["untrusted_device_output"]
    assert len(_calls(wire)) == 1


def test_source_selected_traceroute_returns_the_completed_destination_hop(wire):
    command = f"diagnose system traceroute -s {SOURCE} {DESTINATION}"
    _fortinet_wire(wire, {
        STATUS_COMMAND: STATUS, "get system interface": captured("interfaces"),
        command: captured("traceroute-complete"),
    })
    result = engine.fortios_diagnostics(
        enrollment("traceroute"), "traceroute", DESTINATION, "", source_address=SOURCE, timeout=10,
    )
    assert result["ok"] and result["complete"] and not result["deadline_reached"]
    assert result["cleanup"] == "not_required"
    assert result["untrusted_device_output"].split()[:3] == ["1", DESTINATION, f"({DESTINATION})"]
    assert wire["transcript"].read_text().splitlines() == [STATUS_COMMAND, "get system interface", command]
    assert len(_calls(wire)) == 1


@pytest.mark.parametrize("fixture,status,count", [
    ("nd-empty", "empty", 0), ("nd-populated", "ok", 1), ("nd-refused", "permission_denied", 0),
])
def test_ipv6_neighbor_table_via_fixed_query(wire, fixture, status, count):
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, ND: captured(fixture)})
    auth = replace(_target("fortiadc", "ipv6_neighbors"), enabled_queries=("system_status", "ipv6_neighbors"))
    result = engine.switch_read(auth, "neighbor_l3", address_family="ipv6")
    assert result["status"] == status, result
    assert len(result["records"]) == count
    if count:
        row, = result["records"]
        assert (row["ip"], row["mac"], row["interface"], row["age_minutes"]) == (
            "fe80::10", "00:00:5e:00:53:01", "port1", 1,
        )
        assert row["vlan_id"] is None and result["coverage"]["complete"]
    assert len(_calls(wire)) == 1


def test_unknown_neighbor_row_leaves_coverage_incomplete(wire):
    # Derived by altering only the measured age column.
    data = captured("nd-populated").replace("1          00:", "?          00:")
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, ND: data})
    auth = replace(_target("fortiadc", "ipv6_neighbors"), enabled_queries=("system_status", "ipv6_neighbors"))
    result = engine.switch_read(auth, "neighbor_l3", address_family="ipv6")
    assert result["status"] == "unparsed" and not result["coverage"]["complete"]
    assert not result["records"]


def test_invalid_ipv6_neighbor_does_not_discard_scoped_link_local_row(wire):
    header, row = captured("nd-populated").splitlines()
    invalid = row.replace("fe80::10", "fe80::xyz")
    scoped = row.replace("fe80::10", "fe80::10%port1")
    auth = replace(_target("fortiadc", "ipv6_neighbors"), enabled_queries=("system_status", "ipv6_neighbors"))
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, ND: f"{header}\n{scoped}\n"})
    result = engine.switch_read(auth, "neighbor_l3", address_family="ipv6")
    assert result["status"] == "ok" and result["coverage"]["complete"]
    assert [(row["ip"], row["interface"]) for row in result["records"]] == [("fe80::10", "port1")]

    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, ND: f"{header}\n{scoped}\n{invalid}\n"})
    result = engine.switch_read(auth, "neighbor_l3", address_family="ipv6")
    assert result["status"] == "unparsed" and not result["coverage"]["complete"]
    assert [row["ip"] for row in result["records"]] == ["fe80::10"]
    assert len(result["unparsed"]) == 1


@pytest.mark.parametrize("fixture,users", [
    ("admin-sessions-single", ["user01"]), ("admin-sessions-double", ["user01", "user02"]),
    ("admin-sessions-refused", []),
])
def test_admin_sessions_project_authenticated_terminals(wire, fixture, users):
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, PROCESS_LIST: captured(fixture)})
    auth = replace(enrollment("admin_sessions"), login="user01")
    result = engine.fortios_diagnostics(auth, "admin_sessions", "", "")
    assert wire["transcript"].read_text().splitlines() == [STATUS_COMMAND, PROCESS_LIST]
    if not users:
        assert result["state"] == result["error_code"] == "permission_denied"
        assert result["reason"] == "diagnose_not_permitted" and "admin_sessions" not in result
        return
    assert result["ok"] and result["complete"], result
    assert [row["username"] for row in result["admin_sessions"]["records"]] == users
    assert [row["pid"] for row in result["admin_sessions"]["records"] if row.get("self")] == [5405]
    assert "[priv]" not in result["untrusted_device_output"] and "[listener]" not in result["untrusted_device_output"]


def test_admin_sessions_includes_exec_sessions_and_counts_preauth(wire):
    data = captured("admin-sessions-double")
    # Derive the exec and pre-auth cases from a captured process-list row.
    data = data.replace(" 5446 root     30156 S    {sshd-session} sshd-session: user02@pts/1",
                        " 5446 root     30156 S    {sshd-session} sshd-session: user02@notty")
    data += (" 5447 root     30156 S    sshd-session: user03 [net]\n"
             " 5448 root     30156 S    /bin/example permission denied Command fail.\n")
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, PROCESS_LIST: data})
    auth = replace(enrollment("admin_sessions"), login="user01")
    result = engine.fortios_diagnostics(auth, "admin_sessions", "", "")
    assert result["state"] == "data" and result["complete"]
    assert result["admin_sessions"]["preauth_count"] == 1
    assert result["admin_sessions"]["self_identified"]
    assert result["admin_sessions"]["records"] == [
        {"pid": 5405, "username": "user01", "terminal": "pts/0", "self": True},
        {"pid": 5446, "username": "user02", "terminal": "notty"},
    ]
    assert result["untrusted_device_output"] == "5405 user01 pts/0\n5446 user02 notty"


def test_admin_sessions_does_not_claim_self_when_running_terminals_are_ambiguous(wire):
    data = captured("admin-sessions-double").replace("user02", "user01").replace("30156 S", "30156 R")
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, PROCESS_LIST: data})
    auth = replace(enrollment("admin_sessions"), login="user01")
    result = engine.fortios_diagnostics(auth, "admin_sessions", "", "")
    assert result["complete"] and not result["admin_sessions"]["self_identified"]
    assert all("self" not in row for row in result["admin_sessions"]["records"])


def test_admin_sessions_does_not_treat_refusal_like_process_text_as_a_cli_refusal(wire):
    data = captured("admin-sessions-single") + (
        " 5447 root     30156 S    /bin/example multiline argument\n"
        "permission denied\n"
    )
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, PROCESS_LIST: data})
    auth = replace(enrollment("admin_sessions"), login="user01")
    result = engine.fortios_diagnostics(auth, "admin_sessions", "", "")
    assert result["state"] == "incomplete" and "error_code" not in result
    assert not result["admin_sessions"]["self_identified"]
    assert result["untrusted_device_output"] == "5405 user01 pts/0"


def test_admin_sessions_marks_output_above_max_bytes_as_truncated(wire):
    data = captured("admin-sessions-single") + "".join(
        f" {pid} root     30156 S    {{sshd-session}} sshd-session: user02@notty\n"
        for pid in range(6000, 6070)
    )
    _fortinet_wire(wire, {STATUS_COMMAND: STATUS, PROCESS_LIST: data})
    auth = replace(enrollment("admin_sessions"), login="user01")
    result = engine.fortios_diagnostics(auth, "admin_sessions", "", "", max_bytes=1000)
    assert result["truncated"] and result["state"] == "incomplete" and not result["complete"]
    assert result["total_bytes"] > result["returned_bytes"] == 1000
    assert len(result["untrusted_device_output"].encode()) == 1000
    assert "admin_sessions" not in result


@pytest.mark.parametrize("recipe", ["ping", "traceroute", "sniffer", "sessions", "flow", "logs"])
def test_fortios_diagnostic_timeouts_remain_bounded(recipe):
    args = {"target": "example", "recipe": recipe, "address": DESTINATION, "interface": "port1"}
    section = SimpleNamespace(egress={}, enabled_queries=("system_status",), catalog_platform=lambda: "fortinet",
                              read_inventory=enrollment(recipe).read_inventory)
    checked = proxy.Proxy._validate_tool_arguments("fortios_diagnostics", {**args, "timeout": 10})
    proxy.Proxy._authorize_tool("fortios_diagnostics", checked, None, section)
    with pytest.raises(proxy.ToolArgumentsError) as refusal:
        checked = proxy.Proxy._validate_tool_arguments("fortios_diagnostics", {**args, "timeout": 11})
        proxy.Proxy._authorize_tool("fortios_diagnostics", checked, None, section)
    assert refusal.value.data["field"] == "timeout"


def test_proxy_checks_both_source_grants_before_contact():
    args = {"target": "example", "recipe": "traceroute", "address": DESTINATION, "interface": "port1",
            "source_address": SOURCE, "timeout": 60}
    checked = proxy.Proxy._validate_tool_arguments("fortios_diagnostics", args)
    section = SimpleNamespace(egress={}, enabled_queries=("system_status",), catalog_platform=lambda: "fortiadc",
                              read_inventory=enrollment("traceroute").read_inventory)
    proxy.Proxy._authorize_tool("fortios_diagnostics", checked, None, section)
    for field in ("addresses", "interfaces"):
        incomplete = dict(section.read_inventory)
        incomplete[field] = (DESTINATION,) if field == "addresses" else ()
        invalid = SimpleNamespace(**{**vars(section), "read_inventory": incomplete})
        with pytest.raises(proxy.PolicyScopeError):
            proxy.Proxy._authorize_tool("fortios_diagnostics", checked, None, invalid)
