"""the FortiOS service tables (system dhcp server, system dhcp server/ip-range, system dns, log syslogd
setting) registered in fortios_tab_services, driven through the real path of the registry tests: execute (preview,
apply, undo, recover) -> exec_fortios -> the production access.DeviceAccess over the OpenSSH test client
(fortinet_ssh_fixture) -> the simulated lab FortiGate-60F (fake_fortios_a1, the shapes of fixtures/fortios_a1). The
parser, the Snapshot, the planning, rest_digest, the safeguard rendering, the journal and the audit are real; only the
device and its clock are simulated.
"""
from __future__ import annotations

from netops_core import api as plugin_api
from netops_admin import plugin_host
import json
from dataclasses import replace
from pathlib import Path

import pytest
from fake_fortios_a1 import DNS, RANGE, SERVER, SYSLOG, VLAN, FakeFortiOSA1, FakeFortiOSA1Webhook
from fake_fortios_tables import Table
from test_fortios_tables_registry import (approved, ask, audit_events, readback_refused, runtime_for,  # noqa: F401
                                          ssh_sessions, undone)

from netops_admin import engine, execute, profiles, readiness
from netops_core.plugins.ft.plan import fortios, fortios_tab_services, fortios_tables
from netops_admin.errors import Rejected, SnapshotRejected
from netops_core import prompt

A1 = (SERVER, RANGE, DNS, SYSLOG)
FIXTURES = Path(__file__).parent / "fixtures"
LAB = FIXTURES / "fortios_a1"
EMPTY_SERVER = FIXTURES / "fortios_7_6_8_dhcp_dns" / "dhcp-server-empty.txt"
CONFLICT, IN_USE = "fortios_dhcp_range_conflict", "fortios_dhcp_server_in_use"
SCOPE, IMPACT = "fortios_service_scope", "fortios_service_impact_required"
# the profiles measured end to end on the lab FortiGate-60F (shipped with measured true)
MEASURED_LIVE = (SERVER, RANGE, DNS, SYSLOG)
PREVIEW, READBACK = "fortios_service_preview_required", "fortios_service_readback_unreadable"


@pytest.fixture
def a1(monkeypatch):
    """The shipped registry and profiles; a profile still waiting for its live run is enabled for the test (the
    measured flag only gates the product, the path under test is the same)."""
    fortios_tables.reset()
    loaded = {key: replace(item, measured=True) if key[0] == "fortios" and key[1] in A1 else item
              for key, item in profiles.load_profiles().items()}
    for module in (profiles, execute, readiness):
        monkeypatch.setattr(module, "load_profiles", lambda: dict(loaded))
    yield loaded
    fortios_tables.reset()


def lab(**options):
    return FakeFortiOSA1(**options)


def rejected(runtime, request_, code):
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview
    return preview


def server(device, sid="7"):
    return device.tables[SERVER].objects[sid]


def captured(device, name):
    """The simulated lab FortiGate with the tables a lab capture of fixtures/fortios_a1 shows replaced by that capture
    (the real output of the check account, parsed by the production parser)."""
    header = "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\n"
    parsed = fortios.Snapshot(header + (LAB / name).read_text(), requests=plugin_host.host().request)
    for table in (SERVER, DNS, SYSLOG):
        for key, entry in (parsed.entries(table) or {}).items():
            attrs = {attr: value.value() for attr, value in entry.attrs.items()}
            if table != SERVER:
                device.tables[table].attrs = attrs
                continue
            section = entry.section("ip-range")
            ranges = {rid: {attr: value.value() for attr, value in node.attrs.items()}
                      for rid, node in ({} if section is None else section.entries).items()}
            device.tables[SERVER].objects[key] = {"attrs": attrs, "children": {"ip-range": ranges} if ranges else {}}
    return device


# ------------------------------------------------------------------------------------------- registration

def test_the_services_register_four_tables_with_their_codes():
    fortios_tables.reset()
    assert set(fortios_tab_services.TABLES) == set(A1) <= fortios_tables.PLANNED_TABLES
    registry = fortios_tables.registry()
    assert {table: registry[table].kind for table in A1} == {
        SERVER: "object", RANGE: "nested", DNS: "singleton", SYSLOG: "singleton"}
    assert all(registry[table].preview_code == PREVIEW and registry[table].readback_code == READBACK
               and registry[table].impact for table in A1)
    assert registry[RANGE].parent == (SERVER, "ip-range") and fortios.NESTED[RANGE] == (SERVER, "ip-range")
    assert registry[SERVER].child_sections == ("ip-range", "reserved-address")
    assert {"ddns-*", "options", "vci-*", "tftp-server", "filename"} == set(registry[SERVER].excluded)
    assert {"ssl-certificate", "dns-over-tls", "server-hostname", "fqdn-*", "source-ip"} == set(registry[DNS].excluded)
    assert {"certificate", "enc-algorithm", "ssl-min-proto-version", "custom-field-name",
            "interface"} == set(registry[SYSLOG].excluded)
    # no REST inverse is verified on 8.0.2 yet: every table of this file is refused there
    assert not any(registry[table].rest_verified for table in A1)
    assert {registry[table].rest_permission for table in A1} == {"netgrp", "sysgrp", "loggrp"}
    fortios_tables.reset()


def test_the_shipped_profiles_hold_the_measured_shape():
    loaded = profiles.load_profiles()
    dhcp, rng, dns, syslog = (loaded[("fortios", table)] for table in A1)
    for item in (dhcp, rng, dns, syslog):
        assert item.versions == ("7.6.8 build3744",) and item.exact_versions and item.provisional
        assert not item.isolated_update
        fortios_tables.check_profile(item)
    # timezone-option (shown as default on the lab servers) is a managed attribute
    assert dhcp.attributes["timezone-option"].default == "disable"
    assert dhcp.attributes["timezone-option"].pattern.fullmatch("default")
    assert not dhcp.attributes["timezone-option"].pattern.fullmatch("specify")
    assert dhcp.attributes["status"].default == "enable" and dhcp.create_values == {"status": "disable"}
    assert dhcp.attributes["dns-service"].default == dhcp.attributes["ntp-service"].default == "specify"
    assert dhcp.fixed == {"server-type": "regular"} and not dhcp.attributes["interface"].update
    assert set(rng.attributes) == {"start-ip", "end-ip"}
    assert dns.ops == syslog.ops == ("update",) and dns.implicit_keys and syslog.implicit_keys
    assert dns.attributes["protocol"].pattern.fullmatch("cleartext")
    assert not dns.attributes["protocol"].pattern.fullmatch("dot")
    assert not syslog.attributes["mode"].pattern.fullmatch("reliable")
    # FG-39 (measured 2026-12-02 on FortiOS 7.6.8): port and mode change together to the default port of the mode
    assert syslog.attributes["port"].update and syslog.attributes["mode"].update
    for item in (dhcp, rng, dns, syslog):
        assert not fortios_tables.excluded_names(fortios_tables.hooks(item.table), item.attributes), item.table


# ------------------------------------------------------------------------------------------- DHCP (live sequence)

def test_new_dhcp_service_on_a_vlan_in_three_steps_and_undo_in_the_opposite_order(a1, runtime_for, tmp_path):
    # server status disable -> ip-range -> status enable with impact; undo in the opposite order
    device = lab(server=False)
    runtime = runtime_for(tmp_path, device)
    start = device.snapshot()
    created, before_create = approved(runtime, ask(SERVER, "7", "create", {
        "interface": VLAN, "status": "disable", "netmask": "255.255.255.0", "default-gateway": "192.0.2.1"}))
    assert created["plan"]["commands"][:2] == ["config system dhcp server", '    edit "7"']
    assert created["plan"]["inverse"] == ["config system dhcp server", '    delete "7"', "end"]
    assert "endpoint_impact" not in created["plan"]  # a disabled new server serves no client
    current = runtime.lab.device
    assert server(current)["attrs"]["status"] == "disable" and not server(current)["children"]
    ranged, before_range = approved(runtime, ask(RANGE, "7:1", "create",
                                                 {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"}))
    assert ranged["plan"]["predicted"] == {"before": None, "after": {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"}}
    enabled, before_enable = approved(runtime, ask(SERVER, "7", "update", {"status": "enable"}, endpoint_impact="7"))
    assert enabled["plan"]["endpoint_impact"] == "7"
    assert enabled["plan"]["commands"] == ["config system dhcp server", '    edit "7"', '        set status "enable"',
                                           "    next", "end"]
    assert "status" not in enabled["plan"]["predicted"]["after"]  # enable is the default show omits
    assert "ip-range" not in json.dumps(enabled["plan"]["predicted"])
    undone(runtime, enabled, before_enable)
    undone(runtime, ranged, before_range)
    undone(runtime, created, before_create)
    assert runtime.lab.device.snapshot() == start


def test_a_change_of_status_alone_passes_over_the_measured_server_shape(a1, runtime_for, tmp_path):
    # regression: the lab server 3 as shown (dhcp-server-empty.txt: timezone-option default, one range)
    shown = prompt.cleaned(EMPTY_SERVER.read_text(), "fortios")
    parsed = fortios.Snapshot("#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\n" + shown,
                 requests=plugin_host.host().request)
    entry = parsed.entries(SERVER)["3"]
    device = lab(server=False)
    device.interface_rows["quarantine"] = ("192.0.2.1 255.255.255.0", "static", "up")
    del device.interface_rows[VLAN]
    attrs = {name: attr.value() for name, attr in entry.attrs.items()}
    assert attrs["timezone-option"] == "default"
    ranges = {rid: {name: attr.value() for name, attr in node.attrs.items()}
              for rid, node in entry.section("ip-range").entries.items()}
    device.tables[SERVER].objects["3"] = {"attrs": attrs, "children": {"ip-range": ranges}}
    simulated = fortios.Snapshot(device.snapshot(), requests=plugin_host.host().request)
    assert simulated.entry_state(simulated.entries(SERVER)["3"]) == parsed.entry_state(entry)
    runtime = runtime_for(tmp_path, device)
    record, before = approved(runtime, ask(SERVER, "3", "update", {"status": "disable"}, endpoint_impact="3"))
    assert record["plan"]["predicted"]["before"]["timezone-option"] == "default"
    assert record["plan"]["predicted"]["after"]["status"] == "disable"
    undone(runtime, record, before)


def test_enabling_or_changing_an_enabled_server_needs_endpoint_impact(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(SERVER, "7", "update", {"status": "enable"}), IMPACT)
    record, before = approved(runtime, ask(SERVER, "7", "update", {"status": "enable"}, endpoint_impact="7"))
    for changes in ({"lease-time": 3600}, {"status": "disable"}, {"default-gateway": "192.0.2.254"}):
        rejected(runtime, ask(SERVER, "7", "update", changes), IMPACT)
    rejected(runtime, ask(RANGE, "7:1", "update", {"end-ip": "192.0.2.140"}), IMPACT)
    rejected(runtime, ask(RANGE, "7:2", "create", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"}), IMPACT)
    # the undo of the stored plan returns without a new confirmation (the original change carried it)
    undone(runtime, record, before)
    # a disabled server takes a change without impact
    record, before = approved(runtime, ask(SERVER, "7", "update", {"lease-time": 3600}))
    undone(runtime, record, before)


@pytest.mark.parametrize(("start", "end", "fragment"), [
    ("198.51.100.10", "198.51.100.20", "outside the subnet"),
    ("192.0.2.200", "198.51.100.5", "outside the subnet"),
    ("192.0.2.0", "192.0.2.20", "network address"),
    ("192.0.2.240", "192.0.2.255", "broadcast address"),
    ("192.0.2.1", "192.0.2.20", "interface address"),
    ("192.0.2.140", "192.0.2.160", "overlaps range 1 of DHCP server 7"),
    ("192.0.2.30", "192.0.2.20", "start-ip <= end-ip"),
])
def test_a_range_outside_the_subnet_or_overlapping_is_refused(a1, runtime_for, tmp_path, start, end, fragment):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(RANGE, "7:2", "create", {"start-ip": start, "end-ip": end}), CONFLICT)
    assert fragment in " ".join(preview["reasons"])
    assert not runtime.lab.device.applied_blocks


def test_a_range_holding_the_gateway_or_a_vip_or_overlapping_another_server_is_refused(a1, runtime_for, tmp_path):
    device = lab()
    server(device)["attrs"]["default-gateway"] = "192.0.2.254"
    device.snapshot_extra = ["config firewall vip", '    edit "a1-vip"', "        set extip 192.0.2.60",
                             "        set mappedip \"198.51.100.60\"", "    next", "end",
                             "config firewall ippool", '    edit "a1-pool"', "        set startip 192.0.2.70",
                             "        set endip 192.0.2.71", "    next", "end"]
    # a second server on the same interface: its ranges count for the overlap check
    device.tables[SERVER].objects["8"] = {"attrs": {"status": "disable", "netmask": "255.255.255.0",
                                                    "default-gateway": "192.0.2.254", "interface": VLAN},
                                          "children": {"ip-range": {"1": {"start-ip": "192.0.2.180",
                                                                          "end-ip": "192.0.2.190"}}}}
    runtime = runtime_for(tmp_path, device)
    for (start, end), fragment in ((("192.0.2.250", "192.0.2.254"), "default gateway"),
                                   (("192.0.2.55", "192.0.2.65"), "VIP a1-vip"),
                                   (("192.0.2.71", "192.0.2.80"), "IP pool a1-pool"),
                                   (("192.0.2.185", "192.0.2.195"), "DHCP server 8")):
        preview = rejected(runtime, ask(RANGE, "7:2", "create", {"start-ip": start, "end-ip": end}), CONFLICT)
        assert fragment in " ".join(preview["reasons"]), preview
    # a gateway moved into an existing range of the server
    preview = rejected(runtime, ask(SERVER, "7", "update", {"default-gateway": "192.0.2.120"}), CONFLICT)
    assert "default gateway" in " ".join(preview["reasons"])


def test_a_netmask_beyond_the_interface_or_one_leaving_the_range_outside_is_refused(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(SERVER, "7", "update", {"netmask": "255.255.0.0"}), CONFLICT)
    preview = rejected(runtime, ask(SERVER, "7", "update", {"netmask": "255.255.255.128"}), CONFLICT)
    assert "outside the subnet" in " ".join(preview["reasons"])


def test_a_server_in_use_or_its_last_range_of_an_enabled_server_is_not_deleted(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(SERVER, "7", "delete", {}), IN_USE)
    assert "ip-range" in " ".join(preview["reasons"])
    current = runtime.lab.device
    server(current)["attrs"]["status"] = "enable"
    runtime.lab.store(current)
    rejected(runtime, ask(RANGE, "7:1", "delete", {}, endpoint_impact="7:1"), IN_USE)
    current = runtime.lab.device
    server(current)["children"]["ip-range"].clear()
    runtime.lab.store(current)
    preview = rejected(runtime, ask(SERVER, "7", "delete", {}), IN_USE)
    assert "disabled" in " ".join(preview["reasons"])
    # disabled and without ranges: deleted, the undo creates it again
    current = runtime.lab.device
    server(current)["attrs"]["status"] = "disable"
    runtime.lab.store(current)
    record, before = approved(runtime, ask(SERVER, "7", "delete", {}))
    assert "7" not in runtime.lab.device.tables[SERVER].objects
    undone(runtime, record, before)


def test_the_last_range_of_a_disabled_server_is_deleted_and_restored(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    record, before = approved(runtime, ask(RANGE, "7:1", "delete", {}))
    assert "config ip-range" not in runtime.lab.device.snapshot().split('edit "7"')[-1].split("next")[0] or \
        not server(runtime.lab.device)["children"]["ip-range"]
    undone(runtime, record, before)


def test_the_first_range_of_an_enabled_server_and_its_undo(a1, runtime_for, tmp_path):
    """An enabled server without an address range takes its first range with endpoint_impact; the undo of that
    create deletes the range it created and returns the server without ranges it was before (outside an undo, the
    last range of an enabled server is still never deleted)."""
    device = lab()
    server(device)["attrs"]["status"] = "enable"
    server(device)["children"]["ip-range"].clear()
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(RANGE, "7:1", "create", {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"}), IMPACT)
    record, before = approved(runtime, ask(RANGE, "7:1", "create", {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"},
                                           endpoint_impact="7:1"))
    rejected(runtime, ask(RANGE, "7:1", "delete", {}, endpoint_impact="7:1"), IN_USE)
    undone(runtime, record, before)
    assert not server(runtime.lab.device)["children"]["ip-range"]


def test_the_undo_of_a_range_never_deletes_the_last_range_left_after_another_was_removed(a1, runtime_for, tmp_path):
    """Review r2 finding 3: Admin adds a second range to the enabled server, then its first range is removed outside
    Admin. The undo of the create would delete the last range of the enabled server: the undo may do so only while
    the configuration outside the range (the other ranges too) equals the state before the create, so the undo preview
    and the undo are refused before any write and the remaining range stays."""
    device = lab()
    server(device)["attrs"]["status"] = "enable"
    runtime = runtime_for(tmp_path, device)
    record, _before = approved(runtime, ask(RANGE, "7:2", "create", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"},
                                            endpoint_impact="7:2"))
    current = runtime.lab.device
    server(current)["children"]["ip-range"].pop("1")
    runtime.lab.store(current)
    blocks = list(runtime.lab.device.applied_blocks)
    preview = execute.preview_undo(runtime, record["change_id"], "Restore the A1-R baseline")
    assert preview["result"] == "rejected" and preview["reason_codes"] == [IN_USE], preview
    assert "differs from the state before its creation" in " ".join(preview["reasons"]), preview
    with pytest.raises(Rejected):
        execute.undo(runtime, record["change_id"], "Restore the A1-R baseline")
    assert runtime.lab.device.applied_blocks == blocks
    assert set(server(runtime.lab.device)["children"]["ip-range"]) == {"2"}


LEASES = (LAB / "lease-list-two-servers.txt").read_text()


def test_the_range_preview_counts_the_current_leases_of_the_range(a1, runtime_for, tmp_path):
    """The preview of a change of a DHCP address range reads `execute dhcp lease-list` (the check account, the
    real FG-60F capture) and counts the leases the server of the range gave inside it and those the changed range no
    longer holds; a lease of another server is not counted. The count is not bound into the plan: another lease list
    gives the same plan_sha256, and the apply neither reads the list nor depends on it."""
    device = lab()
    server(device)["attrs"]["status"] = "enable"
    device.lease_list = LEASES
    runtime = runtime_for(tmp_path, device)
    request_ = ask(RANGE, "7:1", "update", {"start-ip": "192.0.2.110"}, endpoint_impact="7:1")
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "ready", preview
    assert preview["dhcp_leases"] == {"server": "7", "range": "1", "read": "execute dhcp lease-list", "readable": True,
                                      "in_range": 1, "outside_after": 1, "already_leased_new": 0}
    assert ("range 1 of DHCP server 7 holds 1 current leases; 1 of them lie outside the range after the change"
            " (execute dhcp lease-list, read for this preview only, not bound into the plan)") in preview["prechecks"]
    assert runtime.lab.device.lease_reads == 1
    current = runtime.lab.device
    current.lease_list = ""
    runtime.lab.store(current)
    again = execute.preview(runtime, "lab", request_)
    assert again["plan_sha256"] == preview["plan_sha256"]
    assert (again["dhcp_leases"]["in_range"], again["dhcp_leases"]["outside_after"]) == (0, 0)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert runtime.lab.device.lease_reads == 2  # the two previews; the apply did not read the list
    assert not any("lease" in line for line in record["plan"]["prechecks"])
    # the undo preview of the change counts again (the lease of 192.0.2.103 returns into the range)
    current = runtime.lab.device
    current.lease_list = LEASES
    runtime.lab.store(current)
    undo = execute.preview_undo(runtime, record["change_id"], "Restore the A1-R baseline")
    assert undo["result"] == "ready", undo
    assert (undo["dhcp_leases"]["in_range"], undo["dhcp_leases"]["outside_after"]) == (0, 0)
    assert undo["dhcp_leases"]["already_leased_new"] == 1


def test_the_range_preview_without_a_readable_lease_list_says_the_count_is_unknown(a1, runtime_for, tmp_path):
    """An unreadable lease list (an error answer) leaves the count unknown and does not refuse the preview."""
    device = lab()
    device.lease_list = "Unknown action 0\n"
    runtime = runtime_for(tmp_path, device)
    preview = execute.preview(runtime, "lab", ask(RANGE, "7:2", "create", {"start-ip": "192.0.2.160",
                                                                          "end-ip": "192.0.2.170"}))
    assert preview["result"] == "ready", preview
    assert preview["dhcp_leases"] == {"server": "7", "range": "2", "read": "execute dhcp lease-list",
                                      "readable": False}
    assert any(line.startswith("the DHCP lease list (execute dhcp lease-list) could not be read for this preview")
               for line in preview["prechecks"]), preview["prechecks"]
    # a preview of another table reads no lease list
    dns = execute.preview(runtime, "lab", ask(DNS, "-", "update", {"secondary": "198.51.100.55"}, endpoint_impact="-"))
    assert dns["result"] == "ready" and "dhcp_leases" not in dns
    assert runtime.lab.device.lease_reads == 1


def test_the_range_lease_count_of_a_create_and_a_delete(a1):
    """The count over the real capture for a create (addresses of the new range the server has leased) and a
    delete (every lease of the range leaves it)."""
    from netops_core.plugins.ft.plan import fortios_lease
    create = {"key": "7:2", "op": "create", "predicted": {"before": None, "after": {"start-ip": "192.0.2.100",
                                                                                    "end-ip": "192.0.2.110"}}}
    assert fortios_lease.range_leases(create, LEASES)[0]["already_leased_new"] == 1
    delete = {"key": "7:1", "op": "delete", "predicted": {"before": {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"},
                                                          "after": None}}
    count, line = fortios_lease.range_leases(delete, LEASES)
    assert (count["in_range"], count["outside_after"]) == (1, 1) and "holds 1 current leases" in line
    other = dict(delete, key="1:1")
    assert fortios_lease.range_leases(other, LEASES)[0]["in_range"] == 0  # 198.51.100.112 lies outside 192.0.2.100-150
    assert fortios_lease.range_leases(delete, None)[0]["readable"] is False


def test_the_same_address_leased_by_servers_in_separate_vrfs_is_counted_per_server(a1):
    """DHCP servers in separate VRFs may serve overlapping subnets, so the same
    address may be leased by two servers. The preview of a range counts the leases of its server, so it checks the
    uniqueness of the addresses only among them; the lease release, which names its target by address alone, still
    refuses such a list. The same address twice for one server leaves the count unknown."""
    from netops_core.plugins.ft.plan import fortios_lease
    # server 1 (interface internal) leased 192.0.2.103 too, the address server 7 leased (the real capture otherwise)
    shared = LEASES.replace("198.51.100.112", "192.0.2.103")
    assert shared.count("192.0.2.103") == 2
    delete = {"key": "7:1", "op": "delete", "predicted": {"before": {"start-ip": "192.0.2.100", "end-ip": "192.0.2.150"},
                                                          "after": None}}
    count, line = fortios_lease.range_leases(delete, shared)
    assert count["readable"] is True and (count["in_range"], count["outside_after"]) == (1, 1), count
    assert "holds 1 current leases" in line
    assert fortios_lease.range_leases(dict(delete, key="1:1"), shared)[0] == {
        "server": "1", "range": "1", "read": "execute dhcp lease-list", "readable": True, "in_range": 1,
        "outside_after": 1, "already_leased_new": 0}
    with pytest.raises(plugin_api.Rejected):
        fortios_lease.observation(shared)
    # one server that lists the same address twice: the list is not trusted for that server, the other still counts
    row = next(line for line in LEASES.splitlines() if "192.0.2.103" in line)
    twice = LEASES.rstrip("\n") + "\n" + row.replace("00:00:5e:00:53:22", "00:00:5e:00:53:23") + "\n"
    assert fortios_lease.range_leases(delete, twice)[0] == {"server": "7", "range": "1",
                                                            "read": "execute dhcp lease-list", "readable": False}
    assert fortios_lease.range_leases(dict(delete, key="1:1"), twice)[0]["readable"] is True


def test_a_server_on_a_protected_or_unknown_interface_is_refused(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(SERVER, "9", "create", {"interface": "wan1", "status": "disable", "netmask": "255.255.255.0",
                                                   "default-gateway": "192.0.2.1"}), SCOPE)
    rejected(runtime, ask(SERVER, "9", "create", {"interface": "missing0", "status": "disable",
                                                   "netmask": "255.255.255.0", "default-gateway": "192.0.2.1"}), SCOPE)


@pytest.mark.parametrize(("op", "changes"), [
    ("delete", {}),
    ("update", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"}),
])
def test_a_range_change_whose_undo_would_restore_a_vip_conflict_is_refused(a1, runtime_for, tmp_path, op, changes):
    # over the lab capture dhcp-server-one-range.txt (disabled server 7, range 7:1
    # .100-.150) and a VIP at .120 made by hand: the undo keeps every conflict check, so the apply checks the range its
    # undo would restore as well and refuses before any write; Admin never confirms a change it cannot return
    device = captured(lab(), "dhcp-server-one-range.txt")
    device.snapshot_extra = ["config firewall vip", '    edit "a1-vip"', "        set extip 192.0.2.120",
                             '        set mappedip "198.51.100.120"', "    next", "end"]
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(RANGE, "7:1", op, changes), CONFLICT)
    assert "undo" in " ".join(preview["reasons"]) and "VIP a1-vip" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks
    # without the conflict the same change is confirmed and its undo restores the captured range
    current = runtime.lab.device
    current.snapshot_extra = []
    runtime.lab.store(current)
    record, before = approved(runtime, ask(RANGE, "7:1", op, changes))
    undone(runtime, record, before)


# ------------------------------------------------------------------------------------------- DHCP excluded attributes

@pytest.mark.parametrize("excluded", [
    {"ddns-update": "enable", "ddns-key": "ENC c2VjcmV0LWNhbmFyeQ=="},
    {"vci-match": "enable", "vci-string": "c2VjcmV0LWNhbmFyeQ"},
    {"filename": "c2VjcmV0LWNhbmFyeQ.bin"},
])
def test_an_excluded_attribute_refuses_status_range_and_overlap_by_name_only(a1, runtime_for, tmp_path, excluded):
    device = lab()
    server(device)["attrs"].update(excluded)
    # a second server on the same VLAN without excluded attributes (the overlap check reads server 7)
    device.tables[SERVER].objects["8"] = {"attrs": {"status": "disable", "netmask": "255.255.255.0",
                                                    "default-gateway": "192.0.2.1", "interface": VLAN},
                                          "children": {}}
    runtime = runtime_for(tmp_path, device)
    for request_ in (ask(SERVER, "7", "update", {"status": "disable"}, endpoint_impact="7"),
                     ask(RANGE, "7:1", "update", {"end-ip": "192.0.2.140"}, endpoint_impact="7:1"),
                     ask(RANGE, "8:1", "create", {"start-ip": "192.0.2.200", "end-ip": "192.0.2.210"}),
                     ask(SERVER, "8", "update", {"lease-time": 3600})):
        preview = rejected(runtime, request_, SCOPE)
        text = json.dumps(preview)
        assert sorted(excluded)[0] in text
        assert "c2VjcmV0LWNhbmFyeQ" not in text and "ENC" not in text and "predicted" not in preview
    assert not runtime.lab.device.applied_blocks


def test_dhcp_options_of_the_lab_shape_refuse_the_server_by_name(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    current = runtime.lab.device
    current.snapshot_extra = []
    runtime.lab.store(current)
    # the server 2 of the lab matches FortiSwitch by VCI: any change of it is refused
    preview = rejected(runtime, ask(SERVER, "2", "update", {"lease-time": 3600}, endpoint_impact="2"), SCOPE)
    assert "vci-match" in " ".join(preview["reasons"]) and "FortiSwitch" not in json.dumps(preview)


def test_an_excluded_attribute_seen_by_the_readback_is_a_mismatch_and_the_safeguard_returns(a1, runtime_for, tmp_path):
    device = lab()
    expected = lab()
    server(expected)["attrs"]["lease-time"] = "3600"
    server(expected)["attrs"]["ddns-key"] = "ENC c2VjcmV0LWNhbmFyeQ=="
    device.check_after_write = {'show system dhcp server "7"': "\n".join(expected.table_lines(SERVER, "7")) + "\n"}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(SERVER, "7", "update", {"lease-time": 3600})
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record
    assert readback_refused(record) == ["Rejected (%s)" % READBACK]
    # the inverse sets the measured default explicitly; show omits it again
    assert server(runtime.lab.device)["attrs"].get("lease-time", "604800") == "604800"
    assert "lease-time" not in "\n".join(runtime.lab.device.table_lines(SERVER, "7"))
    assert "c2VjcmV0LWNhbmFyeQ" not in json.dumps(record)


# ------------------------------------------------------------------------------------------- system dns

def test_dns_secondary_change_and_undo(a1, runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(DNS, "-", "update", {"secondary": "198.51.100.55"}), IMPACT)
    record, before = approved(runtime, ask(DNS, "-", "update", {"secondary": "198.51.100.55"}, endpoint_impact="-"))
    assert record["plan"]["commands"] == ["config system dns", "    set secondary 198.51.100.55", "end"]
    assert record["plan"]["inverse"] == ["config system dns", "    set secondary 198.51.100.54", "end"]
    assert set(ssh_sessions(runtime)) == {("netops-rw", "192.0.2.1"), ("netops-check", "198.51.100.15")}
    undone(runtime, record, before)


def test_dns_domain_set_and_undo(a1, runtime_for, tmp_path):
    """The search domain of system dns is a plain attribute on FortiOS 7.6.8 (measured: set domain, shown quoted,
    unset removes it; config domain is Unknown action). It changes no DNS server, so it needs no endpoint_impact; the
    undo unsets it."""
    runtime = runtime_for(tmp_path, lab())
    record, before = approved(runtime, ask(DNS, "-", "update", {"domain": "netops-a1.example"}))
    assert record["plan"]["commands"] == ["config system dns", '    set domain "netops-a1.example"', "end"]
    assert record["plan"]["inverse"] == ["config system dns", "    unset domain", "end"]
    assert "endpoint_impact" not in record["plan"]
    assert 'set domain "netops-a1.example"' in runtime.lab.device.snapshot()
    undone(runtime, record, before)
    assert "domain" not in runtime.lab.device.tables[DNS].attrs


def test_dns_domain_replaced_and_undone_to_the_earlier_value(a1, runtime_for, tmp_path):
    """Undo unsets domain only after it was added to a section
    without one; the undo of a replacement sets the earlier value again."""
    device = lab()
    device.tables[DNS].attrs["domain"] = "earlier.example"
    runtime = runtime_for(tmp_path, device)
    record, before = approved(runtime, ask(DNS, "-", "update", {"domain": "netops-a1.example"}))
    assert record["plan"]["commands"] == ["config system dns", '    set domain "netops-a1.example"', "end"]
    assert record["plan"]["inverse"] == ["config system dns", '    set domain "earlier.example"', "end"]
    undone(runtime, record, before)
    assert runtime.lab.device.tables[DNS].attrs["domain"] == "earlier.example"


@pytest.mark.parametrize("domain", ["two words.example", 'netops"a1.example', "-netops.example", "x" * 128])
def test_a_dns_domain_outside_one_dns_name_is_refused(a1, runtime_for, tmp_path, domain):
    runtime = runtime_for(tmp_path, lab())
    preview = execute.preview(runtime, "lab", ask(DNS, "-", "update", {"domain": domain}))
    assert preview["result"] == "rejected" and "domain" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks


def test_a_dns_domain_while_dns_runs_over_tls_is_refused(a1, runtime_for, tmp_path):
    """The lab FortiGate runs DNS over TLS (the shape of its show before the preparation): Admin does not manage it, so
    even the search domain is refused before any write, naming no value."""
    device = lab()
    device.tables[DNS].attrs.update(protocol="dot", **{"server-hostname": "dns.example.invalid"})
    runtime = runtime_for(tmp_path, device)
    for changes in ({"domain": "netops-a1.example"}, {"domain": "netops-a1.example", "protocol": "cleartext"}):
        preview = rejected(runtime, ask(DNS, "-", "update", changes), SCOPE)
        assert "dns.example.invalid" not in json.dumps(preview)
    assert not runtime.lab.device.applied_blocks


def test_dns_primary_is_never_emptied(a1, runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    rejected(runtime, ask(DNS, "-", "update", {"primary": "0.0.0.0"}, endpoint_impact="-"), SCOPE)


def test_dns_primary_added_beside_a_secondary_alone_is_undone_to_the_default(a1, runtime_for, tmp_path):
    # over the lab capture dns-cleartext.txt without its primary (show omits the default
    # 0.0.0.0): an apply never leaves the FortiGate without a primary, the undo returns exactly the state before
    device = captured(lab(), "dns-cleartext.txt")
    del device.tables[DNS].attrs["primary"]
    runtime = runtime_for(tmp_path, device)
    assert "primary" not in runtime.lab.device.snapshot().split("config system dns")[1].split("end")[0]
    rejected(runtime, ask(DNS, "-", "update", {"secondary": "198.51.100.55"}, endpoint_impact="-"), SCOPE)
    record, before = approved(runtime, ask(DNS, "-", "update", {"primary": "198.51.100.45"}, endpoint_impact="-"))
    assert record["plan"]["predicted"]["before"].get("primary", "0.0.0.0") == "0.0.0.0"
    undone(runtime, record, before)
    assert runtime.lab.device.tables[DNS].attrs.get("primary", "0.0.0.0") == "0.0.0.0"


def test_the_undo_to_the_default_is_an_explicit_set_in_preview_audit_and_journal(a1, runtime_for, tmp_path):
    """The internal null of the undo of a value added over an omitted default is written as an explicit set of
    the measured default; the preview, the audit and the journal say so instead of a removal."""
    device = captured(lab(), "dns-cleartext.txt")
    del device.tables[DNS].attrs["primary"]
    runtime = runtime_for(tmp_path, device)
    record, before = approved(runtime, ask(DNS, "-", "update", {"primary": "198.51.100.45"}, endpoint_impact="-"))
    preview = execute.preview_undo(runtime, record["change_id"], "Restore the A1-R baseline")
    assert "primary returns to its default 0.0.0.0 by an explicit set" in preview["prechecks"], preview["prechecks"]
    assert "set primary 0.0.0.0" in [line.strip() for line in preview["commands"]], preview["commands"]
    restored = undone(runtime, record, before)
    start = [event for event in audit_events(tmp_path)
             if event["event"] == "start" and event["change_id"] == restored["change_id"]]
    assert [event["changes"] for event in start] == [{"primary": "set to the default"}]
    journaled = runtime.store.operation(restored["change_id"])
    assert journaled["result"] == "confirmed"
    assert "set primary 0.0.0.0" in [line.strip() for line in journaled["plan"]["commands"]]


def test_a_null_of_an_attribute_without_unset_is_refused_before_the_journal_and_counted(a1, runtime_for, tmp_path):
    """Outside an undo a null is an unset; system dns has no unset of its servers, so the request is refused
    by name with the explicit default to set, before any operation record, and the refusal is counted."""
    runtime = runtime_for(tmp_path, lab())
    records, refusals = len(runtime.store.records()), runtime.store.rejections_since(0)
    request_ = ask(DNS, "-", "update", {"secondary": None}, endpoint_impact="-")
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected", preview
    assert "attribute secondary cannot be removed; set its default 0.0.0.0 explicitly" in preview["reasons"], preview
    with pytest.raises(Rejected, match="secondary cannot be removed"):
        execute.apply(runtime, "lab", request_, expected_plan_sha256="0" * 64)
    assert len(runtime.store.records()) == records
    assert runtime.store.rejections_since(0) == refusals + 2
    assert runtime.lab.device.applied_blocks == []


@pytest.mark.parametrize("shown", [
    {"protocol": "dot", "server-hostname": "dns.example.invalid"},   # the lab before the preparation
    {"protocol": "doh"},                                                 # DoH without host name: protocol alone
    {"dns-over-tls": "enable"},
    {"ssl-certificate": "a1-certificate"},
])
def test_dns_over_tls_or_https_refuses_any_change(a1, runtime_for, tmp_path, shown):
    device = lab()
    device.tables[DNS].attrs.update(shown)
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(DNS, "-", "update", {"primary": "198.51.100.60"}, endpoint_impact="-"), SCOPE)
    assert "dns.example.invalid" not in json.dumps(preview) and "a1-certificate" not in json.dumps(preview)
    assert not runtime.lab.device.applied_blocks


def test_a_snapshot_without_the_dns_section_is_incomplete(a1):
    device = lab()
    del device.tables[DNS]
    with pytest.raises(SnapshotRejected) as caught:
        engine.build_plan("fortios", device.snapshot().encode(),
                          ask(DNS, "-", "update", {"secondary": "198.51.100.55"}, endpoint_impact="-"))
    assert caught.value.category == fortios.SNAPSHOT_INCOMPLETE


# ------------------------------------------------------------------------------------------- log syslogd setting

def syslog_enabled():
    return lab(syslog=True)


def test_syslog_enabled_from_its_defaults_and_undone_to_the_missing_section(a1, runtime_for, tmp_path):
    """Measured on the lab FortiGate-60F 7.6.8: show log syslogd setting prints the empty section, the whole show
    (the snapshot of Admin) omits it while every attribute is at its default. The snapshot reads the missing section as
    the empty one: syslog is enabled from its defaults, the prediction and the readback match, and the undo returns the
    defaults, after which the whole show omits the section again. The undo returns exactly the approved state before
    the change, so the audit gate lets it restore the missing syslog target the change removed."""
    shown = (LAB / "syslogd-initial.txt").read_text()
    assert shown.strip() == "config log syslogd setting\nend"
    device = lab()
    assert "config log syslogd setting" not in device.snapshot()
    plan = engine.build_plan("fortios", device.snapshot().encode(),
                             ask(SYSLOG, "-", "update", {"status": "enable", "server": "192.0.2.80"}))
    assert plan["predicted"]["before"] == {}
    runtime = runtime_for(tmp_path, device)
    record, before = approved(runtime, ask(SYSLOG, "-", "update", {"status": "enable", "server": "192.0.2.80"}))
    # measured: while disabled the section takes no other attribute, so the enable comes first and the disable last
    assert record["plan"]["commands"] == ["config log syslogd setting", '    set status "enable"',
                                          '    set server "192.0.2.80"', "end"]
    # measured: set server "" is a value parse error; unset server empties it (an enable without a server then fails)
    assert record["plan"]["inverse"] == ["config log syslogd setting", "    unset server", '    set status "disable"',
                                         "end"]
    assert "config log syslogd setting" in runtime.lab.device.snapshot()
    undone(runtime, record, before)
    assert "config log syslogd setting" not in runtime.lab.device.snapshot()


def test_the_syslog_undo_after_another_change_still_meets_the_audit_gate(a1, runtime_for, tmp_path):
    """The exception of the audit gate holds only for the exact return: when the rest of the configuration changed
    since the change, the undo that would leave the device without a syslog target is refused before any write."""
    runtime = runtime_for(tmp_path, lab())
    record, _before = approved(runtime, ask(SYSLOG, "-", "update", {"status": "enable", "server": "192.0.2.80"}))
    current = runtime.lab.device
    current.tables[DNS].attrs["secondary"] = "198.51.100.46"
    runtime.lab.store(current)
    blocks = list(runtime.lab.device.applied_blocks)
    preview = execute.preview_undo(runtime, record["change_id"], "Restore the A1-R baseline")
    assert preview["result"] == "rejected", preview
    assert "fortios.logging.no-syslog-target" in " ".join(preview["reasons"]), preview
    assert runtime.lab.device.applied_blocks == blocks


def test_disabling_the_only_syslog_target_meets_the_audit_gate(a1, runtime_for, tmp_path):
    # the audit gate of Admin (execute.py, shared) refuses a change that brings back fortios.logging.no-syslog-target,
    # even with endpoint_impact: Admin never leaves the device without a syslog target it had
    runtime = runtime_for(tmp_path, syslog_enabled())
    request_ = ask(SYSLOG, "-", "update", {"status": "disable", "server": None}, endpoint_impact="-")
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected", preview
    assert "fortios.logging.no-syslog-target" in " ".join(preview["reasons"])
    # disabling while the server stays set is refused by name: FortiOS hides and keeps it (measured)
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"status": "disable"}, endpoint_impact="-"), SCOPE)
    assert "neither shows nor takes server" in " ".join(preview["reasons"]), preview


def test_a_disabled_syslog_that_keeps_a_hidden_server_is_not_changed(a1, runtime_for, tmp_path):
    """On FortiGate-60F 7.6.8 (measured on 2026-11-25), disabling syslog hides its existing server from show,
    show full-configuration and get. Enabling syslog with a different server would overwrite the hidden server.
    Admin refuses the change before writing because the undo could not restore the hidden server."""
    device = lab(syslog=True)
    device.tables[SYSLOG].attrs["status"] = "disable"
    assert "config log syslogd setting\nend\n" in device.snapshot()
    assert device.check_query("show log syslogd setting").strip() == "config log syslogd setting\nend"
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"status": "enable", "server": "192.0.2.81"}), SCOPE)
    assert "keeps values it does not show" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks
    assert runtime.lab.device.tables[SYSLOG].attrs == {"status": "disable", "server": "192.0.2.80"}


def test_syslog_facility_change_and_undo(a1, runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, syslog_enabled())
    facility, before_facility = approved(runtime, ask(SYSLOG, "-", "update", {"facility": "local5"}))
    assert facility["plan"]["commands"] == ["config log syslogd setting", '    set facility "local5"', "end"]
    assert facility["plan"]["inverse"] == ["config log syslogd setting", '    set facility "local7"', "end"]
    rejected(runtime, ask(SYSLOG, "-", "update", {"status": "disable"}), IMPACT)
    rejected(runtime, ask(SYSLOG, "-", "update", {"server": "192.0.2.81"}), IMPACT)
    rejected(runtime, ask(SYSLOG, "-", "update", {"server": None}), IMPACT)
    undone(runtime, facility, before_facility)
    assert runtime.lab.device.tables[SYSLOG].attrs.get("facility", "local7") == "local7"


@pytest.mark.parametrize("changes", [{"port": 1514}, {"mode": "legacy-reliable"}, {"port": 601},
                                     {"mode": "legacy-reliable", "port": 514}, {"mode": "legacy-reliable", "port": 6514}])
def test_a_syslog_port_other_than_the_default_of_its_mode_is_refused_before_any_write(a1, runtime_for, tmp_path,
                                                                                     changes):
    # over the lab capture syslogd-enabled.txt (enabled, one server, port 514 and mode udp by default). Measured live
    # on FortiOS 7.6.8: on end FortiOS asks to confirm a port other than the default of the mode (514 udp, 601
    # legacy-reliable), a question the Admin write does not answer; a change never leaves such a port, with or
    # without endpoint_impact (FG-39)
    runtime = runtime_for(tmp_path, captured(lab(), "syslogd-enabled.txt"))
    for extra in ({}, {"endpoint_impact": "-"}):
        preview = rejected(runtime, ask(SYSLOG, "-", "update", changes, **extra), SCOPE)
        assert "change mode and port together" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks
    rejected(runtime, ask(SYSLOG, "-", "update", {"server": "192.0.2.81"}), IMPACT)
    record, before = approved(runtime, ask(SYSLOG, "-", "update", {"server": "192.0.2.81"}, endpoint_impact="-"))
    assert record["plan"]["endpoint_impact"] == "-"
    undone(runtime, record, before)


def test_syslog_mode_and_its_default_port_change_together_and_undo(a1, runtime_for, tmp_path):
    """FG-39, measured on the lab FortiGate-60F 7.6.8 (2026-12-02, fixtures fortios_syslog_mode): set mode
    legacy-reliable then set port 601 asks nothing, and so does the way back (mode udp, port 514); the active target
    moves, so endpoint_impact is required."""
    runtime = runtime_for(tmp_path, syslog_enabled())
    changes = {"mode": "legacy-reliable", "port": 601}
    rejected(runtime, ask(SYSLOG, "-", "update", changes), IMPACT)
    record, before = approved(runtime, ask(SYSLOG, "-", "update", changes, endpoint_impact="-"))
    commands = record["plan"]["commands"]
    assert commands[0] == "config log syslogd setting" and commands[-1] == "end"
    assert [line.split()[1] for line in commands[1:-1]] == ["mode", "port"], commands
    inverse = record["plan"]["inverse"]
    assert [line.split()[1] for line in inverse[1:-1]] == ["mode", "port"], inverse
    assert runtime.lab.device.tables[SYSLOG].attrs["mode"] == "legacy-reliable"
    assert runtime.lab.device.tables[SYSLOG].attrs["port"] == "601"
    undone(runtime, record, before)
    attrs = runtime.lab.device.tables[SYSLOG].attrs
    assert attrs.get("mode", "udp") == "udp" and attrs.get("port", "514") == "514"


def test_a_syslog_mode_change_with_another_format_is_refused(a1, runtime_for, tmp_path):
    """Measured 2026-12-02: set mode legacy-reliable answers "Format changed to default" and resets format."""
    device = syslog_enabled()
    device.tables[SYSLOG].attrs["format"] = "csv"
    runtime = runtime_for(tmp_path, device)
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"mode": "legacy-reliable", "port": 601},
                                    endpoint_impact="-"), SCOPE)
    assert "resets format csv to default" in " ".join(preview["reasons"]), preview
    runtime = runtime_for(tmp_path / "both", syslog_enabled())
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"mode": "legacy-reliable", "port": 601, "format": "cef"},
                                    endpoint_impact="-"), SCOPE)
    assert "resets format cef to default" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("changes", [{"facility": "local5"}, {"server": "192.0.2.81"}, {"status": "disable",
                                                                                   "server": None}])
def test_any_change_of_a_syslog_on_a_port_other_than_the_default_is_refused(a1, runtime_for, tmp_path, changes):
    """N21, measured on the lab FortiGate-60F 7.6.8 (2026-11-25): with port 5514 every end of the section, a facility
    change too, asks "Confirm to use port 5514 instead? (y/n)" and another answer sets port 514; no change is planned
    while such a port is shown, with or without endpoint_impact."""
    device = syslog_enabled()
    device.tables[SYSLOG].attrs["port"] = "5514"
    runtime = runtime_for(tmp_path, device)
    for extra in ({}, {"endpoint_impact": "-"}):
        preview = rejected(runtime, ask(SYSLOG, "-", "update", changes, **extra), SCOPE)
        assert "uses port 5514, not the default 514 of mode udp" in " ".join(preview["reasons"]), preview
    device = syslog_enabled()
    device.tables[SYSLOG].attrs.update(mode="legacy-reliable", port="514")
    runtime = runtime_for(tmp_path / "reliable", device)
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"facility": "local5"}), SCOPE)
    assert "uses port 514, not the default 601 of mode legacy-reliable" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks


def test_syslog_is_enabled_only_with_a_server_and_keeps_no_attribute_while_disabled(a1, runtime_for, tmp_path):
    """Measured on 7.6.8: an enable without a server fails ("Attribute 'server' MUST be set."), and while disabled
    the section takes no other attribute (command parse error); both are refused before any write."""
    runtime = runtime_for(tmp_path, lab())
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"status": "enable"}), SCOPE)
    assert "enabled only with a server" in " ".join(preview["reasons"]), preview
    preview = rejected(runtime, ask(SYSLOG, "-", "update", {"facility": "local5"}), SCOPE)
    assert "neither shows nor takes facility" in " ".join(preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("shown", [
    {"status": "enable", "server": "192.0.2.80", "mode": "reliable", "enc-algorithm": "high"},
    {"status": "enable", "server": "192.0.2.80", "certificate": "a1-certificate"},
    {"status": "enable", "server": "192.0.2.80", "interface-select-method": "specify", "interface": "internal"},
])
def test_syslog_over_tls_or_bound_to_an_interface_refuses_even_a_facility_change(a1, runtime_for, tmp_path, shown):
    device = syslog_enabled()
    device.tables[SYSLOG].attrs.update(shown)
    runtime = runtime_for(tmp_path, device)
    preview = execute.preview(runtime, "lab", ask(SYSLOG, "-", "update", {"facility": "local5"}))
    assert preview["result"] == "rejected", preview
    assert preview.get("reason_codes") in ([SCOPE], None)
    assert "a1-certificate" not in json.dumps(preview)
    assert not runtime.lab.device.applied_blocks


def test_syslog_reliable_mode_is_outside_the_profile(a1, runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, syslog_enabled())
    preview = execute.preview(runtime, "lab", ask(SYSLOG, "-", "update", {"mode": "reliable"}))
    assert preview["result"] == "rejected" and "mode" in " ".join(preview["reasons"])


def test_syslog_source_ip_only_from_an_unprotected_interface(a1, runtime_for, tmp_path):
    device = syslog_enabled()
    device.interface_rows["wan2"] = ("203.0.113.200 255.255.255.0", "static", "up")
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(SYSLOG, "-", "update", {"source-ip": "198.51.100.200"}), SCOPE)
    record, before = approved(runtime, ask(SYSLOG, "-", "update", {"source-ip": "198.51.100.99"}))
    undone(runtime, record, before)


def test_syslog_source_ip_of_a_protected_interface_is_refused(a1, runtime_for, tmp_path):
    device = syslog_enabled()
    device.interface_rows["wan1"] = ("203.0.113.250 255.255.255.0", "static", "up")
    runtime = runtime_for(tmp_path, device)
    rejected(runtime, ask(SYSLOG, "-", "update", {"source-ip": "203.0.113.250"}), SCOPE)


# ------------------------------------------------------------------------------------------- shared guarantees

@pytest.mark.parametrize(("table", "key", "op", "changes", "impact"), [
    (SERVER, "7", "update", {"lease-time": 3600}, None),
    (RANGE, "7:2", "create", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"}, None),
    (DNS, "-", "update", {"secondary": "198.51.100.55"}, "-"),
    (SYSLOG, "-", "update", {"facility": "local5"}, None),
])
def test_apply_without_the_approved_preview_is_refused_with_no_session(a1, runtime_for, tmp_path, table, key, op,
                                                                      changes, impact):
    device = lab(syslog=True)
    runtime = runtime_for(tmp_path, device)
    before = device.snapshot()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", ask(table, key, op, changes,
                                          **({"endpoint_impact": impact} if impact else {})))
    assert caught.value.reason_codes == [PREVIEW]
    assert runtime.lab.device.applied_blocks == [] and runtime.lab.device.snapshot() == before
    assert ssh_sessions(runtime) == [] and audit_events(tmp_path) == []


@pytest.mark.parametrize(("table", "key", "op", "changes", "impact"), [
    (SERVER, "7", "update", {"status": "enable"}, "7"),
    (SERVER, "9", "create", {"interface": VLAN, "status": "disable", "netmask": "255.255.255.0",
                             "default-gateway": "192.0.2.1"}, None),
    (RANGE, "7:2", "create", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"}, None),
    (DNS, "-", "update", {"secondary": "198.51.100.55"}, "-"),
    (SYSLOG, "-", "update", {"facility": "local5"}, None),
])
def test_fortios_8_0_2_refuses_every_a1_change_before_any_write(a1, runtime_for, tmp_path, table, key, op, changes,
                                                                 impact):
    device = FakeFortiOSA1Webhook(syslog=True)
    runtime = runtime_for(tmp_path, device)
    request_ = ask(table, key, op, changes, **({"endpoint_impact": impact} if impact else {}))
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["safeguard_no_rest_inverse"], preview
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", request_, expected_plan_sha256="0" * 64)
    assert caught.value.reason_codes == ["safeguard_no_rest_inverse"]
    current = runtime.lab.device
    assert current.applied_blocks == [] and not current.api_users and not current.webhooks


def test_an_untested_build_runs_as_untested(a1, runtime_for, tmp_path):
    device = lab(syslog=True)
    device.firmware = ("7.6.7", "3704")
    runtime = runtime_for(tmp_path, device)
    preview = execute.preview(runtime, "lab", ask(SYSLOG, "-", "update", {"facility": "local5"}))
    assert preview["result"] == "ready", preview
    assert preview["plan"]["firmware_support"]["status"] == "untested" if "plan" in preview else \
        preview["firmware_support"]["status"] == "untested"


def test_the_shipped_profiles_without_a_live_run_are_refused_as_not_measured(runtime_for, tmp_path):
    fortios_tables.reset()
    loaded = profiles.load_profiles()
    pending = [table for table in A1 if not loaded[("fortios", table)].measured]
    runtime = runtime_for(tmp_path, lab(syslog=True))
    assert pending == [table for table in A1 if table not in MEASURED_LIVE]
    for table in pending:
        request_ = {SERVER: ask(SERVER, "7", "update", {"lease-time": 3600}),
                    RANGE: ask(RANGE, "7:2", "create", {"start-ip": "192.0.2.160", "end-ip": "192.0.2.170"}),
                    DNS: ask(DNS, "-", "update", {"secondary": "198.51.100.55"}, endpoint_impact="-"),
                    SYSLOG: ask(SYSLOG, "-", "update", {"facility": "local5"})}[table]
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, "lab", request_)
        assert "is not measured on a device" in " ".join(caught.value.reasons)
    fortios_tables.reset()


# ------------------------------------------------------------------------------------------- safeguard

class Killed(BaseException):
    """The Admin process ends right after change_applied (SIGKILL in the live run)."""


def test_a_killed_apply_is_returned_by_the_safeguard_and_settled_by_recover(a1, runtime_for, tmp_path, monkeypatch):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    request_ = ask(SERVER, "7", "update", {"status": "enable"}, endpoint_impact="7")
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "ready", preview
    before = runtime.lab.device.snapshot()
    step = execute._step

    def killed_after_write(runtime_, record, name, detail=None):
        step(runtime_, record, name, detail)
        if name == "change_applied":
            raise Killed()

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", killed_after_write)
        with pytest.raises(Killed):
            execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert server(runtime.lab.device)["attrs"].get("status", "enable") == "enable"
    runtime.lab.advance(600)  # the on-device safeguard expires and runs the inverse
    assert server(runtime.lab.device)["attrs"]["status"] == "disable"
    settled = execute.recover(runtime, "lab")
    assert [record["result"] for record in settled] == ["reverted"]
    current = runtime.lab.device
    assert current.snapshot() == before and not current.stitches


def test_a_lost_check_account_after_the_write_is_returned_by_the_safeguard(a1, runtime_for, tmp_path):
    device = syslog_enabled()
    device.check_after_write = {"show log syslogd setting": "Command fail. Return code -37\n"}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(SYSLOG, "-", "update", {"facility": "local5"})
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record
    assert runtime.lab.device.tables[SYSLOG].attrs.get("facility", "local7") == "local7"


def refuse_the_syslog_line(fake, lines):
    """The device refuses the second line of the change block, not of the revert (on_apply of the simulated device)."""
    change = bool(lines) and lines[0] == "config log syslogd setting"
    fake.refused_blocks = getattr(fake, "refused_blocks", 0) + change
    fake.fail_at_line = 2 if change and fake.refused_blocks == 1 else None  # the revert block is accepted


def test_a_line_the_device_refuses_ends_in_change_failed(a1, runtime_for, tmp_path):
    device = lab(syslog=True)
    device.on_apply = refuse_the_syslog_line
    runtime = runtime_for(tmp_path, device)
    request_ = ask(SYSLOG, "-", "update", {"facility": "local5"})
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    steps = [(step["step"], step["detail"]) for step in record["steps"]]
    assert ("change_failed", "AccessError after 2 lines") in steps, steps
    # the refused line ends the held Fortinet session, the inverse is not verified in it: the operation is unknown and
    # the device blocked for a person to inspect; the on-device safeguard still returns the change at its expiry
    assert record["result"] == "unknown" and steps[-1][0] == "revert_unverified", steps
    assert runtime.store.blocked("lab") is not None
    runtime.lab.advance(600)
    current = runtime.lab.device
    assert current.tables[SYSLOG].attrs.get("facility", "local7") == "local7"
    assert runtime.lab.device.tables[SYSLOG].attrs.get("facility", "local7") == "local7"


def test_a_singleton_changed_during_the_operation_is_a_mismatch(a1, runtime_for, tmp_path):
    device = syslog_enabled()
    device.check_after_write = {"show log syslogd setting": "config log syslogd setting\n    set status enable\n"
                                                           '    set server "192.0.2.80"\n    set facility local5\n'
                                                           "    set port 1514\nend\n"}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(SYSLOG, "-", "update", {"facility": "local5"})
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record


# ------------------------------------------------------------------------------------------- lab captures

def test_the_lab_captures_parse_into_the_profile_state(a1):
    header = "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\n"
    for name in ("dhcp-server-created.txt", "dhcp-server-one-range.txt", "dhcp-server-enabled.txt",
                 "syslogd-enabled.txt", "syslogd-facility.txt", "dns-cleartext.txt", "dns-secondary.txt"):
        path = LAB / name
        if not path.exists():
            pytest.fail("missing lab capture %s" % name)
        snapshot = fortios.Snapshot(header + path.read_text(), requests=plugin_host.host().request)
        table = SERVER if name.startswith("dhcp") else SYSLOG if name.startswith("syslog") else DNS
        entries = snapshot.entries(table)
        assert entries, name
        profile = a1[("fortios", table)]
        for entry in entries.values():
            state, unsupported = snapshot.entry_state(entry)
            assert not unsupported, (name, unsupported)
            assert set(state) <= set(profile.attributes) | set(profile.fixed), (name, sorted(state))
