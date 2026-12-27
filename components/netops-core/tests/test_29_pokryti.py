"""Refusal and incomplete-read contracts for the native EOS and Junos layers."""

from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_core import api, formats, hostkey, ssh
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins.ar.adapter import backup_eos, eos_clear, eos_maintenance, exec_eos, family_eos_device_access
from netops_core.plugins.ar.audit import checks_arista_eos
from netops_core.plugins.ar.plan import (
    eos, eos_access_profiles, eos_acl, eos_bgp, eos_dhcp, eos_l3, eos_management_profiles,
    eos_routing, eos_services, eos_snmp_user,
)
from netops_core.plugins.ar.read import config_arista_eos_adapter, hdiag as eos_health
from netops_core.plugins.ar.read.overview import eos as eos_overview
from netops_core.plugins.ju.adapter import backup_junos, exec_junos_filter, exec_junos_routing, exec_junos_srx
from netops_core.plugins.ju.audit import checks_juniper_junos
from netops_core.plugins.ju.plan import (
    junos, junos_aaa, junos_dhcp, junos_filter, junos_routing, junos_srx,
)
from netops_core.plugins.ju.read import config_junos_adapter, hdiag as junos_health
from netops_core.plugins.ju.read.overview import junos as junos_overview
from netops_core.read.normalization import IdentityError


def eos_snapshot(body):
    return eos.load("! Command: show running-config\n! device: leaf (Switch, EOS-4.36.1F)\n"
                    + body + "\n!\nend\n", "4.36.1F")


def junos_snapshot(*lines):
    return junos.load("set version 1\n" + "".join("set " + line + "\n" for line in lines), "1")


@pytest.mark.parametrize("module", [eos, junos])
def test_unexpected_parse_failure_does_not_expose_input(module, monkeypatch):
    monkeypatch.setattr(module, "Snapshot", Mock(side_effect=ValueError("private input")))
    with pytest.raises(api.SnapshotRejected) as refused:
        module.load("private input", None)
    assert refused.value.category == api.SNAPSHOT_UNREADABLE
    assert refused.value.reasons == ["snapshot does not parse: ValueError"]


@pytest.mark.parametrize("parse,args,code", [
    (eos_access_profiles.canonical_changes, ("poe-port", {"limit": "watts"}), "eos_access_unsupported"),
    (eos_acl.rules, ("10 permit ip 2001:db8::/32 any", "ipv4"), "eos_acl_unsupported"),
    (eos_dhcp.relay_key, ("Vlan10:192.0.2.999",), "dhcp_invalid_target"),
    (eos_dhcp.canonical_changes, (eos_dhcp.POOL, {"reservations": "missing-address"}), "dhcp_invalid_target"),
    (eos_dhcp.operational_relay, ("{}", "Vlan10:192.0.2.1"), eos_dhcp.READBACK),
    (eos_l3.canonical_changes, ({"ipv4-address": "192.0.2.1/33"},), api.VALUE_INVALID),
    (eos_routing.canonical_changes, (eos_routing.OSPF_NETWORK, "bad:192.0.2.0/24", {}), "eos_routing_unsupported"),
    (eos_maintenance.version_identity, ('{"version":"1"}',), eos_maintenance.BOOT_READ_CODE),
    (junos.canonical_address, ("192.0.2.999",), api.VALUE_INVALID),
    (junos_aaa.canon_key, ("example.invalid",), "junos_profile_scope"),
    (junos_dhcp._address, ("192.0.2.999", "gateway"), junos_dhcp.SCOPE),
    (junos_dhcp._network, ("192.0.2.0/33",), junos_dhcp.SCOPE),
    (junos_routing.canonical_changes, ("ospf-interface", {"area": "0.0.0.999"}), api.VALUE_INVALID),
    (junos_srx.canonical_changes, (junos_srx.NAT_POOL, {"address": "bad"}), api.VALUE_INVALID),
])
def test_invalid_profile_values_keep_the_refusal_code(parse, args, code):
    with pytest.raises(api.Rejected) as refused:
        parse(*args)
    assert refused.value.reason_codes == [code]


@pytest.mark.parametrize("module", [eos_management_profiles, eos_services])
def test_a_hostname_is_not_a_literal_address(module):
    assert module.address("node.example.invalid") is None


@pytest.mark.parametrize("module,table,code", [
    (eos_access_profiles, "poe-port", "eos_access_readback_unreadable"),
    (eos_management_profiles, "snmp-host", "eos_management_readback_unreadable"),
])
def test_incomplete_configuration_does_not_prove_absence(module, table, code):
    access = SimpleNamespace(query=Mock(return_value="! Command: show running-config\n"))
    with pytest.raises(api.Rejected) as refused:
        module.observe(access, eos, table, "target")
    assert refused.value.reason_codes == [code]
    access.query.assert_called_once_with("show running-config")


def test_eos_rejects_an_ebgp_peer_in_the_local_as():
    snapshot = eos_snapshot("ip routing\ninterface Ethernet1\n   no switchport\n   ip address 192.0.2.1/24")
    with pytest.raises(api.Rejected) as refused:
        eos_bgp.prechecks(snapshot, "64512:192.0.2.2", None, {"remote-as": "64512"}, {}, None, None)
    assert "remote AS" in refused.value.reasons[0]


def test_eos_pool_requires_a_valid_prefix_and_local_gateway():
    snapshot = eos_snapshot("vlan 10\n!\ninterface Vlan10\n   ip address 192.0.2.1/24")
    with pytest.raises(api.Rejected) as refused:
        eos_dhcp.pool_interface(snapshot, "192.0.2.1/24")
    assert refused.value.reason_codes == ["dhcp_invalid_target"]
    key = "192.0.2.0/24"
    with pytest.raises(api.Rejected) as refused:
        eos_dhcp.prechecks(snapshot, eos_dhcp.POOL, key, None, {"default-gateway": "198.51.100.1"}, {}, impact=key)
    assert refused.value.reason_codes == ["dhcp_invalid_target"]


def test_eos_dhcp_does_not_infer_a_network_from_dynamic_addressing():
    assert not eos_dhcp._interface_ipv4_networks(["ip address dhcp"])
    with pytest.raises(api.Rejected) as refused:
        eos_dhcp.entries(eos_snapshot("dhcp server\n   subnet invalid"), eos_dhcp.POOL, eos.Entry)
    assert refused.value.reason_codes == [eos_dhcp.READBACK]


@pytest.mark.parametrize("module,table,body,problem", [
    (eos_acl, eos_acl.ACL, "ip access-list Edge\n   remark unknown", "unsupported ACL rules or settings"),
    (eos_acl, eos_acl.BINDING, "interface Ethernet1\n   ip access-group Edge",
     "unsupported interface access-group configuration"),
    (eos_l3, eos_l3.INTERFACE, "interface Ethernet1\n   ip address dhcp", "unsupported ipv4-address"),
    (eos_l3, eos_l3.ROUTE, "ip route 192.0.2.0/24 Ethernet1", "route has an interface next hop or additional options"),
    (eos_routing, eos_routing.PREFIX_LIST, "ip prefix-list Edge seq 10 permit any", "unsupported prefix-list entry"),
    (eos_dhcp, eos_dhcp.POOL, "dhcp server\n   subnet 192.0.2.0/24\n      option unknown",
     "unsupported EOS DHCP subnet attributes"),
])
def test_eos_unsupported_configuration_is_retained(module, table, body, problem, monkeypatch):
    if table == eos_l3.ROUTE:
        monkeypatch.setattr(eos_l3, "route_name", lambda vrf, network: str(network), raising=False)
    entries = module.entries(eos_snapshot(body), table, eos.Entry)
    assert any(problem in entry.unsupported for entry in entries.values())


def test_invalid_route_prefix_does_not_hide_an_invalid_next_hop():
    assert eos_l3._route_parts("ip route invalid 192.0.2.1") is None
    snapshot = junos_snapshot("routing-options static route invalid next-hop 192.0.2.1",
                              "routing-options static route 192.0.2.0/24 next-hop invalid")
    entries = junos.l3_entries(snapshot, junos.ROUTE_TABLE)
    assert list(entries) == ["192.0.2.0/24"]
    assert entries["192.0.2.0/24"].unsupported == ["invalid L3 address"]


def test_junos_invalid_local_address_cannot_identify_a_vrrp_group():
    snapshot = junos_snapshot("interfaces irb unit 10 family inet address invalid")
    with pytest.raises(api.Rejected) as refused:
        junos._vrrp_path(snapshot, "irb.10:1")
    assert refused.value.reasons == ["the local VRRP address is not recognised"]


def test_junos_invalid_pool_network_is_unknown():
    snapshot = junos_snapshot("access address-assignment pool Edge family inet network 192.0.2.0/33")
    assert junos_dhcp._pool_network(snapshot, "Edge") is None


@pytest.mark.parametrize("module,table,line,problem", [
    (junos_filter, junos_filter.FILTER, "firewall family inet filter Edge term Allow then count Hits",
     "incomplete or invalid firewall term"),
    (junos_routing, junos_routing.PREFIX_LIST, "policy-options prefix-list Edge apply-path invalid",
     "routing configuration outside the profile"),
    (junos_routing, junos_routing.PREFIX_LIST, "policy-options prefix-list Edge 192.0.2.0/33",
     "invalid or duplicate configured prefix"),
    (junos_srx, junos_srx.ZONE, "security zones security-zone Edge interfaces invalid",
     "zone configuration outside the profile"),
    (junos_srx, junos_srx.ADDRESS, "security address-book global address Edge invalid",
     "address book configuration outside the profile"),
    (junos_srx, junos_srx.NAT_SOURCE, "security nat source rule-set Edge rule One match unsupported",
     "NAT rule configuration outside the profile"),
    (junos_srx, junos_srx.NAT_POOL, "security nat destination pool Edge address invalid",
     "destination pool configuration outside the profile"),
])
def test_junos_unsupported_configuration_is_retained(module, table, line, problem):
    entry, = module.entries(junos_snapshot(line), table).values()
    assert problem in entry.unsupported


def test_malformed_acl_sources_cannot_prove_management_restrictions():
    tree = formats.parse("ip access-list Edge\n   10 permit ip invalid any\n")
    assert checks_arista_eos._ssh_acl(tree, 4, "Edge", [], 22) is None
    leaves = [(("from", "source-address", "invalid"), 1), (("then", "accept"), 2)]
    assert checks_juniper_junos._term(leaves, 4, 22) is None


@pytest.mark.parametrize("module", [config_arista_eos_adapter, config_junos_adapter])
def test_configuration_with_an_unpaired_surrogate_has_no_identity(module):
    with pytest.raises(ValueError, match="identity"):
        module._lines("hostname leaf\ud800")


def test_unknown_identity_and_uptime_do_not_supply_overview_facts(monkeypatch):
    facts = SimpleNamespace(fields={})
    parser = Mock(side_effect=IdentityError("incomplete"))
    normalization = SimpleNamespace(IdentityError=IdentityError, parse_identity=parser, supplement_identity=parser)
    assert not eos_overview._identity(facts, "", parser)
    assert not junos_overview._identity(facts, "", "juniper_junos", normalization=normalization)
    assert not junos_overview._uptime(facts, "", normalization=normalization)
    assert facts.fields == {}
    monkeypatch.setattr(junos_health, "parse_identity", parser, raising=False)
    read = Mock(return_value={"ok": True, "text": ""})
    with pytest.raises(api.UnsupportedPlatform, match="Junos identity could not be read"):
        junos_health.junos_checks("juniper_junos", "health", read, None, {})
    read.assert_called_once_with("version", None)


def test_partial_eos_resources_keep_only_the_two_verified_headers():
    facts = SimpleNamespace(fields={})
    text = ("%Cpu(s): 2 us, 1 sy, 0 ni, 97 id, 0 wa, 0 hi, 0 si, 0 st\n"
            "KiB Mem : 1024 total, 512 free, 512 used, 0 buff/cache")
    parser = SimpleNamespace(_TOP_CPU=eos_health._TOP_CPU, _TOP_MEM=eos_health._TOP_MEM,
                             eos_cpu=Mock(side_effect=ValueError("incomplete frame")))
    assert not eos_overview._resources(facts, text, parser)
    parser.eos_cpu.assert_called_once_with(text)
    assert facts.fields["cpu"]["used_pct"] == 3
    assert facts.fields["memory"]["used_bytes"] == 512 * 1024


def test_unparsed_junos_health_is_incomplete():
    facts = SimpleNamespace(fields={})
    assert not junos_overview._resources(facts, "Routing Engine status:", triage_health=junos_health)
    text = "Class Item Status Measurement\nFans Fan1  unknown"
    assert not junos_overview._environment(facts, text, triage_health=junos_health)
    assert facts.fields == {}


def test_unknown_eos_port_is_not_matched_or_counted(monkeypatch):
    port = Mock(side_effect=ValueError("invalid port"))
    monkeypatch.setattr(eos_health, "normalize_port", port, raising=False)
    assert not eos_health._same_port("?", "Ethernet1")
    assert eos_overview._error_detail("Port FCS\n? 3", port) == {}
    tables = Mock(return_value=(Mock(return_value=([], [])), port, set()))
    text = "Port Status Vlan Duplex Speed\n? connected 10 full 1G"
    assert eos_overview._interfaces(SimpleNamespace(fields={}), text, tables, port) == (False, set())
    assert port.call_count == 3


def test_dynamic_addressing_is_not_a_static_management_prefix():
    assert exec_eos._interface_addressing(["ip address dhcp"]) == ("default", True, set())


@pytest.mark.parametrize("read,args,code", [
    (exec_eos._batch_active, ("Vlan10",), "port_usage_unreadable"),
    (exec_eos._l3_routing_state, ("default",), "eos_l3_readback_unreadable"),
    (exec_eos._l3_varp_state, (eos_l3.VARP_MAC, "global"), "eos_l3_readback_unreadable"),
    (exec_eos._acl_route_interfaces, ("default", ip_address("192.0.2.1")), "eos_acl_readback_unreadable"),
    (exec_eos._acl_svi_connected, ("Vlan10",), "eos_acl_readback_unreadable"),
    (exec_eos._l2_channel_member, ("Ethernet1",), "eos_l2_readback_unreadable"),
    (exec_eos._l2_stp_vlan, ("10",), "eos_l2_readback_unreadable"),
    (exec_eos._e21_route_egress, ("default", ip_address("192.0.2.1")), "eos_l2_readback_unreadable"),
    (eos_snmp_user._runtime_user, ("reader",), eos_snmp_user.UNVERIFIED),
])
def test_empty_eos_json_is_not_an_operational_result(read, args, code):
    access = SimpleNamespace(query=Mock(return_value="{}"), check_query=Mock(return_value="{}"),
                             query_status=Mock(return_value=(0, "{}")), check_query_status=Mock(return_value=(0, "{}")))
    with pytest.raises(api.Rejected) as refused:
        read(access, *args)
    assert refused.value.reason_codes == [code]


def test_membership_requires_the_corresponding_port_channel():
    first = ('{"interfaceStatuses":{"Ethernet1":{"vlanInformation":'
             '{"interfaceForwardingModel":"dataLink","vlanExplanation":"in Po1"}}}}')
    access = SimpleNamespace(check_query_status=Mock(side_effect=[(0, first), (0, "{}")]))
    with pytest.raises(api.Rejected) as refused:
        exec_eos._l2_channel_member(access, "Ethernet1")
    assert refused.value.reason_codes == ["eos_l2_readback_unreadable"]
    assert access.check_query_status.call_count == 2


def test_missing_eos_route_and_neighbor_tables_do_not_prove_a_safe_path():
    access = SimpleNamespace(query=Mock(return_value="{}"))
    with pytest.raises(exec_eos._GuardUnreadable, match="not recognised"):
        exec_eos._guard_route(access, "default", ip_address("192.0.2.1"))
    with pytest.raises(exec_eos._GuardUnreadable, match="not recognised"):
        exec_eos._guard_next_hop_ports(access, None, "default", "10", "192.0.2.1")


def test_switchport_flag_alone_proves_neither_mode_nor_membership():
    text = "Switchport: Enabled"
    with pytest.raises(api.Rejected) as refused:
        exec_eos._port_mode(text, "Ethernet1")
    assert refused.value.reason_codes == ["eos_l3_readback_unreadable"]
    access = SimpleNamespace(query=Mock(return_value=text))
    with pytest.raises(api.Rejected) as refused:
        exec_eos._l2_switchport(access, "Ethernet1")
    assert refused.value.reason_codes == ["eos_l2_readback_unreadable"]


@pytest.mark.parametrize("query,code", [
    (Mock(return_value="incomplete"), api.ANSWER_UNREADABLE),
    (Mock(side_effect=TimeoutError), "port_usage_unreadable"),
])
def test_session_parse_and_transport_failures_are_distinct(query, code):
    with pytest.raises(api.Rejected) as refused:
        exec_eos._ssh_sources_by_account(SimpleNamespace(query=query))
    assert refused.value.reason_codes == [code]


@pytest.mark.parametrize("module,table,key,family", [
    (exec_junos_filter, junos_filter.BINDING, "ge-0/0/1.0@inet", "filter"),
    (exec_junos_routing, "ospf-interface", "ge-0/0/1.0", "routing"),
    (exec_junos_srx, junos_srx.ZONE, "Edge", "srx"),
])
def test_junos_preflight_distinguishes_timeout_from_ambiguous_management(module, table, key, family):
    snapshot = "set version 1\n"
    plan = {"table": table, "key": key, "firmware": "1", "prechecks": []}
    device = SimpleNamespace(check_address=None, address="192.0.2.1")
    access = SimpleNamespace(query=Mock(side_effect=TimeoutError))
    with pytest.raises(api.Rejected) as refused:
        module.prechecks(access, device, plan, snapshot)
    assert refused.value.reason_codes == [f"junos_{family}_read_timeout"]
    ambiguous = snapshot + "set system services ssh port 22\nset system services ssh port 2222\n"
    access = SimpleNamespace(query=Mock(return_value=""))
    with pytest.raises(api.Rejected) as refused:
        module.prechecks(access, device, plan, ambiguous)
    assert refused.value.reason_codes == [f"junos_{family}_readback_unreadable"]
    assert plan["prechecks"] == []


@pytest.mark.parametrize("module,table,key,code", [
    (exec_junos_filter, junos_filter.FILTER, "Edge@inet", "junos_filter_read_timeout"),
    (exec_junos_routing, junos_routing.PREFIX_LIST, "Edge", "junos_routing_read_timeout"),
])
def test_junos_readback_timeout_is_not_an_empty_definition(module, table, key, code):
    access = SimpleNamespace(query=Mock(side_effect=TimeoutError))
    with pytest.raises(api.Rejected) as refused:
        module.observe(access, {"table": table, "key": key}, False)
    assert refused.value.reason_codes == [code]


def test_junos_failover_requires_a_fresh_status_and_resolvable_management_addresses():
    target = SimpleNamespace(key="1", read="show chassis cluster status")
    access = SimpleNamespace(check_query=Mock(side_effect=TimeoutError), resolve_addresses=Mock(return_value=[]))
    with pytest.raises(api.Rejected) as refused:
        exec_junos_srx.observe_failover(access, target)
    assert refused.value.reason_codes == ["junos_srx_read_timeout"]
    device = SimpleNamespace(address="192.0.2.1", check_address="192.0.2.2", protected={}, audit_policy={}, firmware="1")
    text = "set version 1\nset interfaces reth1 redundant-ether-options redundancy-group 1\n"
    for failure, code in [(None, "junos_srx_readback_unreadable"), (TimeoutError, "junos_srx_read_timeout")]:
        access.resolve_addresses.side_effect = failure
        with pytest.raises(api.Rejected) as refused:
            exec_junos_srx.failover_prechecks(access, device, target, {}, text)
        assert refused.value.reason_codes == [code]


def test_invalid_neighbor_addresses_do_not_prove_an_empty_clear_scope():
    row = {"address": "192.0.2.999", "hwAddress": "0000.5e00.5301"}
    with pytest.raises(api.Rejected) as refused:
        eos_clear.neighbor_entries({"ipV4Neighbors": [row], "totalEntries": 1, "staticEntries": 0}, "ipV4Neighbors")
    assert refused.value.reason_codes == ["clear_readback_unreadable"]
    peers = [{"peerAddress": "invalid"}]
    with pytest.raises(api.Rejected) as refused:
        eos_clear._bgp({"vrfs": {"default": {"peerList": peers}}}, SimpleNamespace(value="192.0.2.1"))
    assert refused.value.reason_codes == ["clear_readback_unreadable"]


@pytest.fixture
def backup():
    services = Mock()
    services.checked_pin.side_effect = hostkey.checked_pin
    services.reject.side_effect = lambda code, text: api.Rejected([text], reason_codes=[code])
    with converting_errors(lambda exc: exc, role=Role.ADMIN, host=lambda: SimpleNamespace(backup=services)):
        yield services


@pytest.mark.parametrize("module", [backup_eos, backup_junos])
def test_invalid_backup_pin_stops_before_transport(module, backup):
    callbacks = {} if module is backup_eos else dict(scan=pytest.fail, run_command=pytest.fail)
    with pytest.raises(api.Rejected) as refused:
        module.run("leaf", 22, "reader", "invalid", "/archive", 2, None, **callbacks)
    assert refused.value.reason_codes == ["backup_request_invalid"]
    backup.scan.assert_not_called()
    backup.run_command.assert_not_called()


@pytest.mark.parametrize("error,code", [
    (hostkey.HostKeyUnavailable("no response"), "backup_transport_failed"),
    (hostkey.HostKeyError(), "backup_identity_mismatch"),
])
def test_eos_backup_distinguishes_unavailable_and_mismatched_host_keys(backup, error, code):
    backup.scan.side_effect = error
    with pytest.raises(api.Rejected) as refused:
        backup_eos._export("leaf", 22, "reader", "pin")
    assert refused.value.reason_codes == [code]
    backup.run_command.assert_not_called()


@pytest.mark.parametrize("error,code", [
    (ssh.OutputLimitError(), "backup_incomplete"),
    (ssh.SshError("interrupted"), "backup_transport_failed"),
])
def test_eos_backup_stops_on_failed_privilege_read(backup, error, code):
    backup.run_command.side_effect = error
    with pytest.raises(api.Rejected) as refused:
        backup_eos._export("leaf", 22, "reader", "pin")
    assert refused.value.reason_codes == [code]
    assert [call.args[-1] for call in backup.run_command.call_args_list] == ["show privilege"]


def test_unproven_eos_privilege_prevents_configuration_read(backup):
    backup.run_command.return_value = SimpleNamespace(rc=0, stdout=b"unknown\n")
    with pytest.raises(api.Rejected) as refused:
        backup_eos._export("leaf", 22, "reader", "pin")
    assert refused.value.reason_codes == ["backup_refused"]
    backup.run_command.assert_called_once()


@pytest.mark.parametrize("parse,code", [
    (backup_eos._identity, "backup_identity_mismatch"),
    (backup_junos.configuration_text, "backup_incomplete"),
])
def test_invalid_backup_encoding_is_not_replaced(backup, parse, code):
    with pytest.raises(api.Rejected) as refused:
        parse(b"\xff")
    assert refused.value.reason_codes == [code]


def test_junos_failed_compare_does_not_confirm_a_restore():
    device = SimpleNamespace(configure=Mock(side_effect=api.Rejected(["compare failed"])))
    assert not backup_junos._equal(device, "old", "new")
    device.configure.assert_called_once_with([("load", "new"), ("count", "show | compare | count")])


def test_failed_restore_login_reports_the_phase_without_the_session_detail():
    access = SimpleNamespace(device=SimpleNamespace(platform="eos"), _session=Mock(side_effect=UnicodeError("private")))
    with pytest.raises(RuntimeError) as refused:
        family_eos_device_access.eos_stage_restore(access, "netops-restore-0123456789ab", "", None,
                                                  error=RuntimeError, transfer_seconds=30, monotonic=pytest.fail)
    assert str(refused.value) == "the EOS restore transfer did not complete during login"
