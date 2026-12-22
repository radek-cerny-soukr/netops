from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host, profiles
from netops_core.plugins.xt.identity.fabric_engine_config import parse_config

accounts = plugin_host.xt_layer("plan.fabric_engine_accounts")
fabric = plugin_host.xt_layer("plan.fabric_engine_fabric")
services = plugin_host.xt_layer("plan.fabric_engine_services")
l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
l3 = plugin_host.xt_layer("plan.fabric_engine_l3")

FIXTURES = Path(__file__).parent / "fixtures" / "fabric_engine_profiles"
ROWS = json.loads((FIXTURES / "rows.json").read_text(encoding="utf-8"))
PROTECTED = frozenset({("interface", "Mgmt"), ("interface", "1/1"), ("interface", "1/2"),
                       ("vlan", "4048"), ("interface", "vlan 4048"), ("management-address", "192.0.2.1")})
PROTECTION = l2.Protection(
    frozenset({("vlan", "3993"), ("interface", "vlan 3993"), ("i-sid", "399333"),
               ("interface", "1/3"), ("mlt", "63"), ("interface", "mlt 63"),
               ("vrf", "example"), ("ntp-server", "192.0.2.10"), ("syslog-host", "5"),
               ("static-route", "203.0.113.0/24"), ("next-hop", "198.51.100.2"), ("lacp-key", "63")}),
    PROTECTED, True,
)


class FabricEngineRead:
    """Replay the transport result, and let the production parser handle the ACLI."""

    def __init__(self, rows=(), *, complete=True, refused=False):
        self.rows = rows
        self.complete = complete
        self.refused = refused

    def run(self, command):
        assert command == l2.READBACK
        output = "\n".join(("config terminal", *self.rows, "end", "example:1#"))
        return SimpleNamespace(stdout=output.encode(), complete=self.complete, rc=int(self.refused),
                               refusal="device_cli_error" if self.refused else None)


def capture(*row_groups, tail=(), complete=True, refused=False, scope="full"):
    transport = FabricEngineRead([line for group in row_groups for line in ROWS[group]] + list(tail),
                                 complete=complete, refused=refused)
    result = transport.run(l2.READBACK)
    return parse_config(result.stdout, origin="running", scope=scope,
                        transport_complete=result.complete and result.rc == 0 and result.refusal is None)


@pytest.mark.parametrize(("domain", "table", "key", "changes", "before", "after", "apply", "undo"), [
    (l2, "vlan", "3993", {"name": "Example"}, (), ("vlan",),
     ('vlan create 3993 name "Example" type port-mstprstp 0',), ("vlan delete 3993",)),
    (l2, "mlt", "63", {"enabled": "yes"}, (), ("mlt-create", "mlt-interface"),
     ("mlt 63 enable",), ("no mlt 63",)),
    (l3, "vrf", "example", {"id": "63"}, (), ("vrf",),
     ("ip vrf example vrfid 63",), ("no ip vrf example",)),
    (l3, "ip-interface", "3993", {"address": "198.51.100.1/24", "mac-offset": "1"}, ("vlan",),
     ("vlan", "ip-interface"), ("interface vlan 3993", "ip address 198.51.100.1 255.255.255.0 1", "exit"),
     ("interface vlan 3993", "no ip address 198.51.100.1", "exit")),
    (fabric, "vlan-i-sid", "3993", {"i-sid": "399333"}, ("vlan",), ("vlan", "vlan-binding"),
     ("vlan i-sid 3993 399333",), ("no vlan i-sid 3993",)),
    (services, "ntp-server", "192.0.2.10", {"enabled": "yes"}, (), ("ntp",),
     ("ntp server 192.0.2.10",), ("no ntp server 192.0.2.10",)),
    (l3, "static-route", "203.0.113.0/24", {"next-hop": "198.51.100.2", "weight": "23"}, (), ("static-route",),
     ("ip route 203.0.113.0/24 198.51.100.2 weight 23",), ("no ip route 203.0.113.0/24 198.51.100.2",)),
    (services, "syslog-host", "5", {"address": "192.0.2.12"}, (), ("syslog",),
     ("syslog host 5", "syslog host 5 address 192.0.2.12"), ("no syslog host 5",)),
])
def test_create_and_inverse_with_readbacks(domain, table, key, changes, before, after, apply, undo):
    initial = capture(*before)
    current = capture(*after)
    plan = domain.plan(initial, table, key, "create", changes, protection=PROTECTION)
    assert (plan.commands, plan.inverse) == (apply, undo)
    assert plan.readback_command == l2.READBACK
    assert l2.verify(domain.snapshot, current, plan)
    assert not l2.verify(domain.snapshot, initial, plan)
    assert l2.verify(domain.snapshot, initial, plan, undo=True)
    assert not l2.verify(domain.snapshot, capture(*after, tail=("spbm",)), plan)

    reverse = domain.plan(current, table, key, "delete", {}, protection=PROTECTION, endpoint_impact=True)
    assert (reverse.commands, reverse.inverse) == (undo, apply)
    assert l2.verify(domain.snapshot, initial, reverse)
    assert l2.verify(domain.snapshot, current, reverse, undo=True)


def test_vlan_name_updates_only_its_name():
    plan = l2.plan(capture("vlan"), "vlan", "3993", "update", {"name": "Example Two"}, protection=PROTECTION)
    assert plan.commands == ('vlan name 3993 "Example Two"',)
    assert plan.inverse == ('vlan name 3993 "Example"',)
    assert l2.verify(l2.snapshot, capture("vlan-renamed"), plan)
    assert l2.verify(l2.snapshot, capture("vlan"), plan, undo=True)


def test_vrf_destructive_confirmation_is_bound_to_the_exact_command():
    plan = l3.plan(capture(), "vrf", "example", "create", {"id": "63"}, protection=PROTECTION)
    assert plan.confirmation.command == plan.inverse[-1]
    assert plan.confirmation.question == "Are you sure you want to delete this VRF? (y/n) ?"


@pytest.mark.parametrize(("parts", "kwargs"), [
    ((), {"complete": False}),
    ((), {"refused": True}),
    ((), {"scope": "excerpt"}),
    ((), {"scope": "module"}),
    (("unknown-management",), {}),
])
def test_unproven_absence_or_readback_is_refused(parts, kwargs):
    config = capture(*parts, **kwargs)
    with pytest.raises(l2.Refused, match="configuration_incomplete"):
        l2.plan(config, "vlan", "3993", "create", {"name": "Example"}, protection=PROTECTION)
    expected = l2.plan(capture(), "vlan", "3993", "create", {"name": "Example"}, protection=PROTECTION)
    with pytest.raises(l2.Refused, match="configuration_incomplete"):
        l2.verify(l2.snapshot, config, expected)


@pytest.mark.parametrize(("domain", "table", "key", "attributes", "error"), [
    (l2, "interface", "Mgmt", {"admin-state": "down"}, "invalid_value"),
    (l2, "interface", "1/1", {"admin-state": "down"}, "protected_resource"),
    (l2, "interface", "1/2", {"description": "Lab"}, "protected_resource"),
    (l2, "vlan", "4048", {"name": "Example"}, "protected_resource"),
    (l2, "vlan", "3992", {"name": "Example"}, "isolation_unverified"),
    (l2, "vlan", "3993", {"name": 'Example"\nend'}, "invalid_value"),
    (l3, "vrf", "oob", {"id": "63"}, "protected_resource"),
])
def test_protected_targets_and_cli_tokens(domain, table, key, attributes, error):
    with pytest.raises(l2.Refused, match=error):
        domain.plan(capture(), table, key, "update" if table == "interface" else "create", attributes,
                    protection=PROTECTION)


def test_indirectly_protected_svi_is_rejected():
    protection = l2.Protection(PROTECTION.isolated, PROTECTED | {("interface", "vlan 3993")}, True)
    with pytest.raises(l2.Refused, match="protected_resource"):
        l2.plan(capture("vlan"), "vlan", "3993", "delete", {}, protection=protection)


def test_management_access_must_be_independent():
    protection = l2.Protection(PROTECTION.isolated, PROTECTED, False)
    with pytest.raises(l2.Refused, match="protected_resource"):
        l2.plan(capture(), "vlan", "3993", "create", {"name": "Example"}, protection=protection)


def test_vlan_delete_with_bound_service_or_svi_is_refused():
    for other in ("vlan-binding", "ip-interface"):
        with pytest.raises(l2.Refused, match="unsupported_vlan"):
            l2.plan(capture("vlan", other), "vlan", "3993", "delete", {}, protection=PROTECTION)


def test_vrf_deletion_and_id_are_guarded():
    with pytest.raises(l2.Refused, match="resource_referenced"):
        l3.plan(capture("vrf", tail=("interface Vlan 3993", "vrf example", "exit")), "vrf", "example", "delete", {},
                protection=PROTECTION)
    with pytest.raises(l2.Refused, match="vrf_id_in_use"):
        l3.plan(capture(tail=("ip vrf another vrfid 63",)), "vrf", "example", "create", {"id": "63"},
                protection=PROTECTION)


def test_i_sid_already_owned_by_other_object():
    other = ("vlan i-sid 400 399333",)
    with pytest.raises(l2.Refused, match="service_referenced"):
        fabric.plan(capture("vlan", tail=other), "vlan-i-sid", "3993", "create", {"i-sid": "399333"},
                    protection=PROTECTION)


def test_last_ntp_and_active_svi_require_impact():
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        services.plan(capture("ntp"), "ntp-server", "192.0.2.10", "delete", {}, protection=PROTECTION)
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        l3.plan(capture("vlan", "ip-interface"), "ip-interface", "3993", "delete", {}, protection=PROTECTION)


def test_active_auto_sense_port_is_refused_even_with_isolation_record():
    config = capture(tail=("interface GigabitEthernet 1/3", "auto-sense enable", "no shutdown", "exit"))
    with pytest.raises(l2.Refused, match="unsupported_port"):
        l2.plan(config, "interface", "1/3", "update", {"admin-state": "down"}, protection=PROTECTION)


def test_explicitly_disabled_auto_sense_can_be_left_untouched():
    rows = ("interface GigabitEthernet 1/3", "no auto-sense enable", "no shutdown", "exit")
    plan = l2.plan(capture(tail=rows), "interface", "1/3", "update", {"description": "Example"},
                   protection=PROTECTION, operational=port_result())
    assert plan.commands == ("interface gigabitethernet 1/3", 'name "Example"', "exit")
    assert l2.verify(l2.snapshot, capture(tail=rows), plan, undo=True, operational=port_result())


@pytest.mark.parametrize("dependency", [
    ("interface GigabitEthernet 1/4", "lacp key 63 aggregation enable timeout-time short", "exit"),
    ("mlt 62 enable", "interface mlt 62", "lacp key 63", "exit"),
])
def test_lacp_key_conflicts_outside_the_target_port(dependency):
    with pytest.raises(l2.Refused, match="resource_referenced"):
        l2.plan(capture("port", tail=dependency), "lacp", "1/3", "update", {"enabled": "yes", "key": "63"},
                protection=PROTECTION, operational=port_result())


@pytest.mark.parametrize("dependency", [
    ("interface GigabitEthernet 1/4", "default-vlan-id 3993", "exit"),
    ("ip interface vlan 3992-3994",),
    ("vlan mlt 3992-3994 63",),
    ("mgmt vlan 3993", "exit"),
    ("mgmt vlan", "ip address 192.0.2.1/24", "exit"),
])
def test_vlan_delete_refuses_outside_references(dependency):
    with pytest.raises(l2.Refused, match="resource_referenced"):
        l2.plan(capture("vlan", tail=dependency), "vlan", "3993", "delete", {}, protection=PROTECTION)


def test_vlan_delete_ignores_an_unrelated_numeric_route_weight():
    config = capture("vlan", tail=("ip route 203.0.113.0 255.255.255.0 198.51.100.2 weight 3993",
                                   "vlan mlt 3990 3993", "mgmt vlan 4048", "exit"))
    plan = l2.plan(config, "vlan", "3993", "delete", {}, protection=PROTECTION)
    assert plan.commands == ("vlan delete 3993",)


def test_vlan_delete_does_not_remove_its_mlt_binding():
    with pytest.raises(l2.Refused, match="unsupported_vlan"):
        l2.plan(capture("vlan", tail=("vlan mlt 3993 63",)), "vlan", "3993", "delete", {}, protection=PROTECTION)


def test_route_and_svi_refuse_management_overlap():
    protected = ("management-address", "203.0.113.42")
    guard = l2.Protection(PROTECTION.isolated, PROTECTED | {protected}, True)
    values = {"next-hop": "198.51.100.2", "weight": "23"}
    for key in ("128.0.0.0/1", "203.0.113.0/24"):
        with pytest.raises(l2.Refused, match="protected_resource"):
            l3.plan(capture(), "static-route", key, "create", values, protection=guard)
    config = capture("vlan", "static-route")
    with pytest.raises(l2.Refused, match="route_dependency"):
        l3.plan(config, "ip-interface", "3993", "create",
                {"address": "203.0.113.1/25", "mac-offset": "1"}, protection=PROTECTION)


@pytest.mark.parametrize("addresses", [set(), {("management-address", "unknown")}])
def test_routing_changes_require_management_address_evidence(addresses):
    guard = l2.Protection(PROTECTION.isolated | {("bgp-neighbor", "198.51.100.2")}, frozenset(addresses), True)
    for config, table, key, values in (
        (capture(), "static-route", "203.0.113.0/24", {"next-hop": "198.51.100.2", "weight": "23"}),
        (capture("vlan"), "ip-interface", "3993", {"address": "198.51.100.1/24", "mac-offset": "1"}),
        (capture(), "bgp-neighbor", "198.51.100.2", {"remote-as": "64513", "enabled": "no"}),
    ):
        with pytest.raises(l2.Refused, match="address_dependencies_unverified"):
            l3.plan(config, table, key, "create", values, protection=guard)


@pytest.mark.parametrize("line", [
    "snmp-server community {secret} group public",
    "ntp authentication-key 1 md5 {secret}",
    "username example password {secret}",
    "auto-sense fa msg-auth-key {secret}",
    "neighbor 192.0.2.1 password {secret}",
])
def test_admin_drift_digest_cannot_verify_a_guessed_secret(line):
    initial = capture(tail=(line.format(secret="guess1"),))
    changed = capture(tail=(line.format(secret="guess2"),))
    assert initial.comparison_key() != changed.comparison_key()
    assert l2.vlan_snapshot(initial, "3993") == l2.vlan_snapshot(changed, "3993")
    assert l2.vlan_snapshot(initial, "3993") != l2.vlan_snapshot(
        capture(tail=(line.format(secret="guess2"), "ntp server 192.0.2.99")), "3993")


def test_catalog_protected_names_match_planners():
    profiles_dir = profiles.resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles"
    for name, protected in (("local-account", accounts.BUILTINS), ("vrf", l3.PROTECTED_VRFS)):
        profile = json.loads((profiles_dir / f"fabric-engine-{name}.json").read_text(encoding="utf-8"))
        assert set(profile["protected_keys"]) == protected


VIST_VALUES = {"peer-ip": "198.51.100.2", "vlan": "3993",
               "peer-system-id": "02ff.0000.0020", "virtual-bmac": "00:00:5e:00:53:11"}
FABRIC_PROTECTION = l2.Protection(
    PROTECTION.isolated | {("virtual-ist", "global"), ("spbm", "global"), ("isis", "global"), ("smlt", "63")},
    PROTECTION.protected, True,
)


def fabric_output(name, **kwargs):
    result = dict(stdout=(FIXTURES / f"{name}.txt").read_bytes(),
                  complete=True, rc=0, refusal=None)
    return SimpleNamespace(**(result | kwargs))


def vist_down():
    up = fabric_output("vist-up")
    return fabric_output("vist-up", stdout=up.stdout.replace(b"true     up", b"true     down")
                         .replace(b"v6.0         Up                               Slave\n", b""))


def smlt_operational_up():
    paired = fabric_output("smlt-paired")
    return fabric_output("smlt-paired", stdout=paired.stdout.replace(b"smlt   norm", b"smlt   smlt"))


def fabric_capture(*groups, vist=False, smlt=False, peer_ip=None, second_peer=False, extra=()):
    local_id, remote_id = ("0020", "0010") if second_peer else ("0010", "0020")
    peer_ip = peer_ip or ("198.51.100.1" if second_peer else "198.51.100.2")
    isis = ("router isis", f"system-id 02ff.0000.{local_id}", "spbm 1")
    if vist:
        isis += ("spbm 1 smlt-virtual-bmac 00:00:5e:00:53:11", f"spbm 1 smlt-peer-system-id 02ff.0000.{remote_id}")
    interface = [row.replace("198.51.100.1", "198.51.100.2") if second_peer else row for row in ROWS["ip-interface"]]
    tail = (*interface, *isis, "exit", "router isis enable")
    if vist:
        tail += (f"virtual-ist  peer-ip {peer_ip} vlan 3993",)
    if "mlt-create" in groups:
        tail += ("interface mlt 63", *(("smlt",) if smlt else ()), "exit")
    return capture("vlan", "vlan-binding", *groups, tail=(*tail, *extra))


def test_virtual_ist_create_and_delete_preserve_isis_identity_and_service():
    initial, current = fabric_capture(), fabric_capture(vist=True)
    absent, up = fabric_output("vist-absent"), fabric_output("vist-up")
    options = dict(protection=FABRIC_PROTECTION, endpoint_impact=True,
                   spbm_operational=fabric_output("spbm-instance"))
    plan = fabric.plan(initial, "virtual-ist", "global", "create", VIST_VALUES, operational=absent, **options)
    assert plan.commands == (
        "no router isis enable", "router isis", "spbm 1 smlt-peer-system-id 02ff.0000.0020",
        "spbm 1 smlt-virtual-bmac 00:00:5e:00:53:11", "exit", "virtual-ist peer-ip 198.51.100.2 vlan 3993",
        "router isis enable",
    )
    assert plan.inverse == (
        "no router isis enable", "no virtual-ist peer-ip", "router isis", "no spbm 1 smlt-peer-system-id",
        "no spbm 1 smlt-virtual-bmac", "exit", "router isis enable",
    )
    assert plan.operational_readback == fabric.VIST_QUERY
    assert plan.confirmation.command == plan.commands[0] == plan.inverse[0]
    assert plan.recovery_command == plan.commands[-1] == plan.inverse[-1] == fabric.ISIS_ENABLE
    assert l2.verify(fabric.snapshot, current, plan, operational=up)
    assert not l2.verify(fabric.snapshot, fabric_capture(vist=True, extra=("ntp server 192.0.2.10",)),
                         plan, operational=up)
    assert l2.verify(fabric.snapshot, initial, plan, undo=True, operational=absent)
    deleted = fabric.plan(current, "virtual-ist", "global", "delete", {}, operational=up, **options)
    assert (deleted.commands, deleted.inverse) == (plan.inverse, plan.commands)
    assert deleted.confirmation.command == deleted.commands[0] == deleted.inverse[0]
    assert deleted.recovery_command == deleted.commands[-1] == deleted.inverse[-1] == fabric.ISIS_ENABLE
    assert l2.verify(fabric.snapshot, initial, deleted, operational=absent)
    assert l2.verify(fabric.snapshot, current, deleted, undo=True, operational=up)


def test_virtual_ist_update_replaces_existing_peer_and_inverts():
    current = fabric_capture(vist=True)
    up = fabric_output("vist-up")
    changes = {"peer-ip": "198.51.100.3"}
    plan = fabric.plan(current, "virtual-ist", "global", "update", changes, protection=FABRIC_PROTECTION,
                       endpoint_impact=True, operational=up, spbm_operational=fabric_output("spbm-instance"))
    updated = fabric_capture(vist=True, peer_ip=changes["peer-ip"])
    assert l2.verify(fabric.snapshot, updated, plan, operational=fabric_output(
        "vist-up", stdout=up.stdout.replace(b"198.51.100.2", b"198.51.100.3")))
    assert plan.commands == (
        "no router isis enable", "no virtual-ist peer-ip", "virtual-ist peer-ip 198.51.100.3 vlan 3993",
        "router isis enable",
    )
    assert plan.inverse == (
        "no router isis enable", "no virtual-ist peer-ip", "virtual-ist peer-ip 198.51.100.2 vlan 3993",
        "router isis enable",
    )
    assert plan.confirmation.command == plan.commands[0] == plan.inverse[0]
    assert plan.recovery_command == plan.commands[-1] == plan.inverse[-1] == fabric.ISIS_ENABLE
    assert l2.verify(fabric.snapshot, current, plan, undo=True, operational=up)


@pytest.mark.parametrize(("values", "reason"), [
    ({"peer-system-id": "02ff.0000.0030"}, "unsupported_attributes"),
    ({"virtual-bmac": "00:00:5e:00:53:12"}, "unsupported_attributes"),
    ({"peer-ip": "198.51.100.3", "virtual-bmac": "00:00:5e:00:53:12"}, "unsupported_attributes"),
    ({"peer-ip": "198.51.100.2"}, "no_change"),
    ({"vlan": "3993"}, "no_change"),
])
def test_vist_update_refuses_identity_and_unchanged_values(values, reason):
    with pytest.raises(l2.Refused, match=reason):
        fabric.plan(fabric_capture(vist=True), "virtual-ist", "global", "update", values,
                    protection=FABRIC_PROTECTION, endpoint_impact=True, operational=fabric_output("vist-up"))


@pytest.mark.parametrize("management", [
    ("mgmt clip", "ip address 192.0.2.1/24", "exit"),
    ("mgmt vlan 4010", "exit", "vlan i-sid 4010 555"),
    ("mgmt vlan 4010", "i-sid 555", "exit"),
    ("mgmt vlan", "ip address 192.0.2.1/24", "exit"),
])
@pytest.mark.parametrize(("table", "operation", "values"), [
    ("isis", "update", {"configured": "no"}),
    ("spbm", "update", {"lsdb-trap": "yes"}),
    ("virtual-ist", "create", VIST_VALUES),
])
def test_isis_interruption_checks_management_for_all_plans(table, operation, values, management):
    with pytest.raises(l2.Refused, match="protected_resource"):
        fabric.plan(fabric_capture(extra=management), table, "global", operation, values,
                    protection=FABRIC_PROTECTION, endpoint_impact=True, operational=fabric_output("vist-absent"),
                    spbm_operational=fabric_output("spbm-instance"))


def test_vist_create_allows_unbound_management_vlan_and_oob():
    config = fabric_capture(extra=("mgmt vlan 4010", "exit", "mgmt oob", "ip address 192.0.2.1/24", "exit"))
    plan = fabric.plan(config, "virtual-ist", "global", "create", VIST_VALUES, protection=FABRIC_PROTECTION,
                       endpoint_impact=True, operational=fabric_output("vist-absent"),
                       spbm_operational=fabric_output("spbm-instance"))
    assert plan.recovery_command == fabric.ISIS_ENABLE


def management_reply(command, *, management_isid="-", oob_state="enable"):
    header = ("Mgmt Interface Information\n"
              "INST DESCR TYPE ADMIN VLAN ISID PORT VRF PHYSICAL\n")
    footer = "\n1 out of 2 Total Num of mgmt interfaces displayed\n"
    replies = {
        "show mgmt interface vlan": f"4 Mgmt-vlan VLAN-L2 enable 4010 {management_isid} - - 00:00:5e:00:53:01",
        "show mgmt interface oob": f"1 Mgmt-oob1 OOB {oob_state} - - oob - 00:00:5e:00:53:02",
    }
    return cli_result((header + replies[command] + footer).encode())


@pytest.mark.parametrize(("binding_vlan", "management_isid", "oob_state", "addresses", "in_band", "reason"), [
    ("4010", "-", "enable", ("192.0.2.1", "192.0.2.2"), (), None),
    ("4010", "555", "enable", ("192.0.2.1", "192.0.2.2"), (), "protected_resource"),
    ("4010", "-", "disable", ("192.0.2.1", "192.0.2.2"), (), "fabric_engine_management_unverified"),
    ("4010", "-", "enable", ("203.0.113.1", "192.0.2.2"), (), "fabric_engine_management_unverified"),
    ("4010", "-", "enable", ("192.0.2.1", "203.0.113.2"), (), "fabric_engine_management_unverified"),
    ("4010", "-", "enable", ("switch.example", "192.0.2.2"), (), "fabric_engine_management_unverified"),
    ("4010", "-", "enable", ("192.0.2.1", "192.0.2.2"),
     ("interface Vlan 20", "ip address 192.0.2.10 255.255.255.0 0", "exit"),
     "fabric_engine_management_unverified"),
    ("22", "-", "enable", ("192.0.2.1", "192.0.2.2"),
     ("interface Vlan 20", "ip address 203.0.113.10 255.255.255.0 0", "exit"), None),
])
def test_vist_requires_oob_admin_path_and_checks_only_management_binding(
        binding_vlan, management_isid, oob_state, addresses, in_band, reason):
    config = fabric_capture(extra=("mgmt vlan 4010", "enable", "exit", f"vlan i-sid {binding_vlan} 555",
                                   "mgmt oob", "ip address 192.0.2.1/24", "enable", "exit", *in_band))
    reads = []

    def read_management(command):
        reads.append(command)
        return management_reply(command, management_isid=management_isid, oob_state=oob_state)

    if reason:
        with pytest.raises(l2.Refused, match=reason):
            fabric.require_isis_isolation(config, FABRIC_PROTECTION, read_management, addresses)
    else:
        plan = fabric.plan(config, "virtual-ist", "global", "create", VIST_VALUES, protection=FABRIC_PROTECTION,
                           endpoint_impact=True, operational=fabric_output("vist-absent"),
                           spbm_operational=fabric_output("spbm-instance"), read_management=read_management,
                           management_addresses=addresses)
        assert plan.recovery_command == fabric.ISIS_ENABLE
        assert ("show mgmt interface vlan" in reads) == (binding_vlan == "4010")


@pytest.mark.parametrize("interface", [
    "interface GigabitEthernet 1/3",
    "interface loopback 1",
    "router vrf example",
])
def test_isis_isolation_refuses_overlaps_on_other_in_band_interfaces(interface):
    running = fabric_capture(extra=("mgmt oob", "ip address 192.0.2.1/24", "enable", "exit",
                                    interface, "ip address 192.0.2.20 255.255.255.0 0", "exit"))
    assert running.complete and not running.unparsed
    with pytest.raises(l2.Refused, match="fabric_engine_management_unverified"):
        fabric.require_isis_isolation(running, FABRIC_PROTECTION, management_reply, ("192.0.2.1", "192.0.2.2"))


def test_isis_isolation_requires_reader_when_admin_addresses_are_supplied():
    running = fabric_capture(extra=("mgmt oob", "ip address 192.0.2.1/24", "enable", "exit"))
    with pytest.raises(l2.Refused, match="fabric_engine_management_unverified"):
        fabric.require_isis_isolation(running, FABRIC_PROTECTION, management_addresses=("192.0.2.1", "192.0.2.2"))


@pytest.mark.parametrize("desired", ["yes", "no"])
def test_isis_toggle_with_management_vlan_binding_requires_oob(desired):
    config = capture(tail=("router isis", "exit", *(("router isis enable",) if desired == "no" else ()),
                           "mgmt vlan 4010", "enable", "exit", "vlan i-sid 4010 555",
                           "mgmt oob", "ip address 192.0.2.1/24", "enable", "exit"))
    evidence = dict(protection=FABRIC_PROTECTION, endpoint_impact=True,
                    operational=adjacency_result(0), read_management=management_reply)
    plan = fabric.plan(config, "isis", "global", "update", {"configured": desired},
                       management_addresses=("192.0.2.1", "192.0.2.2"), **evidence)
    assert plan.commands == (fabric.ISIS_ENABLE if desired == "yes" else fabric.ISIS_DISABLE,)
    with pytest.raises(l2.Refused, match="fabric_engine_management_unverified"):
        fabric.plan(config, "isis", "global", "update", {"configured": desired},
                    management_addresses=("192.0.2.1", "203.0.113.1"), **evidence)


@pytest.mark.parametrize(("changes", "reason"), [
    ({"peer-ip": "203.0.113.2"}, "peer_subnet_mismatch"),
    ({"peer-ip": "198.51.100.1"}, "peer_subnet_mismatch"),
    ({"peer-system-id": "02ff.0000.0010"}, "invalid_value"),
    ({"virtual-bmac": "01:00:5e:90:10:11"}, "invalid_value"),
])
def test_virtual_ist_refuses_invalid_peer(changes, reason):
    with pytest.raises(l2.Refused, match=reason):
        fabric.plan(fabric_capture(), "virtual-ist", "global", "create", VIST_VALUES | changes,
                    protection=FABRIC_PROTECTION, endpoint_impact=True, operational=fabric_output("vist-absent"),
                    spbm_operational=fabric_output("spbm-instance"))


def test_virtual_ist_refuses_down_partial_and_in_use():
    paired, output = fabric_capture("mlt-create", vist=True, smlt=True), fabric_output("vist-up")
    with pytest.raises(l2.Refused, match="resource_referenced"):
        fabric.plan(paired, "virtual-ist", "global", "delete", {}, protection=FABRIC_PROTECTION,
                    endpoint_impact=True, operational=output)
    for result in (fabric_output("vist-up", complete=False),
                   fabric_output("vist-up", stdout=output.stdout.replace(b"true     up", b"true     down")),
                   fabric_output("vist-up", stdout=output.stdout.replace(b"Up", b"MLT Table Sync In-progress"))):
        with pytest.raises(l2.Refused, match="virtual_ist_unverified"):
            fabric.snapshot(paired, "virtual-ist", "global", operational=result)


def test_vist_first_peer_returns_local_readback_until_strict_pair_verification():
    initial, first = fabric_capture(), fabric_capture(vist=True)
    plan = fabric.plan(initial, "virtual-ist", "global", "create", VIST_VALUES, protection=FABRIC_PROTECTION,
                       endpoint_impact=True, operational=fabric_output("vist-absent"),
                       spbm_operational=fabric_output("spbm-instance"))
    down = vist_down()
    assert fabric.verify_pair(first, plan, operational=down, allow_peer_pending=True) == fabric.PairReadback(
        "peer_pending", plan.after)
    with pytest.raises(l2.Refused, match="virtual_ist_unverified"):
        fabric.verify_pair(first, plan, operational=down)
    assert fabric.verify_pair(first, plan, operational=fabric_output("vist-up")) == fabric.PairReadback(
        "verified", plan.after)
    assert fabric.verify_pair(initial, plan, undo=True, operational=fabric_output("vist-absent")).status == "verified"
    with pytest.raises(l2.Refused, match="readback_mismatch"):
        fabric.verify_pair(fabric_capture(vist=True, extra=("ntp server 192.0.2.10",)), plan,
                           operational=down, allow_peer_pending=True)
    for rejected in (fabric_output("vist-absent"), fabric_output("vist-up", complete=False),
                     fabric_output("vist-up", stdout=down.stdout.replace(b"198.51.100.2", b"198.51.100.3"))):
        with pytest.raises(l2.Refused, match="virtual_ist_unverified"):
            fabric.verify_pair(first, plan, operational=rejected, allow_peer_pending=True)


def test_vist_second_peer_rechecks_baseline_then_both_peers_verify_strictly():
    options = dict(protection=FABRIC_PROTECTION, endpoint_impact=True,
                   spbm_operational=fabric_output("spbm-instance"))
    absent, up = fabric_output("vist-absent"), fabric_output("vist-up")
    second_up = fabric_output("vist-up", stdout=up.stdout.replace(b"198.51.100.2", b"198.51.100.1")
                              .replace(b"Slave", b"Master"))
    first_before, second_before = fabric_capture(), fabric_capture(second_peer=True)
    first_up, second_configured = fabric_capture(vist=True), fabric_capture(vist=True, second_peer=True)
    first_plan = fabric.plan(first_before, "virtual-ist", "global", "create", VIST_VALUES, operational=absent, **options)
    second_plan = fabric.plan(second_before, "virtual-ist", "global", "create", VIST_VALUES | {
        "peer-ip": "198.51.100.1", "peer-system-id": "02ff.0000.0010",
    }, operational=absent, **options)
    assert fabric.verify_pair(first_up, first_plan, operational=vist_down(), allow_peer_pending=True).status == "peer_pending"
    assert fabric.verify_pair(second_before, second_plan, undo=True, operational=absent).observation == second_plan.before
    assert fabric.verify_pair(first_up, first_plan, operational=up).status == "verified"
    assert fabric.verify_pair(second_configured, second_plan, operational=second_up).status == "verified"
    assert fabric.verify_pair(second_before, second_plan, undo=True, operational=absent).status == "verified"
    assert fabric.verify_pair(first_before, first_plan, undo=True, operational=absent).status == "verified"


def test_smlt_updates_and_inverts_only_the_existing_mlt_mode():
    standalone = fabric_capture("mlt-create", vist=True)
    paired = fabric_capture("mlt-create", vist=True, smlt=True)
    normal, split, up = fabric_output("smlt-standalone"), smlt_operational_up(), fabric_output("vist-up")
    options = dict(protection=FABRIC_PROTECTION, endpoint_impact=True, vist_operational=up)
    plan = fabric.plan(standalone, "smlt", "63", "update", {"configured": "yes"}, operational=normal, **options)
    assert plan.commands == ("interface mlt 63", "smlt", "exit")
    assert plan.inverse == ("interface mlt 63", "no smlt", "exit")
    assert plan.operational_readback == "show mlt 63 | no-more"
    assert plan.vist_readback == fabric.VIST_QUERY
    assert plan.peer_precondition == "Keep static member ports administratively shut down on both peers."
    assert l2.verify(fabric.snapshot, paired, plan, operational=split, vist_operational=up)
    assert l2.verify(fabric.snapshot, standalone, plan, undo=True, operational=normal, vist_operational=up)
    shared = normal.stdout.replace(b"MLT-63                LOCAL", b"MLT-63                LOC & REM")
    assert l2.verify(fabric.snapshot, standalone, plan, undo=True, vist_operational=up,
                     operational=fabric_output("smlt-standalone", stdout=shared))
    with pytest.raises(l2.Refused, match="smlt_unverified"):
        l2.verify(fabric.snapshot, standalone, plan, undo=True, vist_operational=up, operational=fabric_output(
            "smlt-standalone", stdout=shared.replace(b"NONE", b"LOCAL")))
    reverse = fabric.plan(paired, "smlt", "63", "update", {"configured": "no"}, operational=split, **options)
    assert (reverse.commands, reverse.inverse) == (plan.inverse, plan.commands)
    assert l2.verify(fabric.snapshot, standalone, reverse, operational=normal, vist_operational=up)
    with pytest.raises(l2.Refused, match="smlt_unverified"):
        l2.verify(fabric.snapshot, paired, plan, vist_operational=up, operational=fabric_output(
            "smlt-paired", stdout=split.stdout.replace(b"LOC & REM", b"LOCAL")))
    with pytest.raises(l2.Refused, match="unsupported_smlt"):
        l2.verify(fabric.snapshot, fabric_capture(vist=True), plan, operational=normal, undo=True)


@pytest.mark.parametrize("enabled", [False, True])
def test_smlt_refuses_no_change_from_the_running_config(enabled):
    config = fabric_capture("mlt-create", vist=True, smlt=enabled)
    with pytest.raises(l2.Refused, match="no_change"):
        fabric.plan(config, "smlt", "63", "update", {"configured": "yes" if enabled else "no"},
                    protection=FABRIC_PROTECTION, endpoint_impact=True)


def test_smlt_pending_requires_local_mode_and_vist_up_and_empty_pair_requires_no_data_path():
    before = fabric_capture("mlt-create", vist=True)
    after = fabric_capture("mlt-create", vist=True, smlt=True)
    up = fabric_output("vist-up")
    plan = fabric.plan(before, "smlt", "63", "update", {"configured": "yes"}, protection=FABRIC_PROTECTION,
                       endpoint_impact=True, operational=fabric_output("smlt-standalone"), vist_operational=up)
    paired = fabric_output("smlt-paired")
    for operational in (fabric_output("smlt-paired", stdout=paired.stdout.replace(b"LOC & REM", b"LOCAL")),
                        fabric_output("smlt-paired", stdout=paired.stdout.replace(b"NONE", b"LOCAL"))):
        assert fabric.verify_pair(after, plan, operational=operational, vist_operational=up,
                                  allow_peer_pending=True) == fabric.PairReadback("peer_pending", plan.after)
        with pytest.raises(l2.Refused, match="smlt_unverified"):
            fabric.verify_pair(after, plan, operational=operational, vist_operational=up)
    assert fabric.verify_pair(after, plan, operational=smlt_operational_up(), vist_operational=up).status == "verified"
    assert fabric.verify_pair(after, plan, operational=paired, vist_operational=up).status == "verified"
    with_members = fabric_capture("mlt-create", vist=True, smlt=True, extra=("mlt 63 member 1/3",))
    with pytest.raises(l2.Refused, match="smlt_unverified"):
        fabric.check_smlt_status(fabric.smlt_config(with_members, "63")[0], "63", paired)
    with pytest.raises(l2.Refused, match="readback_mismatch"):
        fabric.verify_pair(before, plan, operational=paired, vist_operational=up, allow_peer_pending=True)
    for vist_operational in (None, vist_down()):
        with pytest.raises(l2.Refused, match="virtual_ist_unverified"):
            fabric.verify_pair(after, plan, operational=paired, vist_operational=vist_operational,
                               allow_peer_pending=True)
        with pytest.raises(l2.Refused, match="virtual_ist_unverified"):
            l2.verify(fabric.snapshot, after, plan, operational=smlt_operational_up(), vist_operational=vist_operational)


def test_smlt_members_require_local_shutdown_and_isolation():
    args = ("mlt 63 member 1/3", "interface gigabitethernet 1/3")
    options = dict(protection=FABRIC_PROTECTION, endpoint_impact=True,
                   operational=fabric_output("smlt-standalone"), vist_operational=fabric_output("vist-up"))
    down = fabric_capture("mlt-create", vist=True, extra=(*args, "shutdown", "exit"))
    plan = fabric.plan(down, "smlt", "63", "update", {"configured": "yes"}, **options)
    assert plan.commands == ("interface mlt 63", "smlt", "exit")
    up = fabric_capture("mlt-create", vist=True, extra=(*args, "no shutdown", "exit"))
    with pytest.raises(l2.Refused, match="smlt_member_not_isolated"):
        fabric.plan(up, "smlt", "63", "update", {"configured": "yes"}, **options)
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        fabric.plan(down, "smlt", "63", "update", {"configured": "yes"}, **(options | {"endpoint_impact": False}))


@pytest.mark.parametrize(("selector", "reason"), [
    ("63", "virtual_ist_vlan_in_use"), ("63,64", "unsupported_smlt_members"), ("62-64", "unsupported_smlt_members"),
])
def test_smlt_refuses_to_use_the_ist_vlan_for_clients(selector, reason):
    config = fabric_capture("mlt-create", vist=True, extra=(f"vlan mlt 3993 {selector}",))
    with pytest.raises(l2.Refused, match=reason):
        fabric.plan(config, "smlt", "63", "update", {"configured": "yes"}, protection=FABRIC_PROTECTION,
                    endpoint_impact=True, operational=fabric_output("smlt-standalone"),
                    vist_operational=fabric_output("vist-up"))


def test_vist_requires_spbm_operational_evidence():
    with pytest.raises(l2.Refused, match="spbm_unverified"):
        fabric.plan(fabric_capture(), "virtual-ist", "global", "create", VIST_VALUES,
                    protection=FABRIC_PROTECTION, endpoint_impact=True, operational=fabric_output("vist-absent"))


def test_vlan_label_cannot_end_with_space():
    with pytest.raises(l2.Refused, match="invalid_value"):
        l2.plan(capture(), "vlan", "3993", "create", {"name": "Example "}, protection=PROTECTION)


def test_unmeasured_catalog_schema_before_shared_registration(monkeypatch):
    platform_path = profiles.resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles"
    paths = sorted(platform_path.glob("fabric-engine-*.json"))
    assert paths
    monkeypatch.setattr(profiles, "PLATFORMS", profiles.PLATFORMS + ("fabric_engine",))
    for path in paths:
        profile = profiles.parse_profile(json.loads(path.read_text(encoding="utf-8")))
        assert profile.platform == "fabric_engine"
        assert profile.measured is False
        assert profile.versions == ("9.3.1.0",)
        if profile.table == "virtual-ist":
            assert {name for name, attribute in profile.attributes.items() if attribute.update} == {"peer-ip", "vlan"}


def port_result(admin="up", *, link="down", complete=True):
    output = (FIXTURES / "port-state-up.txt").read_bytes()
    output = output.replace(b"1/3        up           down", b"1/3  " + admin.encode() + b"  " + link.encode())
    return SimpleNamespace(stdout=output, rc=0, complete=complete, refusal=None)


@pytest.mark.parametrize(("table", "key", "changes", "before", "after", "apply", "undo"), [
    ("vlan-membership", "3993:1/3", {"member": "yes"}, ("vlan", "port"), ("vlan", "vlan-member", "port"),
     ("vlan members add 3993 1/3 portmember",), ("vlan members remove 3993 1/3 portmember",)),
    ("mlt-member", "63:1/3", {"member": "yes"}, ("mlt-create", "mlt-interface", "port"),
     ("mlt-create", "mlt-member", "mlt-interface", "port"), ("mlt 63 member 1/3",), ("no mlt 63 member 1/3",)),
])
def test_one_isolated_membership(table, key, changes, before, after, apply, undo):
    initial = capture(*before)
    current = capture(*after)
    result = port_result()
    plan = l2.plan(initial, table, key, "create", changes, protection=PROTECTION, operational=result)
    assert (plan.commands, plan.inverse) == (apply, undo)
    assert plan.operational_readback == "show interfaces gigabitethernet state 1/3"
    assert l2.verify(l2.snapshot, current, plan, operational=result)
    assert l2.verify(l2.snapshot, initial, plan, undo=True, operational=result)
    undo_plan = l2.plan(current, table, key, "delete", {}, protection=PROTECTION, operational=result)
    assert (undo_plan.commands, undo_plan.inverse) == (undo, apply)


@pytest.mark.parametrize(("table", "changes", "after", "admin", "apply", "undo"), [
    ("interface", {"description": "G4 example"}, ("port-description",), "up",
     ('name "G4 example"',), ("no name",)),
    ("interface", {"admin-state": "down"}, (), "down", ("shutdown",), ("no shutdown",)),
    ("lacp", {"enabled": "yes", "key": "63"}, ("port-lacp",), "up",
     ("lacp key 63", "lacp enable"), ("no lacp enable", "default lacp key")),
])
def test_isolated_port_round_trip(table, changes, after, admin, apply, undo):
    initial = capture("port")
    plan = l2.plan(initial, table, "1/3", "update", changes, protection=PROTECTION, operational=port_result())
    assert plan.commands == ("interface gigabitethernet 1/3", *apply, "exit")
    assert plan.inverse == ("interface gigabitethernet 1/3", *undo, "exit")
    assert l2.verify(l2.snapshot, capture(*after), plan, operational=port_result(admin))
    assert l2.verify(l2.snapshot, initial, plan, undo=True, operational=port_result())
    with pytest.raises(l2.Refused, match="port_state_unverified"):
        l2.verify(l2.snapshot, capture(*after), plan, operational=port_result(admin, complete=False))
    with pytest.raises(l2.Refused, match="protected_resource"):
        l2.plan(initial, table, "1/3", "update", changes, protection=PROTECTION, operational=port_result(link="up"))


def test_ntp_default_and_disabled_are_distinct():
    key = "192.0.2.10"
    enabled = capture("ntp")
    disabled = capture("ntp", "ntp-disabled")
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        services.plan(enabled, "ntp-server", key, "update", {"enabled": "no"}, protection=PROTECTION)
    plan = services.plan(enabled, "ntp-server", key, "update", {"enabled": "no"}, protection=PROTECTION,
                         endpoint_impact=True)
    assert plan.commands == (f"no ntp server {key} enable",)
    assert plan.inverse == (f"ntp server {key} enable",)
    assert l2.verify(services.snapshot, disabled, plan)
    assert l2.verify(services.snapshot, enabled, plan, undo=True)


def cli_result(output, *, complete=True, refused=False):
    return SimpleNamespace(stdout=output, complete=complete, rc=int(refused),
                           refusal="device_cli_error" if refused else None)


def fixture_output(filename):
    return (FIXTURES / filename).read_bytes()


def without_row(output, marker):
    return b"\n".join(line for line in output.splitlines() if marker not in line)


def with_isolation(table, key):
    return l2.Protection(PROTECTION.isolated | {(table, key)}, PROTECTED, True)


@pytest.mark.parametrize("row", ['prompt "{}"', 'snmp-server name "{}"'])
def test_system_name_explicit_inverse_and_prompt_transition(row):
    next_name = fixture_output("system-name.txt")
    previous_name = next_name.replace(b"example-name", b"existing-name")
    initial = capture("vlan", tail=(row.format("existing-name"),))
    changed = capture("vlan", tail=(row.format("example-name"),))
    plan = services.plan(initial, "system-name", "global", "update", {"name": "example-name"},
                         protection=with_isolation("system-name", "global"), operational=cli_result(previous_name))
    assert plan.commands == ("snmp-server name example-name",)
    assert plan.inverse == ("snmp-server name existing-name",)
    assert plan.prompt_transition == ("existing-name", "example-name")
    assert plan.operational_readback == "show sys-info | include SysName"
    assert plan.requires_g7
    assert l2.verify(services.snapshot, changed, plan, operational=cli_result(next_name))
    assert l2.verify(services.snapshot, initial, plan, undo=True, operational=cli_result(previous_name))
    assert not l2.verify(services.snapshot, capture("vlan-renamed", tail=(row.format("example-name"),)),
                         plan, operational=cli_result(next_name))
    assert not l2.verify(services.snapshot, initial, plan, operational=cli_result(previous_name))
    with pytest.raises(l2.Refused, match="system_name_unverified"):
        services.snapshot(initial, "system-name", "global", operational=cli_result(previous_name + next_name))
    with pytest.raises(l2.Refused, match="system_name_unverified"):
        l2.verify(services.snapshot, initial, plan, operational=cli_result(next_name))

    execute_plan = plugin_host.xt_layer("adapter.fabric_engine_execution").execute_plan

    for undo in (False, True):
        with pytest.raises(l2.Refused, match="fabric_engine_g7_required"):
            execute_plan(object(), replace(plan, requires_g7=False), undo=undo)


def test_system_name_undo_removes_the_explicit_row_for_factory_default():
    next_name = fixture_output("system-name.txt")
    default_name = "5520-24T-FabricEngine"
    previous_name = next_name.replace(b"example-name", default_name.encode())
    initial = capture("vlan")
    changed = capture("vlan", tail=('prompt "example-name"',))
    plan = services.plan(initial, "system-name", "global", "update", {"name": "example-name"},
                         protection=with_isolation("system-name", "global"), operational=cli_result(previous_name))
    assert plan.inverse == ("default snmp-server name",)
    assert plan.prompt_transition == (default_name, "example-name")
    assert l2.verify(services.snapshot, changed, plan, operational=cli_result(next_name))
    assert not l2.verify(services.snapshot, initial, plan, operational=cli_result(next_name))
    assert l2.verify(services.snapshot, initial, plan, undo=True, operational=cli_result(previous_name))
    explicit = capture("vlan", tail=(f'prompt "{default_name}"',))
    assert not l2.verify(services.snapshot, explicit, plan, undo=True, operational=cli_result(previous_name))
    conflict = capture("vlan", tail=('prompt "example-name"', 'snmp-server name wrong-name'))
    with pytest.raises(l2.Refused, match="system_name_unverified"):
        l2.verify(services.snapshot, conflict, plan, operational=cli_result(next_name))


def test_snmp_host_default_authpriv_round_trip():
    key = "192.0.2.13"
    present = fixture_output("snmp-host.txt")
    absent = without_row(present, b"1234567890abcdef1234567890abcdef")
    principal = cli_result(fixture_output("snmp-users.txt"))
    host = "snmp-server host 192.0.2.13 v3 authPriv exampleusm"
    initial, updated = capture(), capture(tail=(host,))
    guard = with_isolation("snmp-host", key)
    plan = services.plan(initial, "snmp-host", key, "create", {"security-name": "exampleusm"},
                         protection=guard, operational=cli_result(absent), principal=principal)
    assert plan.commands == (host,)
    assert plan.inverse == ("no snmp-server host 192.0.2.13 v3 exampleusm",)
    assert l2.verify(services.snapshot, updated, plan, operational=cli_result(present))
    assert l2.verify(services.snapshot, initial, plan, undo=True, operational=cli_result(absent))
    assert not l2.verify(services.snapshot, initial, plan, operational=cli_result(absent))
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        services.plan(updated, "snmp-host", key, "delete", {}, protection=guard,
                      operational=cli_result(present), principal=principal)
    reverse = services.plan(updated, "snmp-host", key, "delete", {}, protection=guard, endpoint_impact=True,
                            operational=cli_result(present), principal=principal)
    assert (reverse.commands, reverse.inverse) == (plan.inverse, plan.commands)
    with pytest.raises(l2.Refused, match="unsupported_snmp_host"):
        services.snapshot(updated, "snmp-host", key, operational=cli_result(present.replace(b":162", b":1162")))


def test_legacy_snmp_host_does_not_expose_community():
    config = capture(tail=("snmp-server host 192.0.2.13 v2c exampleSensitive",))
    table = fixture_output("snmp-host.txt").replace(b"usm       exampleusm                       authPriv",
                                                   b"snmpv2c   exampleSensitive                 noAuthNoPriv")
    with pytest.raises(l2.Refused, match="unsupported_snmp_host") as refused:
        services.snapshot(config, "snmp-host", "192.0.2.13", operational=cli_result(table))
    assert "exampleSensitive" not in repr(refused.value)


def test_snmp_target_table_cannot_prove_simple_host_absence():
    data = fixture_output("snmp-host.txt")
    config = capture(tail=("snmp-server target-address example-target 192.0.2.13",))
    for readback in (data.partition(b"Target Params Configuration")[0],
                     without_row(data, b"1234567890abcdef1234567890abcdef")):
        with pytest.raises(l2.Refused, match="snmp_target_unverified"):
            services.snapshot(config, "snmp-host", "192.0.2.13", operational=cli_result(readback))


def test_snmp_user_creation_uses_two_hidden_credentials_and_proves_removal():
    present = fixture_output("snmp-users.txt")
    absent = without_row(present, b"exampleusm").replace(b"2 out of 2", b"1 out of 1")
    def reader(output):
        def run(command):
            assert command == "show snmp-server user | no-more"
            return cli_result(output)
        return SimpleNamespace(run=run)

    guard = with_isolation("snmpv3-user", "exampleusm")
    plan = accounts.plan_snmp_user(reader(absent), "exampleusm", "create", {"security-level": "authPriv"},
                                   protection=guard)
    assert plan.commands == ("snmp-server user exampleusm sha aes",)
    assert plan.inverse == ("no snmp-server user exampleusm",)
    assert tuple(slot for slot, _ in plan.credential_prompts) == ("authentication", "authentication",
                                                                 "privacy", "privacy")
    assert accounts.verify_snmp_user(reader(present), plan)
    assert accounts.verify_snmp_user(reader(absent), plan, undo=True)
    assert not accounts.verify_snmp_user(reader(present.replace(b"HMAC_SHA", b"HMAC_MD5")), plan)
    assert not accounts.verify_snmp_user(reader(present.replace(b"existing", b"different")), plan)
    with pytest.raises(l2.Refused, match="snmp_user_unverified"):
        accounts.verify_snmp_user(reader(present.replace(b"2 out of 2", b"2 out of 3")), plan)
    execute_plan = plugin_host.xt_layer("adapter.fabric_engine_execution").execute_plan

    assert plan.requires_g7
    for undo in (False, True):
        with pytest.raises(l2.Refused, match="fabric_engine_g7_required"):
            execute_plan(object(), plan, undo=undo)


def adjacency_result(count=2, *, complete=True, down=False):
    output = fixture_output("isis-adjacencies.txt")
    if count < 2:
        output = without_row(output, b"Port1/2")
        if count == 0:
            output = without_row(output, b"Port1/1")
        output = output.replace(b"2 out of 2", f"{count} out of {count}".encode())
    if down:
        output = output.replace(b"1 UP", b"1 DOWN", 1)
    return cli_result(output, complete=complete)


def test_isolated_isis_toggle_binds_confirmation_to_disable():
    term = ("router isis", "exit")
    enabled = capture(tail=(*term, "router isis enable"))
    disabled = capture(tail=term)
    guard = with_isolation("isis", "global")
    changes = {"configured": "no"}
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        fabric.plan(enabled, "isis", "global", "update", changes, protection=guard, operational=adjacency_result())
    plan = fabric.plan(enabled, "isis", "global", "update", changes, protection=guard, endpoint_impact=True,
                       operational=adjacency_result())
    assert plan.commands == ("no router isis enable",)
    assert plan.inverse == ("router isis enable",)
    assert plan.confirmation.command == plan.commands[0]
    assert plan.confirmation.question == "Do you want to continue (y/n) ?"
    assert plan.recovery_command == fabric.ISIS_ENABLE
    assert plan.operational_readback == "show isis adjacencies | no-more"
    assert l2.verify(fabric.snapshot, disabled, plan, operational=adjacency_result(0))
    assert l2.verify(fabric.snapshot, enabled, plan, undo=True, operational=adjacency_result())
    assert not l2.verify(fabric.snapshot, enabled, plan, undo=True, operational=adjacency_result(1))
    with pytest.raises(l2.Refused, match="isis_adjacencies_unverified"):
        l2.verify(fabric.snapshot, disabled, plan, operational=adjacency_result())

    changes = {"configured": "yes"}
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        fabric.plan(disabled, "isis", "global", "update", changes, protection=guard, operational=adjacency_result(0))
    activation = fabric.plan(disabled, "isis", "global", "update", changes, protection=guard, endpoint_impact=True,
                             operational=adjacency_result(0))
    assert l2.verify(fabric.snapshot, enabled, activation, operational=adjacency_result())
    assert l2.verify(fabric.snapshot, disabled, activation, undo=True, operational=adjacency_result(0))
    with pytest.raises(l2.Refused, match="isis_adjacencies_unverified"):
        l2.verify(fabric.snapshot, enabled, activation, operational=adjacency_result(down=True))


def test_spbm_trap_readback_requires_an_isolated_fabric_and_both_state_sources():
    rows = ("router isis", "exit", "router isis enable")
    initial = capture(tail=rows)
    updated = capture(tail=(rows[0], "spbm 1 lsdb-trap enable", *rows[1:]))
    enabled = fixture_output("spbm-instance.txt")
    disabled = enabled.replace(b"a.00.01  enable", b"a.00.01  disable")
    guard = l2.Protection(PROTECTION.isolated | {("spbm", "global"), ("isis", "global")}, PROTECTED, True)
    kwargs = {"protection": guard, "operational": cli_result(disabled), "adjacency": adjacency_result()}
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        fabric.plan(initial, "spbm", "global", "update", {"lsdb-trap": "yes"}, **kwargs)
    plan = fabric.plan(initial, "spbm", "global", "update", {"lsdb-trap": "yes"}, endpoint_impact=True, **kwargs)
    assert plan.commands == ("no router isis enable", "router isis", "spbm 1 lsdb-trap enable", "exit")
    assert plan.inverse[2] == "no spbm 1 lsdb-trap enable"
    assert plan.confirmation.command == plan.commands[0] == plan.inverse[0]
    assert plan.recovery_command == fabric.ISIS_ENABLE
    assert plan.adjacency_readback == "show isis adjacencies | no-more"
    assert l2.verify(fabric.snapshot, updated, plan, operational=cli_result(enabled), adjacency=adjacency_result())
    assert l2.verify(fabric.snapshot, initial, plan, undo=True, operational=cli_result(disabled),
                     adjacency=adjacency_result())
    for undo, config, output in ((False, updated, enabled), (True, initial, disabled)):
        assert not l2.verify(fabric.snapshot, config, plan, undo=undo, operational=cli_result(output),
                             adjacency=adjacency_result(1))
        for bad in (None, adjacency_result(down=True), adjacency_result(complete=False),
                    cli_result(without_row(fixture_output("isis-adjacencies.txt"), b"Port1/2"))):
            with pytest.raises(l2.Refused, match="isis_adjacencies_unverified"):
                l2.verify(fabric.snapshot, config, plan, undo=undo, operational=cli_result(output), adjacency=bad)
    with pytest.raises(l2.Refused, match="spbm_unverified"):
        l2.verify(fabric.snapshot, updated, plan, operational=cli_result(disabled), adjacency=adjacency_result())


@pytest.mark.parametrize("undo", [False, True])
@pytest.mark.parametrize("failure", [None, "refusal", "timeout", "recovery"])
def test_spbm_recovers_isis_on_each_execution_path(undo, failure):
    execute_plan = plugin_host.xt_layer("adapter.fabric_engine_execution").execute_plan

    enabled = fixture_output("spbm-instance.txt")
    disabled = enabled.replace(b"a.00.01  enable", b"a.00.01  disable")
    guard = l2.Protection(PROTECTION.isolated | {("spbm", "global"), ("isis", "global")}, PROTECTED, True)
    initial = capture(tail=("router isis", "exit", "router isis enable"))
    plan = fabric.plan(initial, "spbm", "global", "update", {"lsdb-trap": "yes"}, protection=guard,
                       endpoint_impact=True, operational=cli_result(disabled), adjacency=adjacency_result())
    expected = plan.inverse if undo else plan.commands
    assert plan.recovery_command == "router isis enable"

    class Transport:
        calls = []

        def run_config(self, command, *, confirmation):
            self.calls.append(command)
            assert confirmation == (plan.confirmation if command == expected[0] else None)
            if command == expected[2] and failure == "timeout":
                raise TimeoutError
            return cli_result(b"", refused=(command == expected[2] and failure == "refusal"))

        def recover_config(self, command):
            self.calls.append(command)
            return cli_result(b"", complete=failure != "recovery")

    transport = Transport()
    if failure == "timeout":
        with pytest.raises(TimeoutError):
            execute_plan(transport, plan, undo=undo)
    elif failure:
        reason = "command" if failure == "refusal" else "recovery"
        with pytest.raises(l2.Refused, match=f"fabric_engine_{reason}_failed"):
            execute_plan(transport, plan, undo=undo)
    else:
        execute_plan(transport, plan, undo=undo)
    sent = expected[:3] if failure in ("refusal", "timeout") else expected
    assert transport.calls == [*sent, plan.recovery_command]


def test_bgp_peer_uses_mode_and_preserves_existing_router_process():
    key = "198.51.100.2"
    process = "router bgp 64512 enable"
    context = ("router bgp", f"neighbor {key} remote-as 64513")
    initial = capture(tail=(process,))
    enabled = capture(tail=(process, *context, f"neighbor {key} enable", "exit"))
    disabled = capture(tail=(process, *context, "exit"))
    summary = fixture_output("bgp-summary.txt")
    inactive = summary.replace(b"Established", b"Idle")
    absent = without_row(summary, key.encode()).replace(b"neighbors: 1", b"neighbors: 0")
    guard = with_isolation("bgp-neighbor", key)
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        l3.plan(initial, "bgp-neighbor", key, "create", {"enabled": "yes", "remote-as": "64513"},
                protection=guard, operational=cli_result(absent))
    dormant = l3.plan(initial, "bgp-neighbor", key, "create", {"enabled": "no", "remote-as": "64513"},
                      protection=guard, operational=cli_result(absent))
    assert l2.verify(l3.snapshot, disabled, dormant, operational=cli_result(inactive))
    plan = l3.plan(initial, "bgp-neighbor", key, "create", {"enabled": "yes", "remote-as": "64513"},
                   protection=guard, endpoint_impact=True, operational=cli_result(absent))
    assert plan.commands == ("router bgp", f"neighbor {key}", f"neighbor {key} remote-as 64513",
                             f"neighbor {key} enable", "exit")
    assert plan.inverse == ("router bgp", f"no neighbor {key}", "exit")
    assert l2.verify(l3.snapshot, enabled, plan, operational=cli_result(summary))
    assert l2.verify(l3.snapshot, initial, plan, undo=True, operational=cli_result(absent))
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        l3.plan(enabled, "bgp-neighbor", key, "update", {"enabled": "no"},
                protection=guard, operational=cli_result(summary))
    toggle = l3.plan(enabled, "bgp-neighbor", key, "update", {"enabled": "no"},
                     protection=guard, operational=cli_result(summary), endpoint_impact=True)
    assert toggle.commands == ("router bgp", f"no neighbor {key} enable", "exit")
    assert l2.verify(l3.snapshot, disabled, toggle, operational=cli_result(inactive))
    assert l2.verify(l3.snapshot, enabled, toggle, undo=True, operational=cli_result(summary))
    with pytest.raises(l2.Refused, match="endpoint_impact_required"):
        l3.plan(disabled, "bgp-neighbor", key, "update", {"enabled": "yes"},
                protection=guard, operational=cli_result(inactive))
    activation = l3.plan(disabled, "bgp-neighbor", key, "update", {"enabled": "yes"},
                         protection=guard, endpoint_impact=True, operational=cli_result(inactive))
    assert activation.commands == toggle.inverse
    assert l2.verify(l3.snapshot, enabled, activation, operational=cli_result(summary))
    with pytest.raises(l2.Refused, match="bgp_neighbor_unverified"):
        l2.verify(l3.snapshot, disabled, toggle, operational=cli_result(summary))


def test_ospf_interface_round_trip_preserves_area_type_and_ipv4():
    base = (*ROWS["ip-interface"][:-1], "ip ospf network p2p")
    initial = capture("vlan", "vlan-binding", tail=(*base, "exit", "router ospf enable"))
    changed = capture("vlan", "vlan-binding", tail=(*base, "ip ospf enable", "exit", "router ospf enable"))
    guard = l2.Protection(PROTECTION.isolated | {("ospf-interface", "3993"), ("ospf-area", "0.0.0.0")},
                          PROTECTED, True)
    plan = l3.plan(initial, "ospf-interface", "3993", "update", {"enabled": "yes"},
                   protection=guard, endpoint_impact=True)
    assert plan.commands == ("interface vlan 3993", "ip ospf enable", "exit")
    assert plan.inverse == ("interface vlan 3993", "no ip ospf enable", "exit")
    assert plan.confirmation.command == plan.commands[1]
    assert plan.confirmation.question == "Do you wish to continue with this configuration? (y/n) ?"
    assert l2.verify(l3.snapshot, changed, plan)
    assert l2.verify(l3.snapshot, initial, plan, undo=True)
    assert not l2.verify(l3.snapshot, initial, plan)
    other_vrf = capture("vlan", "vlan-binding", tail=(*base, "vrf example", "exit", "router ospf enable"))
    with pytest.raises(l2.Refused, match="unsupported_ospf_interface"):
        l3.plan(other_vrf, "ospf-interface", "3993", "update", {"enabled": "yes"},
                protection=guard, endpoint_impact=True)


def test_registry_loads_fabric_engine_domains_and_paired_profiles():
    registered = {table: descriptor for (platform, table), descriptor in profiles.load_profiles().items()
                  if platform == "fabric_engine"}
    domains = tuple(profiles.fabric_engine_domains())
    assert set(domains) == {l2, l3, fabric, services, accounts}
    assert set(registered) == {"startup-config", *(table for domain in domains for table in domain.ADMIN_PROFILES)}
    for domain in domains:
        for table, operations in domain.ADMIN_LIVE_OPERATIONS.items():
            assert set(operations) <= set(registered[table].ops)
            assert profiles.fabric_engine_domain(table) is domain
    assert fabric.PAIR_PROFILES <= registered.keys()


class AccountTransport:
    def __init__(self, account, *, complete=True, enhanced=False):
        self.account = account
        self.complete = complete
        self.flags = f"flags enhancedsecure-mode {'true' if enhanced else 'false'}\n".encode()

    def run(self, command):
        if command == "show boot config flags":
            return SimpleNamespace(stdout=self.flags, complete=True, rc=0, refusal=None)
        assert command == "show cli username example-reader"
        return SimpleNamespace(stdout=self.account, complete=self.complete, rc=0, refusal=None)


def test_one_read_only_account_uses_hidden_prompts_and_independent_readback():
    key = "example-reader"
    guard = l2.Protection(PROTECTION.isolated | {("local-account", key)}, PROTECTED, True)
    absent = AccountTransport(b"Username does not exit\n")
    output = (FIXTURES / "account-present.txt").read_bytes()
    present = AccountTransport(output)
    plan = accounts.plan(absent, key, "create", {"role": "ro"}, protection=guard)
    assert plan.commands == ("username add example-reader level ro enable",)
    assert plan.inverse == ("no username example-reader",)
    assert plan.confirmation.command == plan.inverse[-1]
    assert plan.credential_prompts == ("Enter password :", "Re-enter password :")
    assert accounts.verify(present, plan, independent_login=True)
    assert not accounts.verify(present, plan, independent_login=False)
    assert accounts.verify_state(present, plan)
    assert accounts.verify_state(absent, plan, undo=True)
    with pytest.raises(l2.Refused, match="account_exists"):
        accounts.plan(present, key, "create", {"role": "ro"}, protection=guard)
    with pytest.raises(l2.Refused, match="account_read_unverified"):
        accounts.verify(AccountTransport(output, complete=False), plan, independent_login=True)
    with pytest.raises(l2.Refused, match="unsupported_security_mode"):
        accounts.verify(AccountTransport(output, enhanced=True), plan, independent_login=True)
    with pytest.raises(l2.Refused, match="protected_resource"):
        accounts.plan(absent, "rwa", "create", {"role": "ro"}, protection=guard)

    fabric_engine_admin = plugin_host.xt_layer("plan.fabric_engine_admin")

    class LoginAccess:
        def __init__(self, authenticated):
            self.authenticated = authenticated
            self.attempted = False

        def fabric_engine_account_login(self, login, password):
            assert (login, password) == (key, "example-password")
            self.attempted = True
            return self.authenticated

    change = SimpleNamespace(domain_plan=plan, reverse=False)
    for authenticated in (False, True):
        access = LoginAccess(authenticated)
        assert fabric_engine_admin.admin_verify(
            present, None, change, access=access, secrets={"password": "example-password"}
        ) is authenticated
        assert access.attempted
    change.reverse = True
    assert fabric_engine_admin.admin_verify(absent, None, change, access=None, secrets=None)
    assert fabric_engine_admin.verify_account_recovery(
        present, "local-account", fabric_engine_admin.inverse_data(change), reverse=True
    )


@pytest.mark.parametrize("table", ["local-account", "snmpv3-user"])
def test_execute_account_plan_and_inverse_without_a_table_field(table):
    execute_plan = plugin_host.xt_layer("adapter.fabric_engine_execution").execute_plan

    key = "example-reader" if table == "local-account" else "exampleusm"
    protection = with_isolation(table, key)
    if table == "local-account":
        plan = accounts.plan(AccountTransport(b"Username does not exit\n"), key, "create", {"role": "ro"},
                             protection=protection)
        credentials = {"password": "example-password"}
    else:
        present = fixture_output("snmp-users.txt")
        absent = without_row(present, b"exampleusm").replace(b"2 out of 2", b"1 out of 1")
        reader = SimpleNamespace(run=lambda _: cli_result(absent))
        plan = accounts.plan_snmp_user(reader, key, "create", {"security-level": "authPriv"}, protection=protection)
        credentials = {"authentication": "example-auth", "privacy": "example-priv"}
    calls = []

    def run(command, chosen_plan, *, undo, credentials, confirmation):
        assert chosen_plan is plan
        calls.append((command, undo, credentials, confirmation))
        return cli_result(b"")

    transport = SimpleNamespace(run_interactive_config=run, finish_config=lambda: calls.append("finish"))
    execute_plan(transport, plan, credentials=credentials)
    execute_plan(transport, plan, undo=True)
    assert [call[:3] if call != "finish" else call for call in calls] == [
        *((command, False, credentials) for command in plan.commands), "finish",
        *((command, True, None) for command in plan.inverse), "finish",
    ]


@pytest.mark.parametrize("platform", ["exos", "fabric_engine"])
def test_extreme_profile_accepts_updatable_secret_ref(platform):
    # Exercise the parser with the same attribute schema on both platforms.
    path = profiles.resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles" / "exos-account.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["platform"] = platform
    data["measured"] = False
    del data["measured_evidence"]
    attribute = profiles.parse_profile(data).attributes["password-ref"]
    assert attribute.type == "secret-ref"
    assert attribute.update
