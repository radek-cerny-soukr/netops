"""Cisco routing plans, guarded execution and soft-refresh evidence."""
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from conftest import request_bytes
from fake_cisco_routing import FakeCiscoRouting
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from test_ios import make_runtime
from netops_admin import engine, execute, plugin_host, prediction, profiles
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from netops_core.plugins.cs.adapter import exec_ios as ios_adapter, exec_nxos as nxos_adapter

cisco_bgp_profiles = plugin_host.cisco_layer("plan.cisco_bgp_profiles")
cisco_routing = plugin_host.cisco_layer("plan.cisco_routing")
exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")

HERE = Path(__file__).parent
HELPER_FIXTURES = HERE.parents[1] / "netops-helper/tests/fixtures/real"
BGP_DETAIL = HELPER_FIXTURES / "cisco_xe/iolxe_17.18.2_xe_routing_populated/bgp_neighbor.out"
NODES = {"ios": "iosv", "iosxe": "iolxe"}


def request(table, key, changes=None, *, op="create", impact=False):
    return parse_request(request_bytes(table=table, key=key, changes=changes or {}, op=op,
                                       **({"endpoint_impact": key} if impact else {})))


def add(text, platform, commands):
    if platform != "nxos":
        before, end = text.rsplit("\nend", 1)
        return before + "\n!\n" + commands + "\n!\nend" + end
    return text.rstrip() + "\n\n" + commands + "\n"


@pytest.fixture(params=("ios", "iosxe", "nxos"))
def platform_config(request):
    platform = request.param
    new_interface = "Ethernet1/48" if platform == "nxos" else "Loopback651"
    nxos = platform == "nxos"
    fake = FakeNxos() if nxos else FakeIos(NODES[platform])
    text = fake.snapshot()
    if nxos:
        text = re.sub(r"^interface Ethernet1/48\n(?: +[^\n]*\n)*", "", text, flags=re.M)
        config = """feature bgp
feature eigrp
feature hsrp
feature vrrp
feature pbr
interface Ethernet1/48
  no switchport
  ip address 198.51.100.5/30
router bgp 65150
  address-family ipv4 unicast
    network 203.0.113.201/32
router eigrp 370
  router-id 203.0.113.201
ip access-list Transit
  10 permit ip any any"""
    else:
        text = text.replace("198.51.100.", "203.0.113.")
        config = """interface Loopback651
 ip address 198.51.100.5 255.255.255.252
!
router bgp 65150
 no bgp default ipv4-unicast
 address-family ipv4
  network 203.0.113.201 mask 255.255.255.255
 exit-address-family
!
router eigrp 370
 eigrp router-id 203.0.113.201
!
ip access-list extended Transit
 permit ip any any"""
    return platform, fake.firmware, add(text, platform, config), new_interface


def planned(platform, firmware, text, table, key, changes=None, impact=False, protected=None, op="create"):
    return engine.build_plan(platform, text.encode(), request(table, key, changes, op=op, impact=impact),
                             firmware=firmware, protected=protected)


def roundtrip(platform, firmware, text, table, key, changes, *, write, undo, added, impact=False):
    plan = planned(platform, firmware, text, table, key, changes, impact)
    assert plan["commands"] == ["configure terminal", *write, "end"]
    assert plan["inverse"] == ["configure terminal", *undo, "end"]
    fake = FakeCiscoRouting(platform, text)
    before = fake.config()
    assert engine.verify(plan, fake.snapshot().encode(), "before")["result"] == "match"
    assert fake.apply(plan["commands"]) == len(plan["commands"])
    after = fake.snapshot()
    assert fake.config() == before | set(added)
    verdict = engine.verify(plan, after.encode(), "after")
    assert verdict["result"] == "match", verdict["differences"]
    assert engine.verify(plan, prediction.snapshot_after(text, plan).encode(), "after")["result"] == "match"
    inverse = planned(platform, firmware, after, table, key, op="delete", impact=impact)
    assert plan["inverse"] == inverse["commands"]
    fake.apply(inverse["commands"])
    assert fake.config() == before
    assert engine.verify(plan, fake.snapshot().encode(), "before")["result"] == "match"
    return after, plan


def ospf_process(platform, firmware, text):
    router = "router ospf 530"
    identity = "router-id 203.0.113.201"
    return roundtrip(platform, firmware, text, "ospf-process", "530", {"router-id": "203.0.113.201"},
                     write=[router, identity], undo=["no " + router], added=[(router,), (router, identity)])


def ospf_interface(platform, firmware, text, interface):
    port, router = "interface " + interface, "router ospf 530"
    area = "ip router ospf 530 area 0.0.0.0" if platform == "nxos" else "ip ospf 530 area 0.0.0.0"
    cost = "ip ospf cost 35"
    if platform == "nxos":
        passive = "ip ospf passive-interface"
        write = [port, area, cost, passive]
        undo = [port, "default " + passive, "no ip ospf cost", "no " + area]
        added = [(port, passive)]
    else:
        passive = "passive-interface " + interface
        write = [port, area, cost, "exit", router, passive]
        undo = [router, "no " + passive, "exit", port, "no ip ospf cost", "no " + area]
        added = [(router, passive)]
    return roundtrip(platform, firmware, text, "ospf-interface", "530:" + interface,
                     {"area": "0.0.0.0", "cost": "35", "passive": "enabled"}, impact=True,
                     write=write, undo=undo, added=[*added, (port, area), (port, cost)])


def test_igp_plan_scope_and_undo(platform_config):
    platform, firmware, text, interface = platform_config
    after, plan = ospf_process(platform, firmware, text)
    changed, _ = ospf_interface(platform, firmware, after, interface)
    assert engine.verify(plan, changed.encode(), "after")["result"] == "mismatch"
    with pytest.raises(Rejected, match="detach|unmanaged configuration"):
        planned(platform, firmware, changed, "ospf-process", "530", op="delete", impact=True)
    router = "router eigrp 531"
    identity = ("router-id" if platform == "nxos" else "eigrp router-id") + " 203.0.113.201"
    roundtrip(platform, firmware, text, "eigrp-process", "531", {"router-id": "203.0.113.201"},
              write=[router, identity], undo=["no " + router], added=[(router,), (router, identity)])
    if platform == "nxos":
        context, binding, passive = "interface " + interface, "ip router eigrp 370", "ip passive-interface eigrp 370"
    else:
        context = "router eigrp 370"
        binding, passive = "network 198.51.100.5 0.0.0.0", "passive-interface " + interface
    roundtrip(platform, firmware, text, "eigrp-interface", f"370:{interface}",
              {"enabled": "enabled", "passive": "enabled"}, impact=True,
              write=[context, binding, passive], undo=[context, "no " + passive, "no " + binding],
              added=[(context, binding), (context, passive)])


@pytest.mark.parametrize("table,key,changes,command,reply", [
    ("bgp-network", "65150:203.0.113.202/32", {"advertise": "enabled"},
     ("show ip bgp summary", "show bgp ipv4 unicast summary"), "BGP router identifier 203.0.113.201"),
    ("ospf-process", "530", {"router-id": "203.0.113.201"},
     ("show ip ospf neighbor", "show ip ospf neighbors"), "Neighbor ID"),
    ("route-map", "ImportLab:permit:10", {"local-preference": "150"},
     ("show route-map", "show route-map"), ""),
])
def test_e10_preview_prechecks_and_operational_readback(platform_config, monkeypatch, table, key, changes, command, reply):
    platform, firmware, text, _ = platform_config
    is_nxos = platform == "nxos"
    if table == "ospf-process" and is_nxos:
        text = add(text, platform, "feature ospf")
    plan = planned(platform, firmware, text, table, key, changes, impact=table == "bgp-network")
    transport = FakeCiscoRouting(platform, text)
    queries = []

    def check_query_status(query):
        queries.append(query)
        return 0, reply

    access = SimpleNamespace(snapshot=transport.snapshot, check_query_status=check_query_status)
    device = SimpleNamespace(platform=platform)
    adapter = exec_nxos if is_nxos else exec_ios
    monkeypatch.setattr(nxos_adapter if is_nxos else ios_adapter, "routing_management", lambda *args: None)
    assert adapter.plan_prechecks(access, device, plan, text) == []
    assert adapter.observe(access, plan) == plan["predicted"]["before"]
    transport.apply(plan["commands"])
    assert adapter.observe(access, plan) == plan["predicted"]["after"] == changes
    assert queries == [command[int(is_nxos)]] * 3


def test_operational_skips_unregistered_tables():
    cisco_routing.operational(object(), "ios", None, "static-route", "203.0.113.0/24", None)


@pytest.mark.parametrize("role", ("router", "switch"))
def test_iosxe_ip_sla_statistics_preflight(role, monkeypatch):
    transport = FakeIos("iolxe")
    text = add(transport.snapshot().replace("198.51.100.", "203.0.113."), "iosxe",
               "interface Loopback651\n ip address 198.51.100.5 255.255.255.252")
    plan = planned("iosxe", transport.firmware, text, "ip-sla", "51",
                   {"destination": "198.51.100.6", "frequency": "10", "schedule": "enabled"}, impact=True)
    fixture = HELPER_FIXTURES / "cisco_xe/iolxe_17.18.2_xe_health" / f"iol-xe-{role}-ro-ip_sla_statistics.out"
    queries = []

    def check_query_status(command):
        queries.append(command)
        return 0, fixture.read_text(encoding="utf-8")

    access = SimpleNamespace(check_query_status=check_query_status)
    monkeypatch.setattr(ios_adapter, "routing_management", lambda *args: None)
    assert exec_ios.plan_prechecks(access, SimpleNamespace(platform="iosxe"), plan, text) == []
    assert queries == ["show ip sla statistics"]


@pytest.mark.parametrize("platform", ("ios", "iosxe"))
def test_ip_sla_explicit_default_matches_running_configuration(platform):
    transport = FakeIos(NODES[platform])
    text = add(transport.snapshot().replace("198.51.100.", "203.0.113."), platform,
               "interface Loopback651\n ip address 198.51.100.1 255.255.255.252")
    plan = planned(platform, transport.firmware, text, "ip-sla", "98",
                   {"destination": "198.51.100.2", "frequency": "60", "schedule": "enabled"}, impact=True)
    fixture = HERE / "fixtures/cisco_ip_sla/iosxe-default-frequency.conf"
    running = add(text, platform, fixture.read_text(encoding="utf-8").strip())
    assert engine.verify(plan, running.encode(), "after")["result"] == "match"
    assert "frequency 60" not in plan["commands"]


def test_bgp_dependencies_scope_and_undo(platform_config):
    platform, firmware, text, interface = platform_config
    args = {"remote-as": "65151", "activate": "enabled", "route-map-in": "ImportLab"}
    with pytest.raises(Rejected, match="route-map"):
        planned(platform, firmware, text, "bgp-neighbor", "65150:198.51.100.6", args, True)
    prefix = "ip prefix-list Imports seq 10 permit 203.0.113.200/32"
    text, _ = roundtrip(platform, firmware, text, "ip-prefix-list", "Imports:10",
                        {"action": "permit", "prefix": "203.0.113.200/32"},
                        write=[prefix], undo=["no ip prefix-list Imports seq 10" if platform == "nxos" else "no " + prefix],
                        added=[(prefix,)])
    route_map, match = "route-map ImportLab permit 10", "match ip address prefix-list Imports"
    text, _ = roundtrip(platform, firmware, text, "route-map", "ImportLab:permit:10", {"prefix-list": "Imports"},
                        write=[route_map, match], undo=["no " + route_map],
                        added=[(route_map,), (route_map, match)])
    with pytest.raises(Rejected, match="consumers"):
        planned(platform, firmware, text, "ip-prefix-list", "Imports:10", op="delete")
    router = "router bgp 65150"
    if platform == "nxos":
        family, network = "address-family ipv4 unicast", "network 203.0.113.202/32"
    else:
        family, network = "address-family ipv4", "network 203.0.113.202 mask 255.255.255.255"
    text, _ = roundtrip(platform, firmware, text, "bgp-network", "65150:203.0.113.202/32",
                        {"advertise": "enabled"}, impact=True, write=[router, family, network],
                        undo=[router, family, "no " + network], added=[(router, family, network)])
    with pytest.raises(Rejected) as exc:
        planned(platform, firmware, text, "bgp-neighbor", "65150:198.51.100.6", args, True,
                {"interface": [interface.lower()]})
    assert exc.value.reason_codes == ["port_protected"]
    neighbor = "neighbor 198.51.100.6"
    if platform == "nxos":
        remote, policy = "remote-as 65151", "route-map ImportLab in"
        write = [router, neighbor, remote, family, policy]
        undo = [router, "no " + neighbor]
        added = [(router, neighbor), (router, neighbor, remote),
                 (router, neighbor, family), (router, neighbor, family, policy)]
    else:
        remote, activate, policy = (neighbor + " " + suffix for suffix in
                                    ("remote-as 65151", "activate", "route-map ImportLab in"))
        write = [router, remote, family, activate, policy]
        undo = [router, family, "no " + policy, "no " + activate, "exit-address-family", "no " + neighbor]
        added = [(router, remote), (router, family, activate), (router, family, policy)]
    bound, peer = roundtrip(platform, firmware, text, "bgp-neighbor", "65150:198.51.100.6", args,
                            impact=True, write=write, undo=undo, added=added)
    with pytest.raises(Rejected, match="consumers"):
        planned(platform, firmware, bound, "route-map", "ImportLab:permit:10", op="delete")
    with pytest.raises(Rejected) as exc:
        planned(platform, firmware, bound, "bgp-neighbor", peer["key"], {"route-map-in": None}, op="update")
    assert exc.value.reason_codes == ["endpoint_impact_required"]


def test_pbr_and_tracking(platform_config):
    platform, firmware, text, interface = platform_config
    route_map, match, hop = "route-map RouteTransit permit 10", "match ip address Transit", "set ip next-hop 198.51.100.6"
    text, _ = roundtrip(platform, firmware, text, "route-map", "RouteTransit:permit:10",
                        {"access-list": "Transit", "next-hop": "198.51.100.6"},
                        write=[route_map, match, hop], undo=["no " + route_map],
                        added=[(route_map,), (route_map, match), (route_map, hop)])
    port, policy = "interface " + interface, "ip policy route-map RouteTransit"
    roundtrip(platform, firmware, text, "policy-route-interface", interface,
              {"route-map": "RouteTransit"}, impact=True, write=[port, policy],
              undo=[port, "no " + policy], added=[(port, policy)])
    track = f"track 41 interface {interface} line-protocol"
    text, _ = roundtrip(platform, firmware, text, "interface-track", "41", {"interface": interface}, impact=True,
                        write=[track], undo=["no track 41"], added=[(track,)])
    for protocol in ("hsrp", "vrrp"):
        changes = {"virtual-ip": "198.51.100.6", "priority": "110", "track": "41", "decrement": "20"}
        nxos = platform == "nxos"
        group = ("standby" if protocol == "hsrp" and not nxos else protocol) + " 27"
        stem = "" if nxos else group + " "
        address = stem + ("address" if nxos and protocol == "vrrp" else "ip") + " 198.51.100.6"
        priority, tracking = stem + "priority 110", stem + "track 41 decrement 20"
        values = [address, priority, tracking]
        if platform == "nxos" and protocol == "vrrp":
            changes["activate"] = "enabled"
            values.append("no shutdown")
        if nxos:
            write, undo = [port, group, *values], [port, "no " + group]
            added = [(port, group), *((port, group, value) for value in values)]
        else:
            write, undo = [port, *values], [port, "no " + stem + "track 41", "no " + stem + "priority", "no " + address]
            added = [(port, value) for value in values]
        tracked, _ = roundtrip(platform, firmware, text, protocol, interface + ":27", changes, impact=True,
                               write=write, undo=undo, added=added)
        with pytest.raises(Rejected, match="consumers"):
            planned(platform, firmware, tracked, "interface-track", "41", impact=True, op="delete")
    if platform != "nxos":
        sla, destination, frequency = "ip sla 51", "icmp-echo 198.51.100.6", "frequency 10"
        schedule = "ip sla schedule 51 life forever start-time now"
        text, _ = roundtrip(platform, firmware, text, "ip-sla", "51",
                            {"destination": "198.51.100.6", "frequency": "10", "schedule": "enabled"}, impact=True,
                            write=[sla, destination, frequency, "exit", schedule],
                            undo=["no ip sla schedule 51", "no " + sla],
                            added=[(sla,), (sla, destination), (sla, frequency), (schedule,)])
        tracked_sla = "track 52 ip sla 51 reachability"
        text, _ = roundtrip(platform, firmware, text, "ip-sla-track", "52", {"sla": "51"}, impact=True,
                            write=[tracked_sla], undo=["no track 52"], added=[(tracked_sla,)])
        static = "ip route 203.0.113.202 255.255.255.255 198.51.100.6 200 track 52"
        roundtrip(platform, firmware, text, "tracked-static-route", "203.0.113.202/32:198.51.100.6",
                  {"distance": "200", "track": "52"}, impact=True,
                  write=[static], undo=["no " + static], added=[(static,)])


def test_update_and_inverse_keep_unrelated_ospf_interface_settings(platform_config):
    platform, firmware, text, interface = platform_config
    after, _ = ospf_process(platform, firmware, text)
    key = f"530:{interface}"
    attached, _ = ospf_interface(platform, firmware, after, interface)
    update = planned(platform, firmware, attached, "ospf-interface", key, {"cost": "55"}, impact=True, op="update")
    port = "interface " + interface
    assert update["commands"] == ["configure terminal", port, "ip ospf cost 55", "end"]
    assert update["inverse"] == ["configure terminal", port, "ip ospf cost 35", "end"]
    fake = FakeCiscoRouting(platform, attached)
    before = fake.config()
    fake.apply(update["commands"])
    assert fake.config() == before - {(port, "ip ospf cost 35")} | {(port, "ip ospf cost 55")}
    changed = fake.snapshot()
    assert engine.verify(update, changed.encode(), "after")["result"] == "match"
    inverse = planned(platform, firmware, changed, "ospf-interface", key, {"cost": "35"}, impact=True, op="update")
    assert inverse["commands"] == update["inverse"]
    fake.apply(inverse["commands"])
    assert fake.config() == before
    assert engine.verify(update, fake.snapshot().encode(), "before")["result"] == "match"


@pytest.mark.parametrize("platform", ("ios", "iosxe"))
@pytest.mark.parametrize("family", ("router", "address-family"))
def test_bgp_classful_advertisement_identity(platform, family):
    fake = FakeIos(NODES[platform])
    router = "router bgp 65150"
    context = (router,) if family == "router" else (router, "address-family ipv4")
    header = router if family == "router" else router + "\n address-family ipv4"
    key = "65150:192.0.2.0/24"
    implicit = "network 192.0.2.0"
    explicit = implicit + " mask 255.255.255.0"
    base = fake.snapshot()
    implicit_config = add(base, platform, header + "\n" + " " * len(context) + implicit)
    with pytest.raises(Rejected, match="already used"):
        planned(platform, fake.firmware, implicit_config, "bgp-network", key, {"advertise": "enabled"}, True)
    with pytest.raises(Rejected, match="conflicting"):
        planned(platform, fake.firmware, implicit_config, "bgp-network", key, impact=True, op="delete")

    specific = "network 192.0.2.0 mask 255.255.255.128"
    roundtrip(platform, fake.firmware, implicit_config, "bgp-network", "65150:192.0.2.0/25",
              {"advertise": "enabled"}, impact=True, write=[*context, specific],
              undo=[*context, "no " + specific], added=[(*context, specific)])

    explicit_config = add(base, platform, header + "\n" + " " * len(context) + explicit)
    with pytest.raises(Rejected, match="already used"):
        planned(platform, fake.firmware, explicit_config, "bgp-network", key, {"advertise": "enabled"}, True)
    deletion = planned(platform, fake.firmware, explicit_config, "bgp-network", key, impact=True, op="delete")
    assert deletion["commands"] == ["configure terminal", *context, "no " + explicit, "end"]
    assert deletion["inverse"] == ["configure terminal", *context, explicit, "end"]
    transport = FakeCiscoRouting(platform, explicit_config)
    before = transport.config()
    transport.apply(deletion["commands"])
    assert transport.config() == before - {(*context, explicit)}
    assert engine.verify(deletion, transport.snapshot().encode(), "after")["result"] == "match"
    transport.apply(deletion["inverse"])
    assert transport.config() == before
    assert engine.verify(deletion, transport.snapshot().encode(), "before")["result"] == "match"


@pytest.mark.parametrize("platform", ("ios", "iosxe"))
@pytest.mark.parametrize("selector_process", ("530", "531"))
def test_ospf_checks_network_statements_in_all_processes(platform, selector_process):
    fake = FakeIos(NODES[platform])
    before = add(fake.snapshot(), platform, "interface Loopback651\n ip address 192.0.2.5 255.255.255.252\n!\n"
                 "router ospf 530\n router-id 203.0.113.201")
    if selector_process != "530":
        before = add(before, platform, "router ospf " + selector_process + "\n router-id 203.0.113.202")
    template = before.replace("router ospf " + selector_process + "\n", "router ospf " + selector_process + "\n"
                              " network 192.0.2.{} 0.0.0.3 area 0\n")
    args = ("ospf-interface", "530:Loopback651", {"area": "0"})
    with pytest.raises(Rejected, match="OSPF network selector already covers"):
        planned(platform, fake.firmware, template.format("4"), *args, impact=True)
    plan = planned(platform, fake.firmware, template.format("8"), *args, impact=True)
    assert plan["commands"] == ["configure terminal", "interface Loopback651", "ip ospf 530 area 0", "end"]

    attached = template.replace(" ip address 192.0.2.5 255.255.255.252\n",
                                " ip address 192.0.2.5 255.255.255.252\n ip ospf 530 area 1\n")
    with pytest.raises(Rejected, match="OSPF network selector already covers"):
        planned(platform, fake.firmware, attached.format("4"), *args[:2], impact=True, op="delete")
    detach = planned(platform, fake.firmware, attached.format("8"), *args[:2], impact=True, op="delete")
    assert detach["commands"] == ["configure terminal", "interface Loopback651", "no ip ospf 530 area 1", "end"]


def test_pbr_requires_acl_in_every_clause_on_attach_and_restore(platform_config):
    platform, firmware, text, interface = platform_config
    clauses = ("route-map RouteTransit permit 10\n match ip address Transit\n set ip next-hop 198.51.100.6\n"
               "route-map RouteTransit deny 20\n match ip address Blocked")
    transport = FakeCiscoRouting(platform, add(text, platform, clauses))
    args = ("policy-route-interface", interface)
    changes = {"route-map": "RouteTransit"}
    with pytest.raises(Rejected, match="each named IPv4 ACL"):
        planned(platform, firmware, transport.snapshot(), *args, changes, impact=True)
    acl = ("ip access-list Blocked\n  10 deny ip any any" if platform == "nxos"
           else "ip access-list standard Blocked\n deny any")
    valid = FakeCiscoRouting(platform, add(transport.snapshot(), platform, acl))
    binding = planned(platform, firmware, valid.snapshot(), *args, changes, impact=True)
    valid.apply(binding["commands"])
    detach = planned(platform, firmware, valid.snapshot(), *args, impact=True, op="delete")
    valid.apply(detach["commands"])
    assert valid.config() - transport.config() == {
        tuple(line.strip() for line in acl.splitlines())[:1],
        tuple(line.strip() for line in acl.splitlines()),
    }
    undo_request, expected_before = execute.undo_request(
        {"status": "finished", "result": "confirmed", "plan": detach, "device": "lab",
         "change_id": "d17b5871-18a6-46a1-b0f2-d1e5d7663d73"}, "Restore PBR binding")
    assert expected_before is None
    with pytest.raises(Rejected, match="each named IPv4 ACL"):
        engine.build_plan(platform, transport.snapshot().encode(), undo_request, firmware=firmware,
                          undo=True, undo_plan=detach)
    restored = engine.build_plan(platform, valid.snapshot().encode(), undo_request, firmware=firmware,
                                 undo=True, undo_plan=detach)
    assert restored["commands"] == detach["inverse"]
    valid.apply(restored["commands"])
    assert engine.verify(detach, valid.snapshot().encode(), "before")["result"] == "match"


@pytest.mark.parametrize("platform", ("ios", "iosxe"))
@pytest.mark.parametrize(("initial", "updated"), [(None, "enabled"), ("disabled", "enabled"),
                                                  ("disabled", None), (None, "disabled")])
def test_ios_vrrp_preempt_matches_effective_running_state(platform, initial, updated):
    fake = FakeIos(NODES[platform])
    interface = "Loopback651"
    port = "interface " + interface
    vip = "vrrp 27 ip 198.51.100.6"
    forms = {None: "default vrrp 27 preempt", "enabled": "vrrp 27 preempt", "disabled": "no vrrp 27 preempt"}
    config = port + "\n ip address 198.51.100.5 255.255.255.252\n " + vip
    if initial is not None:
        config += "\n " + forms[initial]
    text = add(fake.snapshot(), platform, config)
    key = interface + ":27"
    transport = FakeCiscoRouting(platform, text)
    before = transport.config()
    plan = planned(platform, fake.firmware, text, "vrrp", key, {"preempt": updated}, impact=True, op="update")
    assert plan["predicted"]["before"] == {"virtual-ip": "198.51.100.6",
                                            **({"preempt": initial} if initial else {})}
    assert plan["commands"] == ["configure terminal", port, forms[updated], "end"]
    assert plan["inverse"] == ["configure terminal", port, forms[initial], "end"]
    transport.apply(plan["commands"])
    expected = before - {(port, forms["disabled"])}
    if updated == "disabled":
        expected.add((port, forms[updated]))
    assert transport.config() == expected
    assert engine.verify(plan, transport.snapshot().encode(), "after")["result"] == "match"
    projected = prediction.snapshot_after(text, plan)
    assert FakeCiscoRouting(platform, projected).config() == expected
    assert engine.verify(plan, projected.encode(), "after")["result"] == "match"
    undo_request, _ = execute.undo_request(
        {"status": "finished", "result": "confirmed", "plan": plan, "device": "lab",
         "change_id": "d17b5871-18a6-46a1-b0f2-d1e5d7663d73"}, "Restore VRRP preemption")
    inverse = engine.build_plan(platform, transport.snapshot().encode(), undo_request, firmware=fake.firmware,
                                undo=True, undo_plan=plan)
    assert inverse["commands"] == plan["inverse"]
    transport.apply(inverse["commands"])
    assert transport.config() == before
    assert engine.verify(plan, transport.snapshot().encode(), "before")["result"] == "match"

    if initial == "disabled":
        delete = planned(platform, fake.firmware, transport.snapshot(), "vrrp", key, impact=True, op="delete")
        assert delete["commands"] == ["configure terminal", port, forms[None], "no " + vip, "end"]
        assert delete["inverse"] == ["configure terminal", port, vip, forms["disabled"], "end"]
        transport.apply(delete["commands"])
        assert transport.config() == before - {(port, vip), (port, forms["disabled"])}
        assert engine.verify(delete, transport.snapshot().encode(), "after")["result"] == "match"
        transport.apply(delete["inverse"])
        assert transport.config() == before
        assert engine.verify(delete, transport.snapshot().encode(), "before")["result"] == "match"


class RoutingIos(FakeIos):
    def __init__(self):
        super().__init__("iolxe")
        self.add_lines(["router bgp 65150", " neighbor 198.51.100.6 remote-as 65151", "!"])
        self.clear_commands = []
        self.show_routes = 0
        self.refresh_counter = 0
        self.refresh_effect = "busy"
        self.fail_read = False

    def add_lines(self, lines):
        index = self.lines.index("end")
        self.lines[index:index] = lines
        if not hasattr(self, "clear_commands"):
            self.saved = list(self.lines)

    def check_query_status(self, command):
        self.check_queries.append(command)
        if command == "show vrrp":
            return 0, "VRRP Group 27"
        if command == "show ip prefix-list":
            if self.fail_read:
                return 0, "ip prefix-list --More--"
            lines = [line for line in self.lines if line.startswith("ip prefix-list ")]
            return 0, "\n".join(lines)
        assert command == "show ip bgp neighbors 198.51.100.6"
        self.show_routes += 1
        text = BGP_DETAIL.read_text().replace("BGP neighbor is 192.0.2.1,  remote AS 65001",
                                             "BGP neighbor is 198.51.100.6,  remote AS 65151")
        text = re.sub(r"(Route Refresh:\s*)0(\s+0)", rf"\g<1>{self.refresh_counter}\g<2>", text)
        if self.clear_commands and self.refresh_effect == "busy":
            text = text.replace("OutQ depth is 0", "OutQ depth is 2")
        if self.clear_commands and self.refresh_effect == "flap":
            text = re.sub(r"(Connections established \d+; dropped )\d+", r"\g<1>42", text)
        return 0, text

    def _line(self, line, mode):
        if (mode[0].startswith("interface:")
                and re.fullmatch(r"(?:(?:no|default) )?vrrp 27 (?:preempt|ip 198\.51\.100\.6)", line)):
            context = ("interface " + mode[0].split(":", 1)[1],)
            routing = FakeCiscoRouting("iosxe", "\n".join(self.lines))
            routing.apply(["configure terminal", *context, line, "end"])
            self.lines = routing.lines
            return ""
        if line.startswith("clear ip bgp "):
            self.clear_commands.append(line)
            if self.refresh_effect != "no-counter":
                self.refresh_counter += 1
            if self.refresh_effect == "drift":
                self.add_lines(["router ospf 651", " router-id 203.0.113.201", "!"])
            return ""
        if line.startswith("ip prefix-list "):
            self.add_lines([line, "!"])
            return ""
        if line.startswith("no ip prefix-list "):
            if re.fullmatch(r"no ip prefix-list \S+ seq \d+", line):
                capture = HERE / "fixtures" / "cisco_prefix_list_delete" / "iosxe-prefix-no-seq.txt"
                return capture.read_text(encoding="utf-8").strip()
            self.lines.remove(line.removeprefix("no "))
            return ""
        return super()._line(line, mode)


def test_preview_apply_and_undo_through_existing_ios_transport(tmp_path):
    fake = RoutingIos()
    sibling = "ip prefix-list Imports seq 20 deny 203.0.113.0/24"
    fake.add_lines([sibling, "!"])
    fake.saved = list(fake.lines)
    runtime = make_runtime(tmp_path, fake)
    req = request("ip-prefix-list", "Imports:10", {"action": "permit", "prefix": "203.0.113.200/32"})
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview.get("reasons")
    with pytest.raises(Rejected) as exc:
        execute.apply(runtime, "lab-ios", req)
    assert exc.value.reason_codes == ["plan_changed"]
    applied = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    assert "ip prefix-list Imports seq 10 permit 203.0.113.200/32" in fake.lines
    undone = execute.undo(runtime, applied["change_id"], "Restore the prior prefix-list")
    assert undone["result"] == "confirmed", undone
    assert [line for line in fake.lines if line.startswith("ip prefix-list Imports")] == [sibling]


@pytest.mark.parametrize("disabled", (False, True))
def test_vrrp_enable_and_undo_through_existing_ios_transport(tmp_path, disabled):
    fake = RoutingIos()
    negative = " no vrrp 27 preempt"
    fake.add_lines(["interface Loopback651", " ip address 198.51.100.5 255.255.255.252",
                    " vrrp 27 ip 198.51.100.6", *([negative] if disabled else []), "!"])
    fake.saved = list(fake.lines)
    runtime = make_runtime(tmp_path, fake)
    req = request("vrrp", "Loopback651:27", {"preempt": "enabled"}, op="update", impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    applied = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    assert " vrrp 27 preempt" not in fake.lines and negative not in fake.lines
    undone = execute.undo(runtime, applied["change_id"], "Restore VRRP preemption")
    assert undone["result"] == "confirmed", undone
    assert " vrrp 27 preempt" not in fake.lines
    assert (negative in fake.lines) == disabled


def test_vrrp_create_explicit_enable_and_undo_through_ios_transport(tmp_path):
    fake = RoutingIos()
    fake.add_lines(["interface Loopback651", " ip address 198.51.100.5 255.255.255.252", "!"])
    fake.saved = list(fake.lines)
    runtime = make_runtime(tmp_path, fake)
    req = request("vrrp", "Loopback651:27", {"virtual-ip": "198.51.100.6", "preempt": "enabled"}, impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    applied = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    assert [line for line in fake.lines if "vrrp 27" in line] == [" vrrp 27 ip 198.51.100.6"]
    undone = execute.undo(runtime, applied["change_id"], "Remove the VRRP group")
    assert undone["result"] == "confirmed", undone
    assert not any("vrrp 27" in line for line in fake.lines)


def test_paged_check_refuses_before_write(tmp_path):
    fake = RoutingIos()
    runtime = make_runtime(tmp_path, fake)
    fake.fail_read = True
    req = request("ip-prefix-list", "Imports:10", {"action": "permit", "prefix": "203.0.113.200/32"})
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == ["cisco_routing_read_unreadable"]
    assert not fake.sent_lines


@pytest.mark.parametrize(("effect", "status", "postcheck_reads"), [("busy", "refresh-sent", 1),
                                                                  ("idle", "refresh-sent", 1),
                                                                  ("flap", "unknown", 1), ("drift", "unknown", 1),
                                                                  ("no-counter", "unknown", 10)])
def test_refresh_reports_dispatch_without_claiming_completion(tmp_path, effect, status, postcheck_reads):
    fake = RoutingIos()
    runtime = make_runtime(tmp_path, fake)
    fake.refresh_effect = effect
    req = request("bgp-neighbor-refresh", "198.51.100.6", {"mode": "soft-in"}, op="clear", impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == status, record
    assert fake.clear_commands == ["clear ip bgp 198.51.100.6 soft in"]
    assert fake.show_routes == 3 + postcheck_reads
    if status == "refresh-sent":
        assert record["readback"]["refresh-sent"] == 1
        assert runtime.store.blocked("lab-ios") is None
        assert record["readback"]["queues-empty"] == (effect == "idle")
    with pytest.raises(Rejected):
        cisco_bgp_profiles.refresh_target("ios", "*", {"mode": "soft-in"})


@pytest.mark.parametrize("failure,read_number,result", [
    ("device-error", 3, "rejected"),
    ("timeout", 3, "rejected"),
    ("timeout", 4, "unknown"),
])
def test_refresh_closes_on_failed_recheck_or_readback(tmp_path, monkeypatch, failure, read_number, result):
    fake = RoutingIos()
    runtime = make_runtime(tmp_path, fake)
    req = request("bgp-neighbor-refresh", "198.51.100.6", {"mode": "soft-in"}, op="clear", impact=True)
    read = fake.check_query_status

    def failing_read(command):
        response = read(command)
        if command == "show ip bgp neighbors 198.51.100.6" and fake.show_routes == read_number:
            if failure == "timeout":
                raise TimeoutError("BGP read timed out")
            return 1, ""
        return response

    monkeypatch.setattr(fake, "check_query_status", failing_read)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    record = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == result, record
    steps = [step["step"] for step in record["steps"]]
    if result == "rejected":
        assert record["reason_codes"] == ["clear_readback_unreadable"]
        assert not fake.clear_commands
        assert ("change_refused" in steps) == (failure == "timeout")
    else:
        assert fake.clear_commands == ["clear ip bgp 198.51.100.6 soft in"]
        assert "postcheck_failed" in steps


@pytest.mark.parametrize("step", ("bgp_refresh_sent", "postcheck_passed"))
def test_refresh_recovery_reports_dispatch(tmp_path, step):
    fake = RoutingIos()
    runtime = make_runtime(tmp_path, fake)
    req = request("bgp-neighbor-refresh", "198.51.100.6", {"mode": "soft-in"}, op="clear", impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    record = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "refresh-sent"
    record["steps"][-1]["step"] = step
    record["status"] = "running"
    record["result"] = None
    runtime.store.save(record)
    recovered, = execute.recover(runtime, "lab-ios")
    assert recovered["result"] == "refresh-sent"
    assert fake.clear_commands == ["clear ip bgp 198.51.100.6 soft in"]


def test_dispatch_and_profile_count():
    loaded = profiles.load_profiles()
    keys = {(platform, table) for platform, table in cisco_routing.profile_keys()
            if cisco_routing.registry()[table].__name__ in {
                "netops_core.plugins.cs.plan.cisco_bgp_profiles", "netops_core.plugins.cs.plan.cisco_igp_profiles",
                "netops_core.plugins.cs.plan.cisco_route_policy", "netops_core.plugins.cs.plan.cisco_tracking_profiles"}}
    assert len(keys) == 42
    forwarding = cisco_routing.forwarding_keys()
    assert len(forwarding) == 26
    assert forwarding <= cisco_routing.profile_keys()
    keys |= forwarding
    assert keys <= loaded.keys()


def test_legacy_profiles_ignore_forwarding_hooks(platform_config, monkeypatch):
    platform, firmware, text, interface = platform_config
    cases = (
        ("bgp-network", "65150:203.0.113.202/32", {"advertise": "enabled"}, True, "BGP router identifier"),
        ("route-map", "ImportLab:permit:10", {"local-preference": "110"}, False, "route-map ImportLab"),
        ("interface-track", "41", {"interface": interface}, True, "Track 41"),
    )

    def unexpected_hook(*_):
        pytest.fail("a legacy routing module was treated as a forwarding module")

    for table, key, changes, impact, evidence in cases:
        baseline = planned(platform, firmware, text, table, key, changes, impact)
        module = cisco_routing.registry()[table]
        monkeypatch.setattr(module, "render", unexpected_hook, raising=False)
        monkeypatch.setattr(module, "observe", unexpected_hook, raising=False)
        plan = planned(platform, firmware, text, table, key, changes, impact)
        assert plan["commands"] == baseline["commands"]
        assert plan["inverse"] == baseline["inverse"]
        assert plan["predicted"] == baseline["predicted"]
        access = SimpleNamespace(snapshot=lambda: prediction.snapshot_after(text, plan),
                                 check_query_status=lambda _: (0, evidence))
        adapter = engine.adapter_for(platform)
        assert cisco_routing.observe(access, plan, adapter.load, adapter.Entry) == plan["predicted"]["after"]


def test_nxos_refresh_reads_vendor_session_format_and_never_uses_wildcard():
    command = cisco_bgp_profiles.refresh_target("nxos", "198.51.100.6", {"mode": "soft-in"})
    text = (HERE / "fixtures/cisco_routing_profiles/nxos-peer.out").read_text()
    peer = cisco_bgp_profiles.refresh_read(SimpleNamespace(check_query_status=lambda name: (0, text)), command)
    assert peer["refresh-capable"] and peer["queues-empty"]
    assert peer["refresh-sent"] == 0 and peer["established"] == 1
    assert command.write == "clear bgp ipv4 unicast 198.51.100.6 soft in"
    with pytest.raises(Rejected, match="unique session"):
        cisco_bgp_profiles.refresh_read(
            SimpleNamespace(check_query_status=lambda name: (0, text + text)), command)


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("eigrp-process", "200", {"router-id": "192.0.2.20"}),
    ("bfd-timers", "Ethernet1/48", {"tx": "300", "rx": "300", "multiplier": "3"}),
])
def test_nxos_reports_disabled_routing_feature(table, key, changes):
    from fake_nxos import FakeNxos

    device = FakeNxos()
    snapshot = re.sub(r"(?m)^feature (eigrp|bfd)\n", "", device.snapshot())
    with pytest.raises(Rejected) as caught:
        planned("nxos", device.firmware, snapshot, table, key, changes, impact=True)
    assert caught.value.reason_codes == ["nxos_feature_disabled"]
