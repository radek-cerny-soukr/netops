"""Plan, apply and return Cisco context changes on an independent CLI model."""
import ipaddress
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from fake_cisco_routing import FakeCiscoRouting
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from netops_admin import engine, execute, plugin_host, prediction
from netops_admin.errors import Rejected
from test_cisco_routing_profiles import NODES, add, planned, request
from test_ios import make_runtime

exec_ios = plugin_host.cisco_layer("adapter.exec_ios")
exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
ios = plugin_host.cisco_layer("plan.ios")
nxos = plugin_host.cisco_layer("plan.nxos")
nxos_overlay_profiles = plugin_host.cisco_layer("plan.nxos_overlay_profiles")


def base(platform):
    return FakeNxos() if platform == "nxos" else FakeIos(NODES[platform])


def edge_base(device):
    # The source fixtures reuse documentation /24s. Keep their interface addresses
    # while reserving disjoint subnets for the additional endpoints.
    return re.sub(r"((?:198\.51\.100|203\.0\.113)\.[17]) 255\.255\.255\.0",
                  r"\1 255.255.255.240", device.snapshot())


def roundtrip(platform, text, table, key, changes, *, write, reverse, added=(), removed=(),
              op="create", impact=False):
    firmware = base(platform).firmware
    transport = FakeCiscoRouting(platform, text)
    before = transport.config()
    plan = planned(platform, firmware, text, table, key, changes, impact, op=op)
    assert plan["commands"] == ["configure terminal", *write, "end"]
    assert plan["inverse"] == ["configure terminal", *reverse, "end"]
    assert engine.verify(plan, text.encode(), "before")["result"] == "match"
    transport.apply(plan["commands"])
    expected = before - set(removed) | set(added)
    assert transport.config() == expected
    after = transport.snapshot()
    verdict = engine.verify(plan, after.encode(), "after")
    assert verdict["result"] == "match", verdict["differences"]
    projected = prediction.snapshot_after(text, plan)
    assert FakeCiscoRouting(platform, projected).config() == expected
    verdict = engine.verify(plan, projected.encode(), "after")
    assert verdict["result"] == "match", verdict["differences"]
    undo, _ = execute.undo_request(
        {"status": "finished", "result": "confirmed", "plan": plan, "device": "router",
         "change_id": "d17b5871-18a6-46a1-b0f2-d1e5d7663d73"}, "Restore prior configuration")
    inverse = engine.build_plan(platform, after.encode(), undo, firmware=firmware,
                                undo=True, undo_plan=plan)
    assert inverse["commands"] == plan["inverse"]
    transport.apply(inverse["commands"])
    assert transport.config() == before
    verdict = engine.verify(plan, transport.snapshot().encode(), "before")
    assert verdict["result"] == "match", verdict["differences"]
    return after, plan


def check_operational_roundtrip(text, plan, before, after, *, bad_after, bad_undo=()):
    platform = plan["platform"]
    transport = FakeCiscoRouting(platform, text)
    observe = exec_nxos.observe if platform == "nxos" else exec_ios.observe

    def observed(replies):
        access = SimpleNamespace(snapshot=transport.snapshot, check_query_status=lambda command: (0, replies[command]))
        return observe(access, plan)

    assert observed(before) == plan["predicted"]["before"]
    transport.apply(plan["commands"])
    assert observed(after) == plan["predicted"]["after"]
    for replies in bad_after:
        with pytest.raises(Rejected) as refused:
            observed(replies)
        assert refused.value.reason_codes == ["cisco_routing_read_unreadable"]
    transport.apply(plan["inverse"])
    assert observed(before) == plan["predicted"]["before"]
    for replies in bad_undo:
        with pytest.raises(Rejected) as refused:
            observed(replies)
        assert refused.value.reason_codes == ["cisco_routing_read_unreadable"]


@pytest.mark.parametrize("platform", ("ios", "iosxe", "nxos"))
def test_vrf_lifecycle_and_membership_restore_the_primary_ip(platform):
    nx = platform == "nxos"
    port = "loopback60" if nx else "Loopback60"
    interface = "interface " + port
    ip = "ip address 198.51.100.70/32" if nx else "ip address 198.51.100.70 255.255.255.255"
    root = {"ios": "ip vrf ", "iosxe": "vrf definition ", "nxos": "vrf context "}[platform] + "Tenant"
    af = ["address-family ipv4"] if platform == "iosxe" else []
    desc = "description Isolated routing"
    text = add(edge_base(base(platform)), platform, f"{interface}\n{'  ' if nx else ' '}{ip}")
    text, _ = roundtrip(platform, text, "vrf", "Tenant", {"description": "Isolated routing",
                             **({"ipv4": "enabled"} if af else {})},
                        write=[root, desc, *af], reverse=["no " + root],
                        added=[(root,), (root, desc), *((root, family) for family in af)])
    bind = {"ios": "ip vrf forwarding", "iosxe": "vrf forwarding", "nxos": "vrf member"}[platform] + " Tenant"
    after, plan = roundtrip(platform, text, "vrf-interface", port, {"vrf": "Tenant"},
                            write=[interface, bind, ip], reverse=[interface, "no " + bind, ip],
                            added=[(interface, bind)], op="update", impact=True)

    broken = FakeCiscoRouting(platform, text)
    broken.apply([line for line in plan["commands"] if line != ip])
    assert (interface, ip) not in broken.config()
    assert engine.verify(plan, broken.snapshot().encode(), "after")["result"] == "mismatch"

    with pytest.raises(Rejected, match="detach VRF consumers"):
        planned(platform, base(platform).firmware, after, "vrf", "Tenant", op="delete")
    with pytest.raises(Rejected, match="protected"):
        planned(platform, base(platform).firmware, text, "vrf-interface", port, {"vrf": "Tenant"}, True,
                {"interface": [port.lower()]}, op="update")
    with pytest.raises(Rejected, match="management|protected"):
        planned(platform, base(platform).firmware, text, "vrf-interface", port, {"vrf": "management"}, True,
                op="update")
    with pytest.raises(Rejected, match="outside the reversible VRF profile"):
        extra = text.replace(ip, ip + ("\n  " if nx else "\n ") + "ipv6 address 2001:db8::1/64")
        planned(platform, base(platform).firmware, extra, "vrf-interface", port, {"vrf": "Tenant"}, True,
                op="update")


@pytest.mark.parametrize("platform", ("ios", "iosxe", "nxos"))
def test_acl_object_group_members_and_sequence(platform):
    nx = platform == "nxos"
    network = "object-group " + ("ip address" if nx else "network") + " Clients"
    service = "object-group " + ("ip port" if nx else "service") + " Web"
    host = ("10 " if nx else "") + "host 198.51.100.42"
    subnet = "20 203.0.113.0/25" if nx else "203.0.113.0 255.255.255.128"
    port = "10 eq 8443" if nx else "tcp eq 8443"
    members = "10:198.51.100.42/32,20:203.0.113.0/25" if nx else "198.51.100.42/32,203.0.113.0/25"
    text, _ = roundtrip(platform, base(platform).snapshot(), "acl-network-object", "Clients", {"members": members},
                        write=[network, host, subnet], reverse=["no " + network],
                        added=[(network,), (network, host), (network, subnet)])
    roundtrip(platform, text, "acl-service-object", "Web", {"members": "10:8443" if nx else "tcp/8443"},
              write=[service, port], reverse=["no " + service], added=[(service,), (service, port)])

    changed = ("10 " if nx else "") + "host 198.51.100.43"
    drop_old = "no 10" if nx else "no " + host
    drop_new = "no 10" if nx else "no " + changed
    roundtrip(platform, text, "acl-network-object", "Clients", {"members": members.replace(".42", ".43")},
              write=[network, *([drop_old, changed] if nx else [changed, drop_old])],
              reverse=[network, *([drop_new, host] if nx else [host, drop_new])],
              added=[(network, changed)], removed=[(network, host)], op="update")


def test_nxos_vty_object_stays_populated_through_every_command_in_both_directions():
    group = "object-group ip address VtyClients"
    old, new, extra = ("10 host 198.51.100.42", "10 host 198.51.100.43", "20 host 203.0.113.42")
    text = add(FakeNxos().snapshot(), "nxos", f"""{group}
  {old}
ip access-list SshPolicy
  10 permit ip addrgroup VtyClients any
line vty
  ip access-class SshPolicy in""")
    firmware = FakeNxos().firmware
    with pytest.raises(Rejected, match="free sequence"):
        planned("nxos", firmware, text, "acl-network-object", "VtyClients", {"members": "10:198.51.100.43/32"},
                True, op="update")
    _, plan = roundtrip("nxos", text, "acl-network-object", "VtyClients",
                        {"members": "10:198.51.100.43/32,20:203.0.113.42/32"},
                        write=[group, extra, "no 10", new], reverse=[group, "no 10", old, "no 20"],
                        added=[(group, new), (group, extra)], removed=[(group, old)], op="update", impact=True)
    transport = FakeCiscoRouting("nxos", text)
    for direction in ("commands", "inverse"):
        for line in plan[direction][2:-1]:
            transport.apply(["configure terminal", group, line, "end"])
            assert any(path[:-1] == (group,) for path in transport.config())


@pytest.mark.parametrize("role", ("inside", "outside"))
@pytest.mark.parametrize("configured_vfr", (False, True))
def test_ios_nat_virtual_reassembly_is_predicted_and_restored(role, configured_vfr):
    # IOS 15.9(3)M12 shows this extra line when it adds either role to routed GigabitEthernet.
    device = FakeIos("iosv")
    key = "GigabitEthernet8/9"
    vfr = "ip virtual-reassembly in"
    interface = f"interface {key}\n ip address 198.51.100.65 255.255.255.252"
    before = add(device.snapshot(), "ios", interface + ("\n " + vfr if configured_vfr else ""))
    capture = add(device.snapshot(), "ios", interface + f"\n ip nat {role}\n {vfr}")
    req = request("nat-interface", key, {"role": role}, op="update", impact=True)
    plan = engine.build_plan("ios", before.encode(), req, firmware=device.firmware)
    assert plan["commands"] == ["configure terminal", f"interface {key}", f"ip nat {role}", "end"]
    assert engine.verify(plan, capture.encode(), "after")["result"] == "match"
    assert engine.verify(plan, prediction.snapshot_after(before, plan).encode(), "after")["result"] == "match"
    without_vfr = capture.replace(f"\n {vfr}", "")
    assert engine.verify(plan, without_vfr.encode(), "after")["result"] == "mismatch"

    undo, _ = execute.undo_request(
        {"status": "finished", "result": "confirmed", "plan": plan, "device": "router",
         "change_id": "d17b5871-18a6-46a1-b0f2-d1e5d7663d73"}, "Restore prior configuration")
    return_plan = engine.build_plan("ios", capture.encode(), undo, firmware=device.firmware,
                                    undo=True, undo_plan=plan)
    assert return_plan["commands"] == ["configure terminal", f"interface {key}", f"no ip nat {role}",
                                       *([vfr] if configured_vfr else []), "end"]
    assert engine.verify(return_plan, before.encode(), "after")["result"] == "match"
    with pytest.raises(Rejected, match="virtual reassembly state changed"):
        engine.build_plan("ios", without_vfr.encode(), undo, firmware=device.firmware, undo=True, undo_plan=plan)


@pytest.mark.parametrize("platform", ("ios", "iosxe"))
def test_nat_and_ipsec_dependency_order_and_secret_presence(platform):
    device = base(platform)
    inside, outside = "Loopback60", "Loopback61"
    inside_root, outside_root = "interface " + inside, "interface " + outside
    text = add(edge_base(device), platform, f"""{inside_root}
 ip address 198.51.100.65 255.255.255.252
!
{outside_root}
 ip address 198.51.100.69 255.255.255.252
!
crypto ikev2 keyring Ring
 peer Remote
  address 198.51.100.70
  pre-shared-key local 6 PSK-TEST-MARKER
  pre-shared-key remote 6 PSK-TEST-MARKER
!
crypto ikev2 profile IKE
 match identity remote address 198.51.100.70 255.255.255.255
 authentication local pre-share
 authentication remote pre-share
 keyring local Ring
!
crypto ipsec profile Protection
 set transform-set Proposal
 set ikev2-profile IKE""")
    command = "show ip nat statistics"

    def roles(inside_ports, outside_ports):
        return {command: f"Total active translations: 0\nOutside interfaces:\n{outside_ports}"
                         f"Inside interfaces:\n{inside_ports}Hits: 0  Misses: 0\n"}

    for name, context, mode in ((inside, inside_root, "inside"), (outside, outside_root, "outside")):
        role = "ip nat " + mode
        role_before = text
        text, role_plan = roundtrip(platform, role_before, "nat-interface", name, {"role": mode},
                                    write=[context, role], reverse=[context, "no " + role], added=[(context, role)],
                                    op="update", impact=True)
        before_roles, after_roles = (roles("", ""), roles("  Loopback60\n", "")) if mode == "inside" else (
            roles("  Loopback60\n", ""), roles("  Loopback60\n", "  Loopback61\n"))
        check_operational_roundtrip(role_before, role_plan, before_roles, after_roles,
                                    bad_after=[before_roles], bad_undo=[after_roles])
        if mode == "inside":
            # A blank, successful reply is the empty NAT table on some image states.
            check_operational_roundtrip(
                role_before, role_plan, {command: "\r\n"}, after_roles,
                bad_after=[{command: ""}], bad_undo=[{command: "% Invalid input detected at '^' marker."}],
            )

    nat = "ip nat inside source list Egress interface " + outside + " overload"
    changes = {"outside-interface": outside}
    with pytest.raises(Rejected, match="configure a named IPv4 NAT ACL"):
        planned(platform, device.firmware, text, "nat-pat", "Egress", changes, True)
    text = add(text, platform, "ip access-list extended Egress\n permit ip object-group Clients any")
    with pytest.raises(Rejected, match="populated ACL object"):
        planned(platform, device.firmware, text, "nat-pat", "Egress", changes, True)
    text = add(text, platform, "object-group network Clients\n host 198.51.100.66")
    shared, pat_plan = roundtrip(platform, text, "nat-pat", "Egress", changes,
                          write=[nat], reverse=["no " + nat], added=[(nat,)], impact=True)
    stats = ("Total active translations: 0 (0 static, 0 dynamic; 0 extended)\n"
             "Outside interfaces:\n  Loopback61\nInside interfaces:\n  Loopback60\n"
             "Hits: 0  Misses: 0\nDynamic mappings:\n-- Inside Source\n")
    mapping = "[Id: 2] access-list Egress interface Loopback61 refcount 0\n"
    footer = "\nTotal doors: 0\nAppl doors: 0\nNormal doors: 0\nQueued Packets: 0\n"
    before_pat, after_pat = {command: stats + footer}, {command: stats + mapping}
    check_operational_roundtrip(text, pat_plan, before_pat, after_pat,
                                bad_after=[{command: stats + mapping.replace("Loopback61", "Loopback62")},
                                           {command: stats + mapping.replace("Egress", "Other")}],
                                bad_undo=[after_pat, {command: ""},
                                          {command: stats + "[Id: 2]\n" + footer},
                                          {command: stats + "[Id: 2] access-list Other interface Loopback61\n"},
                                          {command: stats + "unrecognized mapping output\n"},
                                          {command: stats.replace("0 (0 static", "0.5 (0 static")}])
    with pytest.raises(Rejected, match="detach NAT rules"):
        planned(platform, device.firmware, shared, "nat-interface", inside, {"role": None}, True, op="update")

    tunnel = "interface Tunnel60"
    ip = "ip address 203.0.113.17 255.255.255.252"
    body = [ip, "tunnel mode ipsec ipv4", "tunnel source " + outside,
            "tunnel destination 198.51.100.70", "tunnel protection ipsec profile Protection"]
    req = {"ipsec": "enabled", "ipv4-address": ip.removeprefix("ip address "), "source-interface": outside,
           "peer": "198.51.100.70", "ipsec-profile": "Protection"}
    identity = " match identity remote address 198.51.100.70 255.255.255.255\n"
    for replacement in ("", identity.replace(".70 ", ".71 "),
                        " match identity remote address 198.51.100.64 0.0.0.7\n",
                        identity + " match address local 192.0.2.1\n",
                        " match identity remote fqdn vpn.example\n"):
        with pytest.raises(Rejected, match="IKEv2 profile"):
            planned(platform, device.firmware, text.replace(identity, replacement),
                    "ipsec-tunnel", "Tunnel60", req, True)
    planned(platform, device.firmware, text.replace(identity, " match identity remote address 198.51.100.70\n"
                                                            " match fvrf any\n"),
            "ipsec-tunnel", "Tunnel60", req, True)
    with pytest.raises(Rejected, match="both required PSK directions") as missing:
        without_key = re.sub(r"^  pre-shared-key remote .+\n", "", text, flags=re.M)
        planned(platform, device.firmware, without_key, "ipsec-tunnel", "Tunnel60", req, True)
    assert "PSK-TEST-MARKER" not in repr(missing.value)
    tunnel_before = text
    text, plan = roundtrip(platform, tunnel_before, "ipsec-tunnel", "Tunnel60", req,
                           write=[tunnel, "shutdown", *body, "no shutdown"], reverse=["no " + tunnel],
                           added=[(tunnel,), *((tunnel, line) for line in body)], impact=True)
    assert "PSK-TEST-MARKER" not in json.dumps(plan)
    brief = ("Interface              IP-Address      OK? Method Status                Protocol\n"
             "Loopback61             198.51.100.69   YES manual up                    up\n")
    reported = """Tunnel60 is up, line protocol is down
  Hardware is Tunnel
  Internet address is 203.0.113.17/30
  Tunnel source 198.51.100.69 (Loopback61), destination 198.51.100.70
  Tunnel protocol/transport IPSEC/IP, key disabled, sequencing disabled
  Tunnel protection via IPsec (profile "Protection")
"""
    command = "show interfaces Tunnel60"
    check_operational_roundtrip(tunnel_before, plan, {"show ip interface brief": brief}, {command: reported},
                                bad_after=[{command: ""}, {command: "Crypto session current status"},
                                           {command: reported.replace(".70", ".71")},
                                           {command: reported.replace("Tunnel60 is ", "Tunnel61 is ")}],
                                bad_undo=[{"show ip interface brief": brief +
                                           "Tunnel60       203.0.113.17    YES manual up                   down\n"}])
    route = "ip route 203.0.113.128 255.255.255.128 Tunnel60"
    bound, route_plan = roundtrip(platform, text, "ipsec-tunnel-route", "203.0.113.128/25", {"tunnel": "Tunnel60"},
                                  write=[route], reverse=["no " + route], added=[(route,)], impact=True)
    target = "203.0.113.128 255.255.255.128"
    local = "show ip static route " + target
    before_route = {"show ip route " + target: "% Network not in table",
                    local: "Codes in []: A - active, N - non-active\n"}
    after_route = {**before_route, local: before_route[local] +
                   "Static local RIB for default\n\nM  203.0.113.128/25 [1/0] via Tunnel60 [N]\n"}
    check_operational_roundtrip(text, route_plan, before_route, after_route, bad_after=[before_route],
                                bad_undo=[after_route])
    with pytest.raises(Rejected, match="detach routes"):
        planned(platform, device.firmware, bound, "ipsec-tunnel", "Tunnel60", op="delete", impact=True)


def overlay_config():
    return add(FakeNxos().snapshot(), "nxos", """feature bgp
feature nv overlay
feature vn-segment-vlan-based
nv overlay evpn
vlan 234
  name Tenant234
vrf context Tenant
interface Vlan234
  vrf member Tenant
  ip address 198.51.100.1/32
interface loopback60
  ip address 203.0.113.60/32
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback60
router bgp 65150
  address-family l2vpn evpn""")


@pytest.mark.parametrize("mapping_first", (False, True))
def test_nxos_l3_vni_transit_vlan_and_vrf_can_be_assigned_in_either_order(mapping_first):
    text = add(overlay_config(), "nxos", """vlan 235
  name TenantTransit
interface Vlan235
  no shutdown
  vrf member Tenant
  ip forward""")
    vni, vrf, vlan = "10235", "vrf context Tenant", "vlan 235"
    definition = ("vrf", "Tenant", [vrf, "vni " + vni], [vrf, "no vni"])
    mapping = ("vxlan-vlan-vni", "235", [vlan, "vn-segment " + vni], [vlan, "no vn-segment"])
    for table, key, write, reverse in ([mapping, definition] if mapping_first else [definition, mapping]):
        text, _ = roundtrip("nxos", text, table, key, {"vni": vni}, write=write, reverse=reverse,
                            added=[tuple(write)], op="update", impact=table == "vxlan-vlan-vni")
    nve, member = "interface nve1", "member vni 10235 associate-vrf"
    after, plan = roundtrip("nxos", text, "vxlan-vrf-member", "Tenant", {"associate": "enabled"},
                         write=[nve, member], reverse=[nve, "no member vni 10235"],
                         added=[(nve, member)], impact=True)
    header = "Interface VNI      Multicast-group   State Mode Type [BD/VRF]      Flags\n"
    other = "nve1      10234    UnicastBGP        Up    CP   L2 [234]\n"
    target = "nve1      10235    n/a               Down  CP   L3 [Tenant]\n"
    command = "show nve vni"
    check_operational_roundtrip(text, plan, {command: header + other}, {command: header + other + target},
                                bad_after=[{command: ""}, {command: header + other},
                                           {command: header + target.replace("L3 [Tenant]", "L2 [235]")},
                                           {command: header + target.replace("nve1", "nve2")}],
                                bad_undo=[{command: header + other + target}])
    firmware = FakeNxos().firmware
    with pytest.raises(Rejected, match="detach the NVE member"):
        planned("nxos", firmware, after, "vxlan-vlan-vni", "235", {"vni": None}, True, op="update")
    with pytest.raises(Rejected, match="belongs to a VRF"):
        planned("nxos", firmware, text, "vxlan-nve-member", vni, {"replicate": "enabled"}, True)
    wrong_vrf = text.replace("  vrf member Tenant\n  ip forward", "  vrf member Other\n  ip forward")
    wrong_vrf = add(wrong_vrf, "nxos", "vrf context Other")
    with pytest.raises(Rejected, match="same VRF"):
        planned("nxos", firmware, wrong_vrf, "vxlan-vrf-member", "Tenant", {"associate": "enabled"}, True)
    duplicate = text.replace("vlan 234\n", f"vlan 234\n  vn-segment {vni}\n")
    with pytest.raises(Rejected, match="conflicts"):
        planned("nxos", firmware, duplicate, "vxlan-vrf-member", "Tenant", {"associate": "enabled"}, True)
    ranged_member = text.replace("  source-interface loopback60", "  source-interface loopback60\n  member vni 10234-10236")
    with pytest.raises(Rejected, match="conflicts"):
        planned("nxos", firmware, ranged_member, "vxlan-vrf-member", "Tenant", {"associate": "enabled"}, True)
    with pytest.raises(Rejected, match="ip forward"):
        planned("nxos", firmware, text.replace("  ip forward\n", ""), "vxlan-vrf-member", "Tenant",
                {"associate": "enabled"}, True)


def test_vxlan_and_evpn_require_preexisting_fabric_and_keep_dependencies():
    platform, firmware = "nxos", FakeNxos().firmware
    text = overlay_config()
    without_tenant = text.replace("vrf context Tenant\n", "")
    with pytest.raises(Rejected, match="tenant VRF"):
        planned(platform, firmware, without_tenant, "vxlan-vlan-vni", "234", {"vni": "10234"}, True, op="update")
    with pytest.raises(Rejected, match="VLAN–VNI mapping"):
        planned(platform, firmware, text, "vxlan-nve-member", "10234", {"replicate": "enabled"}, True)
    vlan, mapping = "vlan 234", "vn-segment 10234"
    vlan_before = text
    text, vlan_plan = roundtrip(platform, vlan_before, "vxlan-vlan-vni", "234", {"vni": "10234"},
                        write=[vlan, mapping], reverse=[vlan, "no vn-segment"], added=[(vlan, mapping)],
                        op="update", impact=True)
    header = "VLAN Segment-id\n---- -----------\n"
    command = "show vlan id 234 vn-segment"
    check_operational_roundtrip(vlan_before, vlan_plan, {command: header}, {command: header + "234  10234\n"},
                                bad_after=[{command: header + "235  10234\n"}, {command: header + "234  10235\n"}])
    nve, member, bgp = "interface nve1", "member vni 10234", "ingress-replication protocol bgp"
    text, _ = roundtrip(platform, text, "vxlan-nve-member", "10234", {"replicate": "enabled"},
                        write=[nve, member, bgp], reverse=[nve, "no " + member],
                        added=[(nve, member), (nve, member, bgp)], impact=True)
    with pytest.raises(Rejected, match="detach the NVE member"):
        planned(platform, firmware, text, "vxlan-vlan-vni", "234", {"vni": None}, True, op="update")
    router, neighbor, remote = "router bgp 65150", "neighbor 203.0.113.61", "remote-as 65151"
    family, communities = "address-family l2vpn evpn", "send-community extended"
    _, peer_plan = roundtrip(platform, text, "evpn-neighbor", "65150:203.0.113.61",
              {"remote-as": "65151", "send-community": "enabled"}, impact=True,
              write=[router, neighbor, remote, family, communities], reverse=[router, "no " + neighbor],
              added=[(router, neighbor), (router, neighbor, remote), (router, neighbor, family),
                     (router, neighbor, family, communities)])
    command = "show bgp l2vpn evpn summary"
    summary = ("BGP summary information for VRF default, address family L2VPN EVPN\n"
               "BGP router identifier 203.0.113.60, local AS number 65150\n"
               "BGP table version is 60, L2VPN EVPN config peers {count}, capable peers 0\n"
               "Neighbor        V    AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n")
    row = "203.0.113.61    4  65151       0       0      0   0    0 00:00:00 Idle\n"
    before_peer, after_peer = {command: summary.format(count=0)}, {command: summary.format(count=1) + row}
    check_operational_roundtrip(text, peer_plan, before_peer, after_peer,
                                bad_after=[before_peer, {command: summary.format(count=1) + row.replace(".61", ".62")},
                                           {command: summary.format(count=1) + row.replace("65151", "65152")}],
                                bad_undo=[after_peer])


class ContextIos(FakeIos):
    def __init__(self, node="iolxe"):
        super().__init__(node)
        self.vrf_port = "Loopback60"
        self.ssh_peer = "192.0.2.40"
        self.ssh_local, self.egress = (("192.0.2.51", "GigabitEthernet0/0") if node == "iosv"
                                      else ("192.0.2.57", "Ethernet0/0"))
        self.fresh = []
        self.fail_new_login = False
        self.fail_ip_readback = False
        self.route_status = 0

    def add_config(self, lines):
        index = self.lines.index("end")
        self.lines[index:index] = [*lines, "!"]
        self.saved = list(self.lines)

    def query_status(self, command):
        if command == "show tcp brief":
            return 0, (f"TCB Local Address Foreign Address (state)\n"
                       f"123 {self.ssh_local}.22 {self.ssh_peer}.41000 ESTAB\n")
        if command == f"show ip cef {self.ssh_peer} detail":
            return self.route_status, f"{self.ssh_peer}/32, flags\n  attached to {self.egress}\n"
        if command == "show clock":
            self.fresh.append("write")
        return 0, self.query(command)

    def check_query_status(self, command):
        self.check_queries.append(command)
        if command == "show clock":
            self.fresh.append("check")
            if self.fail_new_login and " host 198.51.100.43" in self.lines:
                return 1, ""
            return 0, self.query(command)
        if command == "show object-group":
            return 0, "Network object group VtyClients"
        if command == "show ip interface " + self.vrf_port:
            block = self.interface(self.vrf_port)
            address = next(line.strip().removeprefix("ip address ") for line in block
                           if line.strip().startswith("ip address "))
            network = ipaddress.IPv4Interface(address.replace(" ", "/"))
            if self.fail_ip_readback and "vrf forwarding Tenant" in block:
                network = "198.51.100.71/32"
            text = f"{self.vrf_port} is up, line protocol is up\n  Internet address is {network}\n"
            binding = next((line.split()[-1] for line in block if line.startswith("vrf forwarding ")), None)
            if binding:
                text += f'  VPN Routing/Forwarding "{binding}"\n'
            return 0, text
        raise AssertionError(command)

    def _line(self, line, mode):
        if line == "object-group network VtyClients" and mode[0] == "config":
            mode[0] = "object-group network VtyClients"
            return ""
        if ((mode[0] == "interface:" + self.vrf_port
             and line.startswith(("vrf forwarding ", "no vrf forwarding ", "ip address ")))
                or (mode[0] == "object-group network VtyClients" and line.startswith(("host ", "no host ")))):
            context = ("interface " + self.vrf_port if mode[0].startswith("interface:") else mode[0])
            transport = FakeCiscoRouting("iosxe", self.snapshot())
            transport.apply(["configure terminal", context, line, "end"])
            self.lines = transport.lines[len(self.header.splitlines()):]
            if "vrf forwarding" in line:
                return f"% Interface {self.vrf_port} IPv4 disabled and address(es) removed due to\nenabling VRF Tenant"
            return ""
        return super()._line(line, mode)


@pytest.mark.parametrize("other_interfaces, accepted", [
    ((), True),
    (("GigabitEthernet8/9",), False),
    (None, False),
])
def test_ios_nat_management_path_uses_configured_interface_with_nvi0(other_interfaces, accepted):
    device = ContextIos("iosv")
    device.ssh_local = "192.0.2.61"
    target = "GigabitEthernet8/9"
    device.add_config([f"interface {target}", " ip address 198.51.100.65 255.255.255.252", " shutdown"])
    text = device.snapshot()
    plan = planned("ios", device.firmware, text, "nat-interface", target, {"role": "inside"}, True, op="update")
    port_rows = () if other_interfaces is None else (device.egress, *other_interfaces)
    address_rows = "".join(f"{name}  {device.ssh_local}  YES DHCP up up\n" for name in (*port_rows, "NVI0"))

    def query(command):
        if command == "show ip interface brief":
            return 0, "Interface              IP-Address      OK? Method Status  Protocol\n" + address_rows
        if command == f"show interfaces {target}":
            return 0, f"{target} is administratively down, line protocol is down\n"
        if command == "show ip nat statistics":
            return 0, ""
        return device.query_status(command)

    access = SimpleNamespace(query_status=query, check_query_status=query)
    spec = SimpleNamespace(platform="ios", protected={})
    if accepted:
        exec_ios.plan_prechecks(access, spec, plan, text)
    else:
        with pytest.raises(Rejected, match="the IPv4 SSH session path could not be identified") as refusal:
            exec_ios.plan_prechecks(access, spec, plan, text)
        assert refusal.value.reason_codes == ["port_management_interface"]


def ios_route(network, protocol, descriptor):
    return (f'Routing entry for {network}\n  Known via "{protocol}", distance 1, metric 0\n'
            f"  Routing Descriptor Blocks:\n  * {descriptor}\n"
            "      Route metric is 0, traffic share count is 1\n")


class EdgeRouteIos(ContextIos):
    intermediate = "198.51.100.194"
    prefix = "203.0.113.128/25"
    target = "203.0.113.128 255.255.255.128"
    rule = f"ip route {target} Tunnel60"

    def __init__(self):
        super().__init__()
        self.add_config(["interface Tunnel60", " ip address 203.0.113.17 255.255.255.252",
                         " tunnel mode ipsec ipv4", " tunnel destination 198.51.100.70"])
        self.route_reads = []
        self.chain = ios_route(self.intermediate + "/32", "static", "192.0.2.1")
        self.bad_readback = None

    def query_status(self, command):
        if command == f"show ip cef {self.ssh_peer} detail":
            return 0, (f"{self.ssh_peer}/32, flags\n  recursive via {self.intermediate}\n"
                       f"  nexthop 192.0.2.1 {self.egress}\n")
        if command.startswith("show ip route "):
            self.route_reads.append(command)
            routes = {
                self.ssh_peer: ios_route(self.ssh_peer + "/32", "static", self.intermediate),
                self.intermediate: self.chain,
                "192.0.2.1": ios_route("192.0.2.0/24", "connected", f"directly connected, via {self.egress}"),
            }
            return 0, routes[command.removeprefix("show ip route ")]
        return super().query_status(command)

    def check_query_status(self, command):
        if command == "show ip route " + self.target:
            if self.rule in self.lines:
                return 0, self.bad_readback or ios_route(self.prefix, "static", "directly connected, via Tunnel60")
            return 0, "% Network not in table"
        if command == "show ip static route " + self.target:
            return 0, "Codes in (): UP - up, DN - Down, AD-DN - Admin-Down, DL - Deleted"
        return super().check_query_status(command)

    def _line(self, line, mode):
        if mode[0] == "config" and line in (self.rule, "no " + self.rule):
            transport = FakeCiscoRouting("iosxe", self.snapshot())
            transport.apply(["configure terminal", line, "end"])
            self.lines = transport.lines[len(self.header.splitlines()):]
            return ""
        return super()._line(line, mode)


def test_ipsec_route_protects_every_recursive_ssh_next_hop(tmp_path):
    fake = EdgeRouteIos()
    runtime = make_runtime(tmp_path, fake)
    dangerous = request("ipsec-tunnel-route", fake.intermediate + "/32", {"tunnel": "Tunnel60"}, impact=True)
    result = execute.preview(runtime, "lab-ios", dangerous)
    assert result["reason_codes"] == ["port_management_interface"], result
    assert fake.route_reads == [f"show ip route {address}" for address in (fake.ssh_peer, fake.intermediate, "192.0.2.1")]
    assert not fake.sent_lines

    safe = request("ipsec-tunnel-route", fake.prefix, {"tunnel": "Tunnel60"}, impact=True)
    for chain, reason in (
        ("% Network not in table", "port_management_interface"),
        (ios_route(fake.intermediate + "/32", "static", fake.ssh_peer), "port_management_interface"),
        ("Codes: C - connected", "cisco_routing_read_unreadable"),
    ):
        fake.chain = chain
        denied = execute.preview(runtime, "lab-ios", safe)
        assert denied["reason_codes"] == [reason], denied
    assert not fake.sent_lines


@pytest.mark.parametrize("bad_readback", (
    None, "Codes: C - connected",
    ios_route("203.0.113.0/25", "static", "directly connected, via Tunnel60"),
    ios_route("203.0.113.128/25", "static", "directly connected, via Tunnel61"),
))
def test_ipsec_route_apply_and_undo_require_operational_prefix_and_tunnel(tmp_path, bad_readback):
    fake = EdgeRouteIos()
    runtime = make_runtime(tmp_path, fake)
    req = request("ipsec-tunnel-route", fake.prefix, {"tunnel": "Tunnel60"}, impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    fake.bad_readback = bad_readback
    result = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    if bad_readback:
        assert result["result"] == "reverted", result
    else:
        assert result["result"] == "confirmed", result
        assert fake.rule in fake.lines
        undone = execute.undo(runtime, result["change_id"], "Restore the prior IPv4 route")
        assert undone["result"] == "confirmed", undone
    assert fake.rule not in fake.lines


@pytest.mark.parametrize("bad_ip", (False, True))
def test_ios_apply_rechecks_egress_pin_and_operational_vrf_ip(tmp_path, bad_ip):
    fake = ContextIos()
    fake.add_config(["vrf definition Tenant", " address-family ipv4", " exit-address-family", "!",
                     "interface Loopback60", " ip address 198.51.100.70 255.255.255.255"])
    fake.lines = edge_base(fake).splitlines()[len(fake.header.splitlines()):]
    fake.saved = list(fake.lines)
    runtime = make_runtime(tmp_path, fake)
    req = request("vrf-interface", "Loopback60", {"vrf": "Tenant"}, op="update", impact=True)

    # The SSH local address is on Ethernet0/0. CEF can use a different interface.
    fake.egress = "Loopback60"
    protected = execute.preview(runtime, "lab-ios", req)
    assert protected["result"] == "rejected", protected
    assert "port_protected" in protected["reason_codes"]
    assert not fake.sent_lines
    fake.egress = "Ethernet0/0"
    fake.route_status = 1
    unreadable = execute.preview(runtime, "lab-ios", req)
    assert unreadable["reason_codes"] == ["cisco_routing_read_unreadable"]
    fake.route_status = 0
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    with pytest.raises(Rejected, match="preview"):
        execute.apply(runtime, "lab-ios", req)
    assert not fake.sent_lines
    fake.fail_ip_readback = bad_ip
    result = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    if bad_ip:
        assert result["result"] == "reverted", result
        assert " vrf forwarding Tenant" not in fake.lines
    else:
        assert result["result"] == "confirmed", result
        assert " vrf forwarding Tenant" in fake.lines
        undone = execute.undo(runtime, result["change_id"], "Restore the interface VRF")
        assert undone["result"] == "confirmed", undone
        assert " vrf forwarding Tenant" not in fake.lines
    assert " ip address 198.51.100.70 255.255.255.255" in fake.lines


@pytest.mark.parametrize("fail_login", (False, True))
def test_vty_acl_object_requires_impact_and_proves_fresh_logins(tmp_path, fail_login):
    fake = ContextIos()
    fake.add_config(["object-group network VtyClients", " host 198.51.100.42", "!",
                     "ip access-list extended SshPolicy", " permit ip object-group VtyClients any",
                     " permit tcp host 192.0.2.40 any eq 22", "!"])
    line = next(i for i, body in enumerate(fake.lines) if body.startswith("line vty "))
    fake.lines.insert(line + 1, " access-class SshPolicy in")
    fake.saved = list(fake.lines)
    runtime = make_runtime(tmp_path, fake)
    req = request("acl-network-object", "VtyClients", {"members": "198.51.100.43/32"}, op="update")
    blocked = execute.preview(runtime, "lab-ios", req)
    assert blocked["reason_codes"] == ["endpoint_impact_required"], blocked
    unsafe = request("acl-network-object", "VtyClients", {"members": "192.0.2.40/32"}, op="update", impact=True)
    blocked = execute.preview(runtime, "lab-ios", unsafe)
    assert blocked["reason_codes"] == ["port_management_interface"], blocked
    assert not fake.sent_lines

    req = request("acl-network-object", "VtyClients", {"members": "198.51.100.43/32"}, op="update", impact=True)
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    fake.fresh.clear()
    fake.fail_new_login = fail_login
    result = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert fake.fresh[-2:] == ["write", "check"]
    if fail_login:
        assert result["result"] == "reverted", result
        assert " host 198.51.100.42" in fake.lines
    else:
        assert result["result"] == "confirmed", result
        assert " host 198.51.100.43" in fake.lines
        undone = execute.undo(runtime, result["change_id"], "Restore the VTY ACL object")
        assert undone["result"] == "confirmed", undone
        assert " host 198.51.100.42" in fake.lines


@pytest.mark.parametrize("route", ("mgmt0", "recursive", "Ethernet1/48", None))
def test_nxos_checks_actual_route_to_the_ssh_socket(route):
    text = overlay_config()
    snapshot = nxos.load(text, FakeNxos().firmware)
    plan = {"table": "vrf", "key": "Tenant"}
    commands = []
    replies = {
        "show users": "admin pts/0 Dec 2 00:01 (192.0.2.40) session=ssh *\n",
        "show sockets connection tcp foreign 192.0.2.40": (
            "tcp ESTABLISHED 0 192.0.2.55(22)\n  management 0 192.0.2.40(42000)\n"),
        "show ip route 192.0.2.40 vrf management": (
            f"0.0.0.0/0, ubest/mbest: 1/0\n   *via 192.0.2.1, {route}, [1/0], 10:11:12, static\n"
            if route else "0.0.0.0/0, ubest/mbest: 1/0\n"),
    }
    if route == "recursive":
        replies["show ip route 192.0.2.40 vrf management"] = (
            "0.0.0.0/0, ubest/mbest: 1/0\n   *via 192.0.2.1, [1/0], 10:11:12, static\n")
        replies["show ip route 192.0.2.1 vrf management"] = (
            "192.0.2.1/32, ubest/mbest: 1/0, attached\n   *via 192.0.2.1, mgmt0, [250/0], 10:11:12, am\n")

    def read(command):
        commands.append(command)
        return replies[command]

    access = SimpleNamespace(with_interactive_reader=lambda spec, inspect: inspect(read),
                             query_status=lambda command: (0, read(command)))
    if route in {"mgmt0", "recursive"}:
        exec_nxos._contextual_routing_prechecks(access, snapshot, plan, set())
    else:
        with pytest.raises(Rejected, match="SSH peer route"):
            exec_nxos._contextual_routing_prechecks(access, snapshot, plan, set())
    assert commands == list(replies)


def test_cli_warning_only_exempts_successful_ios_vrf_address_removal():
    warning = "% Interface Loopback60 IPv4 disabled and address(es) removed due to\nenabling VRF Tenant"
    assert ios.cli_error("vrf forwarding Tenant\n" + warning) is None
    assert ios.cli_error("description something\n" + warning).startswith("% Interface")
    assert ios.cli_error("vrf forwarding Tenant\n" + warning + "\n% Invalid input").startswith("% Invalid")


@pytest.mark.parametrize(("platform", "prefix", "read", "settings"), [
    ("ios", "ip vrf", "show ip vrf", [" description Example"]),
    ("iosxe", "vrf definition", "show vrf", [" address-family ipv4", " exit-address-family"]),
])
def test_ios_vrf_deletion_notice_allows_verified_apply(tmp_path, monkeypatch, platform, prefix, read, settings):
    target = prefix + " Acceptance"
    command = "no " + target
    capture = Path(__file__).parent / "fixtures" / "cisco_context_profiles" / (platform + "-vrf-delete-notice.txt")
    notice = capture.read_text(encoding="utf-8").strip()
    device = ContextIos(NODES[platform])
    device.add_config([target, *settings])
    line = device._line
    check = device.check_query_status

    def apply_command(value, mode):
        if value == command:
            start = device.lines.index(target)
            end = device.lines.index("!", start)
            del device.lines[start:end]
            return notice
        return line(value, mode)

    def check_vrf(value):
        if value == read and platform == "ios":
            return 0, "  Name   Default RD   Interfaces\n"
        if value == read + " Acceptance" and platform == "iosxe":
            if target not in device.lines:
                return 0, "% No VRF named Acceptance"
            return 0, "  Name   Default RD   Protocols   Interfaces\n  Acceptance  <not set>  ipv4\n"
        return check(value)

    monkeypatch.setattr(device, "_line", apply_command)
    monkeypatch.setattr(device, "check_query_status", check_vrf)
    runtime = make_runtime(tmp_path, device)
    req = request("vrf", "Acceptance", op="delete")
    preview = execute.preview(runtime, "lab-ios", req)
    assert preview["result"] == "ready", preview
    result = execute.apply(runtime, "lab-ios", req, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed", (result["reason"], result.get("postcheck_differences"))
    assert target not in device.lines
    assert ios.cli_error(f"no {prefix} Another\n" + notice) == notice
    assert ios.cli_error(command + "\n" + notice + "\n% Invalid input").startswith("% Invalid")


def test_nxos_existing_neighbor_af_leaves_other_address_families_intact():
    after = overlay_config()
    router, neighbor = "router bgp 65150", "neighbor 203.0.113.62"
    family, communities = "address-family l2vpn evpn", "send-community extended"
    after += f"  {neighbor}\n    remote-as 65152\n    address-family ipv4 unicast\n"
    roundtrip("nxos", after, "evpn-address-family", "65150:203.0.113.62", {"send-community": "enabled"},
              write=[router, neighbor, family, communities], reverse=[router, neighbor, "no " + family],
              added=[(router, neighbor, family), (router, neighbor, family, communities)], impact=True)


def test_nxos_vrf_readback_checks_address_and_context():
    text = add(FakeNxos().snapshot(), "nxos", """vrf context Tenant
interface loopback60
  vrf member Tenant
  ip address 198.51.100.70/32""")
    plan = {"table": "vrf-interface", "platform": "nxos", "key": "loopback60", "firmware": FakeNxos().firmware}
    checked = []

    def read(command):
        checked.append(command)
        return 0, """IP Interface Status for VRF "Tenant"(3)
loopback60, Interface status: protocol-up/link-up/admin-up, iod: 12,
  IP address: 198.51.100.70, IP subnet: 198.51.100.70/32 route-preference: 0, tag: 0"""

    access = SimpleNamespace(snapshot=lambda: text, check_query_status=read)
    assert exec_nxos.observe(access, plan) == {"vrf": "Tenant", "ipv4-address": "198.51.100.70/32"}
    assert checked == ["show ip interface loopback60 vrf Tenant"]
    access.check_query_status = lambda command: (0, read(command)[1].replace('VRF "Tenant"', 'VRF "default"'))
    with pytest.raises(Rejected, match="restored IPv4"):
        exec_nxos.observe(access, plan)


@pytest.mark.parametrize("table, key, changes", (
    ("vrf-interface", "Ethernet1/48", {"vrf": "Tenant"}),
    ("acl-network-object", "Clients", {"members": "10:203.0.113.8/32"}),
))
def test_trunk_context_and_its_acl_are_protected(table, key, changes):
    before = re.sub(r"^interface Ethernet1/48\n(?: +[^\n]*\n)*", "", FakeNxos().snapshot(), flags=re.M)
    text = add(before, "nxos", """vrf context Tenant
interface Ethernet1/48
  switchport mode trunk
  ip port access-group Transit in
ip access-list Transit
  10 permit ip addrgroup Clients any
object-group ip address Clients
  10 host 203.0.113.7""")
    with pytest.raises(Rejected, match="standalone routed endpoint"):
        planned("nxos", FakeNxos().firmware, text, table, key, changes, True, op="update")


def test_overlay_rejects_an_inactive_configured_trunk_that_carries_the_vlan():
    text = overlay_config().replace("interface Ethernet1/48\n", "interface Ethernet1/48\n"
                                    "  switchport mode trunk\n  switchport trunk allowed vlan 233-235\n")
    snapshot = engine.adapter_for("nxos").load(text, FakeNxos().firmware)
    with pytest.raises(Rejected, match="overlay VLAN is on a trunk"):
        nxos_overlay_profiles.protect_trunks(snapshot, "vxlan-vlan-vni", "234", set())
