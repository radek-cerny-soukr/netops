"""Run each native port layer in isolation from the Helper and other families."""

import subprocess
import sys

import pytest


def scan(text, handle):
    rows = []
    for raw in text.splitlines():
        rows.extend(handle(raw, raw.strip()))
    return rows, []


def check_arista():
    from netops_core.plugins.ar.read import hport as rules
    from netops_core.read.normalization import IdentityError

    profile = "arista_eos"
    identity = {}
    assert rules.parse_identity(profile, identity, "Arista DCS\nSoftware image version: 4.30.0F", [])
    assert identity["model"] == "DCS" and identity["os_version"] == "4.30.0F"
    with pytest.raises(IdentityError, match="identity_os_mismatch"):
        rules.parse_identity(profile, {}, "Software image version: 4.30.0F", [])
    assert rules.identity_supplements[profile] == tuple(rules.supplement_identity) == ("hostname",)
    assert rules.output_status(profile, "% Invalid input (privileged mode required) at line 1") == "permission_denied"
    assert rules.output_status(profile, "% Unavailable command") == "unsupported"
    disabled = "BGP is disabled for VRF blue"
    assert rules.confirmed_bgp_disabled(disabled, profile, "show ip bgp summary vrf blue")
    assert not rules.confirmed_bgp_disabled(disabled, profile, "show ip bgp summary")
    assert not rules.confirmed_bgp_disabled(disabled + "\nextra", profile, "show ip bgp summary vrf blue")

    for command in ("show ip bgp summary", "show ipv6 bgp summary"):
        inactive = f"\n> {command}\n% BGP inactive at line 1\n"
        assert rules.confirmed_not_configured(inactive, profile, command, 1)
        for text, platform, asked, rc in ((inactive + "extra", profile, command, 1), (inactive, profile, command, 2),
                                          (inactive, "cisco_ios", command, 1), (inactive, profile, None, 1),
                                          (inactive, profile, command + " vrf blue", 1),
                                          (inactive.replace("BGP", "OSPF"), profile, command, 1)):
            assert not rules.confirmed_not_configured(text, platform, asked, rc)

    assert rules.QUERIES == {profile: "ip_interfaces"}
    rows, unknown = rules.PARSERS[profile](
        "ip_interface", "Et1 192.0.2.1/26 up up 1500\nEt2 unassigned admin down down 1500",
        scan=scan, name=lambda value: value.replace("Et", "Ethernet"), address=lambda row, ip: [(*row.values(), ip)])
    assert rows == [("Ethernet1", "up", "up", "192.0.2.1/26")] and not unknown
    assert rules.request("Et1", normalize_port=lambda name: {"name": "Ethernet1"}) == (
        "interfaces_counters_errors", {}, {"port": "Ethernet1"})
    discards = "interfaces_counters_discards"
    for enabled in ((), (discards,)):
        query, warning = rules.port_errors_read(profile, "ok", enabled)
        assert rules.read_cost(profile, enabled) == bool(query)
        assert (query, warning) == ((discards, None) if enabled else (None, "discards_query_not_enabled"))
    assert rules.port_errors_read(profile, "permission_denied", (discards,)) == (None, None)
    assert rules.port_vlan_read[profile] == ("interfaces", "port_vlan")
    assert rules.port_vlan_parse("interfaces_trunk", "data", campus_interfaces=None, trunks=str.upper) == "DATA"
    relay = "All Req 5 4 1\nAll Resp 4 4 0"
    assert rules.eos_relay_counters(relay)["complete"]
    assert not rules.eos_relay_counters(relay + "\nEt1 2 1")["complete"]


def check_juniper():
    from netops_core.plugins.ju.read import hport as rules

    plain, els = "juniper_junos", "juniper_junos_els"
    identity = {}
    assert rules.parse_identity(els, identity, "fpc0:\nModel: first\nJunos: 21.1\nfpc1:\nModel: second", [])
    assert identity["model"] == "first"
    assert rules.identity_supplements[plain] == tuple(rules.supplement_identity) == ("hardware", "uptime")
    command = "show bgp summary | no-more"
    reply = "Warning: License key missing; requires 'BGP' license\nBGP is not running"
    assert rules.confirmed_bgp_disabled(reply, els, command)
    assert not rules.confirmed_bgp_disabled(reply + "\nextra", plain, command)
    assert rules.permission_refused(plain, "error: permission denied: show")
    assert rules.output_status(els, 0, "OSPF instance is not running") == "not_applicable"
    assert rules.output_status(els, 1, "OSPF instance is not running") is None
    lacp = "warning: lacp subsystem not running - not needed by configuration."
    for profile in (plain, els):
        assert rules.confirmed_not_configured(lacp + "\n", profile, "show lacp interfaces | no-more")
        for name in ("ospf", "ospf3"):
            assert rules.confirmed_not_configured("OSPF instance is not running", profile, f"show {name} neighbor | no-more")
    for text, profile, query in ((lacp + "\nextra", els, "show lacp interfaces | no-more"),
                                 (lacp, els, "show ospf neighbor | no-more"), (lacp, els, None),
                                 (lacp.replace("lacp", "l2-learning"), els, "show lacp interfaces | no-more"),
                                 (lacp, "arista_eos", "show lacp interfaces | no-more")):
        assert not rules.confirmed_not_configured(text, profile, query)

    assert tuple(rules.QUERIES) == (plain, els)
    assert rules.PARSERS[els] is rules.PARSERS[plain]
    rows, unknown = rules.PARSERS[els](
        "ip_interface_v6", "irb.1 up up inet 192.0.2.1/24\n  inet6 2001:db8::1/64\n  2001:db8::2",
        scan=scan, address=None, name=str, record=lambda table, **values: values, JUNOS_NAME=r"irb\.\d+")
    assert not unknown and [(row["ip"], row["prefix_length"]) for row in rows] == [
        ("2001:db8::1", 64), ("2001:db8::2", None)]
    rows, unknown = rules.junos_ospfv3(
        "ospf_neighbor", "192.0.2.1 irb.1 Full 1 36\nNeighbor-address 2001:db8::1\n192.0.2.2 irb.2 Init 1 20",
        name=str, record=lambda table, **values: values)
    assert rows[0]["state"] == "full" and unknown[0]["line"] == 3

    port = "ge-0/0/1"
    assert rules.register(els) == rules.register(plain) == "interface_details"
    with pytest.raises(ValueError, match="interface is required"):
        rules.request(plain, None, normalize_port=None, validate=None)
    rows, unknown = rules.port_errors_parse(
        els, "Input errors:\nErrors: 3, Drops: 1", f"show interfaces {port} extensive",
        record=lambda name: dict(port=name, tx_errors=None), normalize_port=None, _metadata=lambda value: False)
    assert not unknown and rows[0]["port"] == port and rows[0]["rx_errors"] == 3
    result = {"profile": els, "records": rows, "coverage": {"complete": True}}
    rules.finalize(result)
    assert not result["coverage"]["complete"] and rules.shape(plain) and rules.shape(els)
    assert rules.port_vlan_BINDINGS == {els: "ethernet_switching_interfaces"}
    assert rules.port_vlan_read == {els: (None, None)}
    optics = dict(_empty=None, _NUMBER=r"-?\d+(?:\.\d+)?", _number=float)
    text = f"Physical interface: {port}\nLaser output power : 0.1 mW / -10.0 dBm"
    assert rules.payload(plain, "interfaces", text, {"interface": port}, **optics) == {}
    data = rules.payload(els, "interface_optics", text, {"interface": port}, **optics)["optics"]
    assert data["readings"] == {"tx_power": {"value": -10.0, "unit": "dBm"}}
    assert data["state"] == "partial" and "rx_power" in data["missing_fields"]
    assert rules.junos_dhcp_status("dhcp_server_bindings", "error: the dhcp subsystem is not running") == "not_applicable"
    assert rules.junos_dhcp_status("dhcp_server_bindings", "") is None
    assert rules.junos_dhcp_status("dhcp_server_bindings", "Client IP Address: 192.0.2.1\nState: BOUND") == "unparsed"


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_isolated_layer(family):
    subprocess.run([sys.executable, "-B", __file__, family], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import plugins

    family = sys.argv[1]
    {"ar": check_arista, "ju": check_juniper}[family]()
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert all(name.split(".")[2] == family for name in sys.modules if name.startswith("netops_core.plugins."))
