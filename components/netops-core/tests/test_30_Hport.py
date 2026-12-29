"""The Cisco port, optics, CDP, FHRP and vPC layers: alone in a process, and behind the shared steps of the Helper."""

import subprocess
import sys

import pytest

# Every name the other layers may ask for, by module.
NAMES = {
    "read.cdp": "PROFILES parse register",
    "read.fhrp": """NXOS_GATEWAY_QUERIES XE_DETAIL_KEYS _FHRP_AFTER_AUTH _FHRP_AUTH _NXOS_GATEWAY_IGNORED _NXOS_HSRP_GROUP
        _NXOS_HSRP_HISTORY _NXOS_VRRP_GROUP _NXOS_VRRP_TRANSITION _XE_CHANGES _XE_FHRP_LABELS _XE_FHRP_OTHER _XE_GROUP
        _XE_SLA_FIELDS _XE_TRACK_CONSUMER _XE_TRACK_HEADER _XE_TRACK_OBJECT _XE_TRACK_PORT _XE_TRACK_STATE _XE_TRACK_TYPE
        _xe_blocks nxos_gateway_detail xe_detail xe_gateway_detail xe_ip_sla xe_redact_fhrp xe_tracking""",
    "read.switch_vpc": "_KEY_VALUE _lines compare consistency summarize",
    "read.hport": """clients_report__VPC_PEER_LINK clients_report___aggregate ip_interfaces__JOINS
        ip_interfaces__NXOS_ADDRESS_HEADING ip_interfaces__NXOS_ADDRESS_TABLES ip_interfaces__ROUTER_INTERFACES
        ip_interfaces___parsers ip_interfaces___queries ip_interfaces__ios ip_interfaces__ios__handle
        ip_interfaces__ios_addresses ip_interfaces__nxos ip_interfaces__nxos__handle ip_interfaces__nxos_address_inventory
        ip_interfaces__nxos_address_inventory__address_record ip_interfaces__nxos_address_inventory__handle
        optics___IOS_FLAGS optics___IOS_HEAD optics___IOS_METRICS optics___IOS_PREAMBLE optics___IOS_ROW optics___IOS_VALUE
        optics___NXOS_DOM_HEADING optics___NXOS_LANE optics___NXOS_LANE_COUNT optics___NXOS_METRIC optics___NXOS_METRICS
        optics___NXOS_MODULE_METRICS optics___NXOS_PORT optics___NXOS_VALUE optics___ios_evaluate optics___nxos_dom_block
        optics__ios_transceiver optics__nxos_dom_not_applicable optics__nxos_transceiver optics__payload
        port_errors__IOS_DETAIL_HEADER port_errors__PROFILES port_errors___IOS_CLEARING port_errors___IOS_CLEARING_AGE
        port_errors___IOS_CLEARING_CLOCK port_errors___IOS_CLEARING_UNITS port_errors___ios_clearing_age
        port_errors___ios_clearing_changed port_errors___ios_clearing_value port_errors___nxos_flap_in_interval
        port_errors__bounded_queries port_errors__decode_baseline port_errors__finalize port_errors__ios_details
        port_errors__nxos_detail_scope port_errors__nxos_details port_errors__output_state port_errors__parse
        port_errors__read port_errors__read_cost port_errors__request port_errors__shape port_vlan__IOS_VOICE_PROFILES
        port_vlan__SWITCHPORT port_vlan___CISCO_CAMPUS port_vlan___bindings port_vlan___campus port_vlan___join_access_voice
        port_vlan___status_joins port_vlan___switchport_vlan_id port_vlan__access_switchport port_vlan__join_vlans
        port_vlan__parse port_vlan__read port_vlan__trunks__handle switch_dhcp___NXOS_DAI_REQUIRED
        switch_dhcp___NXOS_DHCP_MESSAGES switch_dhcp___NXOS_DHCP_SECTIONS switch_dhcp___NXOS_DHCP_TOTALS
        switch_dhcp___NXOS_RELAY_DROPS switch_dhcp___NXOS_SNOOPING_DROPS switch_dhcp___SNOOPING_BINDING_HEADER
        switch_dhcp___SNOOPING_BINDING_TOTAL switch_dhcp___snooping_bindings switch_dhcp__ios_snooping_bindings
        switch_dhcp__nxos_bindings switch_dhcp__nxos_dai switch_dhcp__nxos_dhcp_counters switch_dhcp__nxos_relay
        switch_dhcp__nxos_snooping""",
}
FHRP = "Vlan10 - Group 1\n  authentication text example\n  key-string example\n"
FHRP_MASKED = "Vlan10 - Group 1\n  authentication text <REDACTED>\n  key-string <REDACTED>\n"
IOS_DETAIL = """GigabitEthernet0/1 is up, line protocol is up
  Last clearing of "show interface" counters 00:10:00
     5 input errors, 2 CRC, 0 frame, 0 overrun, 0 ignored
     3 output errors, 0 collisions, 1 interface resets
"""
COUNTERS = """Port      Align-Err  FCS-Err  Xmit-Err  Rcv-Err  UnderSize  OutDiscards
Gi0/1             0        2         3        5          0            0
"""


def run(source):
    done = subprocess.run([sys.executable, "-B", "-c", source], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr


def layers():
    from netops_core import registry
    from netops_core.api import Family

    return {name: registry.layer(Family.CISCO, name) for name in NAMES}


def check_isolated_names():
    found = layers()
    for name, members in NAMES.items():
        missing = [member for member in members.split() if not hasattr(found[name], member)]
        assert not missing, (name, missing)
    loaded = {name for name in sys.modules if name.startswith("netops_core.plugins.")}
    assert all(name.startswith("netops_core.plugins.cs") for name in loaded), loaded
    assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)


def check_isolated_services():
    """The layers call the services with the arguments of the former modules."""
    from types import ModuleType, SimpleNamespace

    found = layers()
    rules, cdp, fhrp = found["read.hport"], found["read.cdp"], found["read.fhrp"]
    calls = []

    def note(name, answer):
        def call(*args, **keywords):
            calls.append((name, args, keywords))
            return answer(*args, **keywords)
        return call

    def scan(text, handle):
        rows = []
        for raw in text.splitlines():
            got = handle(raw, raw.strip())
            rows.extend([got] if isinstance(got, dict) else got or [])
        return rows, []

    def parts(value):
        return {"name": value.replace("Gi", "GigabitEthernet") if value.startswith("Gi0") else value, "aggregate": False}

    tables = SimpleNamespace(port=note("port", lambda value: value), record=note("record", lambda table, **row: row),
                             scan=scan, vlan=int, parse=note("parse", lambda *args, **keywords: None))
    normalize_port = note("normalize_port", parts)
    rules.bind_tables(note("tables", lambda: tables))
    rules.bind_normalization(normalize_port, note("normalize_mac", str.lower), note("status", lambda text: "unsupported"))
    queries = {profile: {name: SimpleNamespace(slots={"interface": SimpleNamespace(kind=profile + ":" + name)})
                         for name in ("interface_errors", "interface_details")} for profile in rules.port_errors__PROFILES}
    rules.bind_policy(note("validate", lambda value, kind: value), note("enrolled", lambda value, kind, listed: value in listed),
                      queries)
    tabular = object()
    rules.bind_port_errors(note("record_port", lambda name: {"port": name}), tabular, lambda value: value.startswith("show "),
                           note("finalize", lambda result: result), ("rx_errors",), ("rx_octets", "tx_octets", "link_speed_bps"))
    rules.bind_port_vlan(lambda name, mode="unknown", **values: {"port": name, "mode": mode, **values},
                         note("campus", lambda text: "campus"), note("trunks", lambda text: "trunks"), None, None)
    rules.bind_ip_interfaces(lambda value: value, note("address", lambda row, ip, vrf=None: [{**row, "ip": ip, "vrf": vrf}]), None)
    rules.bind_optics(lambda state, port: {"state": state, "interface": port}, lambda unit: {"unit": unit, "status": None}, float)
    rules.bind_dhcp(r"[0-9.]+", note("ipv4", lambda value: True))
    assert rules.tabular is tabular

    def made(name):
        found = [(args, keywords) for called, args, keywords in calls if called == name]
        calls.clear()
        return found

    rows, _ = rules.port_errors__ios_details(IOS_DETAIL)
    assert made("record_port") == [(("GigabitEthernet0/1",), {})]
    assert rows == [{"port": "GigabitEthernet0/1", "last_counter_clear": "00:10:00", "rx_errors": 5, "crc": 2, "tx_errors": 3}]
    for profile, port, answer in (("cisco_ios", "Gi0/1", ("interfaces_counters_errors", {}, {"port": "GigabitEthernet0/1"})),
                                  ("cisco_nxos", "Ethernet1/1.5",
                                   ("interface_errors", {"interface": "Ethernet1/1.5"}, {"port": "Ethernet1/1.5"}))):
        assert rules.port_errors__request(profile, port) == answer
        value = parts(port)["name"]
        assert [call[:2] for call in calls] == [("normalize_port", (port,)), ("validate", (value, profile + ":interface_errors")),
                                                ("normalize_port", (value,))]
        calls.clear()
    assert rules.port_errors__request("cisco_xe", None) == ("interfaces_counters_errors", {}, {}) and not calls
    assert rules.port_errors__bounded_queries("cisco_xe", "Gi0/1", {"interface_details"}, {"interfaces": ["Gi0/1"]}) == {
        "interface_details": {"interface": "Gi0/1"}}
    assert made("enrolled")[0] == (("Gi0/1", "cisco_xe:interface_details", {"Gi0/1"}), {})
    assert rules.port_errors__output_state("cisco_ios", "interface_errors", "text", "permission_denied", 0) == "unsupported"
    assert made("status") == [(("text",), {})]
    assert rules.port_vlan__parse("cisco_nxos", "interfaces", "a") == "campus"
    assert rules.port_vlan__parse("cisco_xe", "interfaces_trunk", "b") == "trunks"
    assert rules.port_vlan__parse("arista_eos", "interfaces", "c") is None
    assert [call[:2] for call in calls] == [("campus", ("a",)), ("trunks", ("b",))]
    calls.clear()
    rows, _ = rules.ip_interfaces___parsers()["cisco_nxos"](
        "ip_interface", 'IP Interface Status for VRF "blue"(3)\nVlan10 192.0.2.1 protocol-up/link-up/admin-up')
    assert rows == [{"interface": "Vlan10", "admin_status": "up", "oper_status": "up", "ip": "192.0.2.1", "vrf": "blue"}]
    assert made("address")[0][1] == {"vrf": "blue"}
    rows, unknown = rules.ip_interfaces__nxos_address_inventory("ip_interface_addresses", """\
IP Interface Status for VRF "blue"(3)
Interface            IP Address      Interface Status
Vlan10               192.0.2.1/24    protocol-up/link-up/admin-up
                     198.51.100.1/25 (secondary)
""")
    assert [(row["interface"], row["ip"], row["prefix_length"], row["vrf"]) for row in rows] == [
        ("Vlan10", "192.0.2.1", 24, "blue"), ("Vlan10", "198.51.100.1", 25, "blue")] and not unknown
    assert rules.ip_interfaces__nxos_address_inventory("ip_interface_addresses", "")[1] == [
        {"line": 1, "text": "NX-OS interface address heading is missing"}]
    rows, unknown = rules.switch_dhcp__ios_snooping_bindings("""\
MacAddress          IpAddress        Lease(sec)  Type           VLAN  Interface
00:00:5E:00:53:01   192.0.2.10       600         dhcp-snooping  10    Gi0/1
Total number of bindings: 1
""", str)
    assert rows[0]["mac"] == "00:00:5e:00:53:01" and not unknown
    assert rules.optics__payload("cisco_ios", "interface_transceiver", "", {"interface": "Gi0/1"}) == {
        "optics": {"state": "empty", "interface": "Gi0/1"}}
    assert rules.optics__payload("exos", "interface_transceiver", "", None) == {}
    assert rules.clients_report___aggregate("vPC Peer-Link") and not rules.clients_report___aggregate("Po1")

    # The age parser belongs to a layer of another step. Only this test replaces it.
    ages = sys.modules["netops_core.plugins.cs.read.ios_ports"] = ModuleType("ios_ports")
    ages._seconds = note("seconds", lambda text: 60)
    calls.clear()
    assert rules.port_errors___nxos_flap_in_interval("00:01:00", 300) is True
    assert made("seconds") == [(("00:01:00",), {})]

    cdp.bind_parsers(lambda: tables, normalize_port)
    rows, unknown = cdp.parse("cdp_neighbor", """\
-------------------------
Device ID: access-1
Platform: cisco WS-C2960,  Capabilities: Switch IGMP
Interface: GigabitEthernet0/1,  Port ID (outgoing port): Gi0/2
""")
    assert made("port") == [(("GigabitEthernet0/1",), {})]
    assert rows[0]["neighbor_port"] == "GigabitEthernet0/2" and not unknown
    assert fhrp.xe_redact_fhrp(FHRP) == FHRP_MASKED


def check_role_identity(first):
    """The Helper host and registry return the same modules in either order."""
    from importlib import import_module

    from netops_core import registry
    from netops_core.api import Family
    from netops_helper import plugin_host

    for name in ("cdp", "fhrp", "switch_vpc"):
        def role():
            return plugin_host.cs_layer("read." + name)

        def layer():
            return registry.layer(Family.CISCO, "read." + name)

        a, b = (role, layer) if first == "role" else (layer, role)
        assert a() is b()
        for load, other in ((a, b), (b, a)):
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(load(), "marker", name, raising=False)
                assert other().marker == name
    plan = import_module("netops_helper.topology.plan")
    assert plan.CDP_PROFILES is plugin_host.cs_layer("read.cdp").PROFILES


def check_role_order():
    """The shared steps ask the Cisco layer once, at the place where the platform was compared."""
    from types import SimpleNamespace

    from netops_helper import ip_interfaces, optics, port_errors, port_vlan, switch_dhcp, tables
    from netops_helper.clients import report

    rules = layers()["read.hport"]
    assert port_errors.PROFILES[:4] == (*rules.port_errors__PROFILES, "arista_eos")
    assert list(ip_interfaces.QUERIES) == list(ip_interfaces.PARSERS) == [
        "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "exos", "juniper_junos", "juniper_junos_els", "fortinet"]
    assert list(ip_interfaces.JOINS) == ["linux", "cisco_ios", "cisco_xe", "cisco_nxos", "exos"]
    assert port_vlan.CAMPUS == {"cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos"}
    assert {name for name, query in port_vlan.BINDINGS.items() if query == "interfaces_trunk"} == port_vlan.CAMPUS
    for module, names in ((ip_interfaces, "ios nxos ios_addresses nxos_address_inventory ROUTER_INTERFACES NXOS_ADDRESS_TABLES"),
                          (optics, "ios_transceiver nxos_transceiver nxos_dom_not_applicable"),
                          (port_errors, "ios_details nxos_details nxos_detail_scope bounded_queries IOS_DETAIL_HEADER"),
                          (port_vlan, "IOS_VOICE_PROFILES SWITCHPORT access_switchport"),
                          (switch_dhcp, "nxos_bindings ios_snooping_bindings nxos_snooping nxos_relay nxos_dhcp_counters nxos_dai")):
        for name in names.split():
            assert getattr(module, name) is getattr(rules, module.__name__.rpartition(".")[2] + "__" + name)
        assert not hasattr(module, "no_such_name")
    assert rules.record is port_errors.record and rules.tabular is port_errors.tabular
    assert rules.optics___NUMBER == optics._NUMBER

    trace = []

    def spy(patch, owner, name, label=None):
        original = getattr(owner, name)

        def call(*args, **keywords):
            trace.append(label or name)
            return original(*args, **keywords)
        patch.setattr(owner, name, call)

    with pytest.MonkeyPatch.context() as patch:
        for name in ("request", "parse", "finalize", "read", "read_cost", "output_state", "decode_baseline", "shape",
                     "_ios_clearing_changed"):
            spy(patch, rules, "port_errors__" + name)
        for name in ("optics__payload", "port_vlan__parse", "port_vlan__read", "port_vlan__join_vlans",
                     "port_vlan__trunks__handle", "clients_report___aggregate"):
            spy(patch, rules, name)
        spy(patch, port_errors._ju, "port_errors_parse", "ju.parse")
        spy(patch, port_errors._ju, "finalize", "ju.finalize")
        spy(patch, port_errors._ju, "payload", "ju.payload")
        spy(patch, port_errors._ar, "read_cost", "ar.read_cost")
        spy(patch, port_errors, "_extreme", "extreme")

        def steps(call, *expected):
            trace.clear()
            result = call()
            assert tuple(trace) == expected, trace
            return result

        # An interface detail is parsed before any other family is asked, a counter table after all of them.
        rows, _ = steps(lambda: port_errors.parse("cisco_ios", IOS_DETAIL, "show interfaces"), "port_errors__parse")
        assert rows[0]["rx_errors"] == 5
        rows, _ = steps(lambda: port_errors.parse("cisco_ios", COUNTERS, "show interfaces counters errors"),
                        "port_errors__parse", "extreme", "ju.parse")
        assert (rows[0]["rx_errors"], rows[0]["crc"], rows[0]["tx_errors"]) == (5, 2, 3)
        steps(lambda: port_errors.request("cisco_ios", None), "extreme", "port_errors__request")
        steps(lambda: port_errors.request("exos", None), "extreme")
        assert steps(lambda: port_errors.read_cost("cisco_xe", None, ()), "extreme", "ar.read_cost", "port_errors__read_cost") == 2
        assert steps(lambda: port_errors.read_cost("exos", None, ()), "extreme") == 2
        steps(lambda: port_errors.output_state("cisco_ios", "version", "", "ok", 0), "port_errors__output_state")
        steps(lambda: optics.payload("cisco_nxos", "interface_transceiver", "", None), "ju.payload", "optics__payload")
        steps(lambda: port_vlan.parse("cisco_ios", "interfaces_trunk", ""), "port_vlan__parse")
        steps(lambda: port_vlan.parse("arista_eos", "interfaces_trunk", ""), "port_vlan__parse")
        assert steps(lambda: report._aggregate("vPC Peer-Link"), "clients_report___aggregate") is True

        auth = SimpleNamespace(ssh_platform="cisco_ios", enabled_queries={"interfaces_counters_errors", "interfaces_trunk"},
                               read_inventory={})
        read = []

        def query_read(auth, profile, name, table, params=None):
            read.append((name, table, params))
            return tables.parse(profile, table, name, COUNTERS, command="show interfaces counters errors")
        result = steps(lambda: port_errors.read(auth, None, query_read), "port_errors__read", "port_errors__request",
                       "port_errors__output_state", "port_errors__parse", "extreme", "ju.parse", "ju.finalize",
                       "port_errors__finalize", "ju.finalize", "port_errors__finalize")
        assert read == [("interfaces_counters_errors", "interface_errors", {})]
        assert result["ok"] and result["records"][0]["port"] == "GigabitEthernet0/1"

        # A baseline of the same read: the clearing time is checked once, the interval step is asked after the deltas.
        result.update(captured_at="2026-01-01T00:00:00+00:00", profile="cisco_ios")
        result["records"][0]["last_counter_clear"] = "00:10:00"
        token = steps(lambda: port_errors.shape(result, "key"))["counter_baseline"]
        baseline = steps(lambda: port_errors.decode_baseline(token, "key"), "port_errors__decode_baseline")
        later = {**result, "captured_at": "2026-01-01T00:05:00+00:00"}
        steps(lambda: port_errors.shape(later, "key", baseline), "port_errors___ios_clearing_changed", "port_errors__shape")

        def vlan_read(query, table, params=None):
            return tables.parse("cisco_ios", table, query, "Port  Mode  Encapsulation  Status  Native vlan\nGi0/1  on  802.1q  trunking  1\n")
        steps(lambda: port_vlan.read(auth, vlan_read), "port_vlan__parse", "port_vlan__read")
        rows = {"records": []}
        assert steps(lambda: port_vlan.join_vlans(auth, rows, vlan_read), "port_vlan__join_vlans") is rows


def check_role_engine_only():
    """The FHRP detail is masked in a process that has read no table yet."""
    from netops_helper import engine, plugin_host, sanitize, triage_health
    fhrp = plugin_host.cs_layer("read.fhrp")
    assert engine and "netops_helper.port_errors" not in sys.modules
    assert triage_health.xe_redact_fhrp is fhrp.xe_redact_fhrp
    assert fhrp.xe_redact_fhrp(FHRP) == FHRP_MASKED
    assert sanitize._mask_log_values(FHRP, fhrp._FHRP_AUTH, fhrp._FHRP_AFTER_AUTH) == FHRP_MASKED


CHECKS = {"isolated_names": check_isolated_names, "isolated_services": check_isolated_services,
          "role_identity-role": lambda: check_role_identity("role"),
          "role_identity-layer": lambda: check_role_identity("layer"), "role_order": check_role_order,
          "role_engine_only": check_role_engine_only}


@pytest.mark.parametrize("name", CHECKS)
def test_in_a_clean_process(name):
    run(f"import runpy; runpy.run_path({__file__!r})['CHECKS'][{name!r}]()")
