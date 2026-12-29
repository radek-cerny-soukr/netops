"""Cisco read layers and their registered modules."""

import importlib.util
import re
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

from netops_core import plugins, registry
from netops_core.api import Family

NAMES = {
    "read.cisco_monitoring": """
        dot11_associations span_sessions""".split(),
    "read.cisco_multicast": """
        NXOS_ND_HEADING eigrp_neighbors eigrp_topology igmp_groups multicast_routes nxos_nd snooping_groups
        snooping_querier""".split(),
    "read.cisco_system_state": """
        add_reset_history boot ios_flash ios_license ios_redundancy nxos_flash nxos_license nxos_redundancy
        nxos_reset_history redact_boot_urls stack_power stackwise_virtual_links xe_license_summary""".split(),
    "read.ios_ports": """
        INTERFACE_QUERIES OPTIONAL PORT_STATE_BITS PROFILES TABLES _optics_rows _seconds load_balance
        poe_detail read register request stp""".split(),
    "read.overview.cisco": """
        assemble plan""".split(),
    "read.query_catalog.cisco": """
        C9800_QUERIES IOS_ADMIN_READS IOS_MANAGEMENT_QUERIES IOS_QOS_NAT_VPN_QUERIES IOS_QUERIES
        IOS_SECURITY_QUERIES IOS_XE_ADMIN_READS IOS_XE_PORT_QUERIES IOS_XE_PROBE_QUERIES IOS_XE_QUERIES
        NXOS_FORWARDING_QUERIES NXOS_LOG_HISTORY NXOS_MANAGEMENT_QUERIES NXOS_OPERATIONAL_QUERIES
        NXOS_OVERLAY_QUERIES NXOS_QOS_HARDWARE_QUERIES NXOS_QUERIES QFP_QUERIES XE_LOG_COMMAND
        XE_LOG_HISTORY XE_SECURITY_QUERIES nxos_log_window xe_log_window""".split(),
    "read.query_catalog.model": """
        CISCO_IOS_INTERFACE CISCO_IOS_PHYSICAL_INTERFACE CISCO_IOS_SWITCHPORT CISCO_NXOS_ERRORS_INTERFACE
        CISCO_NXOS_INTERFACE CISCO_NXOS_NON_SUBINTERFACE CISCO_XE_INTERFACE CISCO_XE_PHYSICAL_INTERFACE
        CISCO_XE_SWITCHPORT""".split(),
}


def _run(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


def test_read_layers_in_isolation():
    _run("layers")


def test_direct_import_first():
    _run("direct")


def test_layer_import_first():
    _run("plugin")


def test_read_service_arguments():
    _run("services")


def _layer(name):
    return registry.layer(Family.CISCO, name)


def _isolated():
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert not plugins._ROLES and Family.CISCO.value in plugins.PACKAGE_NAMES
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"cs"}


def _layers():
    for name, members in NAMES.items():
        module = _layer(name)
        assert module.__name__ == "netops_core.plugins.cs." + name
        for member in members:
            assert hasattr(module, member), (name, member)
    assert sum(map(len, NAMES.values())) == 70
    _isolated()


def _aliases(first):
    for name, members in NAMES.items():
        path = "netops_core.plugins.cs." + name
        if first == "direct":
            direct = importlib.import_module(path)
            registered = _layer(name)
        else:
            registered = _layer(name)
            direct = importlib.import_module(path)
        assert direct is registered is sys.modules[path]
        parent, _, child = path.rpartition(".")
        assert getattr(sys.modules[parent], child) is registered
        member = members[0]
        with patch.object(direct, member, object()) as value:
            assert getattr(_layer(name), member) is value
        with patch.object(registered, member, object()) as value:
            assert getattr(importlib.import_module(path), member) is value
    assert Family.CISCO in registry.native_families()


def _dependency(name, **members):
    """Supply only siblings used by this test, in the disposable process."""
    path = "netops_core.plugins.cs." + name
    if importlib.util.find_spec(path) is None:
        module = sys.modules[path] = ModuleType(path)
    else:
        module = _layer(name)
        for key in members:
            assert hasattr(module, key), (path, key)
    vars(module).update(members)
    return module


def _catalogue():
    from netops_core.read.query import Query, Slot

    model = _layer("read.query_catalog.model")
    ipv4 = {"address": Slot("addresses", "ipv4_address")}
    ipv6 = {"address": Slot("addresses", "ipv6_address")}
    model.bind_addresses(IPV4_ADDRESS=ipv4, IPV6_ADDRESS=ipv6)
    catalogue = _layer("read.query_catalog.cisco")
    for profile in (catalogue.IOS_QUERIES, catalogue.IOS_XE_QUERIES, catalogue.NXOS_QUERIES):
        assert isinstance(profile["route_lookup"], Query)
        assert profile["route_lookup"].slots["address"] is ipv4["address"]
        assert profile["ipv6_route_lookup"].slots["address"] is ipv6["address"]
    assert catalogue.IOS_QUERIES["aaa_servers"] is catalogue.IOS_MANAGEMENT_QUERIES["aaa_servers"]
    return catalogue


def _scan(text, handle):
    return [row for line in text.splitlines() if (row := handle(line, line.strip()))], []


def _tables(ports):
    bindings = {key: {} for key in ports.PROFILES}
    fields, parsers, optional = {}, {}, {}
    host = SimpleNamespace(
        BINDINGS=bindings, FIELDS=fields, QUERY_PARSERS=parsers, PROFILE_OPTIONAL_FIELDS=optional,
        MAC=r"[a-f0-9.]+", normalize_mac=Mock(return_value="mac"), port=Mock(return_value="port"),
        record=Mock(side_effect=lambda table, **values: values), scan=Mock(side_effect=_scan),
        parse=Mock(), normalize_port=Mock(return_value={"name": "port"}),
        response_envelope=Mock(return_value={"coverage": {}}))
    ports.register(host)
    assert fields == ports.FIELDS
    assert list(parsers) == [(profile, table, query) for profile in ports.PROFILES
                             for mapping in (ports.BINDINGS, ports.INTERFACE_QUERIES)
                             for table, query in mapping.items()]
    for profile in ports.PROFILES:
        assert list(bindings[profile].items()) == list(ports.BINDINGS.items())
        assert optional[profile] == ports.OPTIONAL
    monitoring = _layer("read.cisco_monitoring")
    text = "802.11 Client Stations on Dot11Radio0\nMAC Address IP address Device Name Parent State\naa - ap - p up"
    monitoring.dot11_associations("clients", text)
    host.scan.assert_called_once_with(text, ANY)
    host.normalize_mac.assert_called_once_with("aa")
    host.record.assert_called_once_with("clients", mac="mac", radio="Dot11Radio0", ssid=None,
                                        ip=None, ipv6=None, device="ap", name=None, parent="p", state="up")
    multicast = _layer("read.cisco_multicast")
    multicast.nxos_nd("nd", "ICMPv6 Adjacency Table for VRF blue\nAddress Age MAC Address State Interface\n"
                            "2001:db8::1 0 ab REACHABLE Eth1")
    host.normalize_mac.assert_called_with("ab")
    host.port.assert_called_once_with("Eth1")
    host.record.assert_called_with("nd", vrf="blue", ip="2001:db8::1", age="0", mac="mac",
                                   state="reachable", interface="port", flags=[])
    system = _layer("read.cisco_system_state")
    system.stackwise_virtual_links("virtual", "Switch SVL Ports Link-Status Protocol-Status\n1 2 Gi3 U R")
    host.port.assert_called_with("Gi3")
    host.record.assert_called_with("virtual", switch=1, link=2, interface="port", link_state="up", protocol_status="R")
    return host


def _ports(ports, host, catalogue, hport):
    from netops_core.read.normalization import source_record

    proxy = _dependency("read.proxy", read_policy___validate_slot=Mock(return_value="Gi1"))
    queries = {"cisco_ios": catalogue.IOS_QUERIES}
    _dependency("read.hpage", query_catalog__READ_QUERIES=queries)
    assert ports.request("port_rates", None, None, "Gi1") == (
        "interface_details", {"interface": "Gi1"}, {"port": "port"})
    kind = catalogue.IOS_QUERIES["interface_details"].slots["interface"].kind
    proxy.read_policy___validate_slot.assert_called_once_with("Gi1", kind)
    host.port.assert_called_with("Gi1")
    cdp = _dependency("read.cdp", parse=Mock())
    tables = _dependency("read.tables", tables__cisco_lldp=Mock())
    for profile in ports.PROFILES:
        for protocol in ("cdp", "lldp"):
            table = protocol + "_neighbor"
            parser = host.QUERY_PARSERS[profile, table, table + "_interface"]
            parser(table, "data")
    assert cdp.parse.call_args_list == [call("cdp_neighbor", "data", check_total=value) for value in (False, True)]
    assert tables.tables__cisco_lldp.call_args_list == [call("data", "ios"), call("data", "ios", check_total=True)]
    ports.rates("port_rates", "sample")
    hport.port_errors__ios_details.assert_called_once_with("sample")
    hport.port_errors__IOS_DETAIL_HEADER.fullmatch.assert_called_once_with("sample")
    ports._optics_rows("optics_port", "ios", xe=True)
    ports._optics_rows("optics_port", "nx", nxos=True)
    hport.optics__ios_transceiver.assert_called_once_with("ios", "", xe=True)
    hport.optics__nxos_transceiver.assert_called_once_with("nx", "")
    text = "Source MAC address\n"
    query = "etherchannel_load_balance"
    ports.read(query, text, {}, "ok")
    host.response_envelope.assert_called_once_with("cisco_ios", "ok", [source_record(query, text, "ok")],
                                                   identity_coverage=False)
    ports.read("power_inline_detail", "Interface: Gi1", {"interface": "Gi2"}, "ok", profile="cisco_xe")
    assert host.normalize_port.call_args_list == [call("Gi1"), call("Gi2")]
    host.parse.assert_called_once_with("cisco_xe", "poe_port", "power_inline_detail", "Interface: Gi1",
                                       status="ok", filters={"port": "port"})


def _overview(hport):
    overview = _layer("read.overview.cisco")
    environment = dict(unparsed_lines=[], unavailable=[], temperature=[], fan=[], power=[])
    health = _dependency(
        "read.hdiag", triage_health__IOS_HEALTH_TESTED=("ios",), triage_health__XE_HEALTH_TESTED=("xe",),
        triage_health__xe_platform_resources=Mock(return_value=None), triage_health__xe_cpu=Mock(return_value=None),
        triage_health__xe_memory=Mock(return_value=None), triage_health__xe_environment=Mock(return_value=None),
        triage_health__nxos_resources=Mock(return_value=({}, True)),
        triage_health__nxos_environment=Mock(return_value=(environment, True)))
    identity = dict(model="unit", os_version="xe", uptime="1 day")
    normalization = SimpleNamespace(parse_identity=Mock(return_value=identity))
    errors = SimpleNamespace(record=Mock(return_value={"port": "Gi1"}), tabular=Mock(return_value=([], [])))
    overview.bind(normalization, errors)
    assert overview.IOS_TESTED is health.triage_health__IOS_HEALTH_TESTED
    assert overview.XE_TESTED is health.triage_health__XE_HEALTH_TESTED
    scope = SimpleNamespace(platform="cisco_xe", device_types=())
    keys = ("version", "cpu", "memory", "environment", "system_resources", "interfaces_counters_errors",
            "c9800_redundancy", "c9800_chassis_rmi", "vpc_status")
    reads = {key: SimpleNamespace(status="ok", text=key) for key in keys}
    reads["interfaces_details"] = SimpleNamespace(status="ok", text="Gi1 is down, line protocol is down")
    facts = overview._Facts(scope, reads)
    assert overview._identity(facts, scope.platform) is identity
    normalization.parse_identity.assert_called_once_with(scope.platform, "version")
    overview.platform_resources("resources")
    overview._ios_cpu_memory(facts)
    overview._ios_environment(facts)
    overview._ios_interfaces(facts)
    overview._nxos_resources(facts)
    overview._nxos_interfaces(facts)
    overview._nxos_environment(facts, False)
    health.triage_health__xe_platform_resources.assert_called_once_with("resources")
    health.triage_health__xe_cpu.assert_called_once_with("cpu")
    health.triage_health__xe_memory.assert_called_once_with("memory")
    health.triage_health__xe_environment.assert_called_once_with("environment")
    health.triage_health__nxos_resources.assert_called_once_with("system_resources")
    health.triage_health__nxos_environment.assert_called_once_with("environment")
    hport.port_errors__ios_details.assert_called_with(reads["interfaces_details"].text)
    errors.record.assert_called_once_with("Gi1")
    errors.tabular.assert_called_once_with("cisco_nxos", "interfaces_counters_errors")
    _dependency("identity.c9800", CONTROLLER_IMAGE=re.compile("version"))
    wifi = _dependency("read.hwifi", triage_wifi__c9800_ha=Mock(return_value={"ha": {"state": "synchronized"}}))
    overview._ios_redundancy(facts, identity)
    wifi.triage_wifi__c9800_ha.assert_called_once_with(ANY, "xe")
    reader = wifi.triage_wifi__c9800_ha.call_args.args[0]
    assert reader("c9800_redundancy") == {"ok": True, "text": "c9800_redundancy"}
    assert reader("absent") == {"ok": False, "reason": "unavailable"}
    assert facts.fields["redundancy"][0]["state"] == "ok"
    brief = dict(state="unparsed", peer_status=None, keepalive_status=None,
                 consistency_status=None, peer_links=[], members=[])
    vpc = _dependency("read.switch_vpc", summarize=Mock(return_value=brief))
    overview._nxos_redundancy(facts, False)
    vpc.summarize.assert_called_once_with("vpc_status")


def _services():
    catalogue = _catalogue()
    ports = _layer("read.ios_ports")
    host = _tables(ports)
    hport = _dependency("read.hport", port_errors__ios_details=Mock(return_value=([{}], [])),
                        port_errors__IOS_DETAIL_HEADER=SimpleNamespace(fullmatch=Mock(return_value=None)),
                        optics__ios_transceiver=Mock(return_value={"state": "unknown"}),
                        optics__nxos_transceiver=Mock(return_value={"state": "unknown"}))
    _ports(ports, host, catalogue, hport)
    _overview(hport)
    _isolated()


if __name__ == "__main__":
    case = sys.argv[1]
    if case == "layers":
        _layers()
    elif case == "services":
        _services()
    else:
        _aliases(case)
