"""The Cisco layer and the Helper must serve the very same query objects."""

import pytest

from netops_core import api, plugins, registry
from netops_core.domain import Role
from netops_core.read.query import slot_contract
from netops_helper import configuration, normalization, overview, plugin_host, port_errors, read_policy, read_visibility
from netops_helper import tables
from netops_helper.query_catalog import READ_QUERIES, model


def _layer(name):
    return registry.layer(api.Family.CISCO, "read." + name)


@pytest.mark.parametrize("profile", ["cisco_ios", "cisco_xe", "cisco_nxos"])
def test_query_identity_slots_and_projection(profile):
    assert plugins.PACKAGE_NAMES.count("cs") == 1
    assert registry.role_family(profile, Role.HELPER) is api.Family.CISCO
    disclosure, *queries = _layer("bindings").helper(profile)
    entries = READ_QUERIES[profile]
    assert [cap.operation for cap in queries] == list(entries)
    resources = api.PluginResources("target")
    catalog = _layer("query_catalog.cisco")
    assert catalog.IPV4_ADDRESS is model.IPV4_ADDRESS
    assert catalog.IPV6_ADDRESS is model.IPV6_ADDRESS
    # Probe templates declare separate slots inline. Route lookups take the shared ones.
    assert entries["route_lookup"].slots["address"] is model.IPV4_ADDRESS["address"]
    assert entries["ipv6_route_lookup"].slots["address"] is model.IPV6_ADDRESS["address"]
    for cap in queries:
        entry = entries[cap.operation]
        assert cap.handler(resources, None) is entry
        assert cap.handler(resources, api.Slots()) == slot_contract(entry)
        request = api.ReadDisclosure(cap.operation, "sample")
        assert disclosure.handler(resources, request) == read_visibility.project(profile, cap.operation, request.text)
    for cap in (disclosure, queries[0]):
        with pytest.raises(TypeError):
            cap.handler(resources, object())


def test_overview_and_port_services():
    adapter = overview.adapter("cisco_ios")
    assert adapter is overview.adapter("cisco_xe") is overview.adapter("cisco_nxos") is _layer("overview.cisco")
    assert adapter._normalization is normalization and adapter._port_errors is port_errors
    assert adapter.IOS_TESTED is _layer("hdiag").triage_health__IOS_HEALTH_TESTED
    assert adapter.XE_TESTED is _layer("hdiag").triage_health__XE_HEALTH_TESTED
    ports = _layer("hport")
    assert ports._tables() is _layer("cdp")._tables() is _layer("ios_ports")._tables is tables
    assert ports.record is port_errors.record and ports.tabular is port_errors.tabular
    assert ports._validate_slot is tables.S.validate_slot is read_policy._validate_slot
    assert ports.READ_QUERIES is tables.S.READ_QUERIES is READ_QUERIES
    assert tables.cisco is _layer("tables").tables__cisco
    assert _layer("route_ipv6").route_ipv6__nxos("route", 'IPv6 Routing Table for VRF "default"') == ([], [])
    assert _layer("route_ipv6").route_ipv6__ios_table("route", "IPv6 Routing Table - 0 entries") == ([], [])


def test_live_helper_services():
    host = plugin_host.host()
    assert _layer("hwifi")._normalization is host.normalization
    assert _layer("config_cisco_ios").ConfigurationRedactionError is configuration.ConfigurationRedactionError
    assert _layer("config_cisco_projection")._snapshot_budget is configuration._budget
    assert configuration.configuration_rules().services._budget is configuration._budget
    assert _layer("proxy").read_policy___validate_slot("Gi1/1", "interface", host=host) == "Gi1/1"
    assert read_policy._validate_slot("0000.5e00.5301", "mac_literal") == normalization.normalize_mac("0000.5e00.5301")


def test_registered_tables_and_diagnostics():
    from netops_helper import config_indented, triage_health

    services = tables.services()
    assert services.ios_ports is _layer("ios_ports")
    assert tables.IOS_FORWARDING_PROFILES is _layer("hfam").tables_families__IOS
    assert registry.layer(api.Family.ARISTA, "read.htab")._cisco is tables.cisco
    for profile in ("arista_eos", "juniper_junos", "juniper_junos_els"):
        assert tables.BINDINGS[profile]["lldp_neighbor"] == "lldp_neighbors_detail"
        assert callable(tables.PARSERS[profile])
    diagnostics = plugin_host.ar_diagnostics()
    assert diagnostics.EOS_SEVERITIES is triage_health.EOS_SEVERITIES
    assert diagnostics._HELPER_NOTE is triage_health._HELPER_NOTE
    for profile in ("cisco_ios", "cisco_xe", "cisco_nxos"):
        assert _layer("hdiag").engine_triage___family(profile) is _layer("family_cisco_triage")
    assert config_indented.bind_adapter() is _layer("config_cisco_nxos_adapter")
    assert config_indented.NxosStreamRedactor is _layer("hcfg").NxosStreamRedactor


@pytest.mark.parametrize("profile,header,release", [
    ("cisco_ios", "Cisco IOS Software, Version ", "15.2(4)"),
    ("cisco_xe", "Cisco IOS XE Software, Version ", "17.9.4"),
    ("cisco_nxos", "Cisco Nexus Operating System (NX-OS) Software\nNXOS: version ", "9.3(12)"),
])
def test_shared_firmware_and_identity(profile, header, release):
    text = header + release + "\n"
    records = registry.layer(api.Family.CISCO, "identity.ksys").FIRMWARE_RECORDS
    assert records[profile].read(text) == (release, None)
    assert _layer("hfam").normalization__parse_identity(profile, text)["os_version"] == release
