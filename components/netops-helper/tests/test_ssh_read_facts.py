"""Visibility classes of the FortiOS, FortiADC, Linux, Ruckus Unleashed and Ruckus ZoneFlex ssh_read queries.

A query is `facts` only when a fixture of it exists and the standard read of that fixture hides nothing (no value of
a secret class is in the output); strict keeps the text and the normalized values present on the page. The fixtures are real or
anonymised captures that the tests of this component already feed to the SSH transport: `fixtures/ssh_read_facts`
and the capture files named below (FortiOS, FortiADC, Linux, Ruckus Unleashed) and the ZoneFlex PTY transcript. Every
read goes through the real engine; only the transport is replaced.
"""
from __future__ import annotations

from dataclasses import replace
import itertools
import json
from pathlib import Path
import re

import pytest

from conftest import FORTIOS_STATUS, _target
from netops_core import disclosure_strict, security_modes
from netops_core.platforms import normalize as core_platform
from netops_helper import disclosure, engine, read_visibility
from netops_helper.query_catalog import READ_QUERIES
from test_ruckus_zoneflex_reads import COMMANDS as ZONEFLEX_COMMANDS
from test_ruckus_zoneflex_reads import RECIPES as ZONEFLEX_RECIPES
from test_ruckus_zoneflex_reads import SECURITY_FRAMES, Z2, _ap
from test_ssh_read_visibility import assert_facts_page
from test_wireless_network_services_ruckus import target as unleashed_target
from test_wireless_network_services_ruckus import unleashed

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLES = json.loads((FIXTURES / "ssh_read_facts/samples.json").read_text(encoding="utf-8"))["samples"]
STRICT = disclosure.Input({"schema": security_modes.SCHEMA})
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
PROFILES = ("fortinet", "fortiadc", "linux", "ruckus_unleashed", "ruckus_zoneflex")

# The reviewed classes. A query that is not listed is `opaque`: it has no fixture, its fixture shows a value of a
# secret class, or its output is free text, a configuration view or a diagnostic dump.
FACTS = {
    "fortinet": """fortianalyzer_delivery_stats log_pipeline_stats syslog_delivery_stats
        switch_module_dom switch_poe_unit_temperature dns_proxy_status local_transceivers lldp_details
        ipv6_bgp_prefix_paths banned_ip_list ipv6_interface_addresses lacp_detail
        ike_errors managed_switch_port_stats managed_switch_status managed_switch_poe managed_switch_mac
        managed_switch_lldp switch_dhcp_snooping switch_fan_health switch_mclag_icl switch_trunk_status system_status
        performance ha_status session_stats cpu_cores physical_interfaces system_interfaces interface_details
        routing_table ipv6_routing_table routing_table_database ipv6_routing_table_database bgp_neighbor_detail
        interface_list local_stp_ports route_lookup ipv6_route_lookup policy_routes_ipv4 arp_table lldp_summary
        bridge_mac_table sdwan_health ipsec_summary dhcp_leases dhcp_leases_all dhcp_reservations dhcp_range_usage bgp_received_ipv4 bgp_received_ipv6
        bgp_summary ipv6_bgp_summary ospf_neighbors ntp_status wifi_vap_status wifi_neighbors
        wifi_rf_analysis wifi_client_signal extender_firmware extender_list""",
    "fortiadc": """system_status system_performance interface_list interface_state_all nic_detail_all
        interface_counters ipv6_neighbors slb_load slb_vs_stat slb_sessions persistence_sessions ha_standby_status
        ha_status""",
    "linux": "hostname kernel uptime memory links overview_link_statistics addresses routes interface_link neighbors "
             "bridge_fdb system_support",
    "ruckus_unleashed": """system_info ethernet_info access_points client_performance radio_performance_24 radio_performance_5 rogue_devices mesh_topology l2_acls
        l3_acls mgmt_acls dhcp_relays static_routes""",
    "ruckus_zoneflex": "ethernet_info management_ip radios clients management_access",
}
CONFIG = {"ruckus_unleashed": "config_settings"}
LOG = {
    "fortinet": "config_error_log crash_log sdwan_interface_quality sdwan_sla_history wifi_events",
    "fortiadc": "log_files log_list_attack log_list_traffic",
    "linux": "service_logs_recent",
    "ruckus_unleashed": "events events_activities",
}
EXPECTED = {
    profile: {"facts": set(FACTS[profile].split()), "config": set(CONFIG.get(profile, "").split()),
              "log": set(LOG.get(profile, "").split())}
    for profile in PROFILES
}

# Ruckus Unleashed captures of the real R610 (query, slot values, fixture); the PTY replays one capture per read. The
# real ACL, DHCP relay and static route listings are empty, so those queries use the populated listings that follow
# the vendor CLI guide (the same fixtures the parser tests use).
UNLEASHED = (
    ("system_info", {}, "ruckus_wireless_path/ruckus-show_sysinfo.out"),
    ("ethernet_info", {}, "ruckus_wireless_path/ruckus-show_ethinfo.out"),
    ("access_points", {}, "ruckus_wireless_path/ruckus-show_ap_all.out"),
    ("access_point", {"ap_mac": "00:00:5e:00:53:01"}, "ruckus_wireless_inventory/show_ap_mac_AP.out"),
    ("access_point_by_name", {"wtp_id": "NAME"}, "ruckus_wireless_inventory/show_ap_devname_NAME.out"),
    ("clients", {}, "real/ruckus_history_20261127/clients.out"),
    ("client_detail", {"mac": "00:00:5e:00:53:02"},
     "ruckus_wireless_inventory/show_current_active_clients_mac_CLIENT.out"),
    ("client_performance", {"mac": "00:00:5e:00:53:02"},
     "ruckus_wireless_inventory/show_performance_station_mac_CLIENT.out"),
    ("radio_performance_24", {"ap_mac": "00:00:5e:00:53:01"},
     "ruckus_wireless_inventory/show_performance_ap_radio2_4_mac_AP.out"),
    ("radio_performance_5", {"ap_mac": "00:00:5e:00:53:01"},
     "ruckus_wireless_inventory/show_performance_ap_radio5_mac_AP.out"),
    ("rogue_devices", {}, "ruckus_wireless_mesh/show_rogue-devices.out"),
    ("mesh_topology", {}, "ruckus_wireless_mesh/mesh_topology_vendor.out"),
    ("l2_acls", {}, "ruckus_wireless_network_services/show_l2acl_all.out"),
    ("l3_acls", {}, "ruckus_wireless_network_services/vendor_l3_acl.out"),
    ("mgmt_acls", {}, "ruckus_wireless_network_services/vendor_mgmt_acl.out"),
    ("dhcp_relays", {}, "ruckus_wireless_network_services/vendor_dhcp.out"),
    ("static_routes", {}, "ruckus_wireless_network_services/vendor_static_route.out"),
    ("config_settings", {}, "ruckus_wireless_network_services/show_config.out"),
)
# Captures kept as files of their own: the privacy gate reads the dotted counter names of a JSON sample as domains.
FILE_SAMPLES = (
    ("fortinet", "extender_list", "real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3/extender-list.out"),
    ("fortinet", "lldp_details", "real/fortinet/fortios_7.6.8_operational/lldp.txt"),
    ("fortinet", "dhcp_range_usage", "real/fortinet/fortigate60f_7.6.9_dhcp_reservations/show_reserved.txt"),
    ("fortinet", "dhcp_reservations", "real/fortinet/fortigate60f_7.6.9_dhcp_reservations/show_reserved.txt"),
)
IDENTITY = {
    "fortinet": FORTIOS_STATUS,
    "fortiadc": "Version: FortiADC-KVM v7.6.7,build0676,260101\nHostname: adc-lab\n",
    "linux": "Linux host01 6.8.0-147-generic #1 SMP x86_64 GNU/Linux\n",
}
PLACEHOLDER = re.compile(r"<REDACTED[^>\n]*>|\[REDACTED[^\]\n]*\]|<PRIVATE-KEY-REDACTED>", re.IGNORECASE)


class Case:
    """One fixture of one query: `arm` installs the fake transport and returns the target; `raw` is the device text."""

    def __init__(self, profile, query, parameters, raw, arm, label):
        self.profile, self.query, self.parameters, self.raw, self.arm, self.label = (
            profile, query, parameters or None, raw, arm, label)


def _sample_case(sample):
    profile, query, command = sample["profile"], sample["query"], sample["command"]
    slots = READ_QUERIES[profile][query].slots
    values = sample["parameters"] or {}
    inventory = {slot.inventory: [values[name]] for name, slot in slots.items() if slot.inventory and name in values}

    def arm(monkeypatch):
        def read(_auth, _profile, rendered, **_):
            return (0, sample["output"]) if rendered == command else (0, IDENTITY[profile])
        monkeypatch.setattr(engine, "read_from_device", read)
        monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
        return replace(_target(profile, query), read_inventory=inventory)

    return Case(profile, query, sample["parameters"], sample["output"], arm, sample["source"])


def _file_case(profile, query, name):
    command = READ_QUERIES[profile][query].command
    text = (FIXTURES / name).read_text(encoding="utf-8")
    if query == "dhcp_range_usage":
        leases = (FIXTURES / name).with_name("lease_list_reserved.txt").read_text(encoding="utf-8")
        status = FORTIOS_STATUS + "System time: Tue Dec 15 12:00:00 2026\n"
        sources = {command: text, "execute dhcp lease-list": leases, engine._IDENTITY_COMMAND: status}

        def arm(monkeypatch):
            monkeypatch.setattr(engine, "read_from_device", lambda auth, platform, cmd: (0, sources[cmd]))
            monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
            return replace(_target(profile, query), enabled_queries=(query, "dhcp_reservations", "dhcp_leases_all"))

        return Case(profile, query, None, text + leases, arm, name)
    return _sample_case({"profile": profile, "query": query, "command": command, "parameters": None, "output": text,
                         "source": name})


def _unleashed_case(query, values, name):
    text = (FIXTURES / name).read_text(encoding="utf-8")
    slots = READ_QUERIES["ruckus_unleashed"][query].slots
    inventory = {slot.inventory: [values[key]] for key, slot in slots.items()
                 if slot.inventory not in (None, "literal") and key in values}

    def arm(monkeypatch):
        monkeypatch.setattr(engine.core_hostkey, "scan", lambda *args, **kwargs: "test-pinned-key")
        monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
        unleashed(monkeypatch, [text], [])
        return replace(unleashed_target(query), read_inventory=inventory)

    return Case("ruckus_unleashed", query, values, text, arm, name)


def _zoneflex_case(query, wire):
    frames = {**ZONEFLEX_COMMANDS, **Z2, **SECURITY_FRAMES}
    raw = "\n".join(frames.get(command, "") for command in ZONEFLEX_RECIPES[query])

    def arm(monkeypatch):
        monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
        return _ap(wire, query)

    return Case("ruckus_zoneflex", query, None, raw, arm, "pty.json")


def _cases(wire=None):
    cases = [_sample_case(sample) for sample in SAMPLES]
    cases += [_file_case(*item) for item in FILE_SAMPLES]
    cases += [_unleashed_case(*item) for item in UNLEASHED]
    if wire is not None:
        cases += [_zoneflex_case(query, wire) for query in ZONEFLEX_RECIPES if query in EXPECTED["ruckus_zoneflex"]["facts"]]
    return cases


def _read(case, monkeypatch, mode):
    engine._SSH_PAGE_CACHE.clear()
    read_visibility._VIEWS.clear()
    # A FortiOS interface read appends the seconds between its two counter samples (and derives rates from them):
    # the same clock for every read keeps two reads of one capture identical.
    ticks = itertools.count()
    monkeypatch.setattr(engine.time, "monotonic", lambda: next(ticks) * 0.001)
    auth = case.arm(monkeypatch)
    with disclosure.use(mode):
        return read_visibility.ssh_read(auth, "wire-test", case.profile, case.query, case.parameters, 0, 48_000, None)


def _placeholders(value):
    """Placeholders of the standard redaction in a text or in a whole result (structured fields included)."""
    return len(PLACEHOLDER.findall(value if isinstance(value, str) else json.dumps(value, default=str)))


def _ids(cases):
    return [f"{case.profile}-{case.query}-{index}" for index, case in enumerate(cases)]


FACT_CASES = [case for case in _cases() if case.query in EXPECTED[case.profile]["facts"]]


def test_classes_are_the_reviewed_ones():
    for profile in PROFILES:
        found = {"facts": set(), "config": set(), "log": set(), "opaque": set()}
        for name, query in READ_QUERIES[profile].items():
            found[query.visibility].add(name)
        expected = EXPECTED[profile]
        assert {key: found[key] for key in expected} == expected, profile
        every = set().union(*found.values())
        assert found["opaque"] == every - set().union(*expected.values()), profile


def test_every_facts_query_has_a_fixture(wire):
    covered = {(case.profile, case.query) for case in _cases(wire)}
    wanted = {(profile, name) for profile in PROFILES for name in EXPECTED[profile]["facts"]}
    assert wanted - covered == set()
    assert all(READ_QUERIES[profile][name].visibility == "facts" for profile, name in wanted)


@pytest.mark.parametrize("case", FACT_CASES, ids=_ids(FACT_CASES))
def test_standard_read_of_a_facts_fixture_hides_nothing_and_strict_is_the_standard(case, monkeypatch):
    standard = _read(case, monkeypatch, STANDARD)
    assert standard["ok"] is True and standard["next_offset"] is None, (standard.get("error_code"), standard.get("error"))
    assert case.raw.strip() and _placeholders(standard) <= _placeholders(case.raw)
    strict = _read(case, monkeypatch, STRICT)
    assert strict["strict_coverage"] == "facts" and strict["strict_layer"] == disclosure_strict.strict_layer()
    assert_facts_page(standard, strict)


@pytest.mark.parametrize("zoneflex", sorted(EXPECTED["ruckus_zoneflex"]["facts"]))
def test_zoneflex_facts_fixture_hides_nothing_and_strict_is_the_standard(zoneflex, wire, monkeypatch):
    case = _zoneflex_case(zoneflex, wire)
    standard = _read(case, monkeypatch, STANDARD)
    assert standard["ok"] is True and standard["next_offset"] is None, (standard.get("error_code"), standard.get("error"))
    assert case.raw.strip() and _placeholders(standard) <= _placeholders(case.raw)
    strict = _read(case, monkeypatch, STRICT)
    assert strict["strict_coverage"] == "facts"
    assert_facts_page(standard, strict)


def test_config_queries_project_with_the_grammar_of_their_platform(monkeypatch):
    configured = [(profile, name) for profile in PROFILES for name in sorted(EXPECTED[profile]["config"])]
    assert configured == [("ruckus_unleashed", "config_settings")]
    for profile, name in configured:
        case, = [case for case in _cases() if (case.profile, case.query) == (profile, name)]
        standard = _read(case, monkeypatch, STANDARD)
        assert standard["ok"] is True
        text = standard["untrusted_device_output"]
        view = read_visibility.project(profile, name, text)
        disclosure_strict.assert_subset(text, view.text, view, platform=core_platform(profile))
        assert view.coverage == "allowlist" and view.text != text
        strict = _read(case, monkeypatch, STRICT)
        assert strict["untrusted_device_output"] == view.text and strict["strict_coverage"] == "allowlist"
        assert "Token= FAKE-SECRET-01" not in strict["untrusted_device_output"]


def test_the_check_notices_a_value_that_the_standard_read_hides(monkeypatch):
    # A process command line with a password option is the shape that keeps `service_status` opaque.
    output = ("● logs.service - Log shipper\n     Loaded: loaded (/etc/systemd/system/logs.service; enabled)\n"
              "     Active: active (running) since Thu 2026-12-10 01:00:00 UTC; 1h ago\n"
              "   Main PID: 1465 (mysql)\n     CGroup: /system.slice/logs.service\n"
              "             └─1465 /usr/bin/mysql --user=reader --password=hunter2 --host=192.0.2.9\n")
    sample = {"profile": "linux", "query": "service_status", "command": "systemctl --no-pager --full status logs.service",
              "parameters": {"service": "logs.service"}, "output": output, "source": "inline"}
    case = _sample_case(sample)
    standard = _read(case, monkeypatch, STANDARD)
    assert standard["ok"] is True and "hunter2" not in json.dumps(standard)
    assert _placeholders(standard) > _placeholders(case.raw)
    assert READ_QUERIES["linux"]["service_status"].visibility == "opaque"
