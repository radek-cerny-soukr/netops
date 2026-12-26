"""Replay qualified Junos, Switch Engine and Fabric Engine reads through strict disclosure."""

from collections import defaultdict
from dataclasses import replace
from functools import cache
import json
import re
from string import Formatter

import pytest

from conftest import IDENTITY_FIXTURES, _target
from netops_core import disclosure_strict
from netops_core.plugins.xt.identity import fabric_engine_ssh
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Projection, Provenance, split_lines
from netops_core.platforms import normalize as core_platform
from netops_helper import disclosure, engine, plugin_host, read_visibility
from netops_helper.query_catalog import READ_QUERIES
from netops_helper.read_policy import render_read_query
from netops_helper.sanitize import redact_response, strip_terminal_controls
from test_fabric_engine_public import ADDRESS, FABRIC3, FABRIC3_SERVICES, HOST_KEY, PIN, TRIAGE, VM, Wire
from test_ssh_read_visibility import FIXTURES, STANDARD, STRICT, assert_facts_page


JUNOS = "juniper_junos"
ELS = "juniper_junos_els"
EXOS = "exos"
FABRIC = "fabric_engine"
PROFILES = (JUNOS, ELS, EXOS, FABRIC)

JUNOS_LAB = FIXTURES / "real/juniper_junos_els"
JUNOS_DOCS = FIXTURES / "docs/juniper_junos"
EXOS_LAB = FIXTURES / "real/exos"
COMPONENTS = FIXTURES.parents[2]


def _capture_parameters(template, command):
    pattern = "".join(re.escape(literal) + (f"(?P<{slot}>[^ ]+)" if slot else "")
                      for literal, slot, _, _ in Formatter().parse(template))
    match = re.fullmatch(pattern, command)
    return match.groupdict() if match else None


def _fixture_cases():
    cases = defaultdict(list)

    def add(profile, query, path, command=None, parameters=None, body=None, rc=0):
        entry = READ_QUERIES[profile].get(query)
        key = profile, query
        if entry is None or entry.visibility not in ("facts", "config"):
            return
        if parameters is None:
            parameters = _capture_parameters(entry.command, command)
            if parameters is None and entry.optional_slots:
                if command == entry.command.split(" {", 1)[0]:
                    parameters = {}
            if parameters is None:
                return
        if body is None:
            body = path.read_text()
        if body.strip():
            cases[key].append((command, parameters, body, rc))

    def indexed(profile, directory, index="index.json", suffix=".txt"):
        for name, row in json.loads((directory / index).read_text()).items():
            if row["rc"] in (0, 250) and "command" in row:
                add(profile, row.get("query", name), directory / row.get("file", name + suffix),
                    row["command"], row.get("parameters"), rc=row["rc"])

    # Use populated captures where the lab inventory includes the corresponding network state.
    junos_supplements = {
        "bgp_summary": ("qualification_20261127/bgp_summary_established.out", {}),
        "interface_queue": ("junos_switching_vjunosswitch_26.2R1.7/queue.out", {"interface": "ge-0/0/0"}),
        "interface_class_of_service": ("junos_switching_vjunosswitch_26.2R1.7/cos.out", {"interface": "ge-0/0/0"}),
        "mac_table_vlan": ("junos_switching_vjunosswitch_26.2R1.7/mac_vlan.out", {"vlan": "D20"}),
        "vlan_details": ("junos_switching_vjunosswitch_26.2R1.7/vlan_detail.out", {"vlan": "default"}),
        "stp_interface_detail": ("junos_switching_vjunosswitch_26.2R1.7/stp_detail.out", {"interface": "ge-0/0/0"}),
        "stp_interface_statistics": ("junos_switching_vjunosswitch_26.2R1.7/stp_stats.out", {"interface": "ge-0/0/0"}),
        "igmp_snooping_interfaces": ("junos_switching_vjunosswitch_26.2R1.7/igmp_interface.out", {}),
        "igmp_snooping_membership": ("junos_switching_vjunosswitch_26.2R1.7/igmp_membership.out", {}),
    }
    add(JUNOS, "version", FIXTURES / "identity/full_juniper_junos_mx480.txt", parameters={})
    for profile in (JUNOS, ELS):
        add(profile, "interfaces_descriptions",
            COMPONENTS / "netops-admin/tests/fixtures/junos_26_2R1_7"
            / "show-interfaces-descriptions__ro-pending-desc-a2.txt",
            parameters={})
        for query, stem in (("virtual_chassis", "virtual-chassis"), ("virtual_chassis_ports", "virtual-chassis-ports")):
            add(profile, query, JUNOS_DOCS / f"overview-redundancy/{stem}.out", parameters={})
        add(profile, "dhcp_server_bindings", JUNOS_DOCS / "junos-health/dhcp_server_details.out", parameters={})
        for query in ("dhcp_relay_statistics", "dhcp_server_statistics", "snmp_statistics"):
            add(profile, query, JUNOS_LAB / f"junos_health_vjunosswitch_26.2R1.7/{query}_ro.out", parameters={})
        for query, (path, parameters) in junos_supplements.items():
            add(profile, query, JUNOS_LAB / path, parameters=parameters)
        for query in ("dns_resolvers", "syslog_status", "authentication_order", "radius_servers", "tacacs_servers"):
            path = JUNOS_LAB / f"junos_health_vjunosswitch_26.2R1.7/{query}_admin.out"
            add(profile, query, path, parameters={})
        for query in ("ipv6_neighbors", "lacp_interfaces"):
            add(profile, query, FIXTURES / f"docs/{profile}/{query}.txt", parameters={})
        for query, stem in (("mclag_iccp", "iccp"), ("mclag_interfaces", "mcae")):
            add(profile, query, FIXTURES / f"docs/platform-redundancy/junos-{stem}.out", parameters={})
        for query in ("chassis_cluster_interfaces", "chassis_cluster_statistics", "chassis_cluster_status",
                      "firewall_filters", "firewall_filter", "ipsec_statistics", "security_policy_hits"):
            parameters = {"filter": "PROTECT-RE"} if query == "firewall_filter" else {}
            add(profile, query, JUNOS_DOCS / f"junos-security/{query}.out", parameters=parameters)
        add(profile, "interface_firewall_filter", JUNOS_DOCS / "junos-security/bindings_configured.out",
            parameters={"interface": "lo0.0"})
        indexed(profile, JUNOS_LAB / "vjunosswitch_26.2R1.7")
        indexed(profile, JUNOS_LAB / "junos_routing_vjunosswitch_26.2R1.7")

    services = FIXTURES / "real/switch_services_exos_20261117"
    for query, filename in {
        "access_lists": "access_list", "policies": "policy_detail", "policy_details": "policy",
        "snmp_engine": "snmpv3_engine", "snmp_targets": "snmpv3_target",
        "mac_address": "mac_address", "mac_vlan": "mac_vlan_id", "arp_vlan": "arp_vlan_id",
        "bootprelay_configuration": "bootprelay_configuration", "radius": "radius", "tacacs": "tacacs",
        "accounts": "accounts", "netlogin": "netlogin", "access_list_counters": "access_list_counter",
        "dns_client": "dns_client", "management": "management",
    }.items():
        for device in ("x440-admin", "x440", "x435"):
            directory = services / device
            manifest = json.loads((directory / "commands.json").read_text())
            if (row := manifest.get(filename)) and row["rc"] in (0, 250):
                add(EXOS, query, directory / f"{filename}.out", row["command"], rc=row["rc"])

    for query, device, stem, parameters in (
        ("igmp_groups", "x440", "igmp-group", {}), ("igmp_snooping", "x440", "igmp-snooping", {}),
        ("ipconfig_ipv6", "x440", "ip6", {}), ("lag_summary", "exos-b", "sharing", {}),
        ("port_packets", "x440", "pps", {"interface": "1"}),
        ("port_utilization", "x440", "utilization", {"interface": "1"}),
        ("port_qos", "x440", "qos", {"interface": "1"}),
        ("port_qos_drops", "exos-c", "qos-drops", {"interface": "1"}),
        ("lacp_member", "exos-b", "lacp5", {"interface": "5"}),
        ("stp_domain_ports", "x440", "stp", {"domain": "s0"}),
        ("stp_port_detail", "x440", "stp-detail", {"domain": "s0", "interface": "1"}),
        ("vlan_detail", "x440", "vlan", {}),
    ):
        add(EXOS, query, FIXTURES / f"switch-port-inventory/{device}/{stem}.out", parameters=parameters)
    add(EXOS, "edp_ports", EXOS_LAB / "history-topology-20261127/x440g2-edp.out", parameters={}, rc=250)
    for query, stem in (("stacking_ports", "stack-ports"), ("stacking_detail", "stacking-detail"),
                        ("stack_slot_detail", "slot-detail")):
        add(EXOS, query, FIXTURES / f"docs/platform-redundancy/exos-{stem}.out", parameters={})
    for query, stem in (("ospf_neighbors", "ospf"), ("ospfv3_neighbors", "ospfv3"), ("bgp_summary", "bgp")):
        add(EXOS, query, EXOS_LAB / f"routing-neighbors/{stem}-populated-1.out", parameters={})
    for query, stem, parameters in (
        ("ospf_interfaces", "ospf_interfaces", {}),
        ("ospfv3_interfaces", "ospfv3_interfaces", {}), ("bgp_routes", "bgp_routes", {}),
        ("route_table_vr", "routes_mgmt", {"vr": "VR-Mgmt"}),
        ("ipv6_route_table_vr", "routes6_mgmt", {"vr": "VR-Mgmt"}),
        ("ipv6_neighbors_vr", "nd_mgmt", {"vr": "VR-Mgmt"}),
    ):
        add(EXOS, query, FIXTURES / f"real/switch_routing_exos_20261117/x440/{stem}.out", parameters=parameters)
    for directory in ("x440g2-12p-10g4_33.7.1.6", "x435-8p-4s_33.7.1.6", "exosvm_33.6.1.14",
                      "x440g2-12p-10g4_33.7.1.6_2", "x440g2-12p-10g4_33.7.1.6_3"):
        indexed(EXOS, EXOS_LAB / directory)

    add(FABRIC, "snapshot", COMPONENTS / "netops-core/tests/fixtures/fabric-engine-9.3.1.0/snapshot-01-running.txt",
        VM["snapshot"]["command"])
    fabric_captures = []
    for name in ("hw-9.3.3.0.json", "ports-virtual-9.3.1.json"):
        captures = json.loads((FIXTURES / "fabric_engine" / name).read_text())
        fabric_captures.extend([captures] if "command" in captures else captures.values())
    for phase in FABRIC3_SERVICES.values():
        for node in phase.values():
            fabric_captures.extend({"command": command, "text": text} for command, text in node.items())
    fabric_captures.extend(entry for node in FABRIC3.values() for entry in node.values())
    fabric_captures.extend(VM.values())
    # The switch with PoE first: the reply of a switch without PoE has no text to project.
    fabric_captures.extend(entry for node in reversed(TRIAGE.values()) for entry in node.values())
    for query in READ_QUERIES[FABRIC]:
        for row in fabric_captures:
            add(FABRIC, query, None, row["command"], body=row["text"])
    return cases


CASES = _fixture_cases()


def _queries(visibility):
    return [pytest.param(profile, name, id=f"{profile}-{name}") for profile in PROFILES
            for name, entry in READ_QUERIES[profile].items() if entry.visibility == visibility]


def _device(monkeypatch, profile, query, command, parameters, body, rc):
    entry = READ_QUERIES[profile][query]
    inventory = defaultdict(tuple, config_access=("read",))
    for name, value in parameters.items():
        slot = entry.slots[name].inventory
        inventory[slot] += (value,)
    inventory.pop(None, None)
    device_types = (entry.group,) if entry.group else ("switch",)
    auth = replace(_target(profile, query), device_types=device_types, read_inventory=dict(inventory))
    rendered = render_read_query(profile, query, parameters, auth.read_inventory)[1]
    if command is not None:
        assert rendered == command

    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    calls = []
    if profile == FABRIC:
        admin = query in plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine").PRIVILEGED_QUERIES
        wire = Wire(output={rendered: body}, admin=admin)
        monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
        auth = replace(auth, host=ADDRESS, login=wire.login, host_key=HOST_KEY, host_key_fingerprint=PIN,
                       egress=replace(auth.egress, addresses=(ADDRESS,)),
                       account_role="admin-bounded" if admin else "read-only")
        calls = wire.commands
    else:
        version = READ_QUERIES[profile]["version"].command
        identity = (FIXTURES / ("identity/" + IDENTITY_FIXTURES.get(profile, f"{profile}.txt"))).read_text()

        def read(_auth, _profile, sent, **kwargs):
            calls.append(sent)
            if sent == rendered:
                return rc, body
            assert sent == version
            return 0, identity

        monkeypatch.setattr(engine, "read_from_device", read)
    return auth, rendered, calls


def _pages(auth, profile, query, parameters, mode):
    pages, offset, digest = [], 0, None
    with disclosure.use(mode):
        while offset is not None:
            page = read_visibility.ssh_read(auth, auth.alias, profile, query, parameters, offset, 48_000, digest)
            pages.append(page)
            if "next_offset" not in page:
                pytest.fail(f"read returned no page ({page.get('status')}, {page.get('error_code')})", pytrace=False)
            offset, digest = page["next_offset"], page["content_sha256"]
    return pages


def _text(pages):
    return "".join(page["untrusted_device_output"] for page in pages)


@cache
def _check_fixture_redaction(body):
    # The description field of interface and neighbor output may legitimately be redacted.
    non_description = re.sub(r"(?im)^(\s*(?:(?:system|port|peer)\s+)?description\s*[:=]).*$", r"\1", body)
    if redact_response(non_description) != strip_terminal_controls(non_description):
        pytest.fail("redaction outside a description field", pytrace=False)
    if re.search(r"(?i)\[redacted\]|<[^>]*redacted[^>]*>", non_description):
        pytest.fail("fixture already has a redaction outside a description field", pytrace=False)


@pytest.mark.parametrize(("profile", "query"), _queries("facts"))
def test_facts_fixture_is_a_secret_free_subset(monkeypatch, profile, query):
    if (profile, query) not in CASES:
        pytest.fail("facts require a capture of the exact query", pytrace=False)
    records = CASES[profile, query]
    for _, _, capture, _ in records:
        _check_fixture_redaction(capture)
    command, parameters, body, rc = records[0]

    auth, rendered, calls = _device(monkeypatch, profile, query, command, parameters, body, rc)
    standard = _pages(auth, profile, query, parameters, STANDARD)
    strict = _pages(auth, profile, query, parameters, STRICT)
    assert rendered in calls and _text(standard).strip()
    assert standard[0]["status"] in {"ok", "incomplete", "empty", "unparsed", "not_applicable"}
    for standard_page, strict_page in zip(standard, strict, strict=True):
        assert_facts_page(standard_page, strict_page)
    text = _text(strict)
    view = Projection(text, tuple(Provenance("same", (n, n + 1), "public")
                                  for n, _ in enumerate(split_lines(text))), (),
                      disclosure_strict.strict_layer(), "facts")
    disclosure_strict.assert_subset(_text(standard), text, view, platform=core_platform(profile))


@pytest.mark.parametrize(("profile", "query"), _queries("config"))
def test_config_fixture_follows_platform_projection(monkeypatch, profile, query):
    if (profile, query) not in CASES:
        pytest.fail("config requires a replayable capture", pytrace=False)
    command, parameters, body, rc = CASES[profile, query][0]
    auth, rendered, calls = _device(monkeypatch, profile, query, command, parameters, body, rc)
    standard = _pages(auth, profile, query, parameters, STANDARD)
    strict = _pages(auth, profile, query, parameters, STRICT)
    text = _text(standard)
    assert rendered in calls
    platform = core_platform(profile)
    kind = read_visibility.grammar_kind(profile, query)
    view = disclosure_strict.assert_projection(platform, kind, text)
    assert _text(strict) == view.text
    if profile == FABRIC and query in {"snapshot", "snapshot_vlan"}:
        assert kind == query
        assert view.coverage == "allowlist" and view.refused is None
        assert view.dropped
        if query == "snapshot":
            assert view.text
    elif profile == FABRIC:
        # The Fabric Engine grammar covers only the snapshots.
        assert kind == "config" and view.coverage == "none"
        assert all(line.strip() == markers.line_marker(platform) for line in view.text.splitlines())
    else:
        # Junos and Switch Engine project their configuration reads with the allowlist of the platform.
        assert kind == "config" and view.coverage == "allowlist"
    assert all(page["strict_coverage"] == view.coverage for page in strict)
