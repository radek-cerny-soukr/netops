"""Strict views of the derived tools triage_* and network_overview (derived_visibility).

Real read-only captures go through the real engine, parsers and triage rules; only the SSH transport is faked (the
proxy and the MCP server are real where the harness of the capture has them). Every tool runs in the standard mode,
as a standard device exception and in the strict mode:

* the standard result is unchanged and has no strict fields; the device exception gives the standard result;
* the strict result has the same keys, list lengths, numbers, flags and diagnosis (verdict, finding and rule ids,
  states) as the standard result; every changed string (also a network identifier no visible text shows) is a
  subset of its standard string (Core subset check with the provenance of every line: unchanged, opaque line marker
  or projected log record);
* no line that only a read of another class than facts printed (by the strict view of its class) occurs in the strict
  result.

For the probes and other derived tools, real captures go through the engine, parsers and triage rules with the
same fake transports as the individual tool tests: the Nexus 9300v vPC captures, the FortiGate-80F 8.0.2 Wi-Fi CLI
and REST recordings, the R610
Unleashed triage captures, the FortiGate REST policy and FortiSwitch documents, the EXOS locate and topology
captures, the FortiGate DHCP lease and device list captures, a loopback SNMPv3 agent, a loopback FTP server, a
scripted sftp client and loopback TCP. Every strict result is checked against the standard result of the same call:
the same fields, each value the standard value or a marker, the verdict unchanged.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import inspect
import json
from pathlib import Path
import re
import socket

import pytest

from conftest import _target
from netops_core import disclosure_strict, security_modes
from netops_core.disclosure_strict import markers
from netops_core.disclosure_strict.projection import Provenance, split_lines
from netops_helper import derived_visibility, disclosure, endpoint_worker, engine, read_visibility
from support.wifi_plugin import patch_get
from netops_helper import server, strict_tools
from netops_core.plugins.ft.read import wifi_rest
from netops_helper.auth import EgressPolicy, TargetAuth
from netops_helper.query_catalog import READ_QUERIES
from history_support import fortigate, history, structured  # noqa: F401
from test_cisco_runbook import FIXTURES as CISCO_FIXTURES, invoke  # noqa: F401
from test_ipsec_status_fortios_ipsec import wire as ipsec_wire  # noqa: F401
from test_network_overview import device as overview_device, setup  # noqa: F401
from test_network_overview_exos import setup as exos_overview  # noqa: F401
from test_nxos_forwarding_path_nxos_path import CAPTURES as NXOS_CAPTURES, nexus  # noqa: F401
from test_nxos_ports_nxos_ports import (
    CAPTURES as NEXUS, INTERFACES as NEXUS_PORTS, ROOT as NEXUS_ROOT, MTU_ROW, _sub,
)
from test_triage_slb import schedule_wire  # noqa: F401
import test_clients as clients
import test_eos_ports_ports as eos
import test_engine_safety as safety
import test_firewall_inventory_inventory as switches
import test_ftp_wire_safety as ftp
import test_ipsec_status_fortios_ipsec as ipsec
import test_junos_switching_junos as junos
import test_locate_real_output as locate_real
import test_network_overview_exos as exos_rows
import test_policy_counters_policy_hits as policies
import test_snmp_table as snmp
import test_switch_port_inventory_ports as exos_ports
import test_topology as topology
import test_triage_flow as flow
import test_triage_health as health
import test_triage_routing as routing
import test_triage_slb as slb
import test_wifi_engine as wifi
import test_wifi_rest as rest
import test_wireless_path_ruckus as ruckus

STRICT = disclosure.Input({"schema": security_modes.SCHEMA})  # no disclosure key: the default (strict)
STANDARD = disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})
STRICT_FIELDS = {"strict_layer", "strict_coverage"}
# Values that differ between two runs of the same call.
VOLATILE = {"captured_at", "started_at", "finished_at", "observed_at", "duration_ms", "as_of", "counter_baseline"}
DERIVED = ("network_overview", "triage_health", "triage_nxos_path", "triage_flow", "triage_routing", "triage_vpn",
           "triage_slb", "triage_port")


def _exception(*aliases):
    return disclosure.Input({"schema": security_modes.SCHEMA, "devices": {
        alias: {"disclosure": "standard", "reason": "lab"} for alias in aliases}})


def _modes(monkeypatch, call, alias):
    """The result of the call in the standard mode, as a standard device exception and in the strict mode."""
    results = []
    for mode in (STANDARD, _exception(alias), STRICT):
        monkeypatch.setattr(disclosure, "DEFAULT", mode)
        results.append(call())
    monkeypatch.setattr(disclosure, "DEFAULT", STANDARD)
    return results


def _derived(engine_function, alias):
    """The engine function of a tool as the server runs it."""
    return lambda *arguments, **keywords: derived_visibility.call(alias, engine_function, *arguments, **keywords)


def _stable(value):
    if isinstance(value, dict):
        return {key: "<volatile>" if key in VOLATILE else _stable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_stable(item) for item in value]
    return value


def _differences(left, right, path="$"):
    """The paths at which two results differ."""
    if isinstance(left, dict) and isinstance(right, dict):
        return [found for key in left.keys() | right.keys()
                for found in _differences(left.get(key), right.get(key), f"{path}.{key}")]
    if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        return [found for number, pair in enumerate(zip(left, right))
                for found in _differences(*pair, f"{path}[{number}]")]
    return [] if left == right else [f"{path}: {str(left)[:80]!r} != {str(right)[:80]!r}"]


def _strings(value, key=None):
    """The strings of a result, without the identifier values of the diagnosis (they stay by design)."""
    if isinstance(value, str):
        if not (key in derived_visibility.DIAGNOSIS_FIELDS and derived_visibility._IDENTIFIER.fullmatch(value)):
            yield value
    elif isinstance(value, dict):
        for name, item in value.items():
            yield from _strings(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, key)


def _subset(std, strict, platform, path="$"):
    """Same shape and values; a changed string is a subset of the standard string, line by line."""
    assert type(std) is type(strict), path
    if isinstance(std, dict):
        assert std.keys() == strict.keys(), path
        for key in std:
            _subset(std[key], strict[key], platform, f"{path}.{key}")
    elif isinstance(std, list):
        assert len(std) == len(strict), path
        for number, (left, right) in enumerate(zip(std, strict)):
            _subset(left, right, platform, f"{path}[{number}]")
    elif isinstance(std, str):
        if std != strict:
            lines = list(zip(split_lines(std), split_lines(strict)))
            assert len(lines) == len(split_lines(std)) == len(split_lines(strict)), path
            provenance = [Provenance("same" if left == right else "marker" if right[0] == markers.OPAQUE_LINE
                                     else "values", (number, number + 1), "test")
                          for number, (left, right) in enumerate(lines)]
            disclosure_strict.assert_subset(std, strict, provenance, platform=platform)
    else:
        assert std == strict, path


def _diagnosis(value, path="$"):
    """The identifier values of the diagnosis of a result (verdict, ids, states ...)."""
    found = {}
    if isinstance(value, dict):
        for key, item in value.items():
            if (key in derived_visibility.DIAGNOSIS_FIELDS and isinstance(item, str)
                    and derived_visibility._IDENTIFIER.fullmatch(item)):
                found[f"{path}.{key}"] = item
            found.update(_diagnosis(item, f"{path}.{key}"))
    elif isinstance(value, list):
        for number, item in enumerate(value):
            found.update(_diagnosis(item, f"{path}[{number}]"))
    return found


def _hidden_lines(profile, sources, visible=()):
    """Lines of the standard texts of non-facts reads that their class does not show and that no shown text has."""
    shown = list(visible)
    hidden = []
    for query, text, kind in sources:
        kind = read_visibility.visibility(profile, query) if kind is None else kind
        if kind == "facts":
            shown.append(text)
            continue
        view = derived_visibility.strict_view(profile, kind, text, query if kind == "config" else None)
        shown.append(view.text)
        standard = split_lines(text)
        hidden += [standard[item.source[0]][0].strip() for item in view.provenance
                   if item.kind != "same" and item.source[1] - item.source[0] == 1]
    corpus = "\0".join(shown)
    return {line for line in hidden if len(line) >= 6 and line not in corpus}


def _by_command(profile, outputs, **parameters):
    """(query, text, None) of every catalogue query whose command, with the parameters, answered."""
    found = []
    for query, entry in READ_QUERIES[profile].items():
        try:
            command = entry.command.format(**parameters)
        except (KeyError, IndexError):
            continue
        if command in outputs:
            found.append((query, outputs[command], None))
    return found


def check(standard, exception, strict, *, platform, hidden=(), coverage=None):
    """The strict result against the standard one; returns the strict result without its strict fields."""
    standard, exception, strict = _stable(standard), _stable(exception), _stable(strict)
    assert not STRICT_FIELDS & set(json.dumps(standard).split('"')), "a standard result names strict fields"
    assert exception == standard, _differences(exception, standard)
    assert strict["strict_layer"] == disclosure_strict.strict_layer()
    assert strict["strict_coverage"] in {"facts", "log", "opaque"}
    if coverage is not None:
        assert strict["strict_coverage"] == coverage
    body = {key: value for key, value in strict.items() if key not in STRICT_FIELDS}
    _subset(standard, body, platform)
    assert _diagnosis(body) == _diagnosis(standard)
    for line in hidden:
        for value in _strings(body):
            assert line not in value, (line, value)
    if strict["strict_coverage"] == "facts":
        assert body == standard
    else:
        assert markers.OPAQUE_LINE in json.dumps(body) or markers.LOG_BODY in json.dumps(body)
    return body


# ---------------------------------------------------------------- the registry

def test_the_derived_tools_are_implemented_and_wired_through_the_projection():
    for name in DERIVED:
        assert strict_tools.TOOLS[name] == strict_tools.Handling("derived", strict_tools.IMPLEMENTED)
    source = inspect.getsource(server)
    for name in DERIVED[1:]:
        body = inspect.getsource(getattr(server, name))
        assert "derived_visibility.call" in body, name
    assert "network_overview" in source
    from netops_helper.overview import runner
    assert "derived_visibility.collecting" in inspect.getsource(runner._target)


# ---------------------------------------------------------------- Cisco IOS / IOS XE runbooks (proxy + MCP server)

# The labels of the capture files of test_cisco_runbook per catalogue query.
CISCO_LABELS = {
    "version": "version", "interface_details": "interface", "stp_tree": "stp", "route_lookup": "rib",
    "vrf_route_lookup": "vrf_rib", "vrf_arp_table": "vrf_arp", "ip_sla_statistics": "sla", "cef_lookup": "cef",
    "ip_interface_details": "ip_interface", "ip_policy": "policy", "route_maps": "route_maps",
    "ipv4_access_lists": "acl",
}


@pytest.mark.parametrize("tool,device,profile,updates", [
    ("triage_routing", "iosv", "cisco_ios", None),
    ("triage_routing", "iosv", "cisco_ios", {"address": "203.0.113.7", "vrf": "blue"}),
    ("triage_flow", "iosv", "cisco_ios", None),
    ("triage_flow", "iol-xe-router", "cisco_xe", None),
    ("triage_port", "iosvl2", "cisco_ios", None),
    ("triage_port", "iol-xe-switch", "cisco_xe", None),
])
def test_cisco_runbooks_quote_only_what_the_class_of_their_source_shows(invoke, monkeypatch, tool, device, profile,
                                                                       updates):
    standard, exception, strict = _modes(
        monkeypatch, lambda: invoke(tool, device=device, profile=profile, updates=updates)[0], "device-a")
    directory = CISCO_FIXTURES / profile / ("router-path" if profile == "cisco_ios" else "xe-forwarding-path") / device
    sources = [(query, (directory / label).read_text(), None) for query, label in CISCO_LABELS.items()
               if (directory / label).exists() and query in READ_QUERIES[profile]]
    body = check(standard, exception, strict, platform=profile, hidden=_hidden_lines(profile, sources))
    for line, quoted in _quotes(body, standard):
        assert {**line, "untrusted_device_output": None} == {**quoted, "untrusted_device_output": None}
        if read_visibility.visibility(profile, line["query"]) == "facts":
            assert line == quoted
        else:
            # A quoted line of a read that is not facts is the opaque line marker (its query, number and the finding
            # stay), even when a facts read of the call printed the same line.
            assert line["untrusted_device_output"] == markers.OPAQUE_LINE
    if updates:
        # The VRF route and neighbor come from reads that are not facts: the network identifiers only they show are
        # markers, whatever their format.
        assert body["findings"]["route"]["records"][0]["prefix"] == markers.OPAQUE_LINE
        assert body["findings"]["vrf_neighbor"]["record"]["mac"] == markers.OPAQUE_LINE
        assert standard["findings"]["vrf_neighbor"]["record"]["mac"] != markers.OPAQUE_LINE
    if tool == "triage_flow" and device == "iosv":
        assert strict["strict_coverage"] == "opaque"
        assert body["findings"]["ingress_acl"]["evidence"]
        assert body["packet_disposition"] == standard["packet_disposition"] == "unknown"


def _quotes(body, standard):
    """(strict, standard) of every piece of evidence of the findings of a runbook result."""
    standard = _stable(standard)
    return [pair for name, finding in body["findings"].items()
            for pair in zip(finding.get("evidence", ()), standard["findings"][name].get("evidence", ()), strict=True)]


@pytest.mark.parametrize("tool,device,profile,opaque", [
    ("triage_routing", "iosv", "cisco_ios", False),
    ("triage_flow", "iosv", "cisco_ios", True),
    ("triage_flow", "iol-xe-router", "cisco_xe", False),
])
def test_an_edited_or_shortened_quote_is_shown_by_the_class_of_its_query(invoke, monkeypatch, tool, device, profile,
                                                                         opaque):
    from netops_core.plugins.cs.read.hdiag import triage_routing__CiscoRunbook as CiscoRunbook
    lines = CiscoRunbook.lines

    def edited(query, text, pattern):
        # The quote is no longer a line of its read: spaces collapsed and the last character dropped.
        return [(match, {**line, "untrusted_device_output": " ".join(line["untrusted_device_output"].split())[:-1]})
                for match, line in lines(query, text, pattern)]

    monkeypatch.setattr(CiscoRunbook, "lines", staticmethod(edited))
    standard, exception, strict = _modes(
        monkeypatch, lambda: invoke(tool, device=device, profile=profile)[0], "device-a")
    body = check(standard, exception, strict, platform=profile)
    classes = set()
    for line, quoted in _quotes(body, standard):
        kind = read_visibility.visibility(profile, line["query"])
        classes.add(kind)
        assert {**line, "untrusted_device_output": None} == {**quoted, "untrusted_device_output": None}
        assert line["untrusted_device_output"] == (quoted["untrusted_device_output"] if kind == "facts"
                                                   else markers.OPAQUE_LINE)
    assert "facts" in classes and bool(classes - {"facts"}) == opaque, classes


# ---------------------------------------------------------------- NX-OS path (proxy + MCP server)

@pytest.mark.parametrize("device", ["nexus9300v", "nexus-peer-a"])
def test_nxos_path_masks_the_quotes_of_opaque_reads(nexus, monkeypatch, device):
    invoke, _ = nexus
    standard, exception, strict = _modes(monkeypatch, lambda: invoke(device), "device-a")
    sources = [(query, (NXOS_CAPTURES / f"{device}-{suffix}").read_text(), None)
               for suffix, query in (("version", "version"), ("port", "interface_details"), ("rib", "route_lookup"),
                                     ("stp", "stp_interface_detail"), ("lldp", "lldp_neighbor_interface"),
                                     ("acl", "ipv4_access_lists_summary"), ("arptable", "arp_table"),
                                     ("fib", "forwarding_ipv4_route"), ("vpc", "vpc_status"))
               if (NXOS_CAPTURES / f"{device}-{suffix}").exists()]
    body = check(standard, exception, strict, platform="cisco_nxos",
                 hidden=_hidden_lines("cisco_nxos", sources))
    assert body["verdict"] == standard["verdict"] and body["rib_status"] == standard["rib_status"]
    # The STP state of the port is a structured field of an opaque read: it stays.
    stp = standard["findings"].get("stp_interface_detail", {}).get("records") or []
    assert [record.get("state") for record in body["findings"].get("stp_interface_detail", {}).get("records") or []] \
        == [record.get("state") for record in stp]
    # The STP instance (a VLAN name) only the opaque read shows is a network identifier no visible text shows.
    assert stp and [record["instance"] for record in body["findings"]["stp_interface_detail"]["records"]] == \
        [markers.OPAQUE_LINE] * len(stp)
    assert body["interface"] == standard["interface"]


# ---------------------------------------------------------------- triage_port: EOS, Switch Engine, Junos ELS

def test_eos_port_triage_masks_the_optics_and_errdisabled_reads(monkeypatch):
    keys = ['stp_interface_detail', 'mac_table_interface', 'lldp_neighbors_interface', 'lacp_peer_interface',
            'interface_poe', 'interface_optics']
    auth, _ = eos.transport(monkeypatch, eos.TRIAGE_COMMON + keys)
    call = _derived(engine.triage_port, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth, 'Ethernet2'), auth.alias)
    sources = [(eos.INDEX[key + '_ro']['query'], eos.text(key + '_ro'), None)
               for key in ['version', *eos.TRIAGE_COMMON, *keys]]
    body = check(standard, exception, strict, platform="arista_eos", hidden=_hidden_lines("arista_eos", sources))
    assert body["verdict"] == standard["verdict"] == "no_fault_observed"
    optics = body["evidence"]["interface_optics"]
    if optics.get("untrusted_device_output"):
        assert set(optics["untrusted_device_output"].splitlines()) == {markers.OPAQUE_LINE}


def test_exos_port_triage_of_facts_reads_is_the_standard_result(monkeypatch):
    auth, _ = exos_ports.transport(monkeypatch, {'stp_port_detail': exos_ports.fixture('x440', 'stp-detail')})
    call = _derived(engine.triage_port, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth, '1'), auth.alias)
    assert read_visibility.visibility("exos", "stp_port_detail") == "facts"
    check(standard, exception, strict, platform="exos", coverage="facts")


MEANING = "Cumulative counters do not prove an ongoing fault; compare another measurement."


def _errors_on_switch_engine(monkeypatch):
    outputs = exos_ports.ordinary_port_outputs()
    line = "1         A        0 "
    assert line in outputs["ports_rx_errors"]
    outputs["ports_rx_errors"] = outputs["ports_rx_errors"].replace(line, "1         A        7 ", 1)
    return exos_ports.transport(monkeypatch, outputs)[0], "1"


def _errors_on_eos(monkeypatch):
    keys = ["stp_interface_detail", "mac_table_interface", "lldp_neighbors_interface", "lacp_peer_interface",
            "interface_poe", "interface_optics"]
    text = eos.text("interfaces_counters_errors_ro")
    line = "Et2                  0 "
    assert line in text
    command = eos.INDEX["interfaces_counters_errors_ro"]["command"]
    return eos.transport(monkeypatch, eos.TRIAGE_COMMON + keys,
                         overrides={command: (0, text.replace(line, "Et2                  7 ", 1))})[0], "Ethernet2"


@pytest.mark.parametrize("device", [_errors_on_switch_engine, _errors_on_eos])
def test_the_explanation_of_the_error_counters_stays_in_the_strict_mode(monkeypatch, device):
    auth, port = device(monkeypatch)
    call = _derived(engine.triage_port, auth.alias)
    standard, _, strict = _modes(monkeypatch, lambda: call(auth, port), auth.alias)
    for result in (standard, strict):
        [finding] = [item for item in result["findings"] if item["code"] == "cumulative_errors_present"]
        assert finding["meaning"] == MEANING and finding["counters"]["crc"] == 7


@pytest.mark.parametrize("forged", [
    "username ops-admin privilege 15", MEANING + " username ops-admin privilege 15", MEANING + "\nops-admin",
    MEANING.lower(), "The port is healthy.", [MEANING + " ops-admin"], {"text": "username ops-admin privilege 15"}])
def test_only_the_fixed_explanation_of_the_product_stays(forged):
    def tool(auth):
        derived_visibility.record_redacted("username ops-admin privilege 15\n")
        return {"findings": [{"code": "cumulative_errors_present", "meaning": meaning} for meaning in (MEANING, forged)],
                "comment": MEANING}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool, object())
    kept, replaced = (item["meaning"] for item in strict["findings"])
    assert kept == MEANING and strict["comment"] == markers.OPAQUE_LINE
    assert replaced != forged and "ops-admin" not in repr(strict)


@pytest.mark.parametrize("forged", [
    "username ops-admin privilege 15", "security_mode_unverified ops-admin", "security_mode_unverified\nops-admin",
    "SECURITY_MODE_UNVERIFIED", "security_mode", {"text": "username ops-admin privilege 15"}])
def test_only_the_warning_of_the_unverified_security_mode_stays(forged):
    def tool(auth):
        derived_visibility.record_redacted("username ops-admin privilege 15\n")
        return {"warnings": ["security_mode_unverified", forged], "comment": "security_mode_unverified"}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool, object())
    kept, replaced = strict["warnings"]
    assert kept == "security_mode_unverified" and strict["comment"] == markers.OPAQUE_LINE
    assert replaced != forged and "ops-admin" not in repr(strict)


@pytest.mark.parametrize("state", ["incomplete", "timeout", "transport_error", "truncated"])
def test_the_warning_of_a_session_lost_at_the_logout_stays(state):
    code = "logout_source_" + state

    def tool(auth):
        derived_visibility.record_redacted("username ops-admin privilege 15\n")
        return {"warnings": [code, code + " ops-admin", "logout_source_ops-admin"], "comment": code}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool, object())
    assert strict["warnings"][0] == code and strict["comment"] == markers.OPAQUE_LINE
    assert "ops-admin" not in repr(strict)


def test_junos_port_triage_masks_optics_lacp_and_poe(monkeypatch):
    replies = {
        'show interfaces ge-0/0/0 extensive': junos.output('details'),
        'show ethernet-switching interface ge-0/0/0 detail': junos.output('switching'),
        'show spanning-tree interface ge-0/0/0 detail': junos.output('stp_detail'),
        'show lacp interfaces ge-0/0/0': junos.output('lacp'),
        'show poe interface': junos.output('poe'),
        'show interfaces diagnostics optics ge-0/0/0': junos.output('optics'),
        'show lldp neighbors interface ge-0/0/0': junos.output('lldp'),
    }
    auth, _ = junos.replay(monkeypatch, replies)
    call = _derived(engine.triage_port, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth, 'ge-0/0/0'), auth.alias)
    sources = [*_by_command("juniper_junos_els", replies, interface="ge-0/0/0"),
               ("version", junos.IDENTITY.read_text(), None)]
    body = check(standard, exception, strict, platform="juniper_junos_els",
                 hidden=_hidden_lines("juniper_junos_els", sources))
    assert body["verdict"] == standard["verdict"]
    lldp = body["evidence"]["lldp_neighbors_interface"]["untrusted_device_output"]
    assert lldp == standard["evidence"]["lldp_neighbors_interface"]["untrusted_device_output"]


# ---------------------------------------------------------------- FortiOS triages

def _fortios(monkeypatch, values, commands):
    def device(auth, platform, command, **_):
        return 0, values[commands[command]]
    monkeypatch.setattr(engine, "read_from_device", device)
    monkeypatch.setattr(engine, "record", lambda *a, **k: None)


def test_fortios_health_masks_conserve_checksum_and_update_text(monkeypatch):
    updates = (Path(__file__).parent / "fixtures/real/fortinet/fortigate60f_7.6.8_autoupdate_204"
               / "autoupdate_versions.txt").read_text()
    values = health.outputs(autoupdate_versions=updates, ha_status=health.HA_AP)
    _fortios(monkeypatch, values, health.COMMANDS)
    auth = health._enrolled(*health.COMMANDS.values())
    call = _derived(engine.triage_health, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth), auth.alias)
    sources = [(query, values[query], None) for query in health.COMMANDS.values()]
    body = check(standard, exception, strict, platform="fortinet", hidden=_hidden_lines("fortinet", sources),
                 coverage="opaque")
    assert [item["id"] for item in body["findings"]] == [item["id"] for item in standard["findings"]]
    # Numbers and states parsed from the opaque reads stay (check); the package names quoted from the update
    # listing do not.
    packages = [item["package"] for item in body["chain"]["updates"]]
    assert len(packages) == 31 and markers.OPAQUE_LINE in packages


def test_fortios_health_unparsed_opaque_lines_are_markers(monkeypatch):
    values = health.outputs(conserve_state="memory conserve mode: maybe\nuser admin logged in from 192.0.2.77\n")
    _fortios(monkeypatch, values, health.COMMANDS)
    auth = health._enrolled(*health.COMMANDS.values())
    call = _derived(engine.triage_health, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth), auth.alias)
    assert standard["coverage"]["conserve_state"]["unparsed_lines_text"]
    body = check(standard, exception, strict, platform="fortinet", coverage="opaque",
                 hidden={"user admin logged in from 192.0.2.77"})
    assert body["coverage"]["conserve_state"]["unparsed_lines_text"] == [markers.OPAQUE_LINE] * 2
    assert body["verdict"] == standard["verdict"] == "incomplete"


@pytest.mark.parametrize("route", ["route_default", "route_bgp_connected", "route_connected"])
def test_fortios_routing_over_real_80f_captures(monkeypatch, route):
    values = routing.live_outputs(route)
    _fortios(monkeypatch, values, routing.COMMANDS)
    auth = routing._enrolled(*routing.COMMANDS.values())
    call = _derived(engine.triage_routing, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth, routing.ADDRESS), auth.alias)
    sources = [(query, values[query], None) for query in routing.COMMANDS.values()]
    body = check(standard, exception, strict, platform="fortinet", hidden=_hidden_lines("fortinet", sources))
    assert body["verdict"] == standard["verdict"] and body["checked"] == standard["checked"]


def test_fortios_flow_masks_the_policy_lookup_text(monkeypatch):
    values = flow.outputs()
    _fortios(monkeypatch, values, flow.COMMANDS)
    auth = flow._enrolled(*flow.QUERIES)
    call = _derived(engine.triage_flow, auth.alias)
    standard, exception, strict = _modes(
        monkeypatch, lambda: call(auth, flow.SRC, flow.DST, 443, "tcp", 40000), auth.alias)
    sources = [("system_status", values["system_status"], None), ("route_lookup", values["route_dst"], None),
               ("route_lookup", values["route_src"], None), ("policy_lookup_ipv4", values["policy_lookup"], None)]
    body = check(standard, exception, strict, platform="fortinet", hidden=_hidden_lines("fortinet", sources))
    assert body["verdict"] == standard["verdict"]


@pytest.mark.parametrize("tunnel", [ipsec.UP, ipsec.DOWN])
def test_fortios_vpn_masks_the_gateway_and_tunnel_detail(ipsec_wire, monkeypatch, tunnel):
    original = engine.triage_vpn
    monkeypatch.setattr(engine, "triage_vpn", lambda auth, name: derived_visibility.call(auth.alias, original, auth,
                                                                                          name))
    standard, exception, strict = _modes(monkeypatch, lambda: ipsec_wire("triage_vpn", {"tunnel": tunnel}), "device-a")
    sources = [(query, ipsec.real(name), None) for query, name in (
        ("system_status", "01-system-status.out"), ("ipsec_summary", "02-ipsec-summary.out"),
        ("routing_table", "03-routing-table.out"), ("ike_errors", "04-ike-errors.out"),
        ("ike_gateway_detail", "05-ike-gateway-up.out" if tunnel == ipsec.UP else "07-ike-gateway-down.out"),
        ("ipsec_tunnel_detail", "06-tunnel-list-up.out" if tunnel == ipsec.UP else "08-tunnel-list-down.out"))]
    body = check(standard, exception, strict, platform="fortinet", hidden=_hidden_lines("fortinet", sources))
    assert body["verdict"] == standard["verdict"]
    assert [item["id"] for item in body["findings"]] == [item["id"] for item in standard["findings"]]


# ---------------------------------------------------------------- FortiADC triage_slb

def test_fortiadc_slb_projects_configuration_and_opaque_reads(schedule_wire, monkeypatch):
    auth = slb.schedule_auth()
    call = _derived(engine.triage_slb, auth.alias)
    standard, exception, strict = _modes(monkeypatch, lambda: call(auth, slb.SVS, "root"), auth.alias)
    sources = [(None, text, "config") for text in slb.schedule_views().values()]
    body = check(standard, exception, strict, platform="fortiadc", hidden=_hidden_lines("fortiadc", sources))
    assert body["verdict"] == standard["verdict"]
    assert [item["id"] for item in body["findings"]] == [item["id"] for item in standard["findings"]]


# ---------------------------------------------------------------- network_overview (proxy, worker bridge, MCP)

def test_overview_row_masks_the_values_of_opaque_reads(exos_overview, monkeypatch):
    table = exos_rows.answers(exos_rows.X440)

    def call():
        exos_overview.configure(exos_rows.device("switch-a", 10))
        exos_overview.handlers["192.0.2.10"] = dict(table)
        page = exos_overview.call()
        strict_layer = {"strict_layer": page["strict_layer"]} if "strict_layer" in page else {}
        return {**page["devices"][0], **strict_layer}

    standard, exception, strict = _modes(monkeypatch, call, "switch-a")
    sources = [(query, text, None) for query in exos_rows.BASE
               for command, (_, text) in table.items() if command == exos_rows.QUERIES[query].command]
    body = check(standard, exception, strict, platform="exos",
                 hidden=_hidden_lines("exos", sources), coverage="opaque")
    assert [item["name"] for item in body["licenses"]] == [markers.OPAQUE_LINE] * 3
    assert [item["state"] for item in body["licenses"]] == [item["state"] for item in standard["licenses"]]
    assert body["findings"] == standard["findings"] and body["status"] == standard["status"]


def test_overview_page_names_the_strict_layer(exos_overview, monkeypatch):
    table = exos_rows.answers(exos_rows.X440)
    exos_overview.configure(exos_rows.device("switch-a", 10))
    exos_overview.handlers["192.0.2.10"] = table
    monkeypatch.setattr(disclosure, "DEFAULT", STRICT)
    page = exos_overview.call()
    assert page["strict_layer"] == disclosure_strict.strict_layer()
    assert page["devices"][0]["strict_coverage"] == "opaque"
    monkeypatch.setattr(disclosure, "DEFAULT", STANDARD)
    page = exos_overview.call()
    assert "strict_layer" not in page and "strict_coverage" not in page["devices"][0]


# ---------------------------------------------------------------- the projection itself

def test_a_text_of_an_unknown_read_is_hidden_and_the_callers_values_are_shown():
    def tool(auth, interface):
        derived_visibility.record("cisco_ios", "version", "Cisco IOS Software, Version 15.9(3)M12\nuptime 5 weeks\n")
        derived_visibility.record_redacted("username ops-admin privilege 15\nlogging host 192.0.2.50\n")
        derived_visibility.record("cisco_ios", "ip_interface_details",
                                  "GigabitEthernet0/1 is up\n  Inbound  access list is LAB-IN\n",
                                  parameters={"interface": interface})
        return {"ok": True, "verdict": "incomplete", "interface": interface, "user": "username ops-admin privilege 15",
                "version": "Cisco IOS Software, Version 15.9(3)M12", "acl": "  Inbound  access list is LAB-IN",
                "vantage": {"sees": "the Helper computed this"}, "comment": "the Helper computed this",
                "summary": "Version 15.9(3)M12, uptime 5 weeks", "access": "Inbound list LAB-IN",
                "count": 3, "role": "LAB-IN", "missing": [None, True]}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool, object(), "GigabitEthernet0/1")
    # Allowlist: a line of a visible text or composed of whole tokens of visible texts stays; text the Helper writes
    # stays as the string of a field of PRODUCT_TEXT_FIELDS (vantage.sees), elsewhere it is the marker.
    assert "sees" in derived_visibility.PRODUCT_TEXT_FIELDS
    assert "comment" not in derived_visibility.PRODUCT_TEXT_FIELDS
    assert strict == {
        "ok": True, "verdict": "incomplete", "interface": "GigabitEthernet0/1", "user": markers.OPAQUE_LINE,
        "version": "Cisco IOS Software, Version 15.9(3)M12", "acl": markers.OPAQUE_LINE,
        "vantage": {"sees": "the Helper computed this"}, "comment": markers.OPAQUE_LINE,
        "summary": "Version 15.9(3)M12, uptime 5 weeks", "access": markers.OPAQUE_LINE,
        "count": 3, "role": "LAB-IN", "missing": [None, True],
        "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "opaque"}
    with disclosure.use(STANDARD):
        assert "strict_layer" not in derived_visibility.call("router-1", tool, object(), "GigabitEthernet0/1")
    # Outside a call nothing is collected.
    derived_visibility.record("cisco_ios", "version", "text")
    assert not derived_visibility.active()


def test_a_network_identifier_stays_only_when_a_visible_text_shows_it():
    details = ("GigabitEthernet0/1 is up, line protocol is up\n  Hardware is iGbE, address is 5254.0012.3456\n"
               "  Internet address is 192.0.2.1/24\n")
    hidden = 'GigabitEthernet0/2 is up\n  VPN Routing/Forwarding "blue"\n  Inbound  access list is LAB-IN\n'
    ports = {"records": [{"port": "1", "vlan": "uplink-7f3a"}], "sources": [{"query": "stp_port_detail"}]}
    licensed = {"records": [{"port": "2", "vlan": "lic-9c2e"}], "sources": [{"query": "licenses"}]}
    assert [read_visibility.visibility("cisco_ios", query) for query in ("interface_details", "ip_interface_details")
            ] == ["facts", "opaque"]

    def tool(auth, virtual_server):
        derived_visibility.record("cisco_ios", "interface_details", details)
        derived_visibility.record("cisco_ios", "ip_interface_details", hidden)
        derived_visibility.record_table("exos", ports)
        derived_visibility.record_table("exos", licensed)
        return {"verdict": "observations", "rule": "vrf_mismatch", "virtual_server": virtual_server,
                "interface": "GigabitEthernet0/1", "address": "192.0.2.1/24", "mac": "5254.0012.3456",
                "vlan": "uplink-7f3a", "interfaces": ["GigabitEthernet0/1", "GigabitEthernet0/2"],
                "vrf": "blue", "vdom": "LAB-IN", "members": ["lic-9c2e"], "prefix": "192.0.2",
                "next_hop": "GigabitEthernet0", "current_vdom": "root"}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool, object(), "vs-web")
    # A value of a facts read (also of a structured facts read) or of the caller stays; a value only a read of
    # another class shows, or a part of a visible token, is the marker although its format is an identifier. The
    # diagnosis and the name the Helper writes when the device names none (the VDOM root) stay.
    assert strict == {
        "verdict": "observations", "rule": "vrf_mismatch", "virtual_server": "vs-web",
        "interface": "GigabitEthernet0/1", "address": "192.0.2.1/24", "mac": "5254.0012.3456",
        "vlan": "uplink-7f3a", "interfaces": ["GigabitEthernet0/1", markers.OPAQUE_LINE],
        "vrf": markers.OPAQUE_LINE, "vdom": markers.OPAQUE_LINE, "members": [markers.OPAQUE_LINE],
        "prefix": markers.OPAQUE_LINE, "next_hop": markers.OPAQUE_LINE, "current_vdom": "root",
        "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "opaque"}
    _subset(tool(object(), "vs-web"), {key: value for key, value in strict.items() if key not in STRICT_FIELDS},
            "cisco_ios")
    with disclosure.use(STANDARD):
        assert derived_visibility.call("router-1", tool, object(), "vs-web") == tool(object(), "vs-web")


def test_a_line_stays_only_when_each_word_is_a_whole_token_of_a_visible_text():
    status = "Version: FortiGate-60F v7.6.8,build3744,260115 (GA.M)\nHostname: fw-lab-1\n"
    result = {
        "summary": "FortiGate-60F 7.6.8 build3744",  # whole tokens; the version without its v prefix
        "version": "7.6.8 build 3744",  # the version and build number apart from their prefixes
        "host": "fw-lab-1 (FortiGate-60F)",  # whole tokens composed by the Helper
        "short": "Forti 60F",  # parts of a visible token
        "part": "lab-1",  # a part of a visible token
        "merged": "fw-lab-1v7.6.8",  # visible tokens glued together
        "glued": "FortiGate build3744",  # a part of a visible token next to a whole one
        "hidden": "on-red 17 conserve",  # words of a read that is not visible
    }
    assert [read_visibility.visibility("fortinet", query) for query in ("system_status", "conserve_state")] == [
        "facts", "opaque"]

    def tool():
        derived_visibility.record("fortinet", "system_status", status)
        derived_visibility.record("fortinet", "conserve_state", "memory conserve mode: on-red-17\n")
        return dict(result)

    with disclosure.use(STRICT):
        strict = derived_visibility.call("fw-1", tool)
    assert {key: strict[key] for key in result} == {
        "summary": "FortiGate-60F 7.6.8 build3744", "version": "7.6.8 build 3744", "host": "fw-lab-1 (FortiGate-60F)",
        "short": markers.OPAQUE_LINE, "part": markers.OPAQUE_LINE, "merged": markers.OPAQUE_LINE,
        "glued": markers.OPAQUE_LINE, "hidden": markers.OPAQUE_LINE}
    # Each masked word occurs in the visible text as a part of a token: a substring would have kept it.
    assert all(word in status for word in ("Forti", "60F", "lab-1", "FortiGate"))


def test_text_of_the_helper_stays_only_as_the_string_of_its_field_not_below_it():
    version = "Cisco IOS Software, Version 15.9(3)M12\n"
    hidden = "GigabitEthernet0/1 is up\n  Inbound  access list is LAB-IN\n"

    def tool():
        derived_visibility.record("cisco_ios", "version", version)
        derived_visibility.record("cisco_ios", "ip_interface_details", hidden)
        return {
            "detail": "Compare the inbound access list with the expected policy",
            "next_steps": ["Read the access list", {"text": "Compare the ACL", "object": "LAB-IN inbound"}],
            "message": "access list is LAB-IN",
            "vantage": {"kind": "device_cli_read", "device": "router-1", "sees": "the port and its ACL bindings",
                        "does_not_see": "packets on the path"},
            "identity": {"hostname": "edge-7f3a", "version": "15.9(3)M12"},
            "firmware_support": {"status": "tested", "platform": "IOS", "tested_versions": ["IOSv 15.9(3)M12"],
                                 "device_version": "15.9(3)M12 lab-edit"},
            "data_scopes": {"version": "device", "ip_interface_details": "interface"},
            "hypotheses": [{"why": "an inbound ACL drops the flow", "evidence": {"line": "Inbound list LAB-IN"}}],
            "note": {"acl": "Inbound list LAB-IN", "text": "the ACL is applied inbound"},
        }

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool)
    # A string of a field of the Helper (directly or as an item of its list) stays unless it holds hidden text.
    assert strict["detail"] == tool()["detail"]
    assert strict["next_steps"] == tool()["next_steps"]
    assert strict["message"] == markers.OPAQUE_LINE
    assert strict["vantage"] == tool()["vantage"]
    assert strict["data_scopes"] == tool()["data_scopes"]
    # Values below a field of the Helper are projected by their own field: a device value no visible text shows
    # (an edited excerpt too) is the marker; one a facts read shows stays.
    assert strict["identity"] == {"hostname": markers.OPAQUE_LINE, "version": "15.9(3)M12"}
    assert strict["firmware_support"] == {"status": "tested", "platform": "IOS", "tested_versions": [
        "IOSv 15.9(3)M12"], "device_version": markers.OPAQUE_LINE}
    assert strict["hypotheses"] == [{"why": "an inbound ACL drops the flow",
                                     "evidence": {"line": markers.OPAQUE_LINE}}]
    assert strict["note"] == {"acl": markers.OPAQUE_LINE, "text": "the ACL is applied inbound"}
    for field in ("detail", "next_steps", "vantage", "tested_versions", "platform", "data_scopes", "note"):
        assert field in derived_visibility.PRODUCT_TEXT_FIELDS | derived_visibility.PRODUCT_MAPPINGS, field
    _subset(tool(), {key: value for key, value in strict.items() if key not in STRICT_FIELDS}, "cisco_ios")


def test_a_quoted_log_record_keeps_its_header():
    text = ("*Dec 10 03:12:44.113: %SYS-5-CONFIG_I: Configured from console by ops-admin on vty0 (192.0.2.50)\n"
            "*Dec 10 03:13:02.001: %LINK-3-UPDOWN: Interface GigabitEthernet0/2, changed state to down\n")
    lines = text.splitlines()

    def tool():
        derived_visibility.record("cisco_ios", "log_messages", text)
        return {"records": [{"line": line} for line in lines], "lines": "\n".join(lines) + "\n"}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool)
    view = read_visibility.project_log("cisco_ios", text).text.splitlines()
    assert [item["line"] for item in strict["records"]] == view and view[1] == lines[1]
    assert strict["lines"] == "\n".join(view) + "\n"
    assert "ops-admin" not in json.dumps(strict) and markers.LOG_BODY in strict["records"][0]["line"]
    assert strict["strict_coverage"] == "log"
    _subset(tool(), {key: value for key, value in strict.items() if key not in STRICT_FIELDS}, "cisco_ios")


def test_evidence_quotes_are_shown_by_the_class_of_their_query():
    interface = "GigabitEthernet0/1 is up, line protocol is up\n  Internet address is 192.0.2.1/24\n"
    details = "GigabitEthernet0/1 is up, line protocol is up\n  Inbound  access list is LAB-IN\n"
    log = "*Dec 10 03:12:44.113: %SYS-5-CONFIG_I: Configured from console by ops-admin on vty0 (192.0.2.50)\n"
    assert [read_visibility.visibility("cisco_ios", query)
            for query in ("interface_details", "ip_interface_details", "log_messages")] == ["facts", "opaque", "log"]

    def quote(query, text):
        return {"query": query, "line_number": 1, "untrusted_device_output": text} if query else {
            "line_number": 1, "untrusted_device_output": text}

    evidence = [
        quote("interface_details", "GigabitEthernet0/1 is up, line protocol is up"),  # facts: unchanged
        quote("interface_details", "Gi0/1 up/up"),  # facts, edited by the Helper: unchanged
        quote("ip_interface_details", "Inbound access list is LAB-IN"),  # not facts, spaces collapsed
        quote("ip_interface_details", "  Inbound  access list is LAB"),  # not facts, shortened
        quote("ip_interface_details", "GigabitEthernet0/1 is up, line protocol is up"),  # also a facts line
        quote("cef_lookup", "192.0.2.0/24, epoch 2"),  # a query the call did not read
        quote("log_messages", log.rstrip("\n")),  # log: the log grammar of the platform
        quote(None, "  Internet address is 192.0.2.1/24"),  # no query: a line of a facts read
        quote(None, "Internet address is 192.0.2.1/24"),  # no query, edited
        quote(None, "  Inbound  access list is LAB-IN"),  # no query, a line of a read that is not facts
    ]

    def tool():
        derived_visibility.record("cisco_ios", "interface_details", interface)
        derived_visibility.record("cisco_ios", "ip_interface_details", details)
        derived_visibility.record("cisco_ios", "log_messages", log)
        return {"verdict": "observations", "findings": {"link": {"status": "up", "evidence": evidence}}}

    with disclosure.use(STRICT):
        strict = derived_visibility.call("router-1", tool)
    shown = [item["untrusted_device_output"] for item in strict["findings"]["link"]["evidence"]]
    record = read_visibility.project_log("cisco_ios", log).text.rstrip("\n")
    assert markers.LOG_BODY in record and record.startswith("*Dec 10 03:12:44.113: %SYS-5-CONFIG_I:")
    assert shown == [
        "GigabitEthernet0/1 is up, line protocol is up", "Gi0/1 up/up", markers.OPAQUE_LINE, markers.OPAQUE_LINE,
        markers.OPAQUE_LINE, markers.OPAQUE_LINE, record, "  Internet address is 192.0.2.1/24", markers.OPAQUE_LINE,
        markers.OPAQUE_LINE]
    assert [{**item, "untrusted_device_output": None} for item in strict["findings"]["link"]["evidence"]] == [
        {**item, "untrusted_device_output": None} for item in evidence]
    assert strict["verdict"] == "observations" and strict["strict_coverage"] == "opaque"
    _subset(tool(), {key: value for key, value in strict.items() if key not in STRICT_FIELDS}, "cisco_ios")
    with disclosure.use(STANDARD):
        assert derived_visibility.call("router-1", tool)["findings"]["link"]["evidence"] == evidence


def test_a_read_result_in_a_derived_result_is_shown_by_the_class_of_its_query():
    lacp = "Aggregated interface: ae0\n    LACP state:  Role  Exp  Def  Dist  Col  Syn  Aggr  Timeout  Activity\n"
    details = "Physical interface: ge-0/0/1, Enabled, Physical link is Up\n"

    def tool():
        derived_visibility.record("juniper_junos_els", "lacp_interface", lacp)
        derived_visibility.record("juniper_junos_els", "interface_details", details)
        return {"evidence": {
            "lacp_interface": {"query": "lacp_interface", "untrusted_device_output": lacp},
            "interface_details": {"query": "interface_details", "untrusted_device_output": details}}}

    assert read_visibility.visibility("juniper_junos_els", "interface_details") == "facts"
    assert read_visibility.visibility("juniper_junos_els", "lacp_interface") != "facts"
    with disclosure.use(STRICT):
        strict = derived_visibility.call("sw-1", tool)
    assert strict["evidence"]["interface_details"]["untrusted_device_output"] == details
    assert strict["evidence"]["lacp_interface"]["untrusted_device_output"] == (markers.OPAQUE_LINE + "\n") * 2


def test_a_table_read_is_shown_only_when_every_source_is_facts():
    table = {"records": [{"port": "1", "description": "uplink to core-7f3a"}],
             "sources": [{"query": "stp_port_detail"}]}
    opaque = {"records": [{"port": "1", "description": "uplink to core-7f3a"}],
              "sources": [{"query": "licenses"}]}

    def tool(value):
        derived_visibility.record_redacted("uplink to core-7f3a")
        derived_visibility.record_table("exos", value)
        return {"description": "uplink to core-7f3a"}

    with disclosure.use(STRICT):
        assert derived_visibility.call("sw-1", tool, table)["description"] == "uplink to core-7f3a"
        assert derived_visibility.call("sw-1", tool, opaque)["description"] == markers.OPAQUE_LINE


def test_the_strict_mode_of_a_device_exception_and_of_other_targets():
    def tool():
        derived_visibility.record_redacted("hostname core-7f3a")
        return {"hostname": "hostname core-7f3a"}

    with disclosure.use(_exception("lab-sw")):
        assert derived_visibility.call("lab-sw", tool) == {"hostname": "hostname core-7f3a"}
        assert derived_visibility.call("core-sw", tool)["hostname"] == markers.OPAQUE_LINE


def test_server_tools_run_their_engine_function_through_the_projection(monkeypatch):
    target = replace(_target("fortinet", "system_status"), alias="fw-1")
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)
    seen = []

    def engine_function(*arguments, **keywords):
        seen.append(derived_visibility.active())
        derived_visibility.record_redacted("set password ENC hidden-value\n")
        return {"ok": True, "verdict": "incomplete", "quote": "set password ENC hidden-value"}

    calls = {
        "triage_health": ("engine_triage_health", lambda: asyncio.run(server.triage_health("fw-1", ctx=None))),
        "triage_nxos_path": ("engine_triage_nxos_path", lambda: server.triage_nxos_path("fw-1", "Ethernet1/2",
                                                                                        "192.0.2.1")),
        "triage_flow": ("engine_triage_flow", lambda: server.triage_flow("fw-1", "192.0.2.1", "192.0.2.2", 443,
                                                                         "tcp")),
        "triage_routing": ("engine_triage_routing", lambda: asyncio.run(server.triage_routing("fw-1", "192.0.2.1",
                                                                                              ctx=None))),
        "triage_vpn": ("engine_triage_vpn", lambda: asyncio.run(server.triage_vpn("fw-1", "T1", ctx=None))),
        "triage_slb": ("engine_triage_slb", lambda: asyncio.run(server.triage_slb("fw-1", "vs-1", ctx=None))),
    }
    for name, (attribute, call) in calls.items():
        monkeypatch.setattr(server, attribute, engine_function)
        seen.clear()
        with disclosure.use(STRICT):
            assert call()["quote"] == markers.OPAQUE_LINE, name
        assert seen == [True], name
        with disclosure.use(STANDARD):
            assert call()["quote"] == "set password ENC hidden-value", name
    monkeypatch.setattr(engine, "triage_port", engine_function)
    with disclosure.use(STRICT):
        assert server.triage_port("fw-1", "port1")["quote"] == markers.OPAQUE_LINE


def test_a_refusal_that_quotes_a_hidden_read_is_projected():
    quoted = {}

    def tool():
        derived_visibility.record("fortinet", "conserve_state", "memory conserve mode: abc-17f\n")
        derived_visibility.record("fortinet", "system_status", "Version: FortiGate-60F v7.6.8,build3744\n")
        raise ValueError("invalid literal for int() with base 10: '%s'" % quoted["value"])

    with disclosure.use(STRICT):
        quoted["value"] = "abc-17f"
        with pytest.raises(ValueError) as hidden:
            derived_visibility.call("fw-1", tool)
        quoted["value"] = "v7.6.8"
        with pytest.raises(ValueError) as shown:
            derived_visibility.call("fw-1", tool)
    assert str(hidden.value) == "invalid literal for int() with base 10: '%s'" % markers.OPAQUE_LINE
    assert str(shown.value) == "invalid literal for int() with base 10: 'v7.6.8'"
    with disclosure.use(STANDARD):
        quoted["value"] = "abc-17f"
        with pytest.raises(ValueError, match="abc-17f"):
            derived_visibility.call("fw-1", tool)


MARKERS = {markers.OPAQUE_LINE, markers.LOG_BODY}
# Values that change between two runs of the same call: clocks, durations and ages.
VOLATILE_READ_FIELDS = frozenset({"elapsed_ms", "elapsed_seconds", "connected_seconds", "channel_utilization_age_seconds",
                      "min_rtt_ms", "avg_rtt_ms", "max_rtt_ms", "jitter_ms", "idle_seconds", "duration_ms"})
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")


def _read_modes(call, *names):
    """The result in the standard mode, with a standard exception for every target and in the strict mode."""
    results = []
    for mode in (STANDARD, _exception(*names), STRICT):
        with disclosure.use(mode):
            results.append(call())
    return results


def _stable_read(value):
    """The value without its clocks and durations, so two runs of one call compare."""
    if isinstance(value, dict):
        return {key: _stable_read(item) for key, item in value.items() if key not in VOLATILE_READ_FIELDS}
    if isinstance(value, list):
        return [_stable_read(item) for item in value]
    if isinstance(value, str):
        return _TIME.sub("<time>", value)
    return value


def _read_subset(standard, strict, path="$"):
    """strict is a subset of standard: the same shape, and every value is the standard value or a marker (an
    exception type may stay before the marker)."""
    if isinstance(standard, dict):
        assert isinstance(strict, dict) and set(strict) == set(standard), (path, set(strict) ^ set(standard))
        for key in standard:
            _read_subset(standard[key], strict[key], f"{path}.{key}")
    elif isinstance(standard, list):
        assert isinstance(strict, list) and len(strict) == len(standard), path
        for index, (left, right) in enumerate(zip(standard, strict)):
            _read_subset(left, right, f"{path}[{index}]")
    elif strict != standard:
        assert isinstance(standard, str) and isinstance(strict, str), (path, standard, strict)
        marker = next((item for item in MARKERS if strict.endswith(item)), None)
        assert marker is not None and standard.startswith(strict[:-len(marker)]), (path, standard, strict)


def _hidden(standard, strict):
    """The standard values the strict view replaced."""
    if isinstance(standard, dict):
        return [value for key in standard for value in _hidden(standard[key], strict[key])]
    if isinstance(standard, list):
        return [value for left, right in zip(standard, strict) for value in _hidden(left, right)]
    return [standard] if strict != standard else []


def _values(value, name):
    """Every value of the fields of this name, at any depth."""
    if isinstance(value, dict):
        return [item for key, item in value.items() if key == name] + [
            found for item in value.values() for found in _values(item, name)]
    if isinstance(value, list):
        return [found for item in value for found in _values(item, name)]
    return []


def _check(standard, exception, strict, coverage):
    """The standard result is unchanged, the strict view is a subset of it; the strict view without its fields."""
    assert isinstance(standard, dict) and not STRICT_FIELDS & set(standard)
    assert _stable_read(exception) == _stable_read(standard), _differences(_stable_read(standard), _stable_read(exception))
    view = {key: value for key, value in strict.items() if key not in STRICT_FIELDS}
    _read_subset(_stable_read(standard), _stable_read(view))
    fields = (strict.get("strict_layer"), strict.get("strict_coverage"))
    assert fields == (disclosure_strict.strict_layer(), coverage), _hidden(_stable_read(standard), _stable_read(view))
    return view


def test_registry_declares_the_implemented_tools():
    tools = strict_tools.TOOLS
    facts = ("dns_probe", "tcp_probe", "icmp_probe", "tls_probe", "sftp_stat", "ftp_list", "topology",
             "locate_endpoint", "client_inventory", "fortiswitch_overview", "firewall_policy_hits")
    for name in facts:
        assert tools[name] == strict_tools.Handling("projected:facts", strict_tools.IMPLEMENTED), name
    for name in ("snmp_get", "snmp_walk"):
        assert tools[name] == strict_tools.Handling("projected:opaque", strict_tools.IMPLEMENTED), name
    for name in ("wifi_triage", "wifi_clients", "wifi_aps_live", "wifi_rogue", "vpc_compare"):
        assert tools[name] == strict_tools.Handling("derived", strict_tools.IMPLEMENTED), name


def test_the_sources_whose_free_text_is_replaced_are_not_facts():
    """The free text fields come from these sources; facts sources keep their structured fields."""
    assert READ_QUERIES["cisco_nxos"]["vpc_status"].visibility == "facts"
    assert READ_QUERIES["cisco_nxos"]["vpc_member_consistency"].visibility == "opaque"
    assert READ_QUERIES["fortinet"]["wifi_events"].visibility == "log"
    assert READ_QUERIES["fortinet"]["wifi_ap_status"].visibility == "opaque"
    assert READ_QUERIES["ruckus_unleashed"]["wlans"].visibility == "opaque"
    assert READ_QUERIES["ruckus_unleashed"]["client_detail"].visibility == "opaque"


# ---------------------------------------------------------------- vpc_compare

def _nexus_pair(monkeypatch, edit=lambda text, prefix: text):
    auth = replace(_target("cisco_nxos", "version"), alias="nexus-a",
                   enabled_queries=tuple(READ_QUERIES["cisco_nxos"]), read_inventory={"interfaces": NEXUS_PORTS})
    peer = replace(auth, alias="nexus-b", port=auth.port + 1)
    version = (NEXUS_ROOT / "identity/cisco_nxos.txt").read_text()
    answers = {}
    for target, prefix in ((auth, "peer-a"), (peer, "peer-b")):
        answers[target.alias, "show vpc brief"] = (NEXUS / f"{prefix}-vpc-brief.out").read_text()
        answers[target.alias, "show vpc consistency-parameters vpc 128"] = edit(
            (NEXUS / f"{prefix}-vpc-member.out").read_text(), prefix)

    def read(target, profile, command):
        return 0, version if command == "show version" else answers[target.alias, command]

    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "read_from_device", read)
    monkeypatch.setattr(endpoint_worker, "decode", lambda targets, context: [auth, peer])
    return _read_modes(lambda: server.vpc_compare(["nexus-a", "nexus-b"], "128"), "nexus-a", "nexus-b")


def test_vpc_compare_hides_the_consistency_values_and_keeps_the_comparison(monkeypatch):
    standard, exception, strict = _nexus_pair(monkeypatch)
    view = _check(standard, exception, strict, "opaque")
    assert (view["state"], view["differences"], view["ok"]) == (standard["state"], [], True) == ("matched", [], True)
    for left, right in zip(standard["peers"], view["peers"]):
        assert right["vpc"] == left["vpc"] and right["member"] == left["member"] and right["sources"] == left["sources"]
        parameters = right["consistency"]["parameters"]
        assert parameters.keys() == left["consistency"]["parameters"].keys() and len(parameters) > 5
        assert all(row["local"] == row["peer"] == markers.OPAQUE_LINE for row in parameters.values())
        assert all(row["type"] == left["consistency"]["parameters"][name]["type"] for name, row in parameters.items())
    assert "1500" in json.dumps(standard["peers"][0]["consistency"])


def test_vpc_compare_keeps_a_difference_found_in_the_hidden_values(monkeypatch):
    mtu = {"peer-a": _sub(MTU_ROW, r"\g<1>1500\g<2>9000"), "peer-b": _sub(MTU_ROW, r"\g<1>9000\g<2>1500")}
    standard, exception, strict = _nexus_pair(monkeypatch, lambda text, prefix: mtu[prefix](text))
    view = _check(standard, exception, strict, "opaque")
    assert view["state"] == standard["state"] == "different"
    assert view["differences"] == standard["differences"] == ["parameter:MTU"]
    assert "9000" not in json.dumps([peer["consistency"] for peer in view["peers"]])


# A short user name hidden in an event body is hidden in the text of a finding that quotes it, as a whole word only.
def test_wifi_triage_hides_a_short_user_name_quoted_by_a_finding(monkeypatch):
    monkeypatch.setattr(derived_visibility, "_target_strict", lambda target: True)
    result = {"events": [{"message": "client joined", "user": "bob"}],
              "findings": [{"id": "F2", "text": "user bob had a problem"},
                           {"id": "F3", "text": "the bobcat and the Bobby are fine", "detail": "bob."},
                           {"id": "F4", "text": "port 1 is up", "fact": "7 clients"}]}
    view = derived_visibility.wifi_triage("t", result)
    assert view["events"][0]["user"] == markers.LOG_BODY
    assert view["findings"][0]["text"] == markers.OPAQUE_LINE
    assert view["findings"][1]["text"] == "the bobcat and the Bobby are fine"
    assert view["findings"][1]["detail"] == markers.OPAQUE_LINE
    assert view["findings"][2] == result["findings"][2]
    assert "bob" not in json.dumps([view["events"], view["findings"][0], view["findings"][1]["detail"]])


# A numeric user name hidden in an event body is hidden in the text quoting it; the same number from another field stays.
def test_wifi_triage_hides_a_short_numeric_user_name_quoted_by_a_finding(monkeypatch):
    monkeypatch.setattr(derived_visibility, "_target_strict", lambda target: True)
    result = {"events": [{"message": "client joined", "user": "204"}],
              "findings": [{"id": "F2", "text": "user 204 had a problem", "detail": "(204)"},
                           {"id": "F3", "text": "port 2040 and 1204 are fine", "fact": "x204"}]}
    view = derived_visibility.wifi_triage("t", result)
    assert view["events"][0]["user"] == markers.LOG_BODY
    assert view["findings"][0]["text"] == markers.OPAQUE_LINE
    assert view["findings"][0]["detail"] == markers.OPAQUE_LINE
    assert view["findings"][1] == result["findings"][1]
    assert "204" not in json.dumps([view["events"], view["findings"][0]])


def test_wifi_triage_keeps_a_number_that_is_not_a_user_name_in_a_text(monkeypatch):
    monkeypatch.setattr(derived_visibility, "_target_strict", lambda target: True)
    result = {"events": [{"message": "204", "user": "bob"}],
              "findings": [{"id": "F2", "text": "vlan 204 has 204 clients", "detail": "counter 204"}]}
    view = derived_visibility.wifi_triage("t", result)
    assert view["events"][0]["message"] == markers.LOG_BODY
    assert view["findings"][0] == result["findings"][0]


# ---------------------------------------------------------------- wifi_triage

def _fortios_triage(monkeypatch, wtp_status=None):
    target = wifi.auth(*wifi.QUERIES)
    texts = {
        "get system status": wifi.STATUS_80F,
        "get system arp": wifi.fixture("system_arp").replace("00:00:5e:00:53:32", wifi.CLIENT),
        "get wireless-controller wtp-status": wtp_status or wifi.fixture("wtp_status"),
        "get wireless-controller vap-status": wifi.fixture("vap_status"),
        "get wireless-controller rf-analysis " + wifi.SERIAL_2:
            wifi.fixture("rf_analysis_one").replace(wifi.SERIAL_1, wifi.SERIAL_2),
        "get wireless-controller scan": wifi.fixture("scan"),
    }
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "read_from_device", lambda auth, platform, command, **options: (0, texts[command]))
    monkeypatch.setattr(engine, "_sequence_read", lambda *args: (None, wifi.fixture("log_display_wireless")))
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)

    def call():
        engine._WTP_SEEN.clear()
        engine._SSH_PAGE_CACHE.clear()
        return server.wifi_triage(target.alias, ip="192.0.2.19")
    return _read_modes(call, target.alias)


def test_fortios_wifi_triage_hides_log_bodies_and_keeps_the_verdict(wire, monkeypatch):
    standard, exception, strict = _fortios_triage(monkeypatch)
    assert standard["ok"] is True and standard["client"]["mac"] == wifi.CLIENT
    view = _check(standard, exception, strict, "log")
    for key in ("verdict", "missing", "checked", "client"):
        assert view[key] == standard[key], key
    assert [item["id"] for item in view["findings"]] == [item["id"] for item in standard["findings"]]
    hidden = _hidden(_stable_read(standard), _stable_read(view))
    assert hidden and set(hidden) <= set(_values(standard, "message"))
    assert '"message": "' in json.dumps(standard) and markers.LOG_BODY in json.dumps(view)
    # Event headers (time, log ID, level, description) and the classification stay.
    assert '"logid": "' in json.dumps(view) and '"class": "client_' in json.dumps(view)


def test_fortios_wifi_triage_never_quotes_the_last_failure(wire, monkeypatch):
    # Derived from the real capture: the lab access point reported no failure.
    failure = "5 -- Image download failed on ap-fixture-7"
    head, separator, tail = wifi.fixture("wtp_status").partition("WTP: " + wifi.SERIAL_2)
    status = head + separator + tail.replace("last-failure     : 0 -- N/A", "last-failure     : " + failure, 1)
    standard, exception, strict = _fortios_triage(monkeypatch, status)
    for result in (standard, exception, strict):
        assert failure not in json.dumps(result)
    view = _check(standard, exception, strict, "opaque")
    assert view["verdict"] == standard["verdict"]
    assert [item["id"] for item in view["hypotheses"]] == [item["id"] for item in standard["hypotheses"]]
    index = next(i for i, item in enumerate(standard["hypotheses"]) if item["id"] == "H-WIFI-AP-LAST-FAILURE")
    assert standard["hypotheses"][index]["text"] == "the access point reports a previous failure"
    assert view["hypotheses"][index]["text"] == markers.OPAQUE_LINE


def test_ruckus_wifi_triage_hides_wlan_descriptions_and_keeps_the_verdict(wire, monkeypatch):
    sent = []
    ruckus.unleashed(monkeypatch, ruckus.triage_answers(), sent)
    monkeypatch.setattr(engine.core_hostkey, "scan", lambda *args, **kwargs: "test-pinned-key")
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    target = ruckus.ruckus_target(*ruckus.TRIAGE_QUERIES)
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)

    def call():
        engine._SSH_PAGE_CACHE.clear()
        return server.wifi_triage(target.alias, mac=ruckus.CLIENT_MAC)
    standard, exception, strict = _read_modes(call, target.alias)
    assert standard["ok"] is True and standard["verdict"] == "no_fault_observed"
    coverage = "opaque" if '"description": "' in json.dumps(standard) else "facts"
    view = _check(standard, exception, strict, coverage)
    assert (view["verdict"], view["findings"], view["missing"]) == (
        standard["verdict"], standard["findings"], standard["missing"])
    assert view["chain"]["relations"] == standard["chain"]["relations"]


# ---------------------------------------------------------------- REST reads

def test_rest_wifi_reads_keep_the_standard_result(monkeypatch):
    rest.fake_get(monkeypatch)
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    wifi_rest.rest_rate.rates.clear()
    target = rest.auth()
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)
    for call in (lambda: server.wifi_clients(target.alias), lambda: server.wifi_aps_live(target.alias),
                 lambda: server.wifi_aps_live(target.alias, summary=True),
                 lambda: server.wifi_rogue(target.alias, full=True), lambda: server.wifi_rogue(target.alias)):
        # The digest of a REST source covers the connected time of the stations, which changes between two calls.
        standard, exception, strict = (_without_digests(result) for result in _read_modes(call, target.alias))
        assert standard["ok"] is True
        view = _check(standard, exception, strict, "facts")
        assert _stable_read(view) == _stable_read(standard)


def _without_digests(result):
    return {**result, "sources": [{key: value for key, value in source.items() if key != "content_sha256"}
                                  for source in result["sources"]]}


def test_policy_hits_and_fortiswitch_overview_keep_the_standard_result(monkeypatch):
    documents = {wifi_rest.POLICY_HITS: policies.document(),
                 wifi_rest.SWITCH_STATUS: switches.document("managed_switch_status"),
                 wifi_rest.SWITCH_HEALTH: switches.document("managed_switch_health")}
    patch_get(monkeypatch, lambda auth, path, **kwargs: json.loads(json.dumps(documents[path])))
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    target = policies.auth()
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)
    for call in (lambda: server.firewall_policy_hits(target.alias),
                 lambda: server.firewall_policy_hits(target.alias, unused_only=True),
                 lambda: server.fortiswitch_overview(target.alias)):
        standard, exception, strict = _read_modes(call, target.alias)
        assert standard["ok"] is True and standard["records"]
        view = _check(standard, exception, strict, "facts")
        assert _stable_read(view) == _stable_read(standard)


# ---------------------------------------------------------------- snmp_get, snmp_walk

def _agent(port_holder):
    """A loopback SNMPv3 authPriv agent with ifIndex and ifDescr of three interfaces."""
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.hlapi.v3arch import asyncio as hlapi
    from pysnmp.proto.rfc1902 import Integer32, OctetString

    agent = hlapi.SnmpEngine()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((snmp.LOOPBACK, 0))
    port_holder.append(sock.getsockname()[1])
    transport = udp.UdpAsyncioTransport().open_server_mode(sock=sock)
    config.add_transport(agent, udp.DOMAIN_NAME, transport)
    config.add_v3_user(agent, snmp.USM["user"], config.USM_AUTH_HMAC192_SHA256, snmp.USM["auth_key"],
                       config.USM_PRIV_CFB128_AES, snmp.USM["priv_key"])
    config.add_vacm_user(agent, 3, snmp.USM["user"], "authPriv", readSubTree=(1, 3, 6, 1, 2, 1))
    mib = agent.get_mib_builder()
    scalar, instance = mib.import_symbols("SNMPv2-SMI", "MibScalar", "MibScalarInstance")
    index = tuple(map(int, (snmp.ROOT + ".1.1").split(".")))
    description = tuple(map(int, (snmp.ROOT + ".1.2").split(".")))
    names = ("GigabitEthernet0/1 uplink core-7f3a", "GigabitEthernet0/2 printer room 4", "Vlan20")
    mib.export_symbols(
        "__NETOPS-STRICT-TEST-MIB",
        if_index=scalar(index, Integer32()).setMaxAccess("read-only"),
        if_descr=scalar(description, OctetString()).setMaxAccess("read-only"),
        **{f"index_{n}": instance(index, (n,), Integer32(n)) for n in (1, 2, 3)},
        **{f"descr_{n}": instance(description, (n,), OctetString(names[n - 1])) for n in (1, 2, 3)},
    )
    cmdrsp.BulkCommandResponder(agent, context.SnmpContext(agent))
    cmdrsp.GetCommandResponder(agent, context.SnmpContext(agent))
    return agent, sock, names


def test_snmp_values_are_markers_and_the_oids_stay(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)

    async def run():
        port = []
        agent, sock, names = _agent(port)
        target = snmp._auth(port[0])
        monkeypatch.setattr(server, "_auth", lambda alias, context: target)
        results = {}
        try:
            for name, call in (("walk", lambda: server.snmp_walk(target.alias, snmp.ROOT, port[0], 100)),
                               ("get", lambda: server.snmp_get(target.alias, [snmp.ROOT + ".1.2.1",
                                                                               snmp.ROOT + ".1.1.3"], port[0]))):
                runs = []
                for mode in (STANDARD, _exception(target.alias), STRICT):
                    with disclosure.use(mode):
                        runs.append(await call())
                results[name] = runs
        finally:
            agent.close_dispatcher()
            sock.close()
        return results, names

    results, names = asyncio.run(run())
    walk, get = results["walk"], results["get"]
    assert walk[0]["complete"] is True and len(walk[0]["values"]) == 6, walk[0]
    assert [row["value"] for row in get[0]["values"]] == [names[0], "3"]
    for standard, exception, strict in (walk, get):
        view = _check(standard, exception, strict, "opaque")
        assert [row["oid"] for row in view["values"]] == [row["oid"] for row in standard["values"]]
        assert {row["value"] for row in view["values"]} == {markers.OPAQUE_LINE}
        assert not any(name in json.dumps(view) for name in names)
        assert {key: value for key, value in view.items() if key != "values"} == {
            key: value for key, value in standard.items() if key != "values"}


# ---------------------------------------------------------------- probes

def test_tcp_dns_icmp_and_tls_probes_keep_the_standard_result(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        port = listener.getsockname()[1]
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            refused = closed.getsockname()[1]
        target = TargetAuth(alias="probe-a", host="127.0.0.1", port=22, login="reader", secret="credential",
                            host_key_fingerprint=safety.HOST_KEY_PIN,
                            egress=EgressPolicy(addresses=("127.0.0.1",), tcp_ports=(port, refused),
                                                allow_icmp=True, allow_dns=True))
        monkeypatch.setattr(server, "_auth", lambda alias, context: target)
        calls = (lambda: server.tcp_probe(target.alias, port), lambda: server.tcp_probe(target.alias, refused),
                 lambda: server.dns_probe(target.alias), lambda: server.icmp_probe(target.alias, 1),
                 lambda: server.tls_probe(target.alias, refused))
        standards = []
        for call in calls:
            standard, exception, strict = _read_modes(call, target.alias)
            view = _check(standard, exception, strict, "facts")
            assert _stable_read(view) == _stable_read(standard)
            standards.append(standard)
    assert [item["ok"] for item in standards[:3]] == [True, False, True]
    assert standards[2]["untrusted_device_addresses"] == ["127.0.0.1"] and "error" in standards[4]


def test_sftp_stat_keeps_the_standard_result(tmp_path, monkeypatch):
    safety._fake_sftp(tmp_path, monkeypatch)
    monkeypatch.setattr(engine.core_hostkey, "scan", safety.offered_scan())
    target = safety.auth()
    monkeypatch.setattr(server, "_auth", lambda alias, context: target)
    standard, exception, strict = _read_modes(lambda: asyncio.run(server.sftp_stat(target.alias, "/safe/log")),
                                         target.alias)
    assert standard["ok"] is True and standard["kind"] == "file"
    view = _check(standard, exception, strict, "facts")
    assert view == standard


class _RefusingFTPServer(ftp._FTPServer):
    """The loopback FTP server answering the password with a reply that names the account."""

    def _session(self, connection):
        stream = connection.makefile("rwb", buffering=0)
        stream.write(self.banner)
        while line := stream.readline():
            command = line.decode("ascii").strip().split(" ")[0].upper()
            if command == "USER":
                stream.write(b"331 password\r\n")
            elif command == "PASS":
                stream.write(b"530 Login incorrect for backup-svc-7f3a on ftp-core\r\n")
            else:
                stream.write(b"221 bye\r\n")
                return


def _ftp(monkeypatch, server_type):
    engine_module = ftp._engine()
    monkeypatch.setattr(engine_module, "record", lambda *a, **kw: None)
    results = []
    for mode in (STANDARD, _exception("ftp-a"), STRICT):
        loopback = server_type()
        target = ftp._target("ftp-a", loopback.port, loopback.data_port)
        monkeypatch.setattr(server, "_auth", lambda alias, context: target)
        with disclosure.use(mode):
            response = asyncio.run(server.mcp.call_tool("ftp_list", {"target": "ftp-a", "remote_path": "/safe",
                                   "use_tls": False, "port": loopback.port, "acknowledge_unencrypted": True}))
            results.append(response.structured_content)
        loopback.close()
    return results


def test_ftp_list_keeps_the_listing(monkeypatch):
    standard, exception, strict = _ftp(monkeypatch, ftp._FTPServer)
    assert standard["ok"] is True and standard["entries"] == ["alpha", "beta"]
    view = _check(standard, exception, strict, "facts")
    assert view == standard


def test_ftp_list_error_keeps_only_the_exception_type_of_a_server_reply(monkeypatch):
    standard, exception, strict = _ftp(monkeypatch, _RefusingFTPServer)
    assert standard["ok"] is False and "backup-svc-7f3a" in standard["error"]
    view = _check(standard, exception, strict, "opaque")
    assert view["error"] == "error_perm: " + markers.OPAQUE_LINE and standard["error_type"] == "error_perm"
    assert {key: value for key, value in view.items() if key != "error"} == {
        key: value for key, value in standard.items() if key != "error"}


def test_a_local_ftp_error_stays():
    result = {"ok": False, "target": "ftp-a", "error_type": "ConnectionRefusedError",
              "error": "ConnectionRefusedError: [Errno 111] Connection refused"}
    with disclosure.use(STRICT):
        assert derived_visibility.ftp_list("ftp-a", result) == {
            **result, "strict_layer": disclosure_strict.strict_layer(), "strict_coverage": "facts"}


# ---------------------------------------------------------------- locate_endpoint, topology, client_inventory

def _locate(monkeypatch, endpoint):
    return _read_modes(lambda: server.locate_endpoint(["floor1"], endpoint), "floor1")


@pytest.fixture
def floor(monkeypatch):
    """One EXOS access switch of the home captures; the worker runs the correlation over the decoded target."""
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    auths = [locate_real.exos("floor1", locate_real.HOME_1)[0]]
    by_alias = {"floor1": locate_real.answers(locate_real.HOME_1)}
    monkeypatch.setattr(engine, "read_from_device", lambda auth, profile, command: (0, by_alias[auth.alias][command]))
    # The worker process boundary: the worker runs the same correlation over the decoded targets.
    monkeypatch.setattr(server, "engine_locate_endpoint",
                        lambda targets, endpoint, context: engine._locate_endpoint_run(auths, endpoint))


@pytest.mark.parametrize("endpoint", ["192.0.2.35", "00:00:5e:00:53:11"])
def test_locate_endpoint_keeps_the_located_records(floor, monkeypatch, endpoint):
    standard, exception, strict = _locate(monkeypatch, endpoint)
    assert standard["verdict"] == "located", standard["missing"]
    assert derived_visibility.source_classes(standard) == {"facts"}
    view = _check(standard, exception, strict, "facts")
    assert _stable_read(view) == _stable_read(standard) and '"description": "port-desc-' in json.dumps(view)


def test_locate_endpoint_hides_descriptions_read_by_an_opaque_query(floor, monkeypatch):
    # The EXOS port table is a facts read in the catalogue; this test needs a source of the opaque class.
    monkeypatch.setitem(READ_QUERIES["exos"], "ports",
                        replace(READ_QUERIES["exos"]["ports"], visibility="opaque"))
    standard, exception, strict = _locate(monkeypatch, "192.0.2.35")
    assert "opaque" in derived_visibility.source_classes(standard)
    view = _check(standard, exception, strict, "opaque")
    hidden = _hidden(_stable_read(standard), _stable_read(view))
    assert hidden and set(hidden) <= set(_values(standard, "description"))
    assert (view["verdict"], view["findings"] != [], view["coverage"]) == (
        standard["verdict"], True, standard["coverage"])
    assert [(item["port"], item["mac"]) for item in view["findings"]] == [
        (item["port"], item["mac"]) for item in standard["findings"]]


def test_live_topology_keeps_the_graph(setup):
    entry = overview_device("switch-a", 23, enabled=("version", "ports", "lldp_neighbors_detail", "edp_neighbors"))
    entry["platform"] = entry["helper"]["ssh_platform"] = "exos"
    setup.configure(entry)
    files = {"show version": "version.txt", "show ports no-refresh": "ports.txt",
             "show lldp neighbors detailed": "lldp_neighbors_detail.txt", "show edp": "edp_neighbors.txt"}
    setup.handlers["192.0.2.23"] = lambda command, _: (topology.EXOS / files[command]).read_text()
    standard, exception, strict = _read_modes(lambda: topology.topology(setup, source="live"), "switch-a")
    assert standard["edges"] and {item["reason"] for item in standard["edges"]} == {"unknown_neighbor"}
    view = _check(standard, exception, strict, "facts")
    assert _stable_read(view) == _stable_read(standard)


def test_client_inventory_keeps_the_clients_and_their_names(history):
    device = fortigate("gateway", 10, serials=(), enabled=("system_status", "dhcp_leases", "user_devices"))
    device["helper"]["read_inventory"]["interfaces"] = ["fortilink", "internal"]
    history.configure(device)
    leases = json.loads(clients.DHCP.read_text())
    history.fortinet["execute dhcp lease-list fortilink"] = leases["lease_list_fortilink"]
    history.fortinet["execute dhcp lease-list internal"] = leases["lease_list_internal_empty"]
    history.fortinet["diagnose user device list"] = json.loads(clients.DEVICES.read_text())["user_devices"]
    assert [unit["status"] for unit in clients.capture(history, "dhcp", "user_devices")["devices"][0]["units"]] == [
        "ok", "ok"]
    as_of = clients.store.utc_text(history.clock.now)
    standard, exception, strict = _read_modes(
        lambda: structured(history.call("client_inventory", {"as_of": as_of})), "gateway")
    assert standard["clients"] and any(row["names"] for row in standard["clients"])
    view = _check(standard, exception, strict, "facts")
    assert _stable_read(view) == _stable_read(standard)
