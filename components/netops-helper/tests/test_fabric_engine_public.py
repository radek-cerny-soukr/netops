"""Fabric Engine live captures replayed through public Helper tool entry points."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import struct
from types import SimpleNamespace

import pytest

from netops_core import session
from netops_core.plugins.xt.identity import fabric_engine, fabric_engine_ssh
from netops_helper import engine, plugin_host, proxy as proxy_module, server, tables
from netops_helper.auth import AuthenticationContextError, TargetAuth
from netops_helper.read_policy import render_read_query

CATALOG = plugin_host.xt_layer("read.query_catalog.catalog_fabric_engine")
PRIVILEGED_QUERIES, QUERIES = CATALOG.PRIVILEGED_QUERIES, CATALOG.QUERIES

from test_proxy import _paths, _rewrite, _tool_call


FIXTURES = Path(__file__).parent / "fixtures" / "fabric_engine"
VM = json.loads((FIXTURES / "vm-9.3.1.json").read_text())
DERIVED = json.loads((FIXTURES / "derived.json").read_text())
FABRIC3 = json.loads((FIXTURES / "fabric3-9.3.1.json").read_text())
FABRIC3_SERVICES = json.loads((FIXTURES / "fabric3-services-9.3.1.json").read_text())
TRIAGE = {name: {query: entry for query, entry in json.loads((FIXTURES / name / "index.json").read_text()).items()
                 if "command" in entry} for name in (
    "triage_9.3.1/node_a", "triage_9.3.1/node_b", "triage_9.3.3.0/hw_5320", "triage_9.3.3.0/hw_4220")}
ROUTED = json.loads((FIXTURES / "triage_9.3.1/routing_a/index.json").read_text())
PLATFORM = "fabric_engine"
ADDRESS = "192.0.2.10"
WIRE_FORMAT = b"ssh-ed25519"
KEY = struct.pack(">I", len(WIRE_FORMAT)) + WIRE_FORMAT + struct.pack(">I", 32) + bytes(range(32))
HOST_KEY = f"ssh-ed25519 {base64.b64encode(KEY).decode()}"
PIN = "SHA256:" + base64.b64encode(hashlib.sha256(KEY).digest()).decode().rstrip("=")


class Wire:
    def __init__(self, *, output=None, admin=False, login=None):
        self.output = output or {}
        self.login = login or ("administrator" if admin else "observer")
        self.commands = []
        self.evidence = {
            fabric_engine.SYS_INFO: VM["version"]["text"],
            fabric_engine.SOFTWARE: VM["software"]["text"],
            fabric_engine.BOOT_FLAGS: VM["boot_flags" if admin else "boot_flags_readonly"]["text"],
            "show cli username observer": VM["account_self"]["text"],
            "show cli username administrator": VM["account_admin"]["text"],
        }

    def __call__(self, device, credential, **options):
        assert device.platform == PLATFORM
        assert device.host_key == HOST_KEY
        assert device.host_key_fingerprint == PIN
        assert options["address"] == ADDRESS
        assert 0 < options["timeout_seconds"] <= 60
        assert options["capture_max_bytes"] >= 1000
        assert credential.login == self.login
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def enable(self):
        self.commands.append("enable")
        return SimpleNamespace(mode="privileged_exec")

    def run(self, command):
        self.commands.append(command)
        if command in self.output:
            output = self.output[command]
        else:
            assert command in self.evidence, command
            output = self.evidence[command]
        if isinstance(output, Exception):
            raise output
        if isinstance(output, fabric_engine_ssh.Result):
            return output
        refused = output.lstrip().startswith("%")
        return fabric_engine_ssh.Result(1 if refused else 0, output.encode(), "", "t0", "t1",
                                        refusal="device_cli_error" if refused else None, complete=not refused)


class Switch(Wire):
    """The replies of `Wire` behind the real ACLI session: only its terminal is replaced.

    `commands` holds every command line that reached the switch, `enable` and `logout` included. The login prompt has
    `marker`; `lost` names the command during whose reply the switch disconnects."""

    def __init__(self, *, marker=">", lost=None, **options):
        super().__init__(**options)
        self.marker, self.lost = marker, lost

    def terminal(self, address, port, login, credential, key_line, *, timeout_seconds, capture_max_bytes, **options):
        assert (address, login) == (ADDRESS, self.login)
        return Terminal(self, login, timeout_seconds, capture_max_bytes)

    def reply(self, command):
        return self.output[command] if command in self.output else self.evidence[command]


class Terminal:
    """The switch side of one PTY: the echo, the reply and the prompt of each line."""

    def __init__(self, switch, login, timeout_seconds, capture_max_bytes):
        self.switch, self.login = switch, login
        self.timeout_seconds, self.max_transcript_bytes = timeout_seconds, capture_max_bytes
        self._client_log = "/nonexistent/client.log"
        self._closed, self._ended = False, False
        self._pending, self.prompt = b"", b"VOSS:1" + switch.marker.encode()
        self._pending = self.prompt

    def _alive(self):
        if self._closed:
            error = session.SessionError("the session is already closed")
            error.unsent = True
            raise error

    def discard(self, data):
        pass

    def send(self, line):
        self._alive()
        if line:
            self.switch.commands.append(line)
        if line in ("logout", self.switch.lost):
            self._ended = True
            return
        if line == "enable":
            self.prompt = self.prompt[:-1] + b"#"
        body = self.switch.reply(line) if line not in ("", "enable") else ""
        if isinstance(body, Exception):  # the reply to the line that has left is lost
            self._ended = body
            return
        self._pending += (line + "\n" + body + "\n" * (not body.endswith("\n"))).replace("\n", "\r\n").encode() + self.prompt

    def expect(self, patterns, timeout, **options):
        self._alive()
        if isinstance(self._ended, Exception):
            raise self._ended
        if self._ended:
            raise session.SessionError("the switch disconnected", code="disconnected")
        data, self._pending = self._pending, b""
        return next(index for index, pattern in enumerate(patterns) if pattern.search(data)), data

    def close(self):
        self._closed = True


@pytest.fixture
def public(tmp_path, monkeypatch):
    inventory, vault, _, _ = _paths(tmp_path, monkeypatch)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)

    def enroll(tool, *, queries, admin=False, raw=False, tcp_ports=None, interfaces=("1/1", "1/24"), **arguments):
        listing = json.loads(inventory.read_text())
        device = listing["devices"][0]
        device.update(platform=PLATFORM, host_key_fingerprint=PIN, host_key=HOST_KEY)
        section = device["helper"]
        if tcp_ports is not None:
            section["egress"]["tcp_ports"] = tcp_ports
        for field in ("snmp_credential", "fortios_output_standard_verified", "role_boundary"):
            section.pop(field, None)
        section.update(account_role="admin-bounded" if admin else "read-only", ssh_platform=PLATFORM,
                       enabled_queries=queries, read_inventory=({"config_access": ["read"]} if admin else
                                                                {"interfaces": list(interfaces), "vrfs": ["MgmtRouter"]}),
                       sftp_roots=[], rate_limit={"requests": 60, "window_seconds": 60})
        if admin:
            section["role_boundary"] = "catalogue"
        _rewrite(inventory, listing)
        credentials = json.loads(vault.read_text())
        credentials["credentials"]["device-a-account"]["login"] = "administrator" if admin else "observer"
        vault.write_text(json.dumps(credentials))
        proxy = proxy_module.Proxy()
        emitted = []
        monkeypatch.setattr(proxy, "_emit", emitted.append)
        msg = proxy.request(_tool_call(1, tool, {"target": "device-a", **arguments}))
        if msg is None:
            return emitted
        forwarded = json.loads(msg)["params"]["arguments"]
        context = forwarded["auth_context"]
        return context if raw else TargetAuth.decode("device-a", context)

    return enroll


@pytest.mark.parametrize("build", ["FEGNS3.9.3.1.0.GA", "FEGNS3.9.3.1.0.PATCH"])
def test_ssh_read_warns_using_the_fabric_engine_software_capture(public, monkeypatch, build):
    context = public("ssh_read", queries=["version"], platform=PLATFORM, query="version", raw=True)
    wire = Wire()
    original = "FEGNS3.9.3.1.0.GA"
    wire.evidence[fabric_engine.SOFTWARE] = wire.evidence[fabric_engine.SOFTWARE].replace(original, build)

    def open_session(device, credential, **options):
        # A named Core target would add another observation before Helper uses the inventory alias.
        assert getattr(device, "name", None) is None
        return wire(device, credential, **options)

    monkeypatch.setattr(fabric_engine_ssh, "open_session", open_session)

    result = server.ssh_read("device-a", PLATFORM, "version", auth_context=context)
    assert result["status"] == "ok"
    assert wire.commands == [fabric_engine.SYS_INFO, fabric_engine.SOFTWARE]
    if build == original:
        assert "warnings" not in result
    else:
        [warning] = result["warnings"]
        assert (warning["target"], warning["code"], warning["device_version"]) == (
            "device-a", "firmware_untested", build,
        )


def test_catalogue_templates_have_measured_evidence():
    captured = {entry["command"] for entry in VM.values()}
    captured.update(entry["command"] for node in FABRIC3.values() for entry in node.values())
    captured.update(entry["command"] for node in TRIAGE.values() for entry in node.values())
    for name, query in QUERIES.items():
        values = {"interface": "1/1", "vlan_id": "1", "vrf": "MgmtRouter", "mlt_id": "1",
                  "account": "ro", "host_id": "1"}
        parameters = {key: values[key] for key in query.slots}
        scoped = {"interfaces": ("1/1",), "vrfs": ("MgmtRouter",)}
        assert render_read_query("fabric_engine", name, parameters, scoped)[1] in captured
        if query.optional_slots:
            assert render_read_query(PLATFORM, name, {}, scoped)[1] in captured


def test_public_identity_and_wrong_personality(public, monkeypatch):
    auth = public("ssh_read", queries=["version"], platform="fabric_engine", query="version", tcp_ports=[])
    assert isinstance(auth, TargetAuth)
    wire = Wire()
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.ssh_read(auth, "fabric_engine", "version", None, 0, 1000)
    assert result["status"] == "ok"
    assert result["normalized"]["identity"]["os_version"] == "9.3.1.0"
    assert result["normalized"]["identity"]["build"] == "FEGNS3.9.3.1.0.GA"
    assert wire.commands == [fabric_engine.SYS_INFO, fabric_engine.SOFTWARE]
    wire.evidence[fabric_engine.SYS_INFO] = "SysDescr : 5520 Switch Engine (33.7.1.0)\n"
    assert engine.ssh_read(auth, PLATFORM, "version", None, 0, 1000)["status"] == "unparsed"


@pytest.mark.parametrize("capture", ["virtual-recapture", "vm"])
def test_ssh_read_ports_covers_the_complete_inventory(public, monkeypatch, capture):
    entry = (json.loads((FIXTURES / "ports-virtual-9.3.1.json").read_text()) if capture == "virtual-recapture"
             else VM["ports"])
    command, text = entry["command"], entry["text"]
    auth = public("ssh_read", queries=["ports"], platform=PLATFORM, query="ports")
    wire = Wire(output={command: text})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    first = engine.ssh_read(auth, PLATFORM, "ports", None, 0, 48000)
    coverage = first["normalized"]["coverage"]
    assert coverage["parsed_records"] == 26
    assert coverage["unparsed_lines"] == 0
    assert coverage["complete"]
    assert first["status"] == "ok"

    last = engine.ssh_read(auth, PLATFORM, "ports", None, first["next_offset"], 48000,
                           first["content_sha256"])
    assert last["complete"] and last["next_offset"] is None
    assert first["untrusted_device_output"] + last["untrusted_device_output"] == text
    assert wire.commands.count(command) == 1


def test_ssh_read_ports_rejects_an_incomplete_fdb_selection(public, monkeypatch):
    entry = VM["ports"]
    lines = entry["text"].splitlines(keepends=True)
    missing = next(index for index, line in enumerate(lines) if line.startswith("4051 self"))
    del lines[missing]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: "".join(lines)}))
    auth = public("ssh_read", queries=["ports"], platform=PLATFORM, query="ports")

    answer = engine.ssh_read(auth, PLATFORM, "ports", None, 0, 48000)
    assert answer["status"] == "incomplete"
    coverage = answer["normalized"]["coverage"]
    assert coverage["parsed_records"] == 26
    assert not coverage["complete"]
    assert coverage["unparsed_lines"] == 1


@pytest.mark.parametrize(("query", "capture", "expected"), (
    ("optics_detail", "timestamp", "empty"),
    ("optics_detail", "framed", "empty"),
    *(case for query in ("optics_basic", "optics_temperature", "optics_voltage") for case in (
        (query, "blank", "incomplete"),
        (query, "timestamp", "unparsed"),
        (query, "headings", "empty"),
    )),
))
def test_optics_without_rows(public, monkeypatch, query, capture, expected):
    parameters = {"interface": "1/1"}
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query, parameters=parameters)
    command = VM[query]["command"]
    # Replay the measured headings and use the measured timestamp alone to simulate missing headings.
    output = {"blank": "", "timestamp": VM["optics_detail"]["text"], "headings": VM[query]["text"],
              "framed": TRIAGE["triage_9.3.3.0/hw_4220"]["optics_detail"]["text"]}[capture]
    wire = Wire(output={command: output})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    answer = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 1000)
    assert command in wire.commands
    assert answer["status"] == expected, answer
    assert answer["ok"] is (expected == "empty")
    assert answer["complete"] is (expected == "empty")
    assert answer["normalized"]["coverage"]["parsed_records"] == 0


def test_a_framed_optics_detail_with_a_further_line_is_not_empty(public, monkeypatch):
    parameters = {"interface": "1/1"}
    auth = public("ssh_read", queries=["optics_detail"], platform=PLATFORM, query="optics_detail", parameters=parameters)
    text = TRIAGE["triage_9.3.3.0/hw_4220"]["optics_detail"]["text"] + "Rx power : -40.0 dBm\n"
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM["optics_detail"]["command"]: text}))
    answer = engine.ssh_read(auth, PLATFORM, "optics_detail", parameters, 0, 1000)
    assert answer["status"] == "ok" and "-40.0 dBm" in answer["untrusted_device_output"]


@pytest.mark.parametrize(("capture", "interface", "status", "count"), (
    ("lldp_neighbors_port", "1/1", "ok", 1), ("lldp_empty", "1/24", "empty", 0),
))
def test_public_lldp_scoped_captures(public, monkeypatch, capture, interface, status, count):
    auth = public("switch_read", queries=["lldp_neighbors_port"], table="lldp_neighbor", interface=interface)
    assert isinstance(auth, TargetAuth)
    entry = VM[capture]
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.switch_read(auth, "lldp_neighbor", interface=interface)
    assert result["status"] == status
    assert result["coverage"]["complete"]
    assert result["page"]["total"] == count
    assert result["sources"][-2]["query"] == "lldp_neighbors_port"
    assert len(result["sources"][-2]["content_sha256"]) == 64
    assert result["capabilities"]["role"] == "ro"
    if count:
        assert result["records"][0]["neighbor"] == "switch-b"


def test_public_timeout_and_partial(public, monkeypatch):
    auth = public("switch_read", queries=["port_state"], table="interface")
    assert isinstance(auth, TargetAuth)
    command = VM["port_state"]["command"]
    wire = Wire(output={command: session.SessionError("withheld transport text", code="timeout")})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    answer = engine.switch_read(auth, "interface")
    assert answer["status"] == "timeout"
    assert answer["error_code"] == "timeout"
    wire.output[command] = fabric_engine_ssh.Result(
        2, (VM["port_state"]["text"] + "\n13 out of 77 total records\n").encode(),
        "", "t0", "t1", complete=False,
    )
    answer = engine.switch_read(auth, "interface")
    assert answer["status"] == "incomplete"
    assert not answer["coverage"]["complete"]
    assert answer["records"][0]["name"] == "1/1"


@pytest.mark.parametrize(("node", "remote", "customer_mac", "backbone_mac"), [
    ("node-1", "node-3", "00:00:5e:00:53:13", "00:00:5e:00:53:03"),
    ("node-3", "node-1", "00:00:5e:00:53:15", "00:00:5e:00:53:01"),
])
def test_three_member_remote_customer_mac(public, monkeypatch, node, remote, customer_mac, backbone_mac):
    arguments = {"vlan_id": "3991"}
    auth = public("switch_read", queries=["mac_table_remote"], table="remote_mac_entry", **arguments)
    command = "show vlan remote-mac-table 3991"
    capture = FABRIC3_SERVICES["service"][node]
    wire = Wire(output={command: capture[command]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "remote_mac_entry", **arguments)
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    remote_row, = [row for row in result["records"] if row["tunnel"] == remote]
    assert remote_row["mac"] == customer_mac
    assert remote_row["backbone_mac"] == backbone_mac
    assert remote_row["backbone_vlan"] == 4051
    assert remote_row["remote"] and remote_row["port"] is None


@pytest.mark.parametrize(("node", "remote_mac", "backbone_mac", "local_mac"), [
    ("node-1", "00:00:5e:00:53:13", "00:00:5e:00:53:03", "00:00:5e:00:53:15"),
    ("node-3", "00:00:5e:00:53:15", "00:00:5e:00:53:01", "00:00:5e:00:53:13"),
])
def test_three_member_mac_entry_maps_backbone_mac(public, monkeypatch, node, remote_mac, backbone_mac, local_mac):
    command = "show vlan mac-address-entry 3991 spbm-tunnel-as-mac"
    capture = FABRIC3_SERVICES["service"][node][command]
    auth = public("switch_read", queries=["mac_table_backbone_vlan"], table="mac_entry", vlan_id="3991")
    wire = Wire(output={command: capture})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "mac_entry", vlan_id="3991")
    assert command in wire.commands
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    rows = {row["mac"]: row for row in result["records"]}
    assert rows[remote_mac]["remote"] is True
    assert rows[remote_mac]["port"] is None
    assert rows[remote_mac]["backbone_mac"] == backbone_mac
    assert rows[local_mac]["remote"] is False
    assert rows[local_mac]["port"] is None
    assert rows[local_mac]["destination"] == "Port-cpp"
    assert rows[local_mac]["backbone_mac"] is None


def test_mac_entry_retains_local_physical_port(public, monkeypatch):
    entry = VM["mac_table"]
    auth = public("switch_read", queries=["mac_table"], table="mac_entry")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))

    result = engine.switch_read(auth, "mac_entry")
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    local, = [row for row in result["records"] if row["vlan_id"] == 4051 and row["mac"] == "00:00:5e:00:53:1b"]
    assert local["remote"] is False
    assert local["port"] == "1/1"
    assert local["backbone_mac"] is None


@pytest.mark.parametrize(("node", "peer"), [("node-1", "node-2"), ("node-2", "node-1")])
@pytest.mark.parametrize(("phase", "egress", "cost"), [
    ("before", "MLT-512", 1000),
    ("during", "1/3", 4000),
    ("after", "1/3", 4000),
    ("recovered", "MLT-512", 1000),
])
def test_three_member_link_outage_reroutes_unicast_fib(public, monkeypatch, node, peer, phase, egress, cost):
    capture = FABRIC3_SERVICES[phase][node]
    auth = public("switch_read", queries=["isis_spbm_fib"], table="spbm_fib")
    command = "show isis spbm unicast-fib"
    wire = Wire(output={command: capture[command]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "spbm_fib")
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    paths = {(row["egress"], row["cost"]) for row in result["records"] if row["neighbor"] == peer}
    assert paths == {(egress, cost)}


@pytest.mark.parametrize(("phase", "peers"), [
    ("before", {"node-2": "Mlt512", "node-3": "1/3"}),
    ("during", {"node-3": "1/3"}),
    ("after", {"node-2": "Mlt512", "node-3": "1/3"}),
])
def test_three_member_link_outage_adjacencies(public, monkeypatch, phase, peers):
    auth = public("switch_read", queries=["isis_neighbors"], table="isis_neighbor")
    command = "show isis adjacencies"
    wire = Wire(output={command: FABRIC3_SERVICES[phase]["node-1"][command]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "isis_neighbor")
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["reported_counts"] == [len(peers), 0]
    assert {row["neighbor"]: row["interface"] for row in result["records"] if row["state"] == "UP"} == peers


@pytest.mark.parametrize(("node", "peer", "asn", "bgp_prefix", "ospf_prefix"), [
    ("node-1", "192.0.2.3", 64523, "198.51.100.13/32", "203.0.113.13/32"),
    ("node-3", "192.0.2.1", 64521, "198.51.100.11/32", "203.0.113.11/32"),
])
def test_three_member_live_routing_neighbors_and_routes(public, monkeypatch, node, peer, asn, bgp_prefix, ospf_prefix):
    capture = FABRIC3_SERVICES["routing"][node]
    wire = Wire(output=capture)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    for query, table, expected in (
        ("bgp_summary", "bgp_peer", [{"neighbor": peer, "remote_as": asn, "state": "Established"}]),
        ("ospf_neighbors", "ospf_neighbor", [{"address": peer, "state": "Full"}]),
        ("route_table", "route", [{"prefix": bgp_prefix, "next_hop": peer, "protocol": "BGP"},
                                  {"prefix": ospf_prefix, "next_hop": peer, "protocol": "OSPF"}]),
    ):
        auth = public("switch_read", queries=[query], table=table)
        result = engine.switch_read(auth, table)
        assert result["status"] == "ok", result["coverage"]
        assert result["coverage"]["complete"]
        assert all(any(row.items() <= record.items() for record in result["records"]) for row in expected)


@pytest.mark.parametrize(("node", "local_network"), [
    ("node-1", "198.51.100.11 mask 255.255.255.255 metric 0"),
    ("node-3", "198.51.100.13 mask 255.255.255.255 metric 0"),
])
def test_three_member_live_bgp_networks(public, monkeypatch, node, local_network):
    query = "bgp_networks"
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    evidence = FABRIC3_SERVICES["routing"][node]
    wire = Wire(output=evidence)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.ssh_read(auth, PLATFORM, query, None, 0, 10000)
    assert result["status"] == "ok", result["normalized"]["coverage"]
    assert result["complete"]
    assert result["normalized"]["coverage"]["parsed_records"] == 1
    assert local_network in evidence["show ip bgp networks"]


def test_three_member_bgp_summary_with_malformed_network_is_incomplete(public, monkeypatch):
    auth = public("switch_read", queries=["bgp_summary"], table="bgp_peer")
    command = "show ip bgp summary"
    live = FABRIC3_SERVICES["routing"]["node-1"][command]
    wire = Wire(output={command: live.replace("mask 255.255.255.255", "mask 999.255.255.255")})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "bgp_peer")
    assert result["status"] == "incomplete"
    assert result["coverage"]["unparsed_lines"] == 1
    assert [row["state"] for row in result["records"]] == ["Established"]


def test_three_member_bgp_summary_accepts_networks_before_neighbors(public, monkeypatch):
    auth = public("switch_read", queries=["bgp_summary"], table="bgp_peer")
    command = "show ip bgp summary"
    live = FABRIC3_SERVICES["routing"]["node-1"][command]
    summary, neighbors = live.split("BGP NEIGHBOR INFO :", 1)
    neighbors, networks = neighbors.split("BGP NETWORK INFO :", 1)
    reordered = summary + "BGP NETWORK INFO :" + networks + "\nBGP NEIGHBOR INFO :" + neighbors
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={command: reordered}))

    result = engine.switch_read(auth, "bgp_peer")
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    assert [row["state"] for row in result["records"]] == ["Established"]


@pytest.mark.parametrize("truncated", [False, True])
def test_three_member_unconfigured_bgp_summary(public, monkeypatch, truncated):
    auth = public("switch_read", queries=["bgp_summary"], table="bgp_peer")
    entry = FABRIC3["node-3"]["bgp_summary"]
    output = entry["text"].split("Total bgp neighbors: 0", 1)[0] if truncated else entry["text"]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: output}))

    result = engine.switch_read(auth, "bgp_peer")
    assert result["status"] == ("unparsed" if truncated else "empty")
    assert result["coverage"]["complete"] is not truncated
    assert result["coverage"]["reported_counts"] == ([] if truncated else [0])
    assert not result["records"]


@pytest.mark.parametrize(("node", "peer_ip", "role"), [
    ("node-1", "198.51.100.2", "Slave"), ("node-2", "198.51.100.1", "Master"),
])
def test_three_member_live_vist(public, monkeypatch, node, peer_ip, role):
    capture = FABRIC3_SERVICES["active-vist"][node]
    wire = Wire(output=capture)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    auth = public("switch_read", queries=["vist"], table="virtual_ist")

    vist = engine.switch_read(auth, "virtual_ist")
    assert vist["status"] == "ok", vist["coverage"]
    assert vist["coverage"]["complete"]
    assert vist["records"] == [{"peer_ip": peer_ip, "vlan_id": 3993, "enabled": True, "status": "up",
                                "negotiated_dialect": "v6.0", "ist_state": "Up", "peer_role": role}]


@pytest.mark.parametrize("node", ["node-1", "node-2"])
def test_three_member_live_smlt(public, monkeypatch, node):
    auth = public("switch_read", queries=["lag"], table="lag")
    capture = FABRIC3_SERVICES["active-vist"][node]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output=capture))

    result = engine.switch_read(auth, "lag")
    assert result["status"] == "ok", result["coverage"]
    assert result["coverage"]["complete"]
    assert result["coverage"]["reported_counts"] == [2] * 4
    smlt, = [row for row in result["records"] if row["mlt_id"] == 63]
    assert smlt["admin_status"] == "smlt"
    assert smlt["status"] == "norm"
    assert smlt["created_on"] == "LOC & REM"
    assert smlt["members"] == []
    assert smlt["datapath"] == "NONE"
    assert smlt["lacp_oper"] == "down"
    assert {row["mlt_id"] for row in result["records"]} == {63, 512}


def test_three_member_live_vist_unknown_negotiation_is_incomplete(public, monkeypatch):
    auth = public("switch_read", queries=["vist"], table="virtual_ist")
    command = "show virtual-ist"
    live = FABRIC3_SERVICES["active-vist"]["node-1"][command]
    wire = Wire(output={command: live.replace("Up ", "Unknown state ")})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    result = engine.switch_read(auth, "virtual_ist")
    assert result["status"] == "incomplete"
    assert result["coverage"]["unparsed_lines"] == 1


@pytest.mark.parametrize("state", ["Down", "MLT Table Sync In-progress"])
def test_vist_preserves_negotiation_state_alongside_configuration_status(public, monkeypatch, state):
    auth = public("switch_read", queries=["vist"], table="virtual_ist")
    command = "show virtual-ist"
    live = FABRIC3_SERVICES["active-vist"]["node-1"][command]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={command: live.replace("Up ", state + " ")}))
    result = engine.switch_read(auth, "virtual_ist")
    assert result["coverage"]["complete"]
    assert result["records"][0]["status"] == "up"
    assert result["records"][0]["ist_state"] == state


def test_legacy_table_fields_are_independent_of_fabric_engine():
    assert tables.FIELDS["vrf"] == ("name", "rd", "interfaces")
    assert tables.record("vrf", name="blue", rd="65000:1", interfaces=["Vlan10"]) == {
        "name": "blue", "rd": "65000:1", "interfaces": ["Vlan10"],
    }
    assert {"remote_mac_entry", "isid_mac_entry", "spbm_fib", "isid", "virtual_ist"}.isdisjoint(tables.FIELDS)


def test_mcp_switch_read_schema_includes_fabric_tables():
    tool = next(tool for tool in asyncio.run(server.mcp.list_tools()) if tool.name == "switch_read")
    names = tool.parameters["properties"]["table"]["enum"]
    assert set(names) == tables.FIELDS.keys() | tables.BINDINGS[PLATFORM].keys()
    assert {"route", "vrf", "remote_mac_entry", "isid", "virtual_ist"} <= set(names)


def test_switch_read_uses_fabric_selectors_only_for_a_fabric_target(public, tmp_path, monkeypatch):
    arguments = {"table": "mac_entry", "interface": "1/1"}
    assert isinstance(public("switch_read", queries=["mac_table"], **arguments), TargetAuth)

    _paths(tmp_path, monkeypatch)  # Restore the FortiOS target of the shared proxy fixture.
    proxy = proxy_module.Proxy()
    emitted = []
    monkeypatch.setattr(proxy, "_emit", emitted.append)
    assert proxy.request(_tool_call(1, "switch_read", {"target": "device-a", **arguments})) is None
    error = emitted[0]["error"]
    assert error["code"] == -32602
    assert error["data"]["field"] == "interface"
    assert error["data"]["hint"] == proxy_module.ARGUMENT_HINTS["filter"]


@pytest.mark.parametrize("mac", ["00:00:5e:00:53:1B", "0000.5e00.531B"])
def test_noncanonical_mac_selects_canonical_fdb_rows(public, monkeypatch, mac):
    auth = public("switch_read", queries=["mac_table"], table="mac_entry", mac=mac)
    entry = VM["mac_table"]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "mac_entry", mac=mac)
    assert {row["mac"] for row in result["records"]} == {"00:00:5e:00:53:1b"}


def test_measured_fdb_legend_and_peer_move_count_are_table_framing(public, monkeypatch):
    auth = public("switch_read", queries=["mac_table"], table="mac_entry")
    entry = VM["mac_table"]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "mac_entry")
    assert result["status"] == "ok"
    assert result["coverage"]["reported_counts"] == [10]
    assert result["coverage"]["parsed_records"] == len(result["records"]) == 10
    assert result["coverage"]["complete"]


def test_filtered_table_coverage_matches_returned_records(public, monkeypatch):
    auth = public("switch_read", queries=["mac_table"], table="mac_entry")
    entry = VM["mac_table"]
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    for mac, status, count in (("00:00:5e:00:53:1b", "ok", 2), ("00:00:5e:00:53:ff", "empty", 0)):
        result = engine.switch_read(auth, "mac_entry", mac=mac)
        assert result["coverage"]["parsed_records"] == len(result["records"]) == count
        assert result["status"] == status
        assert result["coverage"]["complete"]
        assert result["coverage"]["reported_counts"] == [10]


@pytest.mark.parametrize("smlt, expected", [("true", True), ("false", False)])
def test_remote_mac_reports_boolean_smlt_state(public, monkeypatch, smlt, expected):
    auth = public("switch_read", queries=["mac_table_remote"], table="remote_mac_entry", vlan_id="1")
    entry = VM["mac_table_remote"]
    # Derived populated row in the measured empty VM table, using the FDB boolean spelling.
    text = entry["text"].replace(
        "\n\n---", f"\n1 dynamic 00:00:5e:00:53:01 00:00:5e:00:53:02 4051 peer 1/1 {smlt}\n---",
    ).replace("0 of 0 matching entries out of total of 0", "1 of 1 matching entries out of total of 1")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: text}))
    result = engine.switch_read(auth, "remote_mac_entry", vlan_id="1")
    assert result["status"] == "ok"
    record, = result["records"]
    assert record["smlt_remote"] is expected


def test_fabric_route_uses_the_canonical_table_name(public, monkeypatch):
    assert "route_all" not in tables.BINDINGS[PLATFORM]
    entry = VM["route_table"]
    auth = public("switch_read", queries=[entry["query"]], table="route")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "route")
    assert result["status"] == "empty"
    assert result["coverage"]["complete"]


def test_snapshot_scope_redaction_and_named_continuation(public, monkeypatch):
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    assert isinstance(auth, TargetAuth)
    command = VM["snapshot"]["command"]
    text = VM["snapshot"]["text"].replace(
        "end\n", 'vlan create 42 name "raw-name with spaces" type port-mstprstp 0\n'
        'username reader password raw-config-password\n'
        'snmp-server community ab\n' + "hostname kept-host-name\n" * 50 + "end\n",
    )
    wire = Wire(output={command: text}, admin=True)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    first = engine.ssh_read(auth, PLATFORM, "snapshot", None, 0, 1000)
    assert first["status"] == "ok" and first["next_offset"]
    seen = list(wire.commands)
    pages = [first]
    offset = 0
    while (position := pages[-1]["next_offset"]) is not None:
        assert type(position) is int and position > offset, "paging does not advance"
        offset = position
        pages.append(engine.ssh_read(auth, PLATFORM, "snapshot", None, offset, 1000, first["content_sha256"]))
    second = pages[1]
    assert second["pagination_source"] == "cached" and wire.commands == seen
    assert first["content_sha256"] == second["content_sha256"]
    serialized = json.dumps(pages)
    projected = "".join(page["untrusted_device_output"] for page in pages)
    # Secret values are masked; the VLAN name, the host name and every other line are returned.
    for value in ("raw-config-password", " ab"):
        assert value not in serialized
        assert value not in projected
    assert '"ab"' not in projected
    records = [json.loads(line) for line in projected.splitlines()]
    assert {"command": "username", "arguments": ["reader", "password", "<REDACTED>"]}.items() <= next(
        row for row in records if row.get("command") == "username").items()
    assert next(row for row in records if row.get("command") == "snmp-server")["arguments"] == [
        "community", "<REDACTED>"]
    assert next(row for row in records if row.get("command") == "vlan create")["arguments"] == [
        "42", "name", '"raw-name with spaces"', "type", "port-mstprstp", "0"]
    assert sum(row.get("command") == "hostname" and row["arguments"] == ["kept-host-name"] for row in records) == 50
    assert any(row["kind"] == "comment" and row["text"] == "# VLAN CONFIGURATION" for row in records)
    coverage = first["normalized"]["coverage"]
    assert coverage["scope"] == "full" and coverage["complete"] and coverage["redaction_version"] == 2


def test_privileged_snapshot_refused_before_transport(public, monkeypatch):
    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda *_a, **_kw: pytest.fail("unexpected SSH"))
    refused = public("ssh_read", queries=["snapshot"], platform=PLATFORM, query="snapshot")
    assert isinstance(refused, list) and refused


@pytest.mark.parametrize("query", sorted(PRIVILEGED_QUERIES - {"snapshot", "snapshot_vlan"}))
def test_privileged_operational_queries_require_admin_in_inventory_and_auth(public, query):
    admin = public("ssh_read", queries=[query], admin=True, raw=True, platform=PLATFORM, query=query)
    assert isinstance(TargetAuth.decode("device-a", admin), TargetAuth)
    read_only = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    if not isinstance(read_only, list):
        pytest.fail("read-only inventory unexpectedly enrolled a privileged query")
    assert read_only[0]["error"]["data"]["category"] == "role_rejected"
    forged = dict(json.loads(base64.urlsafe_b64decode(admin + "=" * (-len(admin) % 4))),
                  account_role="read-only", role_boundary=None)
    with pytest.raises(AuthenticationContextError, match="privileged"):
        TargetAuth.decode("device-a", base64.urlsafe_b64encode(json.dumps(forged).encode()).decode())


def test_snapshot_publishes_every_operand_and_untyped_line(public, monkeypatch):
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    entry = VM["snapshot"]
    text = entry["text"].replace(
        "end\n", f"speed {'9' * 82}\nvlan create 42 type port\nunknown-feature on 192.0.2.7\nend\n")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: text}, admin=True))
    result = engine.ssh_read(auth, PLATFORM, "snapshot", None, 0, 48000)
    assert result["status"] == "ok"
    assert result["normalized"]["coverage"]["unparsed_lines"] == 1
    records = [json.loads(line) for line in result["untrusted_device_output"].splitlines()]
    assert any(row.get("command") == "vlan create" and row["arguments"][0] == "42" for row in records)
    assert any(row.get("command") == "speed" and row["arguments"] == ["9" * 82] for row in records)
    assert {"kind": "unparsed", "text": "unknown-feature on 192.0.2.7"}.items() <= next(
        row for row in records if row["kind"] == "unparsed").items()


def test_snapshot_keeps_numbered_management_vlan_paths_separate(public, monkeypatch):
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    entry = VM["snapshot"]
    body = "mgmt vlan 10\n enable\nexit\nmgmt vlan 20\n no enable\nexit\n"
    snapshot = entry["text"].replace("end\n", body + "end\n")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: snapshot}, admin=True))
    result = engine.ssh_read(auth, PLATFORM, "snapshot", None, 0, 48000)
    records = [json.loads(line) for line in result["untrusted_device_output"].splitlines()]
    assert result["status"] == "ok"
    assert [(row["path"][-1]["key"], row["command"]) for row in records
            if row.get("path") and row["path"][-1]["kind"] == "management" and row["path"][-1]["key"] in ("10", "20")
            ] == [("10", "mgmt vlan"), ("10", "enable"), ("20", "mgmt vlan"), ("20", "no enable")]


@pytest.mark.parametrize(("query", "capture", "admin", "parameters", "extra", "visible"), [
    ("version", "version", False, None, "Opaque field : kept-marker\n", "SysDescr"),
    ("cli_info", "cli_info", False, None, "custom field : kept-marker\n", "screen-lines"),
    ("ssh_global", "ssh_global", True, None, "", "max-sessions"),
    ("snmp", "snmp", False, None, "", "AuthenticationTrap"),
    ("boot_flags", "boot_flags", True, None, "flags kept-marker false\n", "enhancedsecure-mode"),
    ("account", "account_self", False, {"account": "observer"}, "", "observer"),
    ("accounts", "accounts", False, None, "", "rwa"),
])
def test_field_and_account_views_return_every_line(public, monkeypatch, query, capture, admin,
                                                    parameters, extra, visible):
    args = {"parameters": parameters} if parameters is not None else {}
    auth = public("ssh_read", queries=[query], admin=admin, platform=PLATFORM, query=query, **args)
    assert isinstance(auth, TargetAuth)
    entry = VM[capture]
    command = render_read_query(PLATFORM, query, parameters or {}, auth.read_inventory)[1]
    wire = Wire(output={command: entry["text"] + extra}, admin=admin)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 4000)
    assert result["status"] == "ok"
    coverage = result["normalized"]["coverage"]
    assert coverage["complete"] and not coverage.get("details_withheld")
    if query != "version":
        assert coverage["redaction_version"] == 2
    assert visible in result["untrusted_device_output"]
    if extra:
        assert "kept-marker" in result["untrusted_device_output"]
    # every line of the reply is returned (formerly only allowlisted fields or the account name and role)
    projected, _ = plugin_host.xt_layer("read.fabric_engine_reads").project(query, entry["text"] + extra, "ok")
    assert projected == entry["text"] + extra


@pytest.mark.parametrize(("capture", "table", "arguments", "target_status", "refused"), [
    ("ipv6_routes_vrf", "route", {"vrf": "MgmtRouter", "address_family": "ipv6"}, "not_applicable", True),
    ("poe_port", "poe_port", {}, "not_applicable", False),
])
def test_device_absence_requires_complete_transport(public, monkeypatch, capture, table, arguments,
                                                     target_status, refused):
    entry = VM[capture]
    auth = public("switch_read", queries=[entry["query"]], table=table, **arguments)
    answer = fabric_engine_ssh.Result(1 if refused else 0, entry["text"].encode(), "", "t0", "t1",
                                     complete=not refused, refusal="device_cli_error" if refused else None)
    wire = Wire(output={entry["command"]: answer})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    assert engine.switch_read(auth, table, **arguments)["status"] == target_status
    for rc, suffix in ((2, ""), (answer.rc, "\n--More-- (q = quit)\n")):
        wire.output[entry["command"]] = fabric_engine_ssh.Result(
            rc, answer.stdout + suffix.encode(), "", "t0", "t1", complete=False, refusal=answer.refusal,
        )
        result = engine.switch_read(auth, table, **arguments)
        assert result["status"] == "incomplete"
        assert not result["coverage"]["complete"]


def test_absent_routing_instance_must_match_requested_vrf(public, monkeypatch):
    entry = VM["ipv6_routes_vrf"]
    args = {"vrf": "MgmtRouter", "address_family": "ipv6"}
    auth = public("switch_read", queries=[entry["query"]], table="route", **args)
    output = entry["text"].replace('"MgmtRouter"', '"OtherRouter"')
    answer = fabric_engine_ssh.Result(1, output.encode(), "", "t0", "t1",
                                     complete=False, refusal="device_cli_error")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: answer}))
    result = engine.switch_read(auth, "route", **args)
    assert result["status"] != "not_applicable"
    assert not result["coverage"]["complete"]


SNMP_COMMUNITY_TABLE = (
    "==========================================================================================\n"
    "                                Community Table\n"
    "==========================================================================================\n"
    "Index                Name                Secname\n"
    "------------------------------------------------------------------------------------------\n"
    "first                KvCommunityOne      readgrp\n"
    "second               KvCommunityTwo      writegrp\n"
    "\nTotal number of communities: 2\n"
)
SNMP_HOST_TABLE = (
    "==========================================================================================\n"
    "                                Target Table\n"
    "==========================================================================================\n"
    "TAddress             Port   Timeout  RetryCount  TagList\n"
    "------------------------------------------------------------------------------------------\n"
    "192.0.2.61           162    1500     3           TagV2\n"
    "192.0.2.62           162    1500     3           TagV3\n"
    "==========================================================================================\n"
    "                                Target Params Table\n"
    "==========================================================================================\n"
    "ParamsName      MPModel   SecurityModel   SecName            SecLevel\n"
    "------------------------------------------------------------------------------------------\n"
    "TagV2           v2c       v2c             KvHostCommunity    noAuthNoPriv\n"
    "TagV3           v3        usm             netops-v3-user     authPriv\n"
)
# Tables that end with a footer ruler before `Total …` (review W5 1): the last data row is not a title row.
SNMP_COMMUNITY_FOOTER = (
    "Index                Name                Secname\n"
    "------------------------------------------------------------\n"
    "first                KvCommunityOne      readgrp\n"
    "second               KvCommunityTwo      writegrp\n"
    "------------------------------------------------------------\n"
    "Total number of communities: 2\n"
)
SNMP_COMMUNITY_SINGLE = (
    "==========================================================================================\n"
    "                                Community Table\n"
    "==========================================================================================\n"
    "Index                Name                Secname\n"
    "------------------------------------------------------------------------------------------\n"
    "first                KvCommunityOnly     readgrp\n"
    "------------------------------------------------------------------------------------------\n"
    "Total number of communities: 1\n"
)
SNMP_HOST_PARAMS_FIRST = (
    "==========================================================================================\n"
    "                                Target Params Table\n"
    "==========================================================================================\n"
    "ParamsName      MPModel   SecurityModel   SecName            SecLevel\n"
    "------------------------------------------------------------------------------------------\n"
    "TagV3           v3        usm             netops-v3-user     authPriv\n"
    "TagV2           v2c       v2c             KvHostCommunity    noAuthNoPriv\n"
    "==========================================================================================\n"
    "                                Target Table\n"
    "==========================================================================================\n"
    "TAddress             Port   Timeout  RetryCount  TagList\n"
    "------------------------------------------------------------------------------------------\n"
    "192.0.2.61           162    1500     3           TagV2\n"
)
LOG_TAIL = (
    "1 2026-12-05T10:00:00.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP\n"
    "2 2026-12-05T10:00:01.000Z CP1 GlobalRouter CLI INFO User ran: password KvLoggedPassword\n"
    "3 2026-12-05T10:00:02.000Z CP1 GlobalRouter CLI INFO User ran: snmp-server community KvLoggedCommunity "
    "index first secname readgrp\n"
    "4 2026-12-05T10:00:03.000Z CP1 GlobalRouter CLI INFO User ran: ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 10\n"
    "   continuation of a long event without a time stamp\n"
)


@pytest.mark.parametrize(("query", "text", "hidden", "kept"), [
    ("snmp_communities", SNMP_COMMUNITY_TABLE, ("KvCommunityOne", "KvCommunityTwo"),
     ("first", "readgrp", "second", "writegrp", "Total number of communities: 2", "Index", "Secname")),
    ("snmp_hosts", SNMP_HOST_TABLE, ("KvHostCommunity",),
     ("192.0.2.61", "192.0.2.62", "162", "TagV2", "noAuthNoPriv", "netops-v3-user", "authPriv")),
    ("snmp_communities", SNMP_COMMUNITY_FOOTER, ("KvCommunityOne", "KvCommunityTwo"),
     ("first", "readgrp", "second", "writegrp", "Total number of communities: 2", "Index", "Secname")),
    ("snmp_communities", SNMP_COMMUNITY_SINGLE, ("KvCommunityOnly",),
     ("first", "readgrp", "Total number of communities: 1", "Index", "Secname")),
    ("snmp_hosts", SNMP_HOST_PARAMS_FIRST, ("KvHostCommunity",),
     ("TagV2           v2c       v2c", "netops-v3-user     authPriv", "Target Table", "192.0.2.61", "TagList")),
    ("log_messages", LOG_TAIL, ("KvLoggedPassword", "KvLoggedCommunity"),
     ("Adjacency with core-sw2 on 1/3 is UP", "User ran: password", "User ran: snmp-server community",
      "index first secname readgrp", "User ran: ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 10",
      "continuation of a long event")),
])
def test_public_snmp_and_log_reads_mask_only_secret_values(public, monkeypatch, query, text, hidden, kept):
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    assert isinstance(auth, TargetAuth)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM[query]["command"]: text}))
    answer = engine.ssh_read(auth, PLATFORM, query, None, 0, 8000)
    assert answer["status"] == "ok" and answer["complete"]
    assert answer["normalized"]["coverage"]["redaction_version"] == 2
    output = answer["untrusted_device_output"]
    for value in hidden:
        assert value not in json.dumps(answer)
    for fact in kept:
        assert fact in output, (fact, output)
    assert output.count("\n") == text.count("\n")


def test_unrecognized_community_table_masks_every_cell_and_says_so(public, monkeypatch):
    auth = public("ssh_read", queries=["snmp_communities"], platform=PLATFORM, query="snmp_communities")
    monkeypatch.setattr(fabric_engine_ssh, "open_session",
                        Wire(output={VM["snmp_communities"]["command"]: "SNMP Community Table\nname RO ab\n"}))
    answer = engine.ssh_read(auth, PLATFORM, "snmp_communities", None, 0, 1000)
    assert answer["status"] == "incomplete" and not answer["complete"]
    assert answer["normalized"]["coverage"]["community_column_unverified"]
    assert "name RO ab" not in str(answer) and " ab" not in answer["untrusted_device_output"]


def test_public_log_preserves_diagnostics_and_masks_audited_password(public, monkeypatch):
    auth = public("ssh_read", queries=["snmp_communities", "log_messages"], platform=PLATFORM, query="log_messages")
    assert isinstance(auth, TargetAuth)
    # The checked-in Fabric Engine log capture has no body. Replay the documented timestamp shape.
    event = "2026-01-01T12:00:00Z STP BLOCKING on Port 1/11 VLAN 42, peer 192.0.2.99\n"
    audit = "2026-01-01T12:00:01Z CLI command: password value-evidence\n"
    wire = Wire(output={
        VM["snmp_communities"]["command"]: "SNMP Community Table\nname RO ab\n",
        VM["log_messages"]["command"]: event + audit,
    })
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    snmp = engine.ssh_read(auth, PLATFORM, "snmp_communities", None, 0, 1000)
    assert snmp["status"] == "incomplete"
    assert "name RO ab" not in str(snmp)
    log = engine.ssh_read(auth, PLATFORM, "log_messages", None, 0, 1000)
    assert log["ok"] and log["complete"]
    assert log["untrusted_device_output"] == event + audit.replace("value-evidence", "<REDACTED>")


@pytest.mark.parametrize("value", ["synthetic-radius-key", "7"])
def test_voss_radius_audit_masks_the_key_in_mcp_cache_and_hash(public, monkeypatch, value):
    arguments = {"platform": PLATFORM, "query": "log_messages", "max_bytes": 1000}
    context = public("ssh_read", queries=["log_messages"], raw=True, **arguments)
    # VOSS 9.4 Command References, radius server host with trailing used-by.
    row = "2026-01-01T12:00:01Z User ran: radius server host 192.0.2.9 key {} used-by cli\n"
    expected = row.format("<REDACTED>") * 20
    wire = Wire(output={VM["log_messages"]["command"]: row.format(value) * 20})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    monkeypatch.setattr(engine, "_SSH_PAGE_CACHE", {})
    result = asyncio.run(server.mcp.call_tool("ssh_read", {"target": "device-a", "auth_context": context, **arguments}))
    assert not result.is_error
    first = result.structured_content
    assert first == json.loads(result.content[0].text)
    assert first["ok"] and first["next_offset"] is not None
    cached, = engine._SSH_PAGE_CACHE.values()
    assert cached[2] == expected
    assert first["untrusted_device_output"] == expected[:first["next_offset"]]
    assert first["content_sha256"] == hashlib.sha256(expected.encode()).hexdigest()


def test_read_only_closed_under_enhanced_security_mode(public, monkeypatch):
    auth = public("switch_read", queries=["lldp_neighbors"], table="lldp_neighbor")
    assert isinstance(auth, TargetAuth)
    wire = Wire(output={fabric_engine.BOOT_FLAGS: "flags enhancedsecure-mode jitc\n"})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    assert engine.switch_read(auth, "lldp_neighbor")["status"] == "unsupported"
    assert VM["lldp_neighbors"]["command"] not in wire.commands


def test_unverifiable_local_login_does_not_send_the_account_or_lldp_query(public, monkeypatch):
    auth = public("switch_read", queries=["lldp_neighbors"], table="lldp_neighbor")
    auth = replace(auth, login="observer-with-external-role")
    wire = Wire(login=auth.login)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)

    answer = engine.switch_read(auth, "lldp_neighbor")

    assert answer["status"] == "incomplete"
    assert answer["records"] == [] and answer["capabilities"]["role"] is None
    assert "account_role_unverified" in answer["warnings"]
    assert wire.commands == [fabric_engine.SYS_INFO, "enable", fabric_engine.BOOT_FLAGS, fabric_engine.SOFTWARE]


@pytest.mark.parametrize(("capture", "table", "arguments", "field", "expected"), (
    ("ip_interfaces_vrf", "ip_interface", {"vrf": "MgmtRouter"}, "ip", "192.0.2.60"),
    ("vlan_summary", "vlan", {}, "backbone", True),
    ("isis_neighbors", "isis_neighbor", {}, "system_id", "00:00:5e:00:53:1b"),
    ("isid_config", "isid_config", {}, "isid", 15999999),
    ("vist", "virtual_ist", {}, None, None),
    ("ospf_neighbors", "ospf_neighbor", {}, None, None),
    ("ipv6_routes_vrf", "route", {"vrf": "MgmtRouter", "address_family": "ipv6"}, None, None),
))
def test_public_operational_sources(public, monkeypatch, capture, table, arguments, field, expected):
    entry = VM[capture]
    auth = public("switch_read", queries=[entry["query"]], table=table, **arguments)
    assert isinstance(auth, TargetAuth)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, table, **arguments)
    if capture == "ipv6_routes_vrf":
        assert result["status"] == "not_applicable"
    elif field is None:
        assert result["status"] == "empty"
        assert result["coverage"]["complete"]
    else:
        assert result["status"] == "ok", result["coverage"]
        assert any(row[field] == expected for row in result["records"])


@pytest.mark.parametrize(("node", "peers"), [
    ("node-1", {"node-2": "Mlt512", "node-3": "1/3"}),
    ("node-2", {"node-1": "Mlt512", "node-3": "1/3"}),
    ("node-3", {"node-1": "1/1", "node-2": "1/2"}),
])
def test_three_member_isis_adjacencies(public, monkeypatch, node, peers):
    entry = FABRIC3[node]["isis_neighbors"]
    auth = public("switch_read", queries=["isis_neighbors"], table="isis_neighbor")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "isis_neighbor")
    assert result["status"] == "ok"
    assert result["coverage"]["reported_counts"] == [2, 0]
    assert {row["neighbor"]: row["interface"] for row in result["records"] if row["state"] == "UP"} == peers


@pytest.mark.parametrize(("node", "query", "table", "count", "expected"), [
    ("node-1", "isis_spbm_fib", "spbm_fib", 12, {"neighbor": "node-2", "egress": "MLT-512", "cost": 1000}),
    ("node-1", "lldp_neighbors", "lldp_neighbor", 3, {"local_port": "1/2", "neighbor": "node-2"}),
    ("node-1", "lag", "lag", 1, {"mlt_id": 512, "members": ["1/1", "1/2"],
                                 "local_members": ["1/1", "1/2"], "lacp_oper": "down"}),
    ("node-3", "vlan_summary", "vlan", 4, {"vlan_id": 4052, "backbone": True, "origin": "ZTF"}),
    ("node-3", "isid", "isid", 2, {"isid": 15999999, "type": "CVLAN", "vlan_id": 4048}),
    ("node-3", "isid_config", "isid_config", 1, {"isid": 15999999, "neighbor": "node-3"}),
    ("node-3", "isid_discovery", "isid_discovery", 7, {"isid": 15999999, "neighbor": "node-2"}),
    ("node-3", "mac_table", "mac_entry", 14, {"mac": "00:00:5e:00:53:01", "port": "1/1", "remote": False}),
    ("node-3", "isid_mac_table", "isid_mac_entry", 0, {}),
    ("node-3", "bgp_summary", "bgp_peer", 0, {}),
    ("node-3", "ospf_neighbors", "ospf_neighbor", 0, {}),
    ("node-3", "route_table", "route", 0, {}),
    ("node-3", "vist", "virtual_ist", 0, {}),
])
def test_three_member_operational_tables(public, monkeypatch, node, query, table, count, expected):
    entry = FABRIC3[node][query]
    auth = public("switch_read", queries=[query], table=table)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, table)
    assert result["status"] == ("ok" if count else "empty"), result["coverage"]
    assert result["coverage"]["complete"]
    assert len(result["records"]) == count
    if expected:
        assert any(expected.items() <= row.items() for row in result["records"])


def test_three_member_unicast_fib_requires_reported_total(public, monkeypatch):
    entry = FABRIC3["node-1"]["isis_spbm_fib"]
    auth = public("switch_read", queries=["isis_spbm_fib"], table="spbm_fib")
    incomplete = entry["text"].replace("UNICAST FIB entries 12", "UNICAST FIB entries 13")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: incomplete}))
    result = engine.switch_read(auth, "spbm_fib")
    assert result["status"] == "incomplete"
    assert result["coverage"]["reported_counts"] == [13, 0]
    assert len(result["records"]) == 12


def test_three_member_multicast_fib_missing_home_total(public, monkeypatch):
    query = "isis_spbm_multicast_fib"
    entry = FABRIC3["node-3"][query]
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    incomplete = entry["text"].replace("Total number of SPBM MULTICAST FIB entries 8\n", "")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: incomplete}))
    result = engine.ssh_read(auth, PLATFORM, query, None, 0, 10000)
    assert result["status"] == "incomplete"
    assert result["normalized"]["coverage"]["reported_counts"] == [0]
    assert result["normalized"]["coverage"]["parsed_records"] == 8


def test_three_member_multicast_fib_uses_shifted_header(public, monkeypatch):
    query = "isis_spbm_multicast_fib"
    entry = FABRIC3["node-3"][query]
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    lines = entry["text"].splitlines()
    # Narrow the hostname field and indent the table as a unit.
    for index, line in enumerate(lines):
        if line.startswith(("MCAST DA", "01:")) or line.strip() == "INTERFACE":
            lines[index] = "  " + line[:72] + line[82:]
    output = "\n".join(lines).replace("1/1-1/2", "1/1,1/2")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: output}))

    result = engine.ssh_read(auth, PLATFORM, query, None, 0, 10000)
    assert result["status"] == "ok"
    assert result["complete"]
    assert result["normalized"]["coverage"]["parsed_records"] == 8


@pytest.mark.parametrize("overrun", ["host_name", "outgoing_interfaces"])
def test_three_member_multicast_fib_rejects_split_tokens(public, monkeypatch, overrun):
    query = "isis_spbm_multicast_fib"
    entry = FABRIC3["node-3"][query]
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query)
    original = next(line for line in entry["text"].splitlines() if line.startswith("01:"))
    if overrun == "host_name":
        row = original[:51] + "switch-with-a-hostname-overflowing" + original[82:]
    else:
        row = original[:82] + "1/1,1/2,1/3,1/4,1/5,1/12 " + original[105:]
    output = entry["text"].replace(original, row, 1)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: output}))

    result = engine.ssh_read(auth, PLATFORM, query, None, 0, 10000)
    assert result["status"] == "incomplete"
    assert not result["complete"]
    coverage = result["normalized"]["coverage"]
    assert coverage["unparsed_lines"] == 1
    assert coverage["parsed_records"] == 7


@pytest.mark.parametrize(("vlan_id", "footer"), [
    (None, "0 out of 12 entries in all fdb(s) displayed."),
    ("4048", ""),
    ("4048", "1 out of 12 entries in all fdb(s) displayed."),
])
def test_three_member_fdb_does_not_infer_empty_from_partial_results(public, monkeypatch, vlan_id, footer):
    entry = FABRIC3["node-3"]["mac_table_id"]
    selection = {"vlan_id": vlan_id} if vlan_id is not None else {}
    auth = public("switch_read", queries=["mac_table"], table="mac_entry", **selection)
    command = entry["command"] if selection else FABRIC3["node-3"]["mac_table"]["command"]
    output = entry["text"].replace("0 out of 12 entries in all fdb(s) displayed.", footer)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={command: output}))
    result = engine.switch_read(auth, "mac_entry", **selection)
    assert result["status"] in {"incomplete", "unparsed"}
    assert not result["coverage"]["complete"]
    assert not result["records"]


@pytest.mark.parametrize(("query", "capture"), [
    ("mac_table", "mac_table_id"),
    ("mac_table_backbone_vlan", "mac_table_backbone_id"),
])
@pytest.mark.parametrize("footer", ["", "1 out of 12 entries in all fdb(s) displayed.", "0 out of 0 Total entries"])
def test_named_vlan_fdb_requires_its_own_display_count(public, monkeypatch, query, capture, footer):
    parameters = {"vlan_id": "4048"}
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query, parameters=parameters)
    entry = FABRIC3["node-3"][capture]
    output = entry["text"].split("0 out of 12 entries in all fdb(s) displayed.", 1)[0] + footer + "\n"
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: output}))

    result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 10000)
    assert result["status"] in {"incomplete", "unparsed"}
    assert not result["complete"]
    assert result["normalized"]["coverage"]["parsed_records"] == 0


@pytest.mark.parametrize("query", ["mac_table", "mac_table_backbone_vlan"])
def test_named_vlan_fdb_rejects_rows_from_another_vlan(public, monkeypatch, query):
    parameters = {"vlan_id": "3991"}
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query, parameters=parameters)
    _, command = render_read_query(PLATFORM, query, parameters, {})
    capture = FABRIC3_SERVICES["service"]["node-3"]["show vlan mac-address-entry 3991 spbm-tunnel-as-mac"]
    output = capture.replace("3991 learned", "3992 learned")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={command: output}))

    result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 10000)
    assert result["status"] == "incomplete"
    assert not result["complete"]
    coverage = result["normalized"]["coverage"]
    assert coverage["parsed_records"] == 1
    assert coverage["unparsed_lines"] == 2
    assert coverage["reported_counts"] == [3]


@pytest.mark.parametrize(("node", "capture", "query", "parameters", "count"), [
    ("node-3", "isis_spbm_multicast_fib", "isis_spbm_multicast_fib", None, 8),
    ("node-3", "vlan_members", "vlan_members", None, 4),
    ("node-3", "isid_elan", "isid_elan", None, 1),
    ("node-3", "isid_vlan", "isid_vlan", {"vlan_id": "4048"}, 1),
    ("node-3", "mac_table", "mac_table", None, 14),
    ("node-3", "mac_table_id", "mac_table", {"vlan_id": "4048"}, 0),
    ("node-3", "mac_table_backbone", "mac_table_backbone", None, 14),
    ("node-3", "mac_table_backbone_id", "mac_table_backbone_vlan", {"vlan_id": "4048"}, 0),
    ("node-3", "mac_table_remote", "mac_table_remote", {"vlan_id": "4048"}, 0),
    ("node-3", "lldp_neighbors_port", "lldp_neighbors_port", {"interface": "1/1"}, 1),
    ("node-1", "lag_id", "lag", {"mlt_id": "512"}, 1),
    ("node-3", "lacp_actor", "lacp_actor", None, 26),
    ("node-3", "lacp_partner", "lacp_partner", None, 26),
    ("node-3", "lacp_actor_port", "lacp_actor_port", {"interface": "1/1"}, 1),
    ("node-3", "lacp_partner_port", "lacp_partner_port", {"interface": "1/1"}, 1),
    ("node-3", "lacp_statistics", "lacp_statistics", {"interface": "1/1"}, 0),
    ("node-3", "vist_statistics", "vist_statistics", None, 44),
    ("node-3", "bgp_networks", "bgp_networks", None, 0),
    ("node-3", "ospfv3_neighbors", "ospfv3_neighbors", None, 0),
    ("node-3", "ipv6_routes", "ipv6_routes", None, 0),
])
def test_three_member_named_table_reads(public, monkeypatch, node, capture, query, parameters, count):
    entry = FABRIC3[node][capture]
    selection = {"parameters": parameters} if parameters is not None else {}
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query, **selection)
    assert isinstance(auth, TargetAuth)
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 10000)
    assert result["status"] == ("ok" if count else "empty"), result["normalized"]["coverage"]
    assert result["complete"]
    assert result["normalized"]["coverage"]["parsed_records"] == count
    assert entry["command"] in wire.commands


@pytest.mark.parametrize("query", [
    "spbm", "isis", "isis_interfaces", "isis_lsdb", "isis_spbm", "isid_mlt", "isid_port",
    "lacp_actor_admin", "ospf_interfaces",
])
def test_three_member_named_fabric_displays(public, monkeypatch, query):
    entry = FABRIC3["node-3"][query]
    parameters = {"interface": "1/1"} if query in {"isid_port", "lacp_actor_admin"} else None
    selection = {"parameters": parameters} if parameters is not None else {}
    auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query, **selection)
    assert isinstance(auth, TargetAuth)
    wire = Wire(output={entry["command"]: entry["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 10000)
    assert result["status"] == "ok"
    assert result["complete"]
    assert entry["command"] in wire.commands


def test_wrong_vrf_and_unknown_rows_are_incomplete(public, monkeypatch):
    auth = public("switch_read", queries=["ip_interfaces_vrf"], table="ip_interface", vrf="MgmtRouter")
    entry = VM["ip_interfaces_vrf"]
    wrong_scope = entry["text"].replace("VRF MgmtRouter", "GlobalRouter")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: wrong_scope}))
    result = engine.switch_read(auth, "ip_interface", vrf="MgmtRouter")
    assert result["status"] == "incomplete"
    assert not result["coverage"]["scope_verified"]


@pytest.mark.parametrize(("table", "arguments", "fixture", "value"), (
    ("poe_port", {}, "poe", "DeliveringPower"),
    ("transceiver", {"interface": "1/1"}, "optics", "Example Optics"),
))
def test_documentation_derived_hardware_rows(public, monkeypatch, table, arguments, fixture, value):
    entry = VM["poe_port" if table == "poe_port" else "optics_basic"]
    auth = public("switch_read", queries=[entry["query"]], table=table, **arguments)
    assert isinstance(auth, TargetAuth)
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: DERIVED[fixture]["text"]}))
    result = engine.switch_read(auth, table, **arguments)
    assert result["status"] == "ok"
    assert value in result["records"][0].values()


def test_version_read_survives_optional_source_timeout(public, monkeypatch):
    context = public("ssh_read", queries=["version"], platform=PLATFORM, query="version", raw=True)
    wire = Wire(output={fabric_engine.SOFTWARE: session.SessionError("opaque timeout", code="idle_timeout")})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = server.ssh_read("device-a", PLATFORM, "version", auth_context=context)
    assert result["status"] == "incomplete"
    assert "warnings" not in result
    assert result["normalized"]["identity"]["model"] == "5520-24T"
    assert result["normalized"]["sources"][-1]["status"] == "timeout"


def test_invalid_or_unenrolled_command_selectors_stop_at_proxy(public, monkeypatch):
    monkeypatch.setattr(fabric_engine_ssh, "open_session", lambda *_a, **_kw: pytest.fail("unexpected SSH"))
    for query, parameters in (("lldp_neighbors_port", {"interface": "1/23"}),
                              ("lldp_neighbors_port", {"interface": "1/1 | no-more"}),
                              ("route_table_vrf", {"vrf": "all"}),
                              ("lag", {"mlt_id": "513"})):
        refused = public("ssh_read", queries=[query], platform=PLATFORM, query=query, parameters=parameters)
        assert isinstance(refused, list) and refused


def test_mlt_expands_members_in_each_column(public, monkeypatch):
    auth = public("switch_read", queries=["lag"], table="lag")
    text = DERIVED["mlt_peers"]["text"].replace("1/5          100", "1/1-1/4,1/6/1-3  100")
    text = text.replace("LOCAL 1/5 1/7 LOCAL", "LOCAL 1/1-4 2/7/2-2/7/4 LOCAL")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM["lag"]["command"]: text}))
    result = engine.switch_read(auth, "lag")
    assert result["status"] == "ok"
    record, = result["records"]
    assert record["members"] == ["1/1", "1/2", "1/3", "1/4", "1/6/1", "1/6/2", "1/6/3"]
    assert record["local_members"] == ["1/1", "1/2", "1/3", "1/4"]
    assert record["remote_members"] == ["2/7/2", "2/7/3", "2/7/4"]


@pytest.mark.parametrize("value", ["1/5-", "1/5-1/2", "1/5,,1/6", "1/5-?", "1/5/0", "bogus", "1/5 - 1/7"])
def test_mlt_unknown_membership_is_incomplete(value):
    tables = plugin_host.xt_layer("read.fabric_engine_tables")
    text = "Mlt Info\n44  6170  Pair44  trunk  norm  norm  " + value + "  100\n"
    records, unknown, coverage = tables.parse("lag", text, {}, normalize_mac=None)
    assert not coverage["complete"] and unknown == [{"line": 2}] and not records


def test_mlt_parses_local_and_peer_members_as_separate_evidence(public, monkeypatch):
    auth = public("switch_read", queries=["lag"], table="lag")
    wire = Wire(output={VM["lag"]["command"]: DERIVED["mlt_peers"]["text"]})
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.switch_read(auth, "lag")
    assert result["status"] == "ok"
    record, = result["records"]
    assert record["local_members"] == ["1/5"]
    assert record["remote_members"] == ["1/7"]
    assert record["lacp_oper"] == "up"


# ---- secret classes and network facts over the real read path (redaction version 2) ----------------------------

REAL_RUNNING = (Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
                / "snapshot-02-running.txt").read_text()
NETWORK_FACTS = (
    "ip vrf blue-vrf vrfid 2\n"
    "router vrf blue-vrf\n ipvpn\n i-sid 1000020\n ipvpn enable\nexit\n"
    'route-map "rm-out" 10\n set community 65000:100 no-export\nexit\n'
    'i-sid name 1000020 "tenant users"\n'
    "ntp server 192.0.2.123 auth-enable authentication-key 1\n"
    "logging host 1 address 192.0.2.50\n"
    "ip route 198.51.100.0 255.255.255.0 192.0.2.1 weight 10\n"
    "router isis\n system-id 0200.0000.0001\nexit\n"
    "router bgp\n router-id 192.0.2.250\n neighbor 192.0.2.9 remote-as 65002\nexit\n"
    'interface GigabitEthernet 1/7\n name "uplink to core"\nexit\n'
)
# BGP communities (set community …) are kept by the projection (test_secret_syntax_voss) and by the response chain.
KEPT_FACTS = ("set community 65000:100 no-export",
              "blue-vrf", "1000020", "rm-out", "tenant users", "192.0.2.123", "192.0.2.50",
              "198.51.100.0", "0200.0000.0001", "192.0.2.250", "192.0.2.9", "65002", "uplink to core",
              "example-switch-2", "example service")


def _voss_secret_lines():
    """Every VOSS syntax of the taxonomy with a unique marker, and the markers."""
    from netops_core.secret_classes import CLASSES
    lines, values = [], []
    for item in CLASSES:
        for index, syntax in enumerate(item.syntax):
            if syntax.platform == "fabric_engine" and "{secret}" in syntax.form and item.id != "known-target-secret":
                value = "Kv%s%02dQz" % (item.id.replace("-", "")[:10], index)
                values.append(value)
                lines.extend(syntax.form.replace("{secret}", value).strip().split(" / "))
    return lines, values


def _sinks(answer, audit_path):
    cache = repr([entry[1:3] for entry in engine._SSH_PAGE_CACHE.values()]).encode()
    return {"answer": json.dumps(answer, ensure_ascii=False).encode(), "cache": cache,
            "audit": audit_path.read_bytes() if audit_path.exists() else b""}


@pytest.fixture
def recorded(tmp_path, monkeypatch):
    from netops_core.audit import Recorder
    import netops_helper.audit as audit
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit, "_RECORDER", Recorder(path, "helper"))
    return path, audit.record


def test_snapshot_of_a_real_configuration_masks_every_voss_secret_and_keeps_network_facts(
        public, monkeypatch, recorded):
    from test_secret_canaries import canary_forms
    audit_path, record = recorded
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    monkeypatch.setattr(engine, "record", record)
    secrets, values = _voss_secret_lines()
    head, _, tail = REAL_RUNNING.rpartition("\nend\n")
    text = head + "\n" + NETWORK_FACTS + "".join(line.strip() + "\n" for line in secrets) + "end\n" + tail
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM["snapshot"]["command"]: text}, admin=True))
    engine._SSH_PAGE_CACHE.clear()
    pages, offset, digest = [], 0, None
    while True:
        page = engine.ssh_read(auth, PLATFORM, "snapshot", None, offset, 8000, digest)
        pages.append(page)
        assert page["content_sha256"] == (digest or page["content_sha256"])
        digest = page["content_sha256"]
        if page["next_offset"] is None:
            break
        assert type(page["next_offset"]) is int
        assert offset < page["next_offset"] == offset + page["returned_bytes"] <= page["total_bytes"]
        offset = page["next_offset"]
    assert len(pages) > 1 and pages[0]["status"] == "ok"
    published = "".join(page["untrusted_device_output"] for page in pages)
    # content_sha256 names exactly the published text, which carries no secret either
    assert digest == hashlib.sha256(published.encode()).hexdigest()
    sinks = _sinks(pages, audit_path)
    leaks = [(sink, value, form) for sink, content in sinks.items() for value in values
             for form, needle in canary_forms(value) if needle and needle in content]
    assert not leaks, leaks
    assert len(values) >= 8 and published.count("<REDACTED>") >= len(values)
    for fact in KEPT_FACTS:
        assert fact in published, fact
    records = [json.loads(line) for line in published.splitlines()]
    assert {row["line"] for row in records} >= {
        number for number, line in enumerate(text.split("\n"), 1)
        if line.strip() and not line.startswith(("Preparing", "*", "\t\tCommand", "example-switch"))
        and line.strip() not in ("config terminal", "end", "exit")}


def test_log_tail_masks_logged_secret_commands_on_every_sink(public, monkeypatch, recorded):
    from test_secret_canaries import canary_forms
    audit_path, record = recorded
    auth = public("ssh_read", queries=["log_messages"], platform=PLATFORM, query="log_messages")
    monkeypatch.setattr(engine, "record", record)
    secrets, values = _voss_secret_lines()
    text = "".join("%d 2026-12-05T10:%02d:00.000Z CP1 GlobalRouter CLI INFO User ran: %s\n" % (number, number,
                                                                                            line.strip())
                   for number, line in enumerate(secrets, 1))
    text += "".join("%d 2026-12-05T10:59:%02d.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP\n"
                    % (number, number) for number in range(40, 70))
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM["log_messages"]["command"]: text}))
    engine._SSH_PAGE_CACHE.clear()
    first = engine.ssh_read(auth, PLATFORM, "log_messages", None, 0, 1000)
    pages = [first]
    offset = 0
    while (position := pages[-1]["next_offset"]) is not None:
        assert type(position) is int and position > offset, "paging does not advance"
        offset = position
        pages.append(engine.ssh_read(auth, PLATFORM, "log_messages", None, offset, 1000, first["content_sha256"]))
    published = "".join(page["untrusted_device_output"] for page in pages)
    assert len(pages) > 1 and first["status"] == "ok"
    assert published.count("\n") == text.count("\n")
    assert "Adjacency with core-sw2 on 1/3 is UP" in published and "radius server host 192.0.2.50 key" in published
    sinks = _sinks(pages, audit_path)
    leaks = [(sink, value, form) for sink, content in sinks.items() for value in values
             for form, needle in canary_forms(value) if needle and needle in content]
    assert not leaks, leaks


HW = json.loads((FIXTURES / "hw-9.3.3.0.json").read_text())
CORE_HW = Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.3.0"


def test_hardware_9330_version_reads_the_release_as_build(public, monkeypatch):
    auth = public("ssh_read", queries=["version"], platform=PLATFORM, query="version")
    wire = Wire()
    wire.evidence[fabric_engine.SYS_INFO] = (CORE_HW / "sys-info.txt").read_text()
    wire.evidence[fabric_engine.SOFTWARE] = (CORE_HW / "software.txt").read_text()
    monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
    result = engine.ssh_read(auth, PLATFORM, "version", None, 0, 1000)
    assert result["status"] == "ok"
    identity = result["normalized"]["identity"]
    assert (identity["model"], identity["os_version"], identity["build"]) == ("5320-48T-8XE", "9.3.3.0", "9.3.3.0.GA")
    assert result["normalized"]["firmware_support"]["status"] == "tested"
    assert "warnings" not in result


@pytest.mark.parametrize(("entry", "names", "vlans"), [
    (HW["vrfs"], ["GlobalRouter"], 5),
    (VM["vrfs"], ["GlobalRouter", "MgmtRouter"], 4),
])
def test_vrf_rows_with_blank_local_breakout_column(public, monkeypatch, entry, names, vlans):
    auth = public("switch_read", queries=["vrfs"], table="vrf")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "vrf")
    assert result["status"] == "ok" and result["coverage"]["complete"], result["coverage"]
    assert [row["name"] for row in result["records"]] == names
    first = result["records"][0]
    assert (first["vrf_id"], first["vlan_count"], first["arp_count"]) == (0, vlans, 0)


def test_isid_discovery_with_blank_source_name_uses_header_columns(public, monkeypatch):
    entry = HW["isid_discovery"]
    auth = public("switch_read", queries=["isid_discovery"], table="isid_discovery")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "isid_discovery")
    assert result["status"] == "ok" and result["coverage"]["complete"], result["coverage"]
    [row] = result["records"]
    assert {key: row[key] for key in ("isid", "nickname", "backbone_vlan", "system_id", "type", "neighbor")} == {
        "isid": 16777001, "nickname": None, "backbone_vlan": 4051, "system_id": "00:00:5e:00:53:20",
        "type": "discover", "neighbor": "switch-hw"}
    # A row shifted against the header is not guessed.
    shifted = entry["text"].replace("16777001                 4051", "16777001                4051 ")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: shifted}))
    assert engine.switch_read(auth, "isid_discovery")["status"] != "ok"


def test_hardware_4220_poe_status_skips_the_ports_without_dte_power(public, monkeypatch):
    # 4220-12P-4X, 9.3.3.0: the reply names mgmt and the uplinks 1/13-1/16 as ports without PoE.
    entry = HW["poe_port_4220"]
    auth = public("switch_read", queries=["poe_port"], table="poe_port")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "poe_port")
    assert result["status"] == "ok" and result["coverage"]["complete"], result["coverage"]
    assert [row["port"] for row in result["records"]] == ["1/%d" % port for port in range(1, 13)]
    assert result["records"][10] == {"port": "1/11", "admin_status": "Enable", "status": "DeliveringPower",
                                     "classification": "Class4", "limit_watts": 32.0, "priority": "Low"}
    # Another sentence in place of a port line stays unparsed.
    changed = entry["text"].replace("Port 1/13 does not support DTE power", "Port 1/13 power budget exceeded")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: changed}))
    assert engine.switch_read(auth, "poe_port")["status"] != "ok"


def test_hardware_4220_bgp_summary_without_confederation_is_empty(public, monkeypatch):
    # 4220-12P-4X, 9.3.3.0 without BGP prints rcIpBgpConfederationGrp not found! in the confederation block.
    entry = HW["bgp_summary_4220"]
    auth = public("switch_read", queries=["bgp_summary"], table="bgp_peer")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: entry["text"]}))
    result = engine.switch_read(auth, "bgp_peer")
    assert result["status"] == "empty" and result["coverage"]["complete"], result["coverage"]
    assert result["records"] == []


def test_globalrouter_by_name_is_a_device_refusal_not_a_transport_error():
    fabric_engine_reads = plugin_host.xt_layer("read.fabric_engine_reads")
    entry = HW["arp_vrf_globalrouter"]
    answer = fabric_engine_ssh.Result(1, entry["text"].encode(), "", "t0", "t1",
                                     complete=False, refusal="device_cli_error")
    assert fabric_engine_reads.read_state(answer, "arp_vrf", entry["text"], {"vrf": "GlobalRouter"}) == "unsupported"
    # A transport that did not finish the reply stays a transport failure.
    unfinished = fabric_engine_ssh.Result(1, b"", "", "t0", "t1", complete=False)
    assert fabric_engine_reads.read_state(unfinished, "arp_vrf", "", {"vrf": "GlobalRouter"}) == "transport_error"


def test_globalrouter_is_refused_as_an_enrolled_vrf():
    from netops_helper.read_policy import validate_query_inventory
    with pytest.raises(ValueError, match="GlobalRouter"):
        validate_query_inventory(PLATFORM, ("arp_vrf",), {"vrfs": ("GlobalRouter",)})
    validate_query_inventory(PLATFORM, ("arp_vrf",), {"vrfs": ("MgmtRouter",)})


def test_absent_vrf_name_is_not_applicable(public, monkeypatch):
    entry = HW["arp_vrf_absent"]
    auth = public("switch_read", queries=["arp_vrf"], table="neighbor_l3", vrf="MgmtRouter")
    answer = fabric_engine_ssh.Result(1, entry["text"].encode(), "", "t0", "t1",
                                     complete=False, refusal="device_cli_error")
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: answer}))
    assert engine.switch_read(auth, "neighbor_l3", vrf="MgmtRouter")["status"] == "not_applicable"


def _unfinished(text):
    return fabric_engine_ssh.Result(2, text.encode(), "", "t0", "t1", complete=False)


@pytest.fixture
def routed(public, monkeypatch):
    """switch_read of one recorded 9.3.1 table of a routing switch; `change` edits the reply (derived)."""
    def read(table, change=lambda text: text, **arguments):
        query = {"neighbor_l3": "arp", "ip_interface": "ip_interfaces"}[table]
        auth = public("switch_read", queries=[query], table=table, **arguments)
        entry = ROUTED[query]
        monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={entry["command"]: change(entry["text"])}))
        return engine.switch_read(auth, table, **arguments)

    return read


def test_arp_rows_without_a_tunnel_and_the_count_of_one_router(routed):
    result = routed("neighbor_l3")
    assert result["status"] == "ok" and result["coverage"]["complete"] and result["unparsed"] == [], result["coverage"]
    assert [row["ip"] for row in result["records"]] == [
        "192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.5", "198.51.100.7", "203.0.113.1"]
    assert result["records"][1] == {"ip": "192.0.2.2", "mac": "00:00:5e:00:53:0a", "interface": "1/2", "vlan_id": 3928,
                                    "vrf": "GlobalRouter", "type": "DYNAMIC", "ttl_10s": 2159, "tunnel": None}
    assert result["records"][5]["vlan_id"] is None and result["records"][5]["interface"] is None
    assert [row["ip"] for row in routed("neighbor_l3", vlan_id="3929")["records"]] == ["198.51.100.5", "198.51.100.7"]


@pytest.mark.parametrize("change", [
    _unfinished, lambda text: text.replace("6 out of 9", "7 out of 9"), lambda text: text.replace("6 out of 9", "6 out of 5"),
    lambda text: text.replace("6 out of 9 ARP entries displayed", ""), lambda text: text + "--More-- (q = quit) ",
    lambda text: text.replace("1/2                  DYNAMIC", "                     DYNAMIC"),
    lambda text: text.replace("DYNAMIC 2159", "DYNAMIC     "),
])
def test_a_derived_arp_reply_that_is_not_whole_stays_incomplete(routed, change):
    result = routed("neighbor_l3", change)
    assert result["status"] == "incomplete" and not result["coverage"]["complete"]


def test_the_arp_count_of_a_vrf_beside_the_total_of_all_routers():
    reads = plugin_host.xt_layer("read.fabric_engine_reads")
    text, parameters = ROUTED["arp_vrf"]["text"], {"vrf": "red"}
    for complete, expected in ((True, "ok"), (False, "incomplete")):
        answer = fabric_engine_ssh.Result(0, text.encode(), "", "t0", "t1", complete=complete)
        state = reads.read_state(answer, "arp_vrf", text, parameters)
        rows, _, coverage, status = reads.analyze("arp_vrf", text, state, parameters, {}, normalize_mac=str)
        assert (state, status, coverage["complete"]) == (expected, expected, complete)
        assert [row["ip"] for row in rows] == ["192.0.2.33", "192.0.2.34", "192.0.2.35"] and rows[0]["vrf"] == "red"


def test_a_loopback_is_an_ip_interface_without_a_vlan(routed):
    result = routed("ip_interface")
    assert result["status"] == "ok" and result["coverage"]["complete"] and result["unparsed"] == [], result["coverage"]
    assert result["records"][0] == {"interface": "Clip1", "ip": "203.0.113.1", "prefix_length": 32, "admin_status": "enable",
                                    "oper_status": "up", "vlan_id": None, "vrf": "GlobalRouter"}
    assert [row["vlan_id"] for row in result["records"]] == [None, 3928, 3929]
    changed = routed("ip_interface", lambda text: text.replace("--    false", "?     false"))
    assert changed["status"] == "incomplete" and len(changed["unparsed"]) == 1


def test_snapshot_keeps_the_apply_commands_after_the_end(public, monkeypatch):
    auth = public("ssh_read", queries=["snapshot"], admin=True, platform=PLATFORM, query="snapshot")
    text = (Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
            / "running-ip-redistribute.txt").read_text()
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire(output={VM["snapshot"]["command"]: text}, admin=True))
    result = engine.ssh_read(auth, PLATFORM, "snapshot", None, 0, 48000)
    assert result["status"] == "ok" and result["normalized"]["coverage"]["framing_issues"] == []
    records = [json.loads(line) for line in result["untrusted_device_output"].splitlines()]
    assert [(row["command"], row["arguments"]) for row in records if row["kind"] == "command"][-1] == (
        "isis", ["apply", "redistribute", "direct"])


HW94 = json.loads((FIXTURES / "hw-9.4.1.0.json").read_text())
PORTS_7720 = ["1/%d" % port for port in range(1, 31)] + ["1/s1", "1/s2"]


@pytest.fixture
def hw94(public, monkeypatch):
    """One recorded reply of the 7720-32C through switch_read, or ssh_read for a query without a table."""
    calls = {"ip_interfaces": ("ip_interface", {}), "ip_interfaces_vrf": ("ip_interface", {"vrf": "MgmtRouter"}),
             "vlan_summary": ("vlan", {"vlan_id": "1"}), "vrfs": ("vrf", {}), "port_state": ("interface", {}),
             "lacp_actor": ("lacp_member", {})}

    def read(query, change=lambda text: text):
        entry = HW94[query]
        text = change(entry["text"])
        wire = Wire(output={entry["command"]: text})
        if query in calls:
            table, arguments = calls[query]
            auth = public("switch_read", queries=[query], table=table, **arguments)
            monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
            result = engine.switch_read(auth, table, **arguments)
            records, coverage = result["records"], result["coverage"]
        else:
            parameters = {"vlan_id": "1"} if query == "vlan_advanced" else None
            auth = public("ssh_read", queries=[query], platform=PLATFORM, query=query,
                          **({"parameters": parameters} if parameters else {}))
            monkeypatch.setattr(fabric_engine_ssh, "open_session", wire)
            result = engine.ssh_read(auth, PLATFORM, query, parameters, 0, 48000)
            coverage = result["normalized"]["coverage"]
            # ssh_read returns the text and the coverage; the rows behind the coverage come from the same parser.
            records, _, _ = plugin_host.xt_layer("read.fabric_engine_tables").parse(
                query, text, parameters or {}, normalize_mac=tables.normalize_mac)
        assert entry["command"] in wire.commands
        return result["status"], records, coverage

    return read


@pytest.mark.parametrize(("query", "expected"), [
    ("ip_interfaces_vrf", [{"interface": "mgmt-oob", "ip": "192.0.2.60", "prefix_length": 24, "admin_status": "enable",
                            "oper_status": "up", "vlan_id": 4092, "vrf": "MgmtRouter"}]),
    ("vlan_summary", [{"vlan_id": 1, "name": "Default", "type": "byPort", "backbone": False, "mstp_instance": 0,
                       "protocol": "none", "vrf_id": 0, "origin": "CONFIG"}]),
    ("vlan_advanced", [{"vlan_id": 1, "name": "Default", "ifindex": 2049, "aging_seconds": 0,
                        "mac": "00:00:00:00:00:00", "pid": "0x0000", "encapsulation": []}]),
    ("vrfs", [{"name": "GlobalRouter", "vrf_id": 0, "vlan_count": 4, "arp_count": 0},
              {"name": "MgmtRouter", "vrf_id": 512, "vlan_count": 1, "arp_count": 0}]),
])
def test_hardware_9410_tables_with_the_added_columns(hw94, query, expected):
    status, records, coverage = hw94(query)
    assert status == "ok" and coverage["complete"], coverage
    assert [{key: row[key] for key in wanted} for row, wanted in zip(records, expected, strict=True)] == expected


def test_hardware_9410_without_ip_interfaces_is_empty(hw94):
    status, records, coverage = hw94("ip_interfaces")
    assert (status, records, coverage["complete"]) == ("empty", [], True)


@pytest.mark.parametrize(("query", "field"), [("port_state", "name"), ("lacp_actor", "port"), ("lacp_partner", "port")])
def test_hardware_9410_port_tables_include_the_insight_ports(hw94, query, field):
    status, records, coverage = hw94(query)
    assert status == "ok" and coverage["complete"], coverage
    assert [row[field] for row in records] == PORTS_7720


@pytest.mark.parametrize(("query", "before", "after"), [
    # A row that ends before the added column.
    ("ip_interfaces_vrf", "4092  false      disable", "4092  false"),
    ("vlan_summary", "CONFIG   GlobalRouter", "CONFIG"),
    ("vlan_advanced", "0x0000    GlobalRouter", "0x0000"),
    ("vrfs", "DYNAMIC   FALSE    \nMgmt", "DYNAMIC\nMgmt"),
    ("vrfs", "1        1        1        2        \n", "1        1        1\n"),
    # A further column or cell.
    ("ip_interfaces_vrf", "IPSEC   ACCESS", "IPSEC   ACCESS  OTHER"),
    ("vlan_summary", "VRFID ORIGIN   ACCESS            \n", "VRFID ORIGIN   ACCESS            \nOTHER\n"),
    ("vlan_summary", "CONFIG   GlobalRouter", "CONFIG   GlobalRouter other"),
    ("vlan_advanced", "ACCESS             ENCAP", "ACCESS   OTHER    ENCAP"),
    ("vlan_advanced", "GlobalRouter", "GlobalRouter other"),
    ("vlan_advanced", "0x0000    GlobalRouter", "0x0000 GlobalRouter"),
    ("vrfs", "ALLOCATED", "ALLOCATED OTHER"),
    ("vrfs", "DYNAMIC   FALSE    \nMgmt", "DYNAMIC   FALSE  other\nMgmt"),
    ("port_state", "1/s1 ", "1/x1 "),
    ("lacp_actor", "1/s1 ", "1/s  "),
    ("lacp_partner", "1/s2     0     00:00:00:00:00:00 0     0x0     0", "1/s2     0     00:00:00:00:00:00"),
])
def test_a_derived_9410_reply_with_a_cut_row_or_an_unknown_column_is_incomplete(hw94, query, before, after):
    def change(text):
        assert text.count(before) == 1
        return text.replace(before, after)

    status, _, coverage = hw94(query, change)
    assert status in {"incomplete", "unparsed"} and not coverage["complete"]


def test_a_derived_9410_encapsulation_stays_apart_from_the_access_column(hw94):
    header = next(line for line in HW94["vlan_advanced"]["text"].splitlines() if "ENCAP" in line)
    row = next(line for line in HW94["vlan_advanced"]["text"].splitlines() if "Default" in line)
    _, records, coverage = hw94("vlan_advanced", lambda text: text.replace(
        row, row.rstrip().ljust(header.index("ENCAP")) + "snap"))
    assert coverage["complete"] and records[0]["encapsulation"] == ["snap"]


def test_the_port_error_table_reads_the_insight_ports_but_no_other_name():
    # Derived: the error table of the 7720-32C was not captured, the reply is the one of the 4220-12P-4X.
    health = plugin_host.xt_layer("read.fabric_engine_health_tables")
    recorded = TRIAGE["triage_9.3.3.0/hw_4220"]["port_errors"]["text"]
    for name, complete in (("1/s1", True), ("1/x1", False), ("1/s0", False)):
        reply = recorded.replace("1/11 ", name + " ")
        assert reply != recorded
        records, _, coverage = health.port_errors(reply)
        assert coverage["complete"] is complete and [row["port"] for row in records] == [name] * complete


def test_the_insight_ports_are_no_selector_and_no_admin_port():
    from netops_core.port_protection import FABRIC_ENGINE_PORT
    with pytest.raises(ValueError):
        render_read_query(PLATFORM, "port_errors", {"interface": "1/s1"}, {"interfaces": ("1/s1",)})
    assert re.fullmatch(FABRIC_ENGINE_PORT, "1/s1") is None
