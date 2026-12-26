"""Admin's MCP wire, execution engine, and a replaying FortiOS transport."""
from __future__ import annotations

import asyncio
import json
import re
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from fake_fortios import FakeFortiOS
from enrollment_helpers import certify
from netops_admin import plugin_host
from netops_admin import execute
from netops_core.plugins.ft.plan import fortios, fortios_scoped_actions as actions
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core.plugins.ft.plan.schema_request import Transaction
from test_execute import make_runtime
from test_mcp_server import arguments, fastmcp, mcp_server
from fastmcp.server import create_proxy

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_scoped_actions"
CLIENT = "203.0.113.3"
MAPPED_CLIENT = f"::FFFF:{CLIENT}"
PORT = "port-desc-01"
PEER = "198.51.100.11"
CHECKSUM = "checksum\nall: " + "12 " * 15 + "12\n"


PROXY = create_proxy(mcp_server.mcp)


def call(tool, payload):
    async def run():
        async with fastmcp.Client(PROXY) as client:
            reply = await client.call_tool(tool, payload, raise_on_error=False)
            return reply.structured_content or json.loads(reply.content[0].text)

    return asyncio.run(run())


def fixture(name):
    return (FIXTURES / f"{name}.txt").read_text()


class ScopedFortiOS(FakeFortiOS):
    firmware = ("7.6.8", "3744")
    read_seconds = 10

    def __init__(self):
        super().__init__()
        self.clock = datetime(2026, 12, 2, 9, 3, 0)
        self.arp = fixture("arp")
        self.ban = None
        self.peer = "Established"
        self.availability = fixture("update-status")
        self.versions = fixture("update-versions")
        self.advance_update = True
        self.ignore_arp = False
        self.bad_readback = False
        self.sessions = fixture("sessions")
        self.gateways = fixture("default-gateway")
        self.dedicated = {}
        self.vdom_mode = "disable"
        self.add_delay = self.extra_expiry = 0
        self.expire_before_dispatch = False
        self.last_query = None
        self.arp_replacement = None
        self.post_reset_peer = "Established"
        self.admin_profile = None
        self.trusthost_settings = "        set trusthost1 198.51.100.0 255.255.255.0\n"
        self.timezone = fixture("timezone")

    def query(self, command):
        self._connect()
        if self.expire_before_dispatch and command == fortios.SESSION_CHECKSUM and self.last_query == actions.BANS:
            self.advance(601)
        self.last_query = command
        if command == fortios.QUERY_CLOCK:
            return super().query(command) + (f"Hostname: {self.hostname}\n"
                                             f"Current virtual domain: root\nVirtual domain configuration: {self.vdom_mode}\n")
        if command == actions.SESSIONS:
            return self.sessions.replace("user01", self.credential.login)
        if command.startswith("show system interface "):
            interface = command.split('"')[1]
            return ("config system interface\n" + f'    edit "{interface}"\n'
                    + self.dedicated.get(interface, "") + "    next\nend\n")
        if command == fortios.QUERY_ADMINS:
            admins = super().query(command).replace('        set comments',
                                                    self.trusthost_settings + '        set comments')
            if self.admin_profile:
                login = f'edit "{self.credential.login}"'
                admins = admins.replace(login, f'{login}\n        set accprofile "{self.admin_profile}"')
            return admins
        if command == actions.BANS:
            result = fixture("bans-empty")
            if self.ban:
                ip, stamp, expiry, cause = self.ban
                measured = {row.split()[-1].upper(): row.split()[-1] for row in fixture("bans-causes").splitlines()[1:]}
                label = measured["ADMINISTRATIVE" if cause == "ADMIN" else cause]
                expires = "indefinite" if expiry is None else f"{expiry:%a %b %d %H:%M:%S %Y}"
                result += f"{ip:<17} {stamp:%a %b %d %H:%M:%S %Y} {expires} {label}\n"
            return result
        if command == f"get router info bgp neighbors {PEER}":
            if self.peer is None:
                return fixture("bgp-absent")
            return fixture("bgp-established").replace("192.0.2.240", PEER).replace("Established", self.peer)
        outputs = {fortios.SESSION_CHECKSUM: CHECKSUM, "show system accprofile": "config system accprofile\nend\n",
                   actions.TIMEZONE: self.timezone, actions.GATEWAYS: self.gateways,
                   actions.ARP_LIST: self.arp, actions.STATUS: self.availability, actions.VERSIONS: self.versions}
        return outputs[command] if command in outputs else super().query(command)

    def query_status(self, command):
        answer = self.query(command)
        return 0, fortios_redact.public_text(answer, configuration=plugin_host.host().configuration) if command.startswith("show ") else answer

    def check_query_status(self, command):
        if self.bad_readback and self.applied_blocks:
            return 0, "--More--"
        return self.query_status(command)

    def _run(self, lines, automatic=False):
        command, = lines
        words = command.split()
        if command.startswith("diagnose user banned-ip add "):
            ip, seconds, cause = words[5:]
            self.advance(self.add_delay)
            stamp = self.clock
            expiry = stamp + timedelta(seconds=int(seconds) + self.extra_expiry) if int(seconds) else None
            self.ban = (ip, stamp, expiry, cause.upper())
        elif command.startswith("diagnose user banned-ip delete "):
            self.ban = None
        elif command.startswith(("diagnose ip arp delete ", "diagnose ip arp flush ")):
            if self.arp_replacement is not None:
                self.arp = self.arp_replacement
            elif not self.ignore_arp:
                self.arp = "\n".join(row for row in self.arp.splitlines() if row.split()[-1] != PORT) + "\n"
        elif command == "execute update-now":
            if self.advance_update:
                self.versions = self.versions.replace("08:17:43", "09:03:00")
        else:
            assert command == f"execute router clear bgp ip {PEER} soft {words[-1]}"
            assert words[-1] in ("in", "out")
            self.peer = self.post_reset_peer
        return 1


@pytest.fixture
def served(tmp_path, monkeypatch):
    device = ScopedFortiOS()
    runtime = make_runtime(tmp_path, device)
    runtime.monotonic = lambda: (device.clock - datetime(2026, 12, 2)).total_seconds()
    object.__setattr__(runtime.config, "mcp_undo", True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    return device, runtime


def request(table, key, *, op="clear", changes=None, impact=True, label="one"):
    body = arguments(table=table, key=key, op=op, changes=changes or {}, request_id=f"scoped-{label}")
    if impact:
        body["endpoint_impact"] = key
    return body


def approved(body):
    preview = call("admin_preview", body)
    assert preview["result"] == "ready", preview
    return call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))


def undo(record):
    body = {"change_id": record["change_id"], "reason": "Restore the original entry"}
    preview = call("admin_undo_preview", body)
    assert preview["result"] == "ready", preview
    return call("admin_undo", dict(body, expected_plan_sha256=preview["plan_sha256"]))


def test_quarantine_create_and_delete_have_exact_undo(served):
    device, _ = served
    create = request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 600}, impact=False)
    added = approved(create)
    assert added["result"] == "confirmed", added
    assert added["readback"]["entry"]["expires"] == "2026-12-02T09:13:00"
    assert undo(added)["result"] == "confirmed" and device.ban is None
    assert approved(dict(create, request_id="scoped-add-again"))["result"] == "confirmed"
    entry = device.ban
    removed = approved(request(actions.QUARANTINE, CLIENT, op="delete", impact=False, label="remove"))
    assert removed["result"] == "confirmed" and device.ban is None
    device.advance(30)
    restored = undo(removed)
    assert restored["result"] == "confirmed", restored
    assert device.ban[1] > entry[1] and device.ban[2:] == entry[2:]


@pytest.mark.parametrize(("cause", "duration"), [("ADMIN", 0), *[(cause, 600) for cause in ("DLP", "IPS", "AV", "DOS", "APP")]])
def test_delete_and_undo_preserve_measured_cause_and_expiry(served, cause, duration):
    device, _ = served
    expected_expiry = device.clock + timedelta(seconds=duration) if duration else None
    device.ban = CLIENT, device.clock, expected_expiry, cause
    removed = approved(request(actions.QUARANTINE, CLIENT, op="delete", impact=False))
    assert removed["result"] == "confirmed" and device.ban is None
    device.advance(30)
    restored = undo(removed)
    assert restored["result"] == "confirmed", restored
    assert device.ban[2:] == (expected_expiry, cause)
    assert restored["readback"]["entry"]["expires"] == (
        expected_expiry.isoformat() if duration else "indefinite"
    )
    if not duration:
        assert device.applied_blocks[-1] == [f"diagnose user banned-ip add src4 {CLIENT} 0 admin"]


def test_delete_ban_on_management_address_but_refuse_to_restore_it(served):
    device, _ = served
    device.ban = PEER, device.clock, device.clock + timedelta(minutes=5), "IPS"
    body = request(actions.QUARANTINE, PEER, op="delete", impact=False)
    deletion = call("admin_preview", body)
    assert deletion["result"] == "ready", deletion
    assert "protected management address" in deletion["rollback_evidence"]
    removed = call("admin_apply", dict(body, expected_plan_sha256=deletion["plan_sha256"]))
    assert removed["result"] == "confirmed" and device.ban is None
    preview = call("admin_undo_preview", {"change_id": removed["change_id"], "reason": "Restore"})
    assert preview["reason_codes"] == ["clear_protected_target"], preview
    assert device.applied_blocks == [[f"diagnose user banned-ip delete src4 {PEER}"]]


@pytest.mark.parametrize("extra_expiry", [0, 1])
def test_undo_uses_device_clock_window_for_expiry_drift(served, extra_expiry):
    device, _ = served
    device.ban = CLIENT, device.clock, device.clock + timedelta(minutes=5), "ADMIN"
    removed = approved(request(actions.QUARANTINE, CLIENT, op="delete", impact=False))
    device.advance(30)
    device.add_delay = 1
    device.extra_expiry = extra_expiry
    restored = undo(removed)
    assert restored["result"] == ("unknown" if extra_expiry else "confirmed"), restored
    assert restored["readback"]["expiry_drift_seconds"] == 1 + extra_expiry


def test_expiry_before_dispatch_is_rejected_without_write(served):
    device, _ = served
    device.ban = CLIENT, device.clock, device.clock + timedelta(minutes=5), "ADMIN"
    removed = approved(request(actions.QUARANTINE, CLIENT, op="delete", impact=False))
    body = {"change_id": removed["change_id"], "reason": "Restore"}
    preview = call("admin_undo_preview", body)
    assert preview["result"] == "ready", preview
    device.expire_before_dispatch = True
    restored = call("admin_undo", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert restored["result"] == "rejected" and restored["reason_codes"] == ["undo_not_applicable"], restored
    assert device.applied_blocks == [[f"diagnose user banned-ip delete src4 {CLIENT}"]]


def test_quarantine_previews_report_measured_firmware(served):
    preview = call("admin_preview", request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 0}))
    assert preview["result"] == "ready", preview
    assert preview["firmware_support"]["status"] == "tested"


def test_quarantine_on_untested_firmware_is_reported_without_refusal(served):
    device, runtime = served
    device.firmware = ("7.6.9", "3750")
    certify(runtime, device, "lab")
    result = approved(request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 0}))
    assert result["result"] == "confirmed", result
    assert result["firmware_support"]["status"] == "untested"


@pytest.mark.parametrize("restoring", [False, True])
def test_unrecognized_timezone_has_a_context_specific_refusal(served, restoring):
    device, _ = served
    if restoring:
        device.ban = CLIENT, device.clock, device.clock + timedelta(minutes=5), "ADMIN"
        removed = approved(request(actions.QUARANTINE, CLIENT, op="delete", impact=False))
        body = {"change_id": removed["change_id"], "reason": "Restore"}
        prefix, code = "admin_undo", "undo_not_applicable"
    else:
        body = request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 60})
        prefix, code = "admin", "fortios_timezone_unknown"
    preview = call(prefix + "_preview", body)
    assert preview["result"] == "ready", preview
    writes = len(device.applied_blocks)
    device.timezone = "timezone : Unknown/Zone\n"
    result = call(prefix if restoring else "admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert result["result"] == "rejected" and result["reason_codes"] == [code], result
    assert len(device.applied_blocks) == writes


@pytest.mark.parametrize(("wire_source", "target"), [
    ("2001:0DB8:0000:0000:0000:0000:0000:00AB", "2001:db8::ab"),
    (MAPPED_CLIENT, CLIENT),
])
def test_quarantine_protects_equivalent_ssh_source_addresses(served, wire_source, target):
    device, _ = served
    device.sessions = fixture("sessions").replace("203.0.113.254", f"[{wire_source}]")
    preview = call("admin_preview", request(actions.QUARANTINE, target, op="create", changes={"expiry-seconds": 60}))
    assert preview["reason_codes"] == ["clear_protected_target"], preview
    assert not device.applied_blocks


def test_quarantine_requires_a_canonical_ipv6_request(served):
    device, _ = served
    preview = call("admin_preview", request(actions.QUARANTINE, "2001:DB8::0:1", op="create",
                                           changes={"expiry-seconds": 60}))
    assert preview["reason_codes"] == ["clear_invalid_target"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize(("table", "key", "options"), [
    (actions.ARP, f"{PORT}@{CLIENT}", {}),
    (actions.QUARANTINE, CLIENT, {"op": "create", "changes": {"expiry-seconds": 60}}),
    (actions.QUARANTINE, "2001:db8::ab", {"op": "create", "changes": {"expiry-seconds": 60}}),
])
def test_explicit_any_trusthosts_do_not_match_every_target(served, table, key, options):
    device, _ = served
    device.trusthost_settings = "        set trusthost1 0.0.0.0 0.0.0.0\n        set ip6-trusthost1 ::/0\n"
    assert approved(request(table, key, **options))["result"] == "confirmed"


def test_quarantine_protects_both_sources_of_a_shared_ssh_login(served):
    device, _ = served
    primary = fixture("sessions").splitlines()[1]
    device.sessions += primary.replace("203.0.113.254", "203.0.113.253") + "\n"
    for source in ("203.0.113.253", "203.0.113.254"):
        preview = call("admin_preview", request(actions.QUARANTINE, source, op="create",
                                                changes={"expiry-seconds": 60}))
        assert preview["reason_codes"] == ["clear_protected_target"], preview
    result = approved(request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 60}))
    assert result["result"] == "confirmed", result


def test_quarantine_refuses_a_partially_unreadable_shared_login(served):
    device, _ = served
    device.sessions += fixture("sessions").splitlines()[1].replace("203.0.113.254", "unreadable") + "\n"
    preview = call("admin_preview", request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 60}))
    assert preview["reason_codes"] == ["fortios_session_source_unknown"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize(("profile", "result"), [("super_admin_readonly", "confirmed"),
                                                  ("super_admin_readonly_extra", "rejected")])
def test_hidden_builtin_profile_keeps_account_fingerprint_checks(served, profile, result):
    device, runtime = served
    device.admin_profile = profile
    certify(runtime, device, "lab")
    body = request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 60})
    if result == "confirmed":
        assert approved(body)["result"] == "confirmed"
    else:
        preview = call("admin_preview", body)
        assert preview["result"] == "rejected" and "profile is not visible" in preview["reasons"][0]
        assert not device.applied_blocks


@pytest.mark.parametrize("key", [PORT, f"{PORT}@{CLIENT}"])
def test_arp_confirms_only_absence_of_original_rows(served, key):
    device, _ = served
    body = request(actions.ARP, key)
    refusal = call("admin_apply", body)
    assert refusal["reason_codes"] == ["clear_preview_required"] and not device.applied_blocks
    result = approved(body)
    assert result["result"] == "confirmed", result
    assert CLIENT in result["readback"]["before"] and result["readback"]["after"] == {}
    assert call("admin_undo_preview", {"change_id": result["change_id"], "reason": "Undo"})["reason_codes"] == ["undo_not_applicable"]


@pytest.mark.parametrize("broken", ["ignore_arp", "bad_readback"])
def test_arp_uncertain_readback_is_unknown(served, broken):
    device, _ = served
    setattr(device, broken, True)
    assert approved(request(actions.ARP, PORT))["result"] == "unknown"


def test_arp_confirms_replacement_of_original_mac(served):
    device, _ = served
    mac = next(row.split()[2] for row in device.arp.splitlines() if row.startswith(CLIENT))
    device.arp_replacement = device.arp.replace(mac, "00:00:5e:00:53:01")
    result = approved(request(actions.ARP, f"{PORT}@{CLIENT}"))
    assert result["result"] == "confirmed", result
    assert result["readback"]["after"][CLIENT]["mac"] == "00:00:5e:00:53:01"


@pytest.mark.parametrize("key", [PORT, f"{PORT}@{CLIENT}"])
def test_arp_protects_a_mapped_ipv4_session_endpoint(served, key):
    device, _ = served
    device.sessions = fixture("sessions").replace("203.0.113.254", f"[{MAPPED_CLIENT}]")
    preview = call("admin_preview", request(actions.ARP, key))
    assert preview["reason_codes"] == ["clear_protected_target"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize("console_remote", ["", "N/A "])
def test_arp_allows_endpointless_console_but_protects_https(served, console_remote):
    device, _ = served
    device.sessions += f"user01 console N/A root super_admin {console_remote}2026-12-02 09:02:28\n"
    device.sessions += f"user01 https port2:192.0.2.200:443 root super_admin {CLIENT}:7323 2026-12-02 09:02:28\n"
    preview = call("admin_preview", request(actions.ARP, PORT))
    assert preview["reason_codes"] == ["clear_protected_target"], preview
    device.sessions = device.sessions.replace(CLIENT, "203.0.113.200")
    assert approved(request(actions.ARP, PORT))["result"] == "confirmed"


def test_arp_fails_closed_for_an_unreadable_network_session(served):
    device, _ = served
    device.sessions += "user02 https N/A root super_admin 203.0.113.3:7323 2026-12-02 09:02:28\n"
    preview = call("admin_preview", request(actions.ARP, PORT))
    assert preview["reason_codes"] == ["clear_readback_unreadable"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize("protection", ["session", "session-source", "dedicated", "trusthost", "management_sources", "recursive"])
def test_arp_guards_management_paths_and_recursive_gateways(served, protection):
    device, runtime = served
    key = PORT
    if protection == "session":
        device.sessions += fixture("sessions").splitlines()[1].replace("user01", "user02").replace("wan1", PORT) + "\n"
    elif protection == "session-source":
        device.sessions += fixture("sessions").splitlines()[1].replace("user01", "user02").replace("203.0.113.254", CLIENT) + "\n"
    elif protection == "dedicated":
        device.dedicated[PORT] = "        set dedicated-to management\n"
    elif protection == "trusthost":
        key = f"{PORT}@{PEER}"
    elif protection == "management_sources":
        key = f"{PORT}@{CLIENT}"
        runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], management_sources={"rw": ["203.0.113.0/28"]})
    else:
        device.gateways = f"B 198.51.100.0/24 [200/0] via {PEER} (recursive via 192.0.2.1, {PORT})\n"
    result = call("admin_preview", request(actions.ARP, key))
    assert result["reason_codes"] == ["clear_protected_target"], result
    assert not device.applied_blocks


def test_unsupported_write_reports_the_explicit_cli_refusal(served):
    device, _ = served

    def refuse(_lines, _spec):
        raise AccessError("line 1 was refused by the device: command parse error before 'add' | Command fail. Return code -61")

    device.apply = refuse
    create = request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 600}, impact=False)
    result = approved(create)
    assert result["result"] == "rejected" and result["reason_codes"] == ["action_unsupported"]
    assert "-61" in result["reason"] and device.ban is None


@pytest.mark.parametrize(("table", "key", "op", "changes"), [
    (actions.ARP, "wan1", "clear", {}), (actions.ARP, "wan2@192.0.2.1", "clear", {}),
    (actions.ARP, "wan2@198.51.100.1", "clear", {}),
    (actions.QUARANTINE, "203.0.113.254", "create", {"expiry-seconds": 600}),
    (actions.QUARANTINE, PEER, "create", {"expiry-seconds": 600}),
])
def test_protected_targets_are_refused(served, table, key, op, changes):
    device, _ = served
    preview = call("admin_preview", request(table, key, op=op, changes=changes))
    assert preview["reason_codes"] == ["clear_protected_target"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize("direction", ["in", "out"])
def test_bgp_soft_direction_and_neighbor_readback(served, direction):
    device, _ = served
    body = request(actions.BGP, PEER, changes={"direction": direction})
    result = approved(body)
    assert result["result"] == "confirmed", result
    assert result["readback"]["after"]["state"] == "Established"
    assert device.applied_blocks == [[f"execute router clear bgp ip {PEER} soft {direction}"]]


def test_bgp_missing_peer_and_hard_reset_are_refused(served):
    device, _ = served
    device.peer = None
    for direction, code in (("hard", "clear_invalid_target"), ("in", "clear_no_entry")):
        result = call("admin_preview", request(actions.BGP, PEER, changes={"direction": direction}))
        assert result["reason_codes"] == [code], result
    assert not device.applied_blocks


def test_bgp_acknowledged_reset_with_non_established_readback_is_unknown(served):
    device, _ = served
    device.post_reset_peer = "Active"
    result = approved(request(actions.BGP, PEER, changes={"direction": "in"}))
    assert result["result"] == "unknown", result
    assert result["readback"]["after"]["state"] == "Active"


@pytest.mark.parametrize("table,key", [(actions.ARP, PORT), (actions.BGP, PEER), (actions.UPDATE, "fortiguard")])
def test_endpoint_impact_is_required(served, table, key):
    result = call("admin_preview", request(table, key, impact=False))
    assert result["reason_codes"] == ["endpoint_impact_required"], result


@pytest.mark.parametrize("available", [True, False])
def test_update_checks_fresh_database_results_and_fdn(served, available):
    device, _ = served
    if not available:
        device.availability = device.availability.replace("available at", "unavailable since")
        device.versions = device.versions.replace("No Updates", "Unauthorized")
    result = approved(request(actions.UPDATE, "fortiguard"))
    assert result["result"] == ("confirmed" if available else "unknown"), result
    assert "Attack Extended Definitions" in result["readback"]["after"]["packages"]
    if not available:
        assert "unavailable since" in result["reason"]


@pytest.mark.parametrize("licensed_result", ["No Updates", "Unauthorized"])
def test_update_distinguishes_valid_expired_and_unlicensed_packages(served, licensed_result):
    device, _ = served
    licensed, successful, denied = fixture("update-versions").strip().split("\n\n")
    denied = re.sub(r"Fri May +8 09:22:12 2026", "Wed Dec  2 08:17:43 2026", denied)
    expired = denied.replace("FMWP Definitions", "Expired Definitions").replace("Tue Nov 23 2027", "Tue Nov 25 2025")
    unlicensed = denied.replace("Tue Nov 23 2027", "n/a")
    device.versions = "\n\n".join((licensed, successful.replace("No Updates", licensed_result), expired, unlicensed))
    result = approved(request(actions.UPDATE, "fortiguard"))
    assert result["result"] == ("confirmed" if licensed_result == "No Updates" else "unknown"), result
    packages = result["readback"]["after"]["packages"]
    assert packages["Expired Definitions"]["contract_status"] == "expired"
    assert packages["FMWP Definitions"]["contract_status"] == "unlicensed"
    assert packages["FMWP Definitions"]["attempt"] == "2026-12-02T09:03:00"


@pytest.mark.parametrize(("table", "key", "options"), [
    (actions.QUARANTINE, CLIENT, {"op": "create", "changes": {"expiry-seconds": 30}}),
    (actions.ARP, PORT, {}), (actions.BGP, PEER, {"changes": {"direction": "in"}}),
    (actions.UPDATE, "fortiguard", {}),
])
def test_runtime_actions_require_single_vdom(served, table, key, options):
    device, _ = served
    device.vdom_mode = "multiple"
    preview = call("admin_preview", request(table, key, **options))
    assert preview["reason_codes"] == ["clear_scope_unverified"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize("table", actions.TABLES)
def test_runtime_actions_are_refused_in_schema_transactions(served, table):
    device, _ = served
    preview = call("admin_schema_preview", {
        "device": "lab", "operations": [{"path": f"/{table}", "scope": "root", "owners": [],
                                        "op": "create", "changes": {}}],
        "reason": "Verify separate approval", "user_request": "Try runtime action in a transaction",
        "request_id": "scoped-transaction",
    })
    assert preview["reason_codes"] == ["action_unsupported"], preview
    assert not device.applied_blocks


@pytest.mark.parametrize("platform", sorted(execute._adapters()))
def test_schema_transaction_missing_path_is_rejected_by_wire_and_engine(served, platform):
    device, runtime = served
    runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], platform=platform)
    body = {"device": "lab", "operations": [{"scope": "root", "owners": [], "op": "create", "changes": {}}],
            "reason": "Verify malformed operation", "user_request": "Try an operation without a path",
            "request_id": "scoped-transaction"}
    result = call("admin_schema_preview", body)
    assert result["result"] == "rejected" and "operation fields are invalid" in result["reasons"][0], result
    with pytest.raises(Rejected, match="schema transaction path is invalid"):
        execute.preview(runtime, "lab", Transaction(**body))
    assert not device.applied_blocks


@pytest.mark.parametrize("platform", sorted(set(execute._adapters()) - {"fortios"}))
def test_schema_transaction_other_platforms_keep_the_standard_refusal(served, platform):
    device, runtime = served
    runtime.config.devices["lab"] = replace(runtime.config.devices["lab"], platform=platform, schema=None)
    result = call("admin_schema_preview", {
        "device": "lab", "operations": [{"path": f"/{actions.ARP}", "scope": "root", "owners": [],
                                        "op": "create", "changes": {}}],
        "reason": "Verify platform scope", "user_request": "Try a schema operation",
        "request_id": "scoped-transaction",
    })
    assert result["result"] == "rejected" and "configured operator binding" in result["reasons"][0], result
    assert not device.applied_blocks
