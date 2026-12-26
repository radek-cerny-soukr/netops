"""Admin gate (1.0.19, admin_gate=enforce|warn): Admin refuses new changes, one-shot actions and scoped clears on
firmware that NetOps has not verified, unless the operator accepted exactly that build; warn keeps 1.0.18.

Every case runs the real product path (execute.preview/apply/undo/recover/unblock, the MCP server with FastMCP, the
doctor) against the simulated devices of the other Admin tests (FakeEos from the cEOS 4.36.1F measurements, FakeFortiOS
and FakeFortiOSNet from the FortiGate fixtures). The security modes of a call are set the way the worker sets them
from the gateway message (mcp_server.security_modes / gate.use).
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fake_eos import FakeEos  # noqa: E402
from fake_020 import FortiOS767  # noqa: E402
from fake_fortios import FakeFortiOS  # noqa: E402
from test_eos import make_runtime as eos_runtime, request as eos_request  # noqa: E402
from test_execute import make_runtime, request  # noqa: E402

from netops_admin import (changeset, cli, engine, enrollment, execute, gate,  # noqa: E402
                          mcp_server, readiness)
from netops_admin.errors import Rejected  # noqa: E402
from netops_admin.request import parse_request  # noqa: E402
from netops_core import security_modes  # noqa: E402

PORT = "Ethernet12"
UNTESTED = ("8.0.0", "0168")
# Profile map and enrollment binding pinned from the 1.0.21 tree.
# 1.0.21 to 1.0.24: c548c3f7ade3ced690934a8538e2c83044288d828abbf8d082327b196eebb312 and
# 9f77ec820ecde7551fd5604c2d6cf58ac827953b94d80c38aacb5a3233a57894. 1.0.25 (xt-nazvy): the measured_evidence of the 29
# exos-* profiles names Switch Engine / EXOS-VM, their fingerprints change and every enrollment bound to them is renewed.
# 1.0.25 to 1.0.27: 3236f5923127f39ec35efdf1d92bfb1da79bf34c34c7e7d119bb9aa789180c8e and
# 423d9c1a414e9697204faeb649c313d290cdb00edb60d73c64cdd8dd89c8322f. 1.0.28: the rollback_evidence of the five
# Linux profiles (ip-address, ntp-server, static-route, syslog-host, vlan) describes the restart-safe timer and
# ruckus-wlan-tuning records the options verified live on the R610.
# The eleven NX-OS profiles describe rollback to the checkpoint file.
GOLDEN_PROFILES_1021 = "f7fe0f974491191f311725cbed51e4626e2b37a78579534717116e25a4c9dc25"
GOLDEN_ENROLLMENT_1021 = "d029121b1387e761265b094fd4f0f9b326da2b416b21cf7b7767e0ca42070b11"


def modes(admin_gate=None, devices=None, accept=None, header=None, disclosure=None):
    document = {"schema": security_modes.SCHEMA}
    if admin_gate is not None:
        document["admin_gate"] = admin_gate
    if devices:
        document["devices"] = devices
    if accept:
        document[security_modes.ACCEPT_KEY] = accept
    if disclosure is not None:
        document["disclosure"] = disclosure
    return gate.parse({"document": document, "error": None, "header": header or {}})


ENFORCE = modes()          # no file: the default
WARN = modes("warn")


def accept(firmware, devices=None, platform="fortios"):
    entry = {"platform": platform, "firmware": firmware, "reason": "change CAB-1", "accepted": "2026-12-09"}
    entry.update({"devices": devices} if devices else {"all_devices": True})
    return modes(accept=[entry])


def poe_device():
    device = FakeEos()
    device.poe_ports[PORT] = "powered"
    return device


def poe(request_id):
    return eos_request(table="interface", key=PORT, changes={"poe": "disabled"}, request_id=request_id)


class Untested(FakeFortiOS):
    firmware = UNTESTED


class FortiOS768(FortiOS767):
    firmware = ("7.6.8", "3744")


def addrgrp(request_id):
    return request(table="firewall addrgrp", key="group-example", op="update", changes={"member": ["srv-web"]},
                   request_id=request_id)


# --- classification ---------------------------------------------------------------------------------------------

def _cli_commands():
    out = io.StringIO()
    with redirect_stdout(out), pytest.raises(SystemExit):
        cli.main(["--help"])
    text = out.getvalue()
    listed = text[text.index("{") + 1:text.index("}")]
    return set(listed.split(","))


def _mcp_tools():
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {tool.name for tool in await client.list_tools()}
    return asyncio.run(run())


def test_every_mcp_tool_and_operator_command_has_an_explicit_classification():
    # MCP: every tool this build registers and every slot tool a build with the changeset implementation serves
    registered = _mcp_tools() | set(mcp_server.TOOL_NAMES) | set(changeset.TOOL_NAMES)
    assert registered == set(gate.MCP_TOOLS), registered ^ set(gate.MCP_TOOLS)
    # CLI: every subcommand of netops-admin (the parser is the registration)
    commands = _cli_commands()
    assert commands == set(gate.CLI_COMMANDS), commands ^ set(gate.CLI_COMMANDS)
    for kind, value in gate.CLASSIFICATION.items():
        assert value in (gate.GATED, gate.NOT_GATED), kind
    # the design table: new changes, batches, schema, one-shot actions and scoped clears are gated; the way back,
    # save, backup, enrollment and doctor are not
    for kind in (gate.CHANGE, gate.BATCH, gate.SCHEMA, gate.ONESHOT, gate.CLEAR, gate.ACTION, gate.MAINTENANCE,
                 "mcp:admin_preview", "mcp:admin_apply", "mcp:admin_schema_apply", "cli:poe-cycle", "cli:port-bounce"):
        assert gate.classification(kind) == gate.GATED, kind
    for kind in (gate.UNDO, gate.SAVE, gate.ENROLL, gate.RESTORE, "mcp:admin_undo", "mcp:admin_unblock",
                 "mcp:admin_doctor", "cli:recover", "cli:unblock", "cli:undo", "cli:enroll", "cli:backup",
                 "cli:restore-junos"):
        assert gate.classification(kind) == gate.NOT_GATED, kind


def test_every_op_of_a_request_and_of_the_profiles_has_an_explicit_kind():
    # a new op (also under an existing tool such as admin_apply) needs its own entry in gate.OPERATIONS
    from netops_admin.profiles import load_profiles
    from netops_admin.request import REQUEST_OPS

    ops = set(REQUEST_OPS) | {op for profile in load_profiles().values() for op in profile.ops}
    assert ops == set(gate.OPERATIONS), ops ^ set(gate.OPERATIONS)
    for op, kind in gate.OPERATIONS.items():
        assert gate.classification(kind) in (gate.GATED, gate.NOT_GATED), op
        assert execute._gate_kind({"op": op}, undo=False, enrolling=False, transaction=False, batch=False,
                                  scoped=False, action=None) == kind, op
    assert gate.OPERATIONS["create"] == gate.CHANGE and gate.OPERATIONS["clear"] == gate.CLEAR
    assert gate.OPERATIONS["save"] == gate.SAVE and gate.OPERATIONS["reboot"] == gate.ACTION


def test_a_restore_is_not_gated_only_for_the_same_build():
    for command in ("restore-junos", "exos-restore", "fabric-engine-restore"):
        assert gate.CLI_COMMANDS[command] == gate.RESTORE
    assert gate.restore_kind("26.2R1.7", "26.2R1.7") == gate.RESTORE
    assert gate.classification(gate.RESTORE) == gate.NOT_GATED
    for backup, running in (("26.2R1.7", "26.2R1.8"), ("33.7.1.6", "33.7.1.6-patch1-11"), (None, "26.2R1.7"),
                            ("", "")):
        assert gate.restore_kind(backup, running) == gate.RESTORE_OTHER_BUILD
    assert gate.classification(gate.RESTORE_OTHER_BUILD) == gate.GATED


def test_an_operation_without_a_classification_is_refused_in_enforce_only():
    tested = {"status": "tested", "device_version": "4.36.1F", "tested_versions": ["4.36.1F"]}
    enforce = {"admin_gate": "enforce", "admin_gate_source": "default"}
    refused = gate.check("op:new-kind", tested, enforce, None, platform="eos", device="sw")
    assert refused["gate"] == gate.REFUSED and refused["refusal"]["operation"] == "unclassified"
    assert refused["refusal"]["code"] == "firmware_not_verified"
    accepted = {"platform": "eos", "firmware": "4.36.1F"}
    assert gate.check("op:new-kind", tested, enforce, accepted)["gate"] == gate.REFUSED
    assert gate.check("op:new-kind", tested, {"admin_gate": "warn", "admin_gate_source": "config"}, None)["gate"] \
        == gate.ALLOWED
    # the pipeline names an unknown op as op:<op>, never as a classified kind
    assert execute._gate_kind({"op": "rename"}, undo=False, enrolling=False, transaction=False, batch=False,
                              scoped=False, action=None) == "op:rename"


def test_gate_decisions():
    enforce = {"admin_gate": "enforce", "admin_gate_source": "device"}
    warn = {"admin_gate": "warn", "admin_gate_source": "config"}
    tested = {"status": "tested", "device_version": "7.6.8 build3744", "tested_versions": ["7.6.8 build3744"]}
    untested = {"status": "untested", "device_version": "8.0.0 build0167", "tested_versions": ["7.6.8 build3744"]}
    empty = {"status": "untested", "device_version": "4.36.1F", "tested_versions": []}
    unknown = {"status": "unknown", "device_version": None, "tested_versions": ["7.6.8 build3744"]}
    assert gate.check(gate.CHANGE, tested, enforce, None) == {"gate": "allowed", "gate_basis": "tested"}
    refused = gate.check(gate.CHANGE, untested, enforce, None, platform="fortios", device="fw1")
    assert refused["gate"] == "refused (firmware_not_verified)" and refused["gate_basis"] is None
    assert refused["refusal"] == {
        "code": "firmware_not_verified", "admin_gate": "enforce", "admin_gate_source": "device",
        "firmware_support": {"status": "untested", "observed": "8.0.0 build0167",
                             "tested_versions": ["7.6.8 build3744"]},
        "remedy": 'operator: netops mode accept-firmware --platform fortios --firmware "8.0.0 build0167" --device fw1 '
                  '--reason "..." | netops mode set --device fw1 --admin-gate warn --reason "..."'}
    assert gate.check(gate.ONESHOT, empty, enforce, None)["gate"] == gate.REFUSED
    unknown_refusal = gate.check(gate.CLEAR, unknown, enforce, None)["refusal"]
    assert unknown_refusal["firmware_support"]["status"] == "unknown" and "admin_doctor" in unknown_refusal["remedy"]
    # an acceptance never turns an unknown firmware into a verified one
    assert gate.check(gate.CHANGE, unknown, enforce, {"firmware": "x"})["gate"] == gate.REFUSED
    assert gate.check(gate.CHANGE, untested, enforce, {"firmware": "8.0.0 build0167"}) == {
        "gate": "allowed", "gate_basis": "operator-accepted"}
    for support in (tested, untested, empty, unknown, None):
        assert gate.check(gate.CHANGE, support, warn, None) == {"gate": "allowed", "gate_basis": "not-applied"}
        assert gate.check(gate.UNDO, support, enforce, None) == {"gate": "allowed", "gate_basis": "not-applied"}
        assert gate.check(gate.SAVE, support, enforce, None)["gate"] == gate.ALLOWED


def test_mode_resolution_device_header_parameter_and_unusable_input():
    value = modes("warn", devices={"core": {"admin_gate": "enforce", "disclosure": "strict", "reason": "production"}},
                  disclosure="standard")
    default_disclosure = {"disclosure": "strict", "disclosure_source": "default"}
    assert gate.modes("lab", value) == {"admin_gate": "warn", "admin_gate_source": "config",
                                       "disclosure": "standard", "disclosure_source": "config"}
    assert gate.modes("core", value) == {"admin_gate": "enforce", "admin_gate_source": "device",
                                        "disclosure": "strict", "disclosure_source": "device"}
    header = modes("warn", header={"admin_gate": "enforce"})
    assert gate.modes("lab", header) == {"admin_gate": "enforce", "admin_gate_source": "header", **default_disclosure}
    with gate.use(value), gate.requested("enforce"):
        assert gate.modes("lab") == {"admin_gate": "enforce", "admin_gate_source": "request",
                                     "disclosure": "standard", "disclosure_source": "config"}
    with pytest.raises(gate.InvalidParameter, match="netops mode set"):
        gate.check_parameter("warn")
    # a missing or malformed input never relaxes: the default (enforce) with config_error
    for broken in (None, {"document": {"schema": "x"}}, {"document": None, "header": {"admin_gate": "warn"}},
                   "text", {"document": {"schema": security_modes.SCHEMA, "admin_gate": "off"}}):
        effective = gate.modes("lab", gate.parse(broken))
        assert effective["admin_gate"] == "enforce" and effective["config_error"], broken
        assert effective["disclosure"] == "strict"


# --- EOS poe: untested with an empty tested_versions ------------------------------------------------------------

def test_eos_gate_reply_matches_released_preview(tmp_path):
    runtime = eos_runtime(tmp_path, poe_device())
    with gate.use(ENFORCE):
        reply = execute.preview(runtime, "lab-ceos", poe("gate-eos-poe-1"))

    # Complete 1.0.23 preview, including the two different views of firmware support.
    remedy = ('operator: netops mode accept-firmware --platform eos --firmware "4.36.1F" '
              '--device lab-ceos --reason "..." | netops mode set --device lab-ceos '
              '--admin-gate warn --reason "..."')
    expected = {
        "result": "refused", "device": "lab-ceos",
        "reasons": ["admin_gate enforce refuses this operation: firmware_support is untested (4.36.1F); " + remedy],
        "reason_codes": ["firmware_not_verified"],
        "reason_details": [{
            "code": "firmware_not_verified", "admin_gate": "enforce", "admin_gate_source": "default",
            "firmware_support": {"status": "untested", "observed": "4.36.1F", "tested_versions": []},
            "remedy": remedy,
        }],
        "platform": "eos", "firmware": "4.36.1F",
        "firmware_support": {"status": "untested", "platform": "Arista EOS", "device_version": "4.36.1F",
                             "model": None, "tested_versions": [], "message": None},
        "table": "interface", "op": "update", "key": "Ethernet12",
        "commands": ["configure terminal", "interface Ethernet12", "poe disabled", "end"],
    }
    assert reply == expected
    assert list(reply) == list(expected)


def test_gate_refusal_preserves_optional_plan_fields_outside_fortinet():
    # Synthetic extra fields exercise the common serializer, independently of EOS planning.
    from types import SimpleNamespace

    device = SimpleNamespace(name="lab-ceos", platform="eos")
    plan = {"platform": "eos", "vdom": "root", "firmware_support": None,
            "batch_steps": [{"table": "interface", "commands": [], "private": "omitted"}]}
    detail = {"firmware_support": {"status": "untested"}, "admin_gate": "enforce", "remedy": "review"}
    reply = execute.gate_refused(device, gate.Refused({"refusal": detail}, plan))
    assert list(reply) == [
        "result", "device", "reasons", "reason_codes", "reason_details", "platform", "vdom", "firmware",
        "firmware_support", "table", "op", "key", "commands", "operations",
    ]
    assert reply["vdom"] == "root"
    assert reply["operations"] == [{"table": "interface", "commands": []}]


def test_eos_poe_field_is_refused_in_enforce_and_passes_in_warn(tmp_path, monkeypatch):
    from netops_admin import plugin_host

    def wrong_family(*args, **kwargs):
        pytest.fail("EOS refusal delegated to Fortinet")

    monkeypatch.setattr(plugin_host.native("admin.gate"), "refused_reply", wrong_family)
    device = poe_device()
    runtime = eos_runtime(tmp_path, device)
    change = poe("gate-eos-poe-1")
    with gate.use(ENFORCE):
        refused = execute.preview(runtime, "lab-ceos", change)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"]
    reason, = refused["reason_details"]
    assert reason["admin_gate"] == "enforce" and reason["admin_gate_source"] == "default"
    assert reason["firmware_support"] == {"status": "untested", "observed": "4.36.1F", "tested_versions": []}
    assert 'accept-firmware --platform eos --firmware "4.36.1F" --device lab-ceos' in reason["remedy"]
    # for information: the support and the proposed commands stay
    assert refused["firmware_support"]["status"] == "untested" and refused["firmware_support"]["tested_versions"] == []
    assert refused["commands"] == ["configure terminal", "interface %s" % PORT, "poe disabled", "end"]
    assert device.applied_blocks == []

    with gate.use(WARN):
        ready = execute.preview(runtime, "lab-ceos", change)
        assert ready["result"] == "ready", ready
        record = execute.apply(runtime, "lab-ceos", change, expected_plan_sha256=ready["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert runtime.store.operation(record["change_id"])["plan"]["security_modes"] == {
        "admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}


def test_apply_in_enforce_refuses_before_the_first_write_and_a_mode_change_is_plan_changed(tmp_path):
    device = poe_device()
    runtime = eos_runtime(tmp_path, device)
    change = poe("gate-eos-poe-2")
    with gate.use(WARN):
        approved = execute.preview(runtime, "lab-ceos", change)["plan_sha256"]
    with gate.use(ENFORCE), pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab-ceos", change, expected_plan_sha256=approved)
    assert caught.value.reason_codes == ["firmware_not_verified"]
    assert caught.value.reason_details[0]["firmware_support"]["status"] == "untested"
    assert device.applied_blocks == [] and runtime.store.operation_for_request("gate-eos-poe-2") is None
    # the operator accepts the build: the gate basis changes, so the plan approved in warn no longer matches
    accepted = accept("4.36.1F", ["lab-ceos"], platform="eos")
    with gate.use(accepted), pytest.raises(Rejected) as changed:
        execute.apply(runtime, "lab-ceos", change, expected_plan_sha256=approved)
    assert changed.value.reason_codes == ["plan_changed"] and device.applied_blocks == []
    with gate.use(accepted):
        preview = execute.preview(runtime, "lab-ceos", change)
        assert preview["result"] == "ready" and preview["plan_sha256"] != approved
        record = execute.apply(runtime, "lab-ceos", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    assert record["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "operator-accepted", "disclosure": "strict"}


# --- FortiOS addrgrp: tested build against an untested build ----------------------------------------------------

def test_fortios_addrgrp_on_the_tested_build_passes_and_an_untested_build_is_refused(tmp_path):
    tested_device = FortiOS768()
    runtime = make_runtime(tmp_path / "tested", tested_device)
    with gate.use(ENFORCE):
        ready = execute.preview(runtime, "lab", addrgrp("gate-addrgrp-1"))
        assert ready["result"] == "ready", ready
        assert ready["firmware_support"]["status"] == "tested"
        assert ready["firmware_support"]["device_version"] == "7.6.8 build3744"
        record = execute.apply(runtime, "lab", addrgrp("gate-addrgrp-1"), expected_plan_sha256=ready["plan_sha256"])
    assert record["result"] == "confirmed"
    assert record["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "tested", "disclosure": "strict"}

    class UntestedGroup(FortiOS767):
        firmware = UNTESTED

    device = UntestedGroup()
    runtime = make_runtime(tmp_path / "untested", device)
    with gate.use(ENFORCE):
        refused = execute.preview(runtime, "lab", addrgrp("gate-addrgrp-2"))
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    support = refused["reason_details"][0]["firmware_support"]
    assert support["status"] == "untested" and support["observed"] == "8.0.0 build0168"
    assert "7.6.8 build3744" in support["tested_versions"]
    assert refused["commands"] and not device.applied_blocks


@pytest.mark.parametrize(("acceptance", "allowed"), [
    (accept("8.0.0 build0168", ["lab"]), True),
    (accept("8.0.0 build0168"), True),                      # all_devices of the platform
    (accept("8.0.0 build0169", ["lab"]), False),            # another build
    (accept("8.0.0 build0168", ["other-fw"]), False),       # another device
    (accept("8.0.0 build0168", ["lab"], platform="eos"), False),
])
def test_accept_firmware_passes_exactly_the_accepted_build(tmp_path, acceptance, allowed):
    device = Untested()
    runtime = make_runtime(tmp_path, device)
    change = request(op="create", key="gate-host", changes={"subnet": "192.0.2.31/32"}, request_id="gate-accept-1")
    with gate.use(acceptance):
        preview = execute.preview(runtime, "lab", change)
        if not allowed:
            assert preview["result"] == "refused" and preview["reason_codes"] == ["firmware_not_verified"]
            assert "gate-host" not in device.addresses
            return
        assert preview["result"] == "ready", preview
        record = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and "gate-host" in device.addresses
    assert record["plan"]["security_modes"]["gate_basis"] == "operator-accepted"
    # the acceptance does not make the build tested: firmware_support stays untested
    assert record["plan"]["firmware_support"]["status"] == "untested"


# --- the way back is never gated --------------------------------------------------------------------------------

def test_undo_of_a_change_made_in_warn_on_untested_firmware_passes_in_enforce(tmp_path):
    device = poe_device()
    runtime = eos_runtime(tmp_path, device)
    change = poe("gate-eos-undo-1")
    with gate.use(WARN):
        preview = execute.preview(runtime, "lab-ceos", change)
        record = execute.apply(runtime, "lab-ceos", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and "poe disabled" in device.interface(PORT)
    with gate.use(ENFORCE):
        back = execute.preview_undo(runtime, record["change_id"], "return the port")
        assert back["result"] == "ready", back
        undone = execute.undo(runtime, record["change_id"], "return the port")
    assert undone["result"] == "confirmed" and "poe disabled" not in device.interface(PORT)
    assert "security_modes" not in undone["plan"]


def test_recover_unblock_and_save_pass_in_enforce_on_untested_firmware(tmp_path):
    device = Untested()
    runtime = make_runtime(tmp_path, device)
    change = request(op="create", key="gate-unknown", changes={"subnet": "192.0.2.32/32"}, request_id="gate-back-1")
    with gate.use(WARN):
        preview = execute.preview(runtime, "lab", change)
        record = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed"
    with gate.use(ENFORCE):
        assert execute.recover(runtime, "lab") == []
        runtime.store.block("lab", record["change_id"], "not persisted")
        assert execute.unblock(runtime, "lab", "operator checked the device") is True
        assert runtime.store.blocked("lab") is None
    # save writes no new content: its kind is never gated, whatever the firmware
    plan = {"op": "save", "firmware_support": {"status": "unknown", "device_version": None, "tested_versions": []}}
    kind = execute._gate_kind(plan, undo=False, enrolling=False, transaction=False, batch=False, scoped=False,
                              action=None)
    assert kind == gate.SAVE and gate.classification(kind) == gate.NOT_GATED


def test_eos_standalone_save_passes_in_enforce(tmp_path):
    from test_eos_eos_system_services import DEVICE, ServiceDevice, make_runtime as services_runtime, save_request

    device = ServiceDevice()
    runtime = services_runtime(tmp_path, device)
    with gate.use(ENFORCE):
        plan = execute.preview(runtime, DEVICE, save_request())
        assert plan["result"] == "ready", plan
        record = execute.apply(runtime, DEVICE, save_request(), expected_plan_sha256=plan["plan_sha256"])
    assert record["result"] == "confirmed"
    assert "security_modes" not in record["plan"]


# --- doctor ------------------------------------------------------------------------------------------------------

def test_doctor_reports_the_mode_and_the_gate_of_each_table(tmp_path):
    runtime = make_runtime(tmp_path, Untested())
    with gate.use(ENFORCE):
        report = readiness.doctor(runtime, "lab")
    assert (report["admin_gate"], report["admin_gate_source"]) == ("enforce", "default")
    assert set(report["gate"]) == set(report["firmware_support"])
    for table, support in report["firmware_support"].items():
        expected = gate.ALLOWED if support["status"] == "tested" else gate.REFUSED
        assert report["gate"][table] == expected, table
    assert gate.REFUSED in report["gate"].values()
    with gate.use(accept("8.0.0 build0168", ["lab"])):
        accepted = readiness.doctor(runtime, "lab")
    assert all(value == gate.ALLOWED for table, value in accepted["gate"].items()
               if accepted["firmware_support"][table]["status"] != "unknown")
    with gate.use(WARN):
        relaxed = readiness.doctor(runtime, "lab")
    assert relaxed["admin_gate"] == "warn" and set(relaxed["gate"].values()) == {gate.ALLOWED}


def test_doctor_without_firmware_reports_unknown_as_refused(tmp_path):
    runtime = make_runtime(tmp_path, FakeFortiOS())
    with gate.use(ENFORCE):
        report = readiness.doctor(runtime, "lab", local=True)
    assert report["firmware"] is None and report["gate"] == {}
    assert report["gate_firmware_unknown"] == gate.REFUSED
    with gate.use(WARN):
        assert readiness.doctor(runtime, "lab", local=True)["gate_firmware_unknown"] == gate.ALLOWED


# --- MCP ---------------------------------------------------------------------------------------------------------

@pytest.fixture
def served(tmp_path, monkeypatch):
    device = Untested()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    return device, runtime


def call(name, arguments, value=None):
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool(name, arguments, raise_on_error=False)
            if result.structured_content is not None:
                return result.structured_content
            text = result.content[0].text
            return json.loads(text[text.index("{"):])

    with mcp_server.security_modes(value):
        return asyncio.run(run())


def mcp_change(**fields):
    body = {"device": "lab", "table": "firewall address", "op": "create", "key": "gate-mcp",
            "changes": {"subnet": "192.0.2.33/32"}, "reason": "gate", "user_request": "add a host",
            "request_id": "gate-mcp-0001"}
    body.update(fields)
    return body


def test_mcp_parameter_declares_only_enforce():
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            return {tool.name: tool.input_schema for tool in await client.list_tools()}
    schemas = asyncio.run(run())
    for name in ("admin_preview", "admin_apply", "admin_schema_preview", "admin_schema_apply"):
        parameter = schemas[name]["properties"]["admin_gate"]
        assert parameter["enum"] == ["enforce"] and "admin_gate" not in schemas[name].get("required", ()), name
    assert schemas["admin_submit"]["properties"]["arguments"]["properties"]["admin_gate"]["enum"] == ["enforce"]


def test_mcp_worker_input_and_the_parameter_only_make_it_stricter(served):
    device, runtime = served
    worker = {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn"}, "error": None, "header": {}}
    ready = call("admin_preview", mcp_change(), worker)
    assert ready["result"] == "ready", ready
    refused = call("admin_preview", mcp_change(admin_gate="enforce"), worker)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_details"][0]["admin_gate_source"] == "request"
    # the apply of the plan approved in warn, with the stricter parameter: refused before any write
    answer = call("admin_apply", mcp_change(expected_plan_sha256=ready["plan_sha256"], admin_gate="enforce"), worker)
    assert answer["result"] == "rejected" and answer["reason_codes"] == ["firmware_not_verified"]
    assert "gate-mcp" not in device.addresses
    # the gateway header is the client's: enforce
    header = dict(worker, header={"admin_gate": "enforce"})
    assert call("admin_preview", mcp_change(), header)["reason_details"][0]["admin_gate_source"] == "header"
    # a call without the input of the gateway runs in the default mode
    assert call("admin_preview", mcp_change(), None)["reason_details"][0]["admin_gate"] == "enforce"
    confirmed = call("admin_apply", mcp_change(expected_plan_sha256=ready["plan_sha256"]), worker)
    assert confirmed["result"] == "confirmed" and "gate-mcp" in device.addresses


@pytest.mark.parametrize("use_header", [False, True])
def test_target_disclosure_changes_the_mcp_approval(served, use_header):
    device, runtime = served
    worker = {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn", "disclosure": "strict",
                           "devices": {"lab": {"disclosure": "standard", "reason": "operator review"}}}}
    preview = call("admin_preview", mcp_change(), worker)
    assert preview["result"] == "ready" and preview["strict_layer"] is None
    arguments = mcp_change(expected_plan_sha256=preview["plan_sha256"])
    changed_modes = (dict(worker, header={"disclosure": "strict"}) if use_header else
                     {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn", "disclosure": "strict"}})
    changed = call("admin_apply", arguments, changed_modes)
    assert changed["result"] == "rejected" and changed["reason_codes"] == ["plan_changed"]
    assert changed["strict_layer"] is None and "gate-mcp" not in device.addresses

    # Approval binds the effective value even if its source changes from the device to the global setting.
    unchanged = {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn", "disclosure": "standard"}}
    confirmed = call("admin_apply", arguments, unchanged)
    assert confirmed["result"] == "confirmed" and confirmed["strict_layer"] is None
    assert "gate-mcp" in device.addresses
    status = call("admin_status", {"change_id": confirmed["change_id"]}, unchanged)
    assert status["strict_layer"] is None
    plan = runtime.store.operation(confirmed["change_id"])["plan"]
    assert plan["plan_sha256"] == preview["plan_sha256"] and plan["security_modes"]["disclosure"] == "standard"


def test_1019_plan_and_journal_are_readable_but_its_preview_needs_renewal(served):
    device, runtime = served
    worker = {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn"}}
    change = parse_request(json.dumps(mcp_change()).encode())
    plans = []
    with gate.use(gate.parse(worker)):
        execute._preview(runtime, "lab", change, plan_out=plans)
    legacy, = plans
    del legacy["target_model"]
    del legacy["security_modes"]["disclosure"]
    legacy["plan_sha256"] = engine.plan_digest(legacy)
    # Preview digest for this request and fake device from the 1.0.19 tree (4de65eb8).
    assert legacy["plan_sha256"] == "ad14484f909a7fa6cd7b44e8f815fbbf2297adb6b195d71266a921f0a4c45138"
    assert engine._read_plan(legacy) is legacy
    refused = call("admin_apply", mcp_change(expected_plan_sha256=legacy["plan_sha256"]), worker)
    assert refused["reason_codes"] == ["plan_changed"] and "gate-mcp" not in device.addresses

    preview = call("admin_preview", mcp_change(), worker)
    applied = call("admin_apply", mcp_change(expected_plan_sha256=preview["plan_sha256"]), worker)
    assert applied["result"] == "confirmed"
    record = runtime.store.operation(applied["change_id"])
    del record["plan"]["target_model"]
    del record["plan"]["security_modes"]["disclosure"]
    record["plan"]["plan_sha256"] = legacy["plan_sha256"]
    runtime.store.save(record)
    status = call("admin_status", {"change_id": applied["change_id"]}, worker)
    assert status["result"] == "confirmed" and status["strict_layer"] is None
    stored = runtime.store.operation(applied["change_id"])
    assert engine._read_plan(stored["plan"])["plan_sha256"] == legacy["plan_sha256"]


@pytest.mark.parametrize("value", ["warn", "standard", "", 1])
def test_mcp_parameter_that_relaxes_is_invalid_params(served, value):
    device, runtime = served
    worker = {"document": {"schema": security_modes.SCHEMA}, "error": None, "header": {}}
    answer = call("admin_submit", {"request_id": "gate-submit-0001", "tool": "admin_preview",
                                   "arguments": mcp_change(admin_gate=value)}, worker)
    assert answer["code"] == -32602 and "netops mode set" in answer["message"]
    assert answer["data"]["field"] == "arguments.admin_gate"
    assert runtime.store.submission("gate-submit-0001") is None
    if isinstance(value, str):
        # a direct call that bypasses the gateway's schema check meets the same refusal in Admin
        direct = call("admin_preview", mcp_change(admin_gate=value), worker)
        assert direct["code"] == -32602 and "netops mode set" in direct["message"]
        assert direct["data"]["field"] == "admin_gate"


def test_admin_submit_runs_the_submitted_tool_with_the_modes_of_the_call(served):
    device, runtime = served
    worker = {"document": {"schema": security_modes.SCHEMA, "admin_gate": "warn"}, "error": None, "header": {}}
    started = call("admin_submit", {"request_id": "gate-submit-0002", "tool": "admin_preview",
                                    "arguments": mcp_change(admin_gate="enforce", request_id="gate-mcp-0002")}, worker)
    assert started["result"] == "accepted", started
    for _ in range(200):
        status = call("admin_status", {"request_id": "gate-submit-0002"}, worker)
        if status.get("status") == "finished":
            break
        asyncio.run(asyncio.sleep(0.05))
    assert status["response"]["result"] == "refused", status
    assert status["response"]["reason_details"][0]["admin_gate_source"] == "request"


# --- enrollment binding ------------------------------------------------------------------------------------------

def _profile_map(files):
    return {name: hashlib.sha256(data).hexdigest() for name, data in files
            if name.endswith(".json") and not name.startswith(("fabric-engine-", "ruckus-zoneflex-"))}


def _map_digest(mapping):
    return hashlib.sha256(json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def test_golden_profile_digest_is_the_one_of_1021():
    from netops_admin.profiles import profile_sources
    current = _profile_map((name, entry.read_bytes()) for name, _, _, entry in profile_sources())
    assert _map_digest(current) == GOLDEN_PROFILES_1021


@pytest.mark.parametrize("value", [ENFORCE, modes("warn", disclosure="standard"), accept("8.0.0 build0167", ["lab"])])
def test_golden_enrollment_binding_is_the_one_of_1021(tmp_path, value):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    target = runtime.config.devices["lab"]
    with gate.use(value):
        assert enrollment.binding(target, ("a",), "8.0.0 build0167", runtime.config) == GOLDEN_ENROLLMENT_1021


# --- operator restores: no gate only for a backup of the same device and the same build --------------------------

@pytest.fixture
def junos_lab(tmp_path, monkeypatch):
    import test_backup_junos_junos_config as junos_config
    from netops_admin import backup_junos

    destination = tmp_path / "private"
    destination.mkdir(mode=0o700)
    monkeypatch.setenv("NETOPS_BACKUP_KEY", "c1" * 32)
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", junos_config.PASSWORD)
    device = junos_config.FakeJunos()
    monkeypatch.setattr(backup_junos.hostkey, "scan", lambda host, port, pin, timeout:
                        junos_config.HOST + " ssh-ed25519 Zml4dHVyZQ==")
    monkeypatch.setattr(backup_junos.ssh, "run_command", device.run_command)
    monkeypatch.setattr(backup_junos.session, "Session", device.session)

    def runs(release):
        """The device runs this Junos release (show version); the measured one is 26.2R1.7 (tested)."""
        monkeypatch.setattr(junos_config, "VERSION", junos_config.VERSION.replace("26.2R1.7", release))

    return junos_config, destination, device, runs


def _junos(capsys, junos_config, *arguments, rc=0):
    assert cli.main(list(arguments)) == rc
    out = capsys.readouterr().out
    assert junos_config.PASSWORD not in out
    return json.loads(out)


def _junos_restore(capsys, junos_config, artifact, confirm=None, rc=0):
    return _junos(capsys, junos_config, "restore-junos", "--host", junos_config.HOST, "--login", "user01",
                  "--ssh-sha256", junos_config.PIN, "--input", str(artifact), "--minutes", "5",
                  *(["--confirm", confirm] if confirm else []), rc=rc)


def _junos_backup(capsys, junos_config, destination):
    flags = ["backup-junos", "--host", junos_config.HOST, "--login", "user01", "--ssh-sha256", junos_config.PIN,
             "--directory", str(destination), "--keep", "3"]
    preview = _junos(capsys, junos_config, *flags)
    return destination / _junos(capsys, junos_config, *flags, "--confirm", preview["plan_sha256"])["artifact"]


def test_junos_restore_of_the_same_build_passes_on_untested_firmware_in_enforce(junos_lab, capsys):
    junos_config, destination, device, runs = junos_lab
    runs("26.2R1.8")
    device.config = device.config.replace("version 26.2R1.7;", "version 26.2R1.8;")
    artifact = _junos_backup(capsys, junos_config, destination)
    device.config = junos_config.canonical(junos_config.with_message(device.config))
    with gate.use(ENFORCE):
        preview = _junos_restore(capsys, junos_config, artifact)
        assert preview["result"] == "ready" and preview["firmware_support"]["status"] == "untested"
        assert "security_modes" not in preview["plan"]
        applied = _junos_restore(capsys, junos_config, artifact, preview["plan_sha256"])
    assert applied["result"] == "confirmed" and applied["changed"] is True
    assert "netops-junos-config-test" not in device.config


def test_junos_restore_of_another_build_is_gated(junos_lab, capsys):
    junos_config, destination, device, runs = junos_lab
    artifact = _junos_backup(capsys, junos_config, destination)      # made on 26.2R1.7
    device.config = junos_config.canonical(junos_config.with_message(device.config))
    changed = device.config
    runs("26.2R1.8")                                                  # the device was upgraded since
    with gate.use(ENFORCE):
        refused = _junos_restore(capsys, junos_config, artifact, rc=cli.EXIT_REJECTED)
    assert refused["result"] == "refused" and "plan_sha256" not in refused and "plan" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["firmware_support"]["observed"] == "26.2R1.8" and refused["configuration_release"] == "26.2R1.7"
    assert "--platform junos" in refused["reason_details"][0]["remedy"]
    with gate.use(WARN):
        approved = _junos_restore(capsys, junos_config, artifact)
    assert approved["plan"]["security_modes"] == {"admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}
    sessions = device.sessions
    with gate.use(ENFORCE):
        rejected = _junos_restore(capsys, junos_config, artifact, approved["plan_sha256"], rc=cli.EXIT_REJECTED)
    assert rejected["reason_codes"] == ["firmware_not_verified"]
    assert device.sessions == sessions and device.config == changed       # nothing written
    # an all_devices acceptance of the running build (the Junos target has no device entry) passes it
    with gate.use(accept("26.2R1.8", platform="junos")):
        preview = _junos_restore(capsys, junos_config, artifact)
        assert preview["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "operator-accepted", "disclosure": "strict"}
        assert _junos_restore(capsys, junos_config, artifact, approved["plan_sha256"],
                              rc=cli.EXIT_REJECTED)["reason_codes"] == ["plan_changed"]
        applied = _junos_restore(capsys, junos_config, artifact, preview["plan_sha256"])
    assert applied["result"] == "confirmed"


@pytest.fixture
def exos_bench(tmp_path, monkeypatch):
    from fake_exos_maintenance import FakeExosBoot, saved_xml
    from test_exos_maintenance import make_runtime as exos_runtime
    from netops_core import api, registry
    backup_exos = registry.layer(api.Family.EXTREME, "adapter.backup_exos")

    switch = FakeExosBoot()
    # the switch runs a build without a measurement (the measured one is 33.7.1.6-patch1-11)
    switch.slots["primary"] = ("33.7.1.6", "patch1-12", "summitX-33.7.1.6-patch1-12.xos", "33.7.1.6-patch1-12")
    lines = list(switch.running) + ['configure vlan DATA description "lab"']
    # real saved files (fixture): the version attribute names only the base release 33.7.1.6
    switch.files["own.cfg"] = (lines, saved_xml(marker="  "))
    switch.files["base-release.cfg"] = (lines, saved_xml(marker="   "))
    monkeypatch.setattr(backup_exos, "read_saved", switch.read_saved)
    runtime = exos_runtime(tmp_path, switch)
    return runtime, runtime.config.devices["sw"], switch


def _admin_saved(runtime, switch, filename):
    """exos-save of Admin on this switch: the selected file is recorded with System MAC and the running build."""
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    selected = switch.config_selected
    switch.config_selected = filename
    assert exos_restore.record_save(runtime, "sw", switch, filename) is True
    switch.config_selected = selected


def test_exos_restore_of_the_own_save_on_the_same_build_is_not_gated(exos_bench):
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    runtime, device, switch = exos_bench
    _admin_saved(runtime, switch, "own.cfg")                  # saved by Admin on 33.7.1.6-patch1-12
    points = runtime.store.exos_restore_points("sw")
    assert [(point["file"], point["build"], point["system_mac"]) for point in points] == [
        ("own.cfg", "33.7.1.6-patch1-12", "00:00:5e:00:53:67")]
    with gate.use(ENFORCE):
        preview = exos_restore.run(runtime, device, "own.cfg")
        assert preview["result"] == "ready" and preview["firmware_support"]["status"] == "untested"
        assert preview["saved"]["version"] == "33.7.1.6"          # the file names the base release only
        assert preview["saved"]["admin_saved_build"] == "33.7.1.6-patch1-12"
        assert "security_modes" not in preview["plan"]
        done = exos_restore.run(runtime, device, "own.cfg", confirm=preview["plan_sha256"])
    assert done["result"] == "confirmed" and switch.config_selected == "own.cfg"


def test_exos_restore_of_a_file_admin_did_not_save_is_gated(exos_bench):
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    runtime, device, switch = exos_bench
    _admin_saved(runtime, switch, "own.cfg")
    with gate.use(ENFORCE):
        refused = exos_restore.run(runtime, device, "base-release.cfg")
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["saved"]["admin_saved_build"] is None
    assert refused["commands"] == ["use configuration base-release"]
    assert refused["firmware_support"]["observed"] == "33.7.1.6-patch1-12"
    with gate.use(WARN):
        approved = exos_restore.run(runtime, device, "base-release.cfg")
    assert approved["result"] == "ready"
    assert approved["plan"]["security_modes"] == {"admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}
    with gate.use(ENFORCE), pytest.raises(Rejected) as caught:
        exos_restore.run(runtime, device, "base-release.cfg", confirm=approved["plan_sha256"])
    assert caught.value.reason_codes == ["firmware_not_verified"]
    assert switch.config_selected == "site-a.cfg"
    with gate.use(WARN):
        done = exos_restore.run(runtime, device, "base-release.cfg", confirm=approved["plan_sha256"])
    assert done["result"] == "confirmed" and switch.config_selected == "base-release.cfg"


def test_exos_restore_of_a_save_of_another_switch_of_the_same_model_is_gated(exos_bench):
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    runtime, device, switch = exos_bench
    _admin_saved(runtime, switch, "own.cfg")
    # the same file, the same model and build, but another unit answers at this device entry
    switch.system_mac = "00:00:5E:00:53:68"
    with gate.use(ENFORCE):
        refused = exos_restore.run(runtime, device, "own.cfg")
    assert refused["result"] == "refused" and refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["saved"]["admin_saved_build"] is None


def test_exos_restore_of_the_own_save_of_another_build_is_gated(exos_bench):
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    runtime, device, switch = exos_bench
    _admin_saved(runtime, switch, "own.cfg")                  # saved on 33.7.1.6-patch1-12
    switch.slots["primary"] = ("33.7.1.6", "patch1-13", "summitX-33.7.1.6-patch1-13.xos", "33.7.1.6-patch1-13")
    with gate.use(ENFORCE):
        refused = exos_restore.run(runtime, device, "own.cfg")
    assert refused["result"] == "refused" and refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["saved"]["admin_saved_build"] == "33.7.1.6-patch1-12"
    assert refused["firmware_support"]["observed"] == "33.7.1.6-patch1-13"


def test_exos_automatic_save_of_a_confirmed_change_records_the_restore_point(exos_bench):
    """The save of a confirmed change (execute._persist: `save configuration` answered y through the production
    transport) writes the selected file as exos-save does; a restore of that file on the same build is not gated."""
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    runtime, device, switch = exos_bench
    Path(runtime.config.audit_file).parent.mkdir(parents=True, exist_ok=True)          # the audit of the change flow
    switch.running.append('configure vlan DATA description "confirmed change"')     # the confirmed change runs
    switch.unsaved = True
    with gate.use(ENFORCE):
        assert exos_restore.run(runtime, device, "site-a.cfg")["reason_codes"] == ["firmware_not_verified"]
    record = {"change_id": "c" * 32, "device": "sw", "hostname": switch.hostname,
              "plan": {"platform": "exos", "table": "vlan", execute.EXOS_SAVE_MODE: execute.EXOS_SAVED}}
    assert execute._persist(runtime, exec_exos, switch, record) is True
    assert [step["step"] for step in record["steps"]] == ["configuration_saved"]
    assert switch.saves == 1 and not switch.unsaved and switch.files["site-a.cfg"][0] == switch.running
    points = runtime.store.exos_restore_points("sw")
    assert [(point["file"], point["build"], point["system_mac"]) for point in points] == [
        ("site-a.cfg", "33.7.1.6-patch1-12", "00:00:5e:00:53:67")]
    with gate.use(ENFORCE):
        preview = exos_restore.run(runtime, device, "site-a.cfg")
    assert preview["result"] == "ready" and preview["firmware_support"]["status"] == "untested"
    assert preview["saved"]["admin_saved_build"] == "33.7.1.6-patch1-12" and "security_modes" not in preview["plan"]
    # a running-configuration-only change saves nothing and records nothing
    record = {"change_id": "d" * 32, "device": "sw", "hostname": switch.hostname,
              "plan": {"platform": "exos", "table": "vlan", execute.EXOS_SAVE_MODE: execute.EXOS_RUNNING_ONLY}}
    assert execute._persist(runtime, exec_exos, switch, record) is True
    assert switch.saves == 1 and len(runtime.store.exos_restore_points("sw")) == 1


def test_exos_save_record_needs_the_selected_file_and_the_switch_identity(exos_bench):
    from netops_admin import plugin_host
    exos_restore = plugin_host.xt_layer("adapter.exos_restore")

    runtime, _device, switch = exos_bench
    assert exos_restore.record_save(runtime, "sw", switch, "own.cfg") is False     # own.cfg is not selected
    switch.system_type = "X435-8P-4S"                                              # the file is of another model
    switch.config_selected = "own.cfg"
    assert exos_restore.record_save(runtime, "sw", switch, "own.cfg") is False
    assert runtime.store.exos_restore_points("sw") == []


def test_exos_maintenance_runs_the_gate_in_preview_and_before_the_write(exos_bench):
    from netops_admin import plugin_host
    exos_maintenance = plugin_host.xt_layer("adapter.exos_maintenance")

    runtime, device, switch = exos_bench
    options = dict(server="192.0.2.50", image="summitX-33.7.1.6-patch1-11.xos", version="33.7.1.6-patch1-11")
    with gate.use(ENFORCE):
        assert exos_maintenance.run(runtime, device, "status")["result"] == "read"     # a read is not gated
        refused = exos_maintenance.run(runtime, device, "download", **options)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"] and refused["commands"][0].startswith("download image")
    slots = dict(switch.slots)
    with gate.use(WARN):
        approved = exos_maintenance.run(runtime, device, "download", **options)
    assert approved["result"] == "ready"
    assert approved["plan"]["security_modes"] == {"admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}
    with gate.use(ENFORCE), pytest.raises(Rejected) as caught:
        exos_maintenance.run(runtime, device, "download", confirm=approved["plan_sha256"], **options)
    assert caught.value.reason_codes == ["firmware_not_verified"] and switch.slots == slots
    switch.download_installs = ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11")
    with gate.use(accept("33.7.1.6-patch1-12", ["sw"], platform="exos")):
        accepted = exos_maintenance.run(runtime, device, "download", **options)
        assert accepted["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "operator-accepted", "disclosure": "strict"}
        with pytest.raises(Rejected) as changed:
            exos_maintenance.run(runtime, device, "download", confirm=approved["plan_sha256"], **options)
        assert changed.value.reason_codes == ["plan_changed"] and switch.slots == slots
        done = exos_maintenance.run(runtime, device, "download", confirm=accepted["plan_sha256"], **options)
    assert done["result"] == "confirmed" and switch.slots["secondary"][3] == "33.7.1.6-patch1-11"


# --- certificate import, Ruckus maintenance ----------------------------------------------------------------------

def _certificate(tmp_path):
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "netops-gate-test.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=10))
            .sign(private, hashes.SHA256()))
    cert_path, key_path = tmp_path / "certificate.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    key_path.chmod(0o600)
    return cert_path, key_path


def test_certificate_import_runs_the_gate_in_preview_and_before_the_upload(tmp_path, monkeypatch):
    from contextlib import contextmanager

    import test_fortiadc_adc_routing as adc
    from netops_admin import fortinet_execution as importer

    wire, runtime = adc.setup_runtime(tmp_path)
    device = runtime.config.devices["adc"]
    data = json.loads((adc.FIXTURES / "rest.json").read_text())
    info = data["platform/info"]["payload"]
    # the measured 7.6.7 build0676 is tested; the device here runs another build
    info["firmwareVersion"] = info["firmwareVersion"].replace("v7.6.7,build0676", "v7.6.8,build0701")
    uploads = []

    class HTTPSWire:
        def read(self, endpoint, **parameters):
            return data[endpoint]["payload"]

        def upload_certificate(self, media_type, body):
            uploads.append(1)
            return 0

    @contextmanager
    def login(_device, credential):
        yield HTTPSWire()

    from netops_admin import plugin_host
    monkeypatch.setattr(plugin_host.native("admin.fortiadc_certificate_import", "fortiadc"), "certificate_https", login)
    cert_path, key_path = _certificate(tmp_path)
    with gate.use(ENFORCE):
        refused = importer.import_certificate(runtime, device, "gate-test", cert_path, key_path)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["firmware_support"]["observed"] == "7.6.8 build0701"
    with gate.use(WARN):
        approved = importer.import_certificate(runtime, device, "gate-test", cert_path, key_path)
    assert approved["result"] == "ready"
    assert approved["security_modes"] == {"admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}
    with gate.use(ENFORCE), pytest.raises(Rejected) as caught:
        importer.import_certificate(runtime, device, "gate-test", cert_path, key_path, approved["plan_sha256"])
    assert caught.value.reason_codes == ["firmware_not_verified"]
    assert uploads == [] and not runtime.store.records()


def test_ruckus_maintenance_runs_the_gate_before_the_restore_is_typed(tmp_path):
    from test_ruckus_e23 import FIRMWARE, FakeRuckusE23, preflight

    target = FakeRuckusE23()
    with gate.use(ENFORCE):
        refused = preflight(target, tmp_path)
    assert refused["result"] == "refused" and "plan_sha256" not in refused
    assert refused["reason_codes"] == ["firmware_not_verified"]
    assert refused["firmware_support"] == {"status": "untested", "observed": FIRMWARE, "tested_versions": []}
    assert refused["commands"] == ["debug", "restore policy 192.0.2.9 approved.bak"]
    with gate.use(WARN):
        approved = preflight(target, tmp_path)
    assert approved["plan"]["security_modes"] == {"admin_gate": "warn", "gate_basis": "not-applied", "disclosure": "strict"}
    with gate.use(ENFORCE), pytest.raises(Rejected) as caught:
        preflight(target, tmp_path, execute=True, confirm=approved["plan_sha256"])
    assert caught.value.reason_codes == ["firmware_not_verified"]
    assert target.sent == [] and target.restored == []
    with gate.use(accept(FIRMWARE, ["ap"], platform="ruckus")):
        accepted = preflight(target, tmp_path)
        assert accepted["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "operator-accepted", "disclosure": "strict"}
        with pytest.raises(Rejected) as changed:
            preflight(target, tmp_path, execute=True, confirm=approved["plan_sha256"])
        assert changed.value.reason_codes == ["ruckus_maintenance_plan_changed"]
    assert target.sent == []


# --- Fabric Engine pair -------------------------------------------------------------------------------------------

def test_fabric_engine_pair_runs_the_gate_and_binds_the_mode(tmp_path, monkeypatch):
    from base64 import b64encode
    from contextlib import contextmanager

    from test_fabric_engine_pair import VIST_VALUES, Lab, Transport
    from netops_admin import config
    from netops_core import hostkey

    lab = Lab("create", None)
    names = ("example-left", "example-right")
    devices = {}
    for index, name in enumerate(names):
        key = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes((index + 1,)) * 32).decode()
        devices[name] = dict(platform="fabric_engine", address=f"192.0.2.{10 + index}",
                             host_key_fingerprint=hostkey.fingerprint_of(key), host_key="ssh-ed25519 " + key,
                             vault=str(tmp_path / "vault.json"), credential="writer", check_credential="checker",
                             firmware="9.3.1.0", safeguard_seconds=300, confirm_margin_seconds=20,
                             fabric_engine_isolated={"virtual-ist": ["global"], "isis": ["global"], "spbm": ["global"],
                                                     "vlan": ["3993"], "interface": ["vlan 3993", "mlt 63"],
                                                     "i-sid": ["399333"], "smlt": ["63"], "mlt": ["63"]})
    cfg = tmp_path / "admin.json"
    cfg.write_text(json.dumps(dict(version=1, state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit.jsonl"),
                                   mcp_undo=True, devices=devices)), encoding="utf-8")

    class Access:
        def __init__(self, device):
            self.index = names.index(device.name)

        @contextmanager
        def fabric_engine_shell(self, *, check=False):
            yield Transport(lab, self.index, check=check)

    runtime = execute.Runtime(config.load_config(cfg), Access, require_export=False)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(cli, "build_runtime", lambda *args, **kwargs: runtime)
    for name in names:
        with redirect_stdout(io.StringIO()):
            assert cli.main(["enroll", "--config", str(cfg), "--device", name, "--fabric-engine"],
                            require_export=False) == 0
    change = VIST_VALUES | {"peer-ip": "198.51.100.1", "peer-system-id": "02ff.0000.0010"}
    body = dict(table="virtual-ist", op="create", key="global",
                peers=[dict(device=names[0], changes=VIST_VALUES), dict(device=names[1], changes=change)],
                reason="Test paired ACLI run", user_request="Create a virtual IST pair", request_id="gate-pair",
                endpoint_impact="global")
    with gate.use(ENFORCE):
        preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    assert preview["result"] == "ready", preview
    assert preview["plan"]["security_modes"] == [{"admin_gate": "enforce", "gate_basis": "tested", "disclosure": "strict"}] * 2
    # the mode changes between preview and apply (enforce -> warn): plan_changed, nothing written
    with gate.use(WARN):
        changed = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert changed["reason_codes"] == ["plan_changed"] and lab.writes == [0, 0]
    assert runtime.store.operation_for_request("gate-pair") is None
    with gate.use(ENFORCE):
        preview = mcp_server.admin_fabric_engine_pair_preview(**body)
        applied = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    assert lab.writes == [1, 1]


def test_fabric_engine_pair_gate_refuses_an_unverified_peer_and_never_the_undo():
    from types import SimpleNamespace

    from netops_admin import plugin_host

    pair = plugin_host.xt_layer("plan.fabric_engine_pair")

    def peer(name, status):
        support = {"status": status, "platform": "Fabric Engine", "device_version": "FEGNS9.9.9.9.0.GA",
                   "model": "5520-24T", "tested_versions": ["FEGNS3.9.3.1.0.GA"], "message": None}
        return SimpleNamespace(device=SimpleNamespace(name=name), proof=SimpleNamespace(firmware_support=lambda: support))

    peers = [peer("left", "tested"), peer("right", "untested")]
    with gate.use(ENFORCE):
        with pytest.raises(gate.Refused) as preview:
            pair.gate_peers(peers, undo=False, preview=True)
        assert preview.value.reason_details[0]["firmware_support"]["observed"] == "FEGNS9.9.9.9.0.GA"
        with pytest.raises(Rejected) as apply:
            pair.gate_peers(peers, undo=False, preview=False)
        assert apply.value.reason_codes == ["firmware_not_verified"]
        assert pair.gate_peers(peers, undo=True, preview=False) is None
    with gate.use(accept("FEGNS9.9.9.9.0.GA", ["right"], platform="fabric_engine")):
        assert pair.gate_peers(peers, undo=False, preview=True) == [
            {"admin_gate": "enforce", "gate_basis": "tested", "disclosure": "strict"},
            {"admin_gate": "enforce", "gate_basis": "operator-accepted", "disclosure": "strict"}]


# --- doctor: operations with a firmware support of their own ---------------------------------------------------

def test_doctor_reports_the_gate_of_each_operation_with_its_own_firmware_support(tmp_path):
    from netops_core.plugins.ft.plan import fortios, fortios_lease

    runtime = make_runtime(tmp_path, FakeFortiOS())                    # 8.0.0 build0167
    with gate.use(ENFORCE):
        report = readiness.doctor(runtime, "lab")
    poe_status = fortios.SWITCH_PORT + " poe-status"
    lease = "clear " + fortios_lease.TABLE
    operations = report["gate_operations"]
    assert operations[poe_status] == gate.REFUSED                       # no live measurement of the field
    assert operations[fortios.SWITCH_PORT + " allowed-vlans-all"] == gate.REFUSED
    assert operations[lease] == gate.REFUSED                            # measured on 7.6.8 build3744 only
    assert gate.ALLOWED in report["gate"].values()                     # while tables of this build pass
    with gate.use(accept("8.0.0 build0167", ["lab"])):
        accepted = readiness.doctor(runtime, "lab")["gate_operations"]
    assert accepted[poe_status] == accepted[lease] == gate.ALLOWED
    with gate.use(WARN):
        assert set(readiness.doctor(runtime, "lab")["gate_operations"].values()) == {gate.ALLOWED}


def test_doctor_operations_of_junos_name_the_ipv6_static_route_apart():
    from netops_admin import engine

    # the pipeline gives a route key with ":" a firmware support of its own (no live IPv6 run)
    assert engine.unmeasured_key("junos", "static-route", "2001:db8:139:1::/64")
    assert not engine.unmeasured_key("junos", "static-route", "198.51.100.0/24")
    operations = readiness.gate_operations("junos", "26.2R1.7")
    kind, support = operations["static-route ipv6"]
    assert kind == gate.CHANGE and support["status"] == "untested" and support["tested_versions"] == []
    table = readiness.firmware_support(next(profile for table, profile in readiness._profiles("junos")
                                            if table == "static-route"), "26.2R1.7")
    assert table["status"] == "tested"
    with gate.use(ENFORCE):
        report = gate.doctor("junos", "lab-junos", "26.2R1.7", {"static-route": table}, operations)
    assert report["gate"]["static-route"] == gate.ALLOWED                # an IPv4 route passes on this build
    assert report["gate_operations"]["static-route ipv6"] == gate.REFUSED   # an IPv6 route does not
    with gate.use(accept("26.2R1.7", ["lab-junos"], platform="junos")):
        accepted = gate.doctor("junos", "lab-junos", "26.2R1.7", {"static-route": table}, operations)
    assert accepted["gate_operations"]["static-route ipv6"] == gate.ALLOWED


def test_doctor_operations_of_eos_name_the_poe_field_one_shot_actions_and_the_scoped_clear():
    operations = readiness.gate_operations("eos", "4.36.1F")
    kind, support = operations["interface poe"]
    assert kind == gate.CHANGE and support["status"] == "untested" and support["tested_versions"] == []
    oneshots = {name: value for name, value in operations.items() if value[0] == gate.ONESHOT}
    assert any(name.endswith("port-bounce") for name in oneshots) and any(name.endswith("poe-cycle")
                                                                          for name in oneshots), sorted(operations)
    assert operations["clear"][0] == gate.CLEAR and operations["clear"][1]["status"] == "tested"
    with gate.use(ENFORCE):
        report = gate.doctor("eos", "lab-ceos", "4.36.1F", {}, operations)
    assert report["gate_operations"]["interface poe"] == gate.REFUSED
    assert report["gate_operations"]["clear"] == gate.ALLOWED
