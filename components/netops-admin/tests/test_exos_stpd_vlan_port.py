"""Replay explicit STPD port membership through the public Admin interfaces."""

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import api_declarations
from fastmcp import Client, FastMCP

from netops import gateway, worker
from netops_admin import cli, config, mcp_server, plugin_host
from netops_admin.errors import Rejected
from netops_core import security_modes
from test_exos_switch_aggregation import Links
from test_exos_switch_vlan_admin import args, audit_policy, setup
from test_mcp_server import call

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

exos_g44 = plugin_host.xt_layer("plan.exos_g44")


FIXTURES = Path(__file__).parent / "fixtures" / "exos_stpd_vlan_port"
HELPER = FIXTURES.parents[3] / "netops-helper/tests/fixtures/real/exos/x440g2-12p-10g4_33.7.1.6_2"
TABLE, KEY = exos_g44.STP_BINDING, "host01:host02:10"
BUILD = "33.7.1.6-patch1-11"
ADD = "configure stpd host01 add vlan host02 ports 10 dot1d"
DELETE = "configure stpd host01 delete vlan host02 ports 10"
MODE = "configure stpd host01 ports mode dot1d 10"
TAG = "configure stpd host01 tag 3921"


def reading(name):
    return (FIXTURES / f"{name}.txt").read_text()


def request(op):
    return args(TABLE, {"mode": "dot1d"} if op == "create" else {}, KEY, op=op,
                request_id=f"explicit-stpd-binding-{op}")


@pytest.fixture
def proxy_call(monkeypatch, tmp_path):
    async def transport(role, message):
        assert role == "admin" and message["action"] == "call"
        with mcp_server.security_modes(message.get("security_modes")):
            output = await mcp_server.mcp.call_tool(message["name"], message["arguments"])
        return {"result": await worker._worker_result(output, tmp_path)}

    monkeypatch.setattr(gateway, "rpc", transport)

    async def run(name, arguments, accepted):
        server = FastMCP("test NetOps gateway")
        role_tool = await mcp_server.mcp.get_tool(name)
        server.add_tool(gateway.RemoteTool(name=name, role="admin", parameters=role_tool.parameters))
        document = {"schema": security_modes.SCHEMA}
        if accepted:
            document[security_modes.ACCEPT_KEY] = [
                {"platform": "exos", "firmware": BUILD, "devices": ["sw"],
                 "reason": "Exercise an unmeasured profile", "accepted": "2026-12-10"}]
        token = gateway.ADMIN_SECURITY_MODES.set({"document": document})
        try:
            async with Client(server) as client:
                result = await client.call_tool(name, arguments, raise_on_error=False)
                return result.structured_content or json.loads(result.content[0].text)
        finally:
            gateway.ADMIN_SECURITY_MODES.reset(token)

    return lambda name, arguments, accepted=True: asyncio.run(run(name, arguments, accepted))


class BindingSwitch(Links):
    def __init__(self, *, bound=False, other_port=False):
        super().__init__()
        self.vlans["host02"] = {"tag": "3921"}
        self.bound = bound
        self.other_port = other_port
        self.extra_stp = []
        self.root_port = False
        self.port_fault = None

    def snapshot(self):
        ports = "10-11" if self.other_port else "10"
        return super().snapshot().replace("# Module ems configuration.",
                                         f"configure vlan host02 add ports {ports} untagged\n"
                                         "# Module ems configuration.")

    def answer(self, command):
        if command == "show version":
            return (HELPER / "version.txt").read_text()
        return super().answer(command)

    def stp_module(self):
        ports = [port for port, bound in (("10", self.bound), ("11", self.other_port)) if bound]
        lines = [line for line in reading("configuration-stp").splitlines()
                 if " add vlan " not in line and line != MODE and (ports or line != TAG)]
        if ports:
            lines[5:5] = [ADD.replace("ports 10", "ports " + ",".join(ports)),
                          MODE.replace("dot1d 10", "dot1d " + ",".join(ports))]
        return "\n".join(lines + self.extra_stp) + "\n"

    def check_query(self, command):
        if command == "show stpd":
            summary = reading("summary")
            return summary.replace("-------       0", "10            4", 1) if self.root_port else summary
        if command == "show stpd host01":
            ports = [port for port, bound in (("10", self.bound), ("11", self.other_port)) if bound]
            if not ports:
                # The helper capture proves the empty-domain layout. Use the
                # selected domain's identity and mode from the populated capture.
                empty = (HELPER / "stp_detail.txt").read_text()
                domain = reading("domain")
                return re.sub(r"(?m)^(?:Ports:|Participating Vlans:).*",
                              lambda match: next(line for line in empty.splitlines()
                                                 if line.startswith(match[0].split(":")[0] + ":")),
                              domain.replace("Number of Ports: 1", "Number of Ports: 0").replace(
                                  "802.1Q Tag: 3921", "802.1Q Tag: (none)"))
            return reading("domain").replace("Number of Ports: 1", f"Number of Ports: {len(ports)}").replace(
                "Ports: 10", "Ports: " + ",".join(ports))
        if command == "show stpd host01 ports":
            if not self.bound and not self.other_port:
                return (HELPER / "stp_ports.txt").read_text()
            lines = reading("ports").splitlines()
            row = lines[1]
            rows = ([row] if self.bound else []) + ([row.replace("10 ", "11 ", 1)] if self.other_port else [])
            if self.port_fault == "duplicate":
                rows = [row, row]
            if self.port_fault == "truncated":
                return lines[0] + "\n"
            return "\n".join([lines[0], *rows, *lines[2:]]).replace(
                "Total Ports: 1", f"Total Ports: {len(rows)}")
        if command == "show stpd host01 ports 10 detail":
            assert self.bound
            detail = reading("port-detail")
            return detail.replace("Vlans: host02", "Vlans: host02,DATA") if self.port_fault == "vlan" else detail
        return super().check_query(command)

    def _command(self, words, automatic):
        if words in (ADD.split(), DELETE.split()):
            target = words[3] == "add"
            assert self.bound != target
            self.bound, self.unsaved = target, True
            return True
        return super()._command(words, automatic)


@pytest.mark.parametrize("op", ["create", "delete"])
@pytest.mark.parametrize("other_port", [False, True])
def test_approved_apply_and_undo_preserve_domain_vlan_and_other_ports(monkeypatch, tmp_path, proxy_call, op, other_port):
    switch = BindingSwitch(bound=op == "delete", other_port=other_port)
    runtime = setup(monkeypatch, tmp_path, switch, firmware=BUILD)
    before = switch.snapshot()
    body = request(op)
    rejected = proxy_call("admin_apply", body)
    assert rejected["reason_codes"] == ["plan_changed"] and not switch.applied_blocks
    # the build has live Admin evidence (live_admin_builds.BUILDS): admin_gate enforce passes without an acceptance
    unaccepted = proxy_call("admin_preview", body, accepted=False)
    assert unaccepted["result"] == "ready" and unaccepted["firmware_support"]["status"] == "tested", unaccepted
    assert not switch.applied_blocks
    preview = proxy_call("admin_preview", body)
    assert preview["result"] == "ready" and switch.snapshot() == before and not switch.applied_blocks, preview
    command, inverse = (ADD, DELETE) if op == "create" else (DELETE, ADD)
    assert preview["commands"] == [command]
    assert preview["inverse_commands"] == 1
    assert preview["exos_save_mode"] == "running-configuration-only"
    assert preview["firmware_support"]["status"] == "tested"
    assert preview["firmware_support"]["tested_versions"] == [BUILD]
    applied = proxy_call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert applied["result"] == "confirmed", applied
    assert applied["steps"][-1] == "running_configuration_only" and switch.saves == 0
    saved = runtime.store.operation(applied["change_id"])["plan"]
    assert saved["inverse"] == [inverse]
    assert saved["security_modes"]["gate_basis"] == "tested"
    assert switch.other_port == other_port
    assert switch.bound == (op == "create") and switch.snapshot() != before
    assert (TAG in switch.snapshot()) == (switch.bound or other_port)
    undo_request = {"change_id": applied["change_id"], "reason": "restore STPD membership"}
    undo_preview = proxy_call("admin_undo_preview", undo_request)
    assert undo_preview["result"] == "ready", undo_preview
    assert undo_preview["commands"] == [inverse]
    undone = proxy_call("admin_undo", dict(undo_request, expected_plan_sha256=undo_preview["plan_sha256"]))
    assert undone["result"] == "confirmed", undone
    assert switch.snapshot() == before and not switch.profiles and not switch.timers
    assert switch.saves == 0 and runtime.store.blocked("sw") is None


def test_stpd_readback_uses_inventory_beyond_the_target_port():
    switch = BindingSwitch(bound=True, other_port=True)
    plan = {"table": TABLE, "key": KEY, "ports": ["10"]}
    assert exec_exos.observe(switch, plan) == {"mode": "dot1d"}


def test_stpd_binding_on_a_build_without_live_evidence_needs_an_acceptance(monkeypatch, tmp_path, proxy_call):
    """Only 33.7.1.6-patch1-11 (X440G2-12p-10G4) has live Admin evidence of the binding: another build stays
    untested with no tested versions and admin_gate enforce refuses it without an accepted build."""
    other = "33.7.1.6-patch1-12"
    switch = BindingSwitch()
    shown = switch.answer("show version")
    assert BUILD in shown
    monkeypatch.setattr(switch, "answer", lambda command, answer=switch.answer: (
        shown.replace(BUILD, other) if command == "show version" else answer(command)))
    setup(monkeypatch, tmp_path, switch, firmware=other)
    refused = proxy_call("admin_preview", request("create"), accepted=False)
    assert refused["reason_codes"] == ["firmware_not_verified"], refused
    support = refused["reason_details"][0]["firmware_support"]
    assert support["status"] == "untested" and support["tested_versions"] == [], support
    assert not switch.applied_blocks


@pytest.mark.parametrize("op", ["create", "delete"])
def test_stpd_binding_preview_accepts_vlan_name_with_different_case(monkeypatch, tmp_path, proxy_call, op):
    switch = BindingSwitch(bound=op == "delete")
    snapshot = switch.snapshot().replace("create vlan host02", "create vlan HOST02").replace(
        "configure vlan host02", "configure vlan HOST02")
    monkeypatch.setattr(switch, "snapshot", lambda: snapshot)
    setup(monkeypatch, tmp_path, switch, firmware=BUILD)
    preview = proxy_call("admin_preview", request(op))
    assert preview["result"] == "ready", preview
    assert preview["commands"] == [ADD if op == "create" else DELETE]
    assert not switch.applied_blocks


def test_link_readback_timeout_is_only_translated_for_stpd_bindings(monkeypatch):
    switch = BindingSwitch(bound=True)

    def timeout(*_args):
        raise TimeoutError

    monkeypatch.setattr(switch, "check_query", timeout)
    monkeypatch.setattr(switch, "check_query_status", timeout)
    with pytest.raises(Rejected) as refused:
        exec_exos.observe(switch, {"table": TABLE, "key": KEY, "ports": ["10"]})
    assert refused.value.reason_codes == ["port_usage_unreadable"]
    with pytest.raises(TimeoutError):
        exec_exos.observe(switch, {"table": exos_g44.STPD, "key": "host01"})


def test_link_precheck_timeout_is_only_translated_for_stpd_bindings(monkeypatch):
    switch = BindingSwitch(bound=True)
    device = SimpleNamespace(audit_policy={}, protected={})
    snapshot = switch.snapshot()

    def timeout(command):
        assert command in ("show mlag peer", "show stpd host01")
        raise TimeoutError

    monkeypatch.setattr(switch, "check_query_status", timeout)
    monkeypatch.setattr(switch, "check_query", timeout)
    plan = {"firmware": BUILD, "ports": ["10"], "table": TABLE, "key": KEY,
            "predicted": {"before": {"mode": "dot1d"}, "after": None}}
    with pytest.raises(Rejected) as refused:
        exec_exos._link_prechecks(switch, device, plan, snapshot)
    assert refused.value.reason_codes == ["port_usage_unreadable"]

    plan.update(table=exos_g44.STPD, key="host01", predicted={"before": {}, "after": {"priority": "4096"}})
    with pytest.raises(TimeoutError):
        exec_exos._link_prechecks(switch, device, plan, snapshot)


@pytest.mark.parametrize("op", ["create", "delete"])
def test_upm_expiry_restores_the_original_configuration(monkeypatch, tmp_path, op):
    switch = BindingSwitch(bound=op == "delete")
    setup(monkeypatch, tmp_path, switch)
    before = switch.snapshot()

    def expire(fake, lines):
        if any(isinstance(line, str) and line.startswith("delete upm timer") for line in lines):
            fake.advance(300)

    switch.on_apply = expire
    body = request(op)
    preview = call("admin_preview", body)
    assert preview["result"] == "ready", preview
    result = call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert result["result"] == "reverted" and switch.history, result
    assert switch.snapshot() == before
    assert not switch.profiles and not switch.timers and switch.saves == 0


@pytest.mark.parametrize(("extra", "fault", "reason"), [
    ("enable stpd host01 auto-bind vlan host02", None, "exos_stpd_binding_scope"),
    (ADD, None, "exos_stpd_binding_scope"),
    ("configure stpd host01 ports cost 30000 10", None, "exos_stpd_binding_scope"),
    ("configure stpd host01 ports bpdu-restrict enable 10 recovery-timeout 60", None, "exos_stpd_binding_scope"),
    ("enable stpd host01 ports edge-safeguard 10 bpdu-restrict recovery-timeout 60", None, "exos_stpd_binding_scope"),
    ("configure stpd host01 tag 3920", None, "exos_stpd_binding_scope"),
    (None, "vlan", "exos_stpd_binding_scope"),
    (None, "duplicate", "port_usage_unreadable"),
    (None, "truncated", "port_usage_unreadable"),
])
def test_automatic_overlapping_or_incomplete_state_refuses_before_write(monkeypatch, tmp_path, extra, fault, reason):
    switch = BindingSwitch(bound=True)
    if extra:
        switch.extra_stp.append(extra)
    switch.port_fault = fault
    setup(monkeypatch, tmp_path, switch)
    refused = call("admin_preview", request("delete"))
    assert refused["reason_codes"] == [reason], refused
    assert not switch.applied_blocks


@pytest.mark.parametrize(("protection", "reason"), [
    ("port", "port_protected"),
    ("vlan", "port_protected"),
    ("management", "port_management_vlan"),
    ("root", "port_spanning_tree_root"),
    ("uplink", "port_uplink"),
    ("lag", "port_lag_member"),
])
def test_g44_protections_refuse_before_write(monkeypatch, tmp_path, protection, reason):
    switch = BindingSwitch()
    switch.root_port = protection == "root"
    switch.active_stp_port = protection == "uplink"
    if protection == "lag":
        switch.extra_stp.append("enable sharing 10 grouping 10-11 lacp")
    protected = {"port": {"ports": ["10"]}, "vlan": {"vlan": ["host02"]}}
    runtime = setup(monkeypatch, tmp_path, switch, protected=protected.get(protection))
    if protection == "management":
        audit_policy(runtime, switch, management_vlans=["host02"])
    refused = call("admin_preview", request("create"))
    assert refused["reason_codes"] == [reason], refused
    assert not switch.applied_blocks


def test_cli_preview_resolves_the_same_profile(monkeypatch, tmp_path, capsys):
    switch = BindingSwitch()
    runtime = setup(monkeypatch, tmp_path, switch)
    monkeypatch.setattr(config, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config: runtime)
    path = tmp_path / "request.json"
    path.write_text(json.dumps(request("create")))
    rc = cli.main(["preview", "--device", "sw", "--config", "unused.json", "--request", str(path)])
    result = json.loads(capsys.readouterr().out)
    assert rc == 0 and result["commands"] == [ADD], result
    assert not switch.applied_blocks


EXPECTED_TOOLS = ("admin_preview", "admin_apply", "admin_undo_preview", "admin_undo")


def test_profile_matches_the_api_change_declaration():
    from netops_admin import profiles
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    profile = profiles.find_profile("exos", TABLE, "33.7.1.6")
    assert profile.key_pattern.fullmatch(KEY)
    assert TABLE in exec_exos.RUNNING_ONLY
    # Mandatory: the declarations are part of the image and of the source, an absent one fails.
    entry = api_declarations.latest_profile_entry("exos/stpd-vlan-port")
    api_declarations.check_profile_declaration(entry, profile, EXPECTED_TOOLS, mcp_server.published_tool_names())


def declared_entry():
    from netops_admin import profiles

    profile = profiles.find_profile("exos", TABLE, "33.7.1.6")
    return json.loads(json.dumps(api_declarations.latest_profile_entry("exos/stpd-vlan-port"))), profile


def test_declaration_comparison_ignores_key_order():
    entry, profile = declared_entry()
    reordered = {key: entry[key] for key in reversed(list(entry))}
    reordered["operations"] = {op: dict(reversed(list(values.items()))) for op, values in reversed(list(entry["operations"].items()))}
    reordered["tools"] = list(reversed(entry["tools"]))
    api_declarations.check_profile_declaration(reordered, profile, EXPECTED_TOOLS, mcp_server.published_tool_names())


@pytest.mark.parametrize("damage", ["mode", "value", "operation", "dropped-operation", "empty-tools", "one-tool",
                                    "foreign-tool", "unpublished-tool"])
def test_declaration_comparison_fails_on_each_difference(damage):
    entry, profile = declared_entry()
    published = mcp_server.published_tool_names()
    if damage == "mode":
        entry["operations"]["create"] = {"stp-mode": "dot1d"}
    elif damage == "value":
        entry["operations"]["create"]["mode"] = "emistp"
    elif damage == "operation":
        entry["operations"]["update"] = {}
    elif damage == "dropped-operation":
        del entry["operations"]["delete"]
    elif damage == "empty-tools":
        entry["tools"] = []
    elif damage == "one-tool":
        entry["tools"] = entry["tools"][:1]
    elif damage == "foreign-tool":
        entry["tools"] = entry["tools"] + ["admin_doctor"]
    else:
        published = tuple(name for name in published if name != "admin_undo")
    with pytest.raises(AssertionError):
        api_declarations.check_profile_declaration(entry, profile, EXPECTED_TOOLS, published)


def test_missing_declarations_fail_instead_of_passing(tmp_path):
    with pytest.raises(AssertionError):
        api_declarations.latest_profile_entry("exos/stpd-vlan-port", tmp_path)
    (tmp_path / "api-changes-1.0.1-1.0.2.json").write_text(json.dumps({"to": "1.0.2", "changes": [], "admin_profiles": {}}))
    with pytest.raises(AssertionError):
        api_declarations.latest_profile_entry("exos/stpd-vlan-port", tmp_path)
