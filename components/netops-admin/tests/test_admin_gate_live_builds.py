"""admin_gate enforce on the builds with live Admin evidence (1.0.19 fix).

The live matrix of 2026-12-09 refused a port bounce on the home X435 (ExtremeXOS 33.7.1.6-patch1-11) with
firmware_not_verified: the device entry states the full build, the port-bounce profile and the port admin state list
only the release 33.7.1.6, although the bounce on that build has live Admin evidence since 1.0.18
(release/support-evidence.json). firmware_support now takes the union of the tested versions of the operation and
the builds of its live Admin evidence (netops_admin.live_admin_builds); the profile files, an input of the enrollment
binding, stay unchanged (test_admin_gate.py, golden binding digest).

The previews and applies run the real product path (MCP admin_preview/admin_apply, the ExtremeXOS adapter, the gate)
on the simulated switches of the other Admin tests; show version and show switch answer with the real anonymised
captures of the switch (netops-helper/tests/fixtures/real/exos), with SysName and Current Time of the simulation, and
every answer is offered to the Core firmware observation like the real access (access.py) does.
"""
from __future__ import annotations

import asyncio
import json
import re
import runpy
from pathlib import Path

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fake_exos import FakeExos  # noqa: E402
from test_exos_oneshot_endpoints import AP, AP_NEIGHBOR, Port3Switch, X435PoweredSwitch  # noqa: E402
from test_exos_switch_engine import SavedSwitchEngine  # noqa: E402
from test_exos_switch_vlan_admin import args, setup  # noqa: E402
from test_fabric_engine_mcp_workflows import admin, applied_vlan  # noqa: E402,F401  (fixture)

from netops_admin import live_admin_builds, mcp_server, plugin_host  # noqa: E402
from netops_admin.profiles import firmware_support, load_profiles  # noqa: E402
from netops_core import firmware_warnings, security_modes, tested  # noqa: E402

exos = plugin_host.xt_layer("plan.exos")

REAL = Path(__file__).resolve().parents[2] / "netops-helper/tests/fixtures/real/exos"
X4XX = "33.7.1.6-patch1-11"
SWITCH_ENGINE = "33.7.1.6-patch1-32"
# (show version, show switch, build) of the real captures
IDENTITY = {
    "x435": (REAL / "x435-8p-4s_33.7.1.6/version.txt", REAL / "x435-8p-4s_33.7.1.6/switch.txt", X4XX),
    "x440": (REAL / "x440g2-12p-10g4_33.7.1.6/version.txt", REAL / "x440g2-12p-10g4_33.7.1.6/switch.txt", X4XX),
    "4220": (REAL / "switch-engine_33.7.1.6-patch1-32/4220-version.out",
             REAL / "switch-engine_33.7.1.6-patch1-32/4220-switch.out", SWITCH_ENGINE),
    "5320": (REAL / "switch-engine_33.7.1.6-patch1-32/5320-version.out",
             REAL / "switch-engine_33.7.1.6-patch1-32/5320-switch.out", SWITCH_ENGINE),
}
MODELS = {"x435": "X435-8P-4S", "x440": "X440G2-12p-10G4", "4220": "4220-12P-4X-SwitchEngine",
          "5320": "5320-48T-8XE-SwitchEngine"}
# the worker input without a mode: admin_gate enforce from the default, no accepted build
DEFAULT_ENFORCE = {"document": {"schema": security_modes.SCHEMA}, "error": None, "header": {}}


def test_live_switch_engine_builds():
    assert live_admin_builds.X4XX == X4XX
    assert (live_admin_builds.SW5320, live_admin_builds.SW4220) == (
        (MODELS["5320"], SWITCH_ENGINE), (MODELS["4220"], SWITCH_ENGINE))


def test_another_patched_connection_build_does_not_change_live_admin_evidence(monkeypatch):
    class OtherBuild(str):
        purpose = "connection-only"

    extra = OtherBuild("33.7.1.6-patch1-99")
    firmware = tested.VERIFIED_FIRMWARE
    monkeypatch.setitem(firmware, "exos", (extra, *firmware["exos"]))
    assert tested.device_firmware("exos", extra)["status"] == "tested"

    # Execute the module afresh without replacing the tables used by other tests.
    builds = runpy.run_path(live_admin_builds.__file__)
    assert builds["X4XX"] == X4XX
    assert builds["versions"]("exos", "ports", ()) == (X4XX,)


class RealIdentity:
    """show version and show switch from the real capture of one switch (mixed in before a simulated switch)."""

    def identify(self, switch):
        version, shown, build = IDENTITY[switch]
        self.firmware = build
        self.identity_version = version.read_text()
        self.identity_switch = shown.read_text()
        return self

    def answer(self, command):
        if command not in (exos.QUERY_VERSION, exos.QUERY_SWITCH):
            return super().answer(command)
        self._fire()
        if command == exos.QUERY_VERSION:
            text = self.identity_version
        else:
            text = re.sub(r"(?m)^SysName:.*$", "SysName:          " + self.hostname, self.identity_switch)
            text = re.sub(r"(?m)^Current Time:.*$",
                          "Current Time:     " + self.clock.strftime("%a %b %e %H:%M:%S %Y"), text)
        firmware_warnings.observe_cli("sw", "exos", command, 0, text)
        return text


class X435WithAccessPoint(RealIdentity, X435PoweredSwitch):
    def __init__(self):
        super().__init__(detail=AP, neighbors=(AP_NEIGHBOR,))


class X440WithAccessPoint(RealIdentity, Port3Switch):
    pass


class X435Switch(RealIdentity, FakeExos):
    def __init__(self):
        super().__init__(vr_profile="x435")


class X440Switch(RealIdentity, FakeExos):
    pass


class UniversalSwitch(RealIdentity, SavedSwitchEngine):
    pass


class UniversalWithAccessPoint(RealIdentity, Port3Switch):
    """The simulated switch with an access point on port 3 (as X440WithAccessPoint) and the 4220/5320 identity."""


def call(name, arguments, value=DEFAULT_ENFORCE):
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool(name, arguments, raise_on_error=False)
            if result.structured_content is not None:
                return result.structured_content
            text = result.content[0].text
            return json.loads(text[text.index("{"):])

    with mcp_server.security_modes(value):
        return asyncio.run(run())


def gated(monkeypatch, tmp_path, device, request):
    """Preview and apply in admin_gate enforce (default, nothing accepted); the record of the confirmed change."""
    runtime = setup(monkeypatch, tmp_path, device, firmware=device.firmware)
    preview = call("admin_preview", request)
    assert preview["result"] == "ready", preview
    applied = call("admin_apply", dict(request, expected_plan_sha256=preview["plan_sha256"]))
    assert applied["result"] == "confirmed", applied
    return preview, applied, runtime.store.operation_for_request(request["request_id"])


def bounce(port="3", impact="3"):
    return args("port-bounce", {"admin-state": "disabled"}, key=port, endpoint_impact=impact,
                request_id="gate-fw-bounce")


def test_x435_port_bounce_on_its_verified_build_passes_enforce(monkeypatch, tmp_path):
    """The live case of 2026-12-09: X435-8P-4S with 33.7.1.6-patch1-11 stated in the device entry."""
    device = X435WithAccessPoint().identify("x435")
    preview, applied, record = gated(monkeypatch, tmp_path, device, bounce())
    support = preview["firmware_support"]
    assert support["status"] == "tested" and support["device_version"] == X4XX
    assert X4XX in support["tested_versions"] and support["model"] == MODELS["x435"]
    assert applied["firmware_support"]["status"] == "tested"
    assert record["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "tested", "disclosure": "strict"}
    assert device.applied_blocks == [["disable ports 3"], ["enable ports 3"]]


# (switch, simulated switch, request) of the other operations with live Admin evidence on the build
FIXED = {
    "x440-poe-cycle": ("x440", X440WithAccessPoint,
                       lambda: args("poe-cycle", {"admin-state": "disabled"}, key="3", endpoint_impact="3",
                                    request_id="gate-fw-poe")),
    "x440-port-bounce": ("x440", X440WithAccessPoint, bounce),
    "x440-vlan-create": ("x440", X440Switch,
                         lambda: args("vlan", {"tag": 3999}, key="gate-vlan", op="create", request_id="gate-fw-vlan")),
    "x435-port-admin-state": ("x435", X435Switch,
                              lambda: args("ports", {"admin-state": "disabled"}, request_id="gate-fw-ports")),
    "4220-port-bounce": ("4220", UniversalWithAccessPoint, bounce),
    "4220-vlan-create": ("4220", UniversalSwitch,
                         lambda: args("vlan", {"tag": 3999}, key="gate-vlan", op="create",
                                      request_id="gate-fw-4220-vlan")),
}


@pytest.mark.parametrize("case", sorted(FIXED))
def test_operation_with_live_admin_evidence_passes_enforce(monkeypatch, tmp_path, case):
    switch, kind, request = FIXED[case]
    device = kind("4220") if kind is UniversalSwitch else kind()
    device.identify(switch)
    preview, applied, record = gated(monkeypatch, tmp_path, device, request())
    support = preview["firmware_support"]
    assert support["status"] == "tested", support
    assert support["device_version"] == IDENTITY[switch][2] and support["model"] == MODELS[switch]
    assert applied["firmware_support"]["status"] == "tested"
    assert record["plan"]["security_modes"] == {"admin_gate": "enforce", "gate_basis": "tested", "disclosure": "strict"}


def test_universal_hardware_build_is_keyed_by_its_model(monkeypatch, tmp_path):
    """33.7.1.6-patch1-32 has live port-bounce evidence on the 4220 only: the 5320 stays refused in enforce."""
    device = UniversalWithAccessPoint().identify("5320")
    setup(monkeypatch, tmp_path, device, firmware=device.firmware)
    refused = call("admin_preview", bounce())
    assert refused["result"] == "refused" and refused["reason_codes"] == ["firmware_not_verified"], refused
    assert refused["reason_details"][0]["firmware_support"]["status"] == "untested"
    assert not device.applied_blocks


def test_a_build_without_live_evidence_stays_refused(monkeypatch, tmp_path):
    device = X435WithAccessPoint().identify("x435")
    device.identity_version = device.identity_version.replace("33.7.1.6-patch1-11", "33.7.1.6-patch1-12")
    device.firmware = "33.7.1.6-patch1-12"
    setup(monkeypatch, tmp_path, device, firmware=device.firmware)
    refused = call("admin_preview", bounce())
    assert refused["result"] == "refused" and refused["reason_codes"] == ["firmware_not_verified"], refused
    assert refused["reason_details"][0]["firmware_support"]["observed"] == "33.7.1.6-patch1-12"
    assert not device.applied_blocks


# --- every listed build against the real profiles -----------------------------------------------------------------

def _declared_admin_evidence():
    """Live Admin builds that the native plugins declare through podpora-api (function admin_profile:...). Linux decides
    in its own support.firmware_support by the system and the network manager; profiles.firmware_support never calls
    its operations tested (test_linux_support.py)."""
    from netops_core import registry

    tables, operations = [], {}
    for row in registry.tested_identities():
        if row.os == "linux" or not (row.function or "").startswith("admin_profile:"):
            continue
        entry = row.build if row.model is None else (row.model, row.build)
        table, _, operation = row.function.removeprefix("admin_profile:").partition(":")
        if operation:
            operations.setdefault((row.os, table, operation), []).append(entry)
        else:
            tables.append((row.os, table, entry))
    return tables, {key: tuple(builds) for key, builds in operations.items()}


DECLARED_ENTRIES, OPERATION_BUILDS = _declared_admin_evidence()
ENTRIES = [(platform, table, entry) for (platform, table), entries in sorted(live_admin_builds.BUILDS.items())
           for entry in entries] + DECLARED_ENTRIES


def test_the_fortinet_admin_evidence_is_declared_by_the_plugin_only():
    """The Admin role keeps no Fortinet build; the plugin declares them, the role asks podpora-api."""
    assert not [key for key in live_admin_builds.BUILDS if key[0] in ("fortios", "fortiadc")]
    assert not hasattr(live_admin_builds, "OPERATION_BUILDS")
    builds = ("7.6.7 build0676", "7.6.8 build0711")
    tables = (
        "load-balance pool", "load-balance real-server", "load-balance virtual-server/rollout",
        "log setting global_remote", "router static", "system dns", "system health-check",
        "system interface", "system snmp user", "system snmp user/lifecycle", "system time ntp")
    assert sorted(DECLARED_ENTRIES) == [("fortiadc", table, build) for table in tables for build in builds]
    assert OPERATION_BUILDS == {("fortios", table, "update"): ("7.6.9 build3752", "8.0.3 build0253")
                                for table in ("vpn ipsec phase2-interface", "vpn ipsec phase1-interface")}
    for table in tables:
        assert live_admin_builds.versions("fortiadc", table, ()) == builds
    for (platform, table, operation), builds in OPERATION_BUILDS.items():
        assert live_admin_builds.operation_versions(platform, table, operation) == builds
        assert live_admin_builds.operation_versions(platform, table, "create") == ()


@pytest.mark.parametrize(("platform", "table", "entry"), ENTRIES, ids=lambda item: str(item))
def test_every_build_with_live_admin_evidence_is_tested_for_its_profile(platform, table, entry):
    profile = load_profiles()[(platform, table)]          # a table name without a profile fails here
    model, build = entry if isinstance(entry, tuple) else (None, entry)
    support = firmware_support(profile, build, model=model)
    assert support["status"] == tested.TESTED, support
    assert support["model"] is None                        # the plan names no model (execute._support_model does)
    if model is not None:
        # universal hardware: the build alone and the build on another model stay untested
        assert firmware_support(profile, build)["status"] == tested.UNTESTED
        assert firmware_support(profile, build, model="X440G2-12p-10G4")["status"] == tested.UNTESTED
    if profile.measured:
        # the tested versions of the profile stay listed first, unchanged
        assert support["tested_versions"][:len(profile.versions)] == list(profile.versions)
    else:
        # measured false: any other build keeps untested with no tested versions, as before
        other = firmware_support(profile, build + ".0")
        assert other["status"] == tested.UNTESTED and other["tested_versions"] == []


@pytest.mark.parametrize(("key", "builds"), sorted(OPERATION_BUILDS.items()), ids=str)
def test_an_unmeasured_operation_is_tested_on_the_builds_of_its_own_evidence_only(key, builds):
    """The IPsec update measured live on FortiGate-60F 7.6.9 build3752 and FortiGate-VM 8.0.3 build0253 (Phase 2 and
    Phase 1): only that operation is tested on those builds; the table, another operation and any other build stay as
    before."""
    platform, table, operation = key
    profile = load_profiles()[(platform, table)]          # a table name without a profile fails here
    for build in builds:
        support = firmware_support(profile, build, unmeasured_operation=True, operation=operation)
        assert support["status"] == tested.TESTED and support["tested_versions"] == list(builds), support
        assert support["model"] is None
        assert firmware_support(profile, build, unmeasured_operation=True)["status"] == tested.UNTESTED
        assert firmware_support(profile, build, unmeasured_operation=True, operation="create")["status"] == \
            tested.UNTESTED
        # the other operations of the table keep the tested versions of the profile (create: 7.6.8 build3744)
        assert firmware_support(profile, build)["status"] == tested.UNTESTED
    for other in ("8.0.2 build0251", "8.0.3 build0252", "7.6.8 build3744", "7.6.9 build3753"):
        support = firmware_support(profile, other, unmeasured_operation=True, operation=operation)
        assert support["status"] == tested.UNTESTED and support["tested_versions"] == [], support
    assert firmware_support(profile, None, unmeasured_operation=True, operation=operation)["status"] == tested.UNKNOWN


def test_the_ipsec_update_is_tested_on_the_live_8_0_3_build():
    """G2.5 live on FortiGate-VM FortiOS 8.0.3 build0253 (2026-12-11): Phase 2 and Phase 1 update confirmed,
    undone and returned at expiry through the webhook safeguard."""
    for table in ("vpn ipsec phase2-interface", "vpn ipsec phase1-interface"):
        assert "8.0.3 build0253" in live_admin_builds.operation_versions("fortios", table, "update")
        profile = load_profiles()[("fortios", table)]
        support = firmware_support(profile, "8.0.3 build0253", unmeasured_operation=True, operation="update")
        assert support["status"] == tested.TESTED, support


def test_the_stpd_binding_is_tested_on_the_live_x440_build():
    """Live on X440G2-12p-10G4 with 33.7.1.6-patch1-11 (2026-12-10): removal, addition, both undo directions and
    an unconfirmed addition returned by UPM. The profile keeps measured false (enrollment binding): only this build
    counts as tested; the release alone and any other build stay untested with no tested versions."""
    assert live_admin_builds.BUILDS[("exos", "stpd-vlan-port")] == (X4XX,)
    profile = load_profiles()[("exos", "stpd-vlan-port")]
    assert profile.measured is False
    support = firmware_support(profile, X4XX)
    assert support["status"] == tested.TESTED and support["tested_versions"] == [X4XX], support
    for other in ("33.7.1.6", "33.7.1.6-patch1-12", SWITCH_ENGINE):
        support = firmware_support(profile, other)
        assert support["status"] == tested.UNTESTED and support["tested_versions"] == [], support


def test_port_admin_state_and_ip_routing_take_the_builds_of_their_evidence():
    assert exos.port_action_support(X4XX, "port-bounce")["status"] == tested.TESTED
    assert exos.port_action_support(X4XX, "ports")["status"] == tested.TESTED
    assert exos.port_action_support(X4XX, "poe-cycle")["status"] == tested.TESTED
    # permanent inline power has no live Admin record on the build
    assert exos.port_action_support(X4XX, "inline-power")["status"] == tested.UNTESTED
    assert exos.port_action_support(SWITCH_ENGINE, "port-bounce", MODELS["4220"])["status"] == tested.TESTED
    assert exos.port_action_support(SWITCH_ENGINE, "port-bounce", MODELS["5320"])["status"] == tested.UNTESTED
    assert exos.l3_support(X4XX)["status"] == tested.TESTED
    assert exos.l3_support("33.6.1.14")["status"] == tested.TESTED
    assert exos.l3_support(SWITCH_ENGINE, MODELS["5320"])["status"] == tested.UNTESTED


def test_gate_receives_each_live_profile_operation(monkeypatch, tmp_path):
    from netops_admin import gate
    from netops_core import platforms

    seen = []
    evaluate = gate.evaluate

    def capture(kind, support, **kwargs):
        seen.append(kwargs.get("operation"))
        return evaluate(kind, support, **kwargs)

    monkeypatch.setattr(gate, "evaluate", capture)
    device = X435WithAccessPoint().identify("x435")
    gated(monkeypatch, tmp_path, device, bounce())
    assert len(seen) == 2 and seen[0] is not seen[1]
    for selected in seen:
        assert selected.profile.table == "port-bounce"
        assert selected.operation == bounce()["op"]
        assert selected.identity == platforms.device_identity("exos", X4XX, MODELS["x435"])


def test_measured_table_does_not_verify_an_unmeasured_operation():
    from netops_admin import gate, profiles

    table = "vpn ipsec phase2-interface"
    selected = profiles.profile_operation("fortios", table, "7.6.8 build3744", "update", model="FortiGate-60F")
    assert selected.profile.measured
    assert firmware_support(selected.profile, selected.firmware)["status"] == tested.TESTED
    support = selected.support(unmeasured_operation=True)
    assert support["status"] == tested.UNTESTED and support["tested_versions"] == []
    with gate.use(gate.parse(DEFAULT_ENFORCE)):
        decision = gate.evaluate(gate.CHANGE, support, platform="fortios", device="edge", operation=selected)
    assert decision["gate"] == gate.REFUSED


@pytest.mark.parametrize("platform,table,key", [
    ("fortios", "firewall address", "example"),
    ("exos", "vlan", "guest"),
    ("eos", "vlan", "310"),
    ("ios", "vlan", "310"),
    ("iosxe", "vlan", "310"),
    ("fortiadc", "system time ntp", "ntp"),
    ("nxos", "vlan", "310"),
    ("junos", "vlan", "310"),
    ("ruckus", "wlan", "guest"),
    ("fabric_engine", "vlan", "310"),
    ("ruckus_zoneflex", "device-name", "device-name"),
    ("linux", "vlan", "eth0.310"),
])
def test_gate_accepts_matching_profile_and_inverse(platform, table, key):
    from types import SimpleNamespace
    from netops_admin import engine, execute, gate, profiles
    from netops_admin.errors import Rejected

    # Exercise the gate contract on the catalog profile, including platforms
    # whose live adapter has a dedicated approval pipeline.
    device = SimpleNamespace(platform=platform, name="edge")
    profile = load_profiles()[platform, table]
    firmware = profile.versions[0]
    if platform == "fortiadc":
        before, after = {"ntpserver": "first.example"}, {"ntpserver": "second.example"}
    elif platform == "ruckus_zoneflex":
        before, after = {"device-name": "first"}, {"device-name": "second"}
    else:
        before, after = None, {}
    op = "create" if before is None else "update"
    selected = profiles.profile_operation(platform, table, firmware, op)
    assert op in profile.ops and profile.key_pattern.fullmatch(key)
    plan = dict(platform=platform, device=device.name, table=table, key=key, op=op, firmware=firmware,
                commands=[], inverse=[], predicted=dict(before=before, after=after),
                firmware_support=selected.support(), rest_sha256="0" * 64)
    # The Fabric Engine catalog alone does not establish a measured build.
    modes = DEFAULT_ENFORCE
    if platform == "fabric_engine":
        modes = dict(modes, document=dict(modes["document"], admin_gate="warn"))
    with gate.use(gate.parse(modes)):
        approved = []
        for preview in (True, False):
            fresh = plan.copy()
            decision = execute.gate_plan(device, fresh, gate.CHANGE, preview=preview,
                                         digest=engine.plan_digest, operation=selected)
            assert decision["gate"] == gate.ALLOWED
            approved.append(fresh["plan_sha256"])
        assert approved[0] == approved[1]
        for field in ("firmware", "table", "op", "device"):
            with pytest.raises(Rejected) as changed:
                execute.gate_plan(device, dict(plan, **{field: "changed"}), gate.CHANGE, preview=False,
                                  digest=engine.plan_digest, operation=selected)
            assert changed.value.reason_codes == ["plan_changed"]
        with pytest.raises(Rejected) as changed:
            gate.evaluate(gate.CHANGE, selected.support(), platform="ios" if platform != "ios" else "iosxe",
                          device=device.name, operation=selected)
        assert changed.value.reason_codes == ["plan_changed"]

    request, expected = execute._profile_undo(dict(device=device.name, change_id="example"), plan, "restore")
    assert expected == after and request.op == ("delete" if op == "create" else "update")
    inverse = profiles.profile_operation(platform, request.table, firmware, request.op)
    undo = dict(plan, op=request.op, predicted=dict(before=after, after=before), firmware_support=inverse.support())
    kind = execute._gate_kind(undo, undo=True, enrolling=False, transaction=False, batch=False, scoped=False, action=None)
    assert kind == gate.UNDO
    with gate.use(gate.parse(DEFAULT_ENFORCE)):
        assert gate.evaluate(kind, inverse.support(), platform=platform, device=device.name,
                             operation=inverse)["gate"] == gate.ALLOWED
        for preview in (True, False):
            assert execute.gate_plan(device, undo, kind, preview=preview, digest=engine.plan_digest,
                                     operation=inverse) is None
        assert engine.SECURITY_MODES not in undo


def _gate_calls(monkeypatch):
    """Every gate_plan call of the real pipeline: (kind, plan identity, the profile operation passed with it)."""
    from netops_admin import execute

    seen = []
    real = execute.gate_plan

    def spy(device, plan, kind, **options):
        decision = real(device, plan, kind, **options)
        seen.append((kind, plan["table"], plan["op"], plan["firmware"], options.get("operation"), decision))
        return decision

    monkeypatch.setattr(execute, "gate_plan", spy)
    return seen


def _check_undo_gate(seen, table, op):
    from netops_admin import gate

    undo = [call for call in seen if call[0] == gate.UNDO]
    assert len(undo) == 2, seen                           # the undo preview and the undo apply
    for kind, plan_table, plan_op, firmware, operation, decision in undo:
        # the plan and the profile operation of the real undo path name the same inverse operation
        assert (plan_table, plan_op) == (table, op)
        assert operation is not None
        assert (operation.profile.table, operation.operation, operation.firmware) == (plan_table, plan_op, firmware)
        assert decision is None                           # the way back is not gated, as in 1.0.22


def test_real_exos_undo_path_gates_the_inverse_profile_operation(monkeypatch, tmp_path):
    """admin_undo_preview and admin_undo (execute.undo -> _profile_undo -> _prepared) under admin_gate enforce."""
    seen = _gate_calls(monkeypatch)
    device = X440Switch().identify("x440")
    request = args("vlan", {"tag": 3999}, key="gate-vlan", op="create", request_id="gate-fw-undo-vlan")
    _, applied, _ = gated(monkeypatch, tmp_path, device, request)
    assert "gate-vlan" in device.vlans
    base = {"change_id": applied["change_id"], "reason": "restore the VLAN table"}
    check = call("admin_undo_preview", base)
    assert check["result"] == "ready", check
    undone = call("admin_undo", dict(base, expected_plan_sha256=check["plan_sha256"]))
    assert undone["result"] == "confirmed", undone
    assert "gate-vlan" not in device.vlans
    _check_undo_gate(seen, "vlan", "delete")


def test_real_fortios_undo_path_gates_the_inverse_profile_operation(monkeypatch, tmp_path):
    from fake_fortios import FakeFortiOS
    from test_execute import make_runtime, request as fortios_request
    from netops_admin import execute, gate

    seen = _gate_calls(monkeypatch)
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    change = fortios_request(table="firewall address", op="create", key="gate-undo-host",
                             changes={"subnet": "192.0.2.33/32"}, request_id="gate-undo-fortios")
    warn = gate.parse(dict(DEFAULT_ENFORCE, document=dict(DEFAULT_ENFORCE["document"], admin_gate="warn")))
    with gate.use(warn):
        preview = execute.preview(runtime, "lab", change)
        record = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and "gate-undo-host" in device.addresses
    with gate.use(gate.parse(DEFAULT_ENFORCE)):
        back = execute.preview_undo(runtime, record["change_id"], "remove the host again")
        assert back["result"] == "ready", back
        undone = execute.undo(runtime, record["change_id"], "remove the host again")
    assert undone["result"] == "confirmed" and "gate-undo-host" not in device.addresses
    assert "security_modes" not in undone["plan"]
    _check_undo_gate(seen, "firewall address", "delete")


def test_fabric_engine_forward_under_enforce_keeps_the_1_0_22_decision(admin, monkeypatch):
    """The single Fabric Engine change has its own pipeline (execute._fabric_engine_prepared) that never called the
    admin gate in 1.0.22; under enforce it stays ready and confirmed without a gate decision in the plan."""
    from netops_admin import execute, gate

    decided = []

    def spy(module, name):
        real = getattr(module, name)

        def recorded(*arguments, **options):
            decided.append(name)
            return real(*arguments, **options)

        monkeypatch.setattr(module, name, recorded)

    for name in ("evaluate", "decide", "check"):
        spy(gate, name)
    spy(execute, "gate_plan")
    runtime, wire, _ = admin
    with gate.use(gate.parse(DEFAULT_ENFORCE)):
        assert gate.modes("example")["admin_gate"] == "enforce"
        _, plan, result = applied_vlan(runtime, wire)
    assert plan["result"] == "ready" and result["result"] == "confirmed", result
    assert decided == []
    assert "security_modes" not in plan["plan"] and "security_modes" not in result["plan"]


def test_registered_operator_and_mcp_commands_in_enforce():
    from netops_admin import gate

    operations = {"operator": ("cli:doctor", {}), "tool": ("mcp:admin_status", {})}
    with gate.use(gate.DEFAULT):
        for kind, support in operations.values():
            assert gate.check(kind, support, gate.modes(), None)["gate"] == gate.ALLOWED
        report = gate.doctor("fortios", "lab", "unknown", {}, operations)
        assert report["gate_operations"] == dict.fromkeys(operations, gate.ALLOWED)
        assert gate.check("cli:unknown", {}, gate.modes(), None)["gate"] == gate.REFUSED
