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
from pathlib import Path

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fake_exos import FakeExos  # noqa: E402
from test_exos_oneshot_endpoints import AP, AP_NEIGHBOR, Port3Switch, X435PoweredSwitch  # noqa: E402
from test_exos_switch_engine import SavedSwitchEngine  # noqa: E402
from test_exos_switch_vlan_admin import args, setup  # noqa: E402

from netops_admin import exos, live_admin_builds, mcp_server  # noqa: E402
from netops_admin.profiles import firmware_support, load_profiles  # noqa: E402
from netops_core import firmware_warnings, security_modes, tested  # noqa: E402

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

ENTRIES = [(platform, table, entry) for (platform, table), entries in sorted(live_admin_builds.BUILDS.items())
           for entry in entries]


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


@pytest.mark.parametrize(("key", "builds"), sorted(live_admin_builds.OPERATION_BUILDS.items()), ids=str)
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
        assert "8.0.3 build0253" in live_admin_builds.OPERATION_BUILDS[("fortios", table, "update")]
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
