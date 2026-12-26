"""Admin on Extreme universal hardware whose ExtremeXOS image prints the Switch Engine banner (5320, 4220).

The answers of show version are real anonymized captures; the rest of the switch is the ExtremeXOS fake. The
second round (5320/4220 retests of 2026-12-05) adds the real show virtual-router of the 5320
(fixtures/exos_switch_engine) and the unsaved prompt marker that a port bounce leaves behind.
"""
from __future__ import annotations

import difflib
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from fake_exos import FakeExos, counted, fixture
from test_execute_exos import make_runtime, request
from test_exos_switch_vlan_admin import args, preview_apply, setup
from test_mcp_server import call

from netops_admin import execute, readiness, plugin_host
from netops_admin.errors import Rejected
from netops_core import firmware_warnings

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

exos = plugin_host.xt_layer("plan.exos")


CAPTURES = Path(__file__).resolve().parents[2] / (
    "netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32")
BUILD = "33.7.1.6-patch1-32"


class SwitchEngine(FakeExos):
    def __init__(self, switch):
        super().__init__()
        self.firmware = BUILD
        self.version_text = (CAPTURES / f"{switch}-version.out").read_text()

    def answer(self, command):
        if command == exos.QUERY_VERSION:
            self._fire()
            return self.version_text
        return super().answer(command)


def statuses(report):
    return {item["check"]: item for item in report["checks"]}


@pytest.mark.parametrize("switch", ["5320", "4220"])
def test_image_versions_read_the_switch_engine_banner(switch):
    text = (CAPTURES / f"{switch}-version.out").read_text()
    assert exos.image_versions(text) == ("33.7.1.6", BUILD)
    old = text.replace("Extreme Networks Switch Engine version", "ExtremeXOS version")
    assert exos.image_versions(old) == ("33.7.1.6", BUILD)


@pytest.mark.parametrize("switch", ["5320", "4220"])
def test_preview_on_switch_engine_is_ready_with_an_untested_build(tmp_path, switch):
    device = SwitchEngine(switch)
    runtime = make_runtime(tmp_path, device, firmware=BUILD)
    result = execute.preview(runtime, "sw", request())
    assert result["result"] == "ready", result["reasons"]
    assert result["firmware_support"]["status"] == "untested"
    assert result["firmware_support"]["device_version"] == BUILD
    assert device.applied_blocks == []


def test_doctor_on_switch_engine_names_the_configured_firmware(tmp_path):
    device = SwitchEngine("4220")
    runtime = make_runtime(tmp_path, device, firmware=BUILD)
    checks = statuses(readiness.doctor(runtime, "sw"))
    assert checks["device prechecks"]["status"] == readiness.OK
    assert checks["firmware"]["status"] == readiness.OK
    assert checks["firmware"]["detail"] == BUILD + " (from the configuration, not read from the switch)"


def test_doctor_firmware_from_configuration_when_the_switch_hides_its_version(tmp_path):
    device = SwitchEngine("4220")
    device.version_text = device.version_text.replace("Image   :", "Imaging :")
    runtime = make_runtime(tmp_path, device, firmware=BUILD)
    checks = statuses(readiness.doctor(runtime, "sw"))
    assert checks["device prechecks"]["status"] == readiness.REFUSED
    assert "does not report its software version" in checks["device prechecks"]["detail"]
    assert "from the configuration" in checks["firmware"]["detail"]


def test_configured_build_other_than_the_switch_engine_build_is_refused(tmp_path):
    device = SwitchEngine("5320")
    runtime = make_runtime(tmp_path, device, firmware="33.7.1.6-patch1-11")
    result = execute.preview(runtime, "sw", request())
    assert result["result"] == "rejected"
    assert any("the switch runs %s, not the configured 33.7.1.6-patch1-11" % BUILD in reason
               for reason in result["reasons"])


# ---------------------------------------------------------------- 1.0.18 retest of 5320 and 4220 (second round)

ADMIN_FIXTURES = Path(__file__).parent / "fixtures" / "exos_switch_engine"
VR_5320 = (ADMIN_FIXTURES / "5320__virtual-router.out").read_text()
DIFF = "show configuration difference primary context 256"
COUNTED = DIFF + " | count"
MODELS = {"5320": "5320-48T-8XE-SwitchEngine", "4220": "4220-12P-4X-SwitchEngine"}


def two_column_state(listing):
    """The X440 list with the VR admin state in two columns, as Switch Engine 33.7.1.6-patch1-32 prints it."""
    shorter = re.sub(r"([DSUFN])-46(?=[ \t]*$)", r"\g<1>46", listing, flags=re.M)
    assert shorter != listing and "S-46" not in shorter
    return shorter


class SavedSwitchEngine(SwitchEngine):
    """The Switch Engine fake with the selected startup configuration and the switch's own comparison.

    Like the real access (access.py), every answer of show version and show switch is offered to the Core
    firmware observation of the result."""

    def __init__(self, switch="5320", listing=None):
        super().__init__(switch)
        self.model = MODELS[switch]
        self.listing = listing
        self.saved_text = self.snapshot()
        self.diff_answer = None       # the one-shot answer without | count (X440-G2: empty above about 8 KB)
        self.counted_answer = None    # the answer with | count, by default the comparison and Total lines: N

    def apply(self, steps, spec):
        accepted = super().apply(steps, spec)
        if not self.unsaved:
            self.saved_text = self.snapshot()
        return accepted

    def difference(self):
        saved, running = self.saved_text.splitlines(), self.snapshot().splitlines()
        return "".join(line + "\n" for line in difflib.unified_diff(
            saved, running, "primary.cfg", "Running Configuration", lineterm="")) if saved != running else ""

    def answer(self, command):
        if command == DIFF:
            return self.difference() if self.diff_answer is None else self.diff_answer
        if command == COUNTED:
            return counted(self.difference()) if self.counted_answer is None else self.counted_answer
        text = super().answer(command)
        if command == exos.QUERY_SWITCH:
            text += "System Type:      %s\nConfig Selected:  primary.cfg\n" % self.model
        if command in (exos.QUERY_SWITCH, exos.QUERY_VERSION):
            firmware_warnings.observe_cli("sw", "exos", command, 0, text)
        return text

    def check_query(self, command):
        if command == "show virtual-router" and self.listing is not None:
            return self.listing
        return super().check_query(command)


def test_virtual_router_list_reads_the_flags_of_switch_engine_and_of_older_builds():
    # 5320 with 33.7.1.6-patch1-32 (real capture): --------S46 and bopri-ORS46, no VR-Mgmt.
    assert exos.listed_virtual_routers(VR_5320) == {"VR-Control", "VR-Default"}
    # Older ExtremeXOS (X440 33.7.1.6-patch1-11): --------S-46, bopr--ORS-46.
    older = fixture("x440__virtual-routers.out")
    assert exos.listed_virtual_routers(older) == {"VR-Control", "VR-Default", "VR-Mgmt"}
    assert exos.listed_virtual_routers(two_column_state(older)) == {"VR-Control", "VR-Default", "VR-Mgmt"}


@pytest.mark.parametrize("flags", ["bopri-ORS4", "bopri-ORX46", "bopri-ORS4612"])
def test_an_unrecognised_virtual_router_row_is_refused_without_echo(flags):
    listing = VR_5320.replace("bopri-ORS46", flags)
    with pytest.raises(Rejected) as refused:
        exos.listed_virtual_routers(listing)
    assert refused.value.reasons == [
        "the virtual-router inventory contains an unrecognised row"]


def bounce(device, monkeypatch, tmp_path):
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    request = args("port-bounce", {"admin-state": "disabled"}, endpoint_impact="10",
                   request_id="swe-bounce-10")
    preview, applied = preview_apply(device, request)
    assert applied["operation"] == "port-bounce"
    assert applied["readback"]["after"]["admin"] == "enabled"
    return preview, applied


def vlan_preview(request_id="swe-vlan-3999"):
    return call("admin_preview", args("vlan", {"tag": 3999}, key="test-vlan", op="create",
                                      request_id=request_id))


def test_port_bounce_with_the_switch_engine_vr_flags_is_confirmed(monkeypatch, tmp_path):
    device = SavedSwitchEngine(listing=two_column_state(fixture("x440__virtual-routers.out")))
    before = device.snapshot()
    preview, _ = bounce(device, monkeypatch, tmp_path)
    assert preview["result"] == "ready" and preview["firmware_support"]["status"] == "untested"
    assert device.snapshot() == before and device.saves == 0


def test_an_unrecognised_vr_row_refuses_the_bounce_naming_the_cause(monkeypatch, tmp_path):
    listing = two_column_state(fixture("x440__virtual-routers.out")).replace("bopr--ORS46", "bopr--ORS4")
    device = SavedSwitchEngine(listing=listing)
    setup(monkeypatch, tmp_path, device, firmware=BUILD)
    result = call("admin_preview", args("port-bounce", {"admin-state": "disabled"}, endpoint_impact="10",
                                        request_id="swe-bounce-row"))
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_management_interface"]
    [reason] = result["reasons"]
    assert reason.startswith("the SSH management path may use an affected port or could not be determined: ")
    assert reason.endswith("the virtual-router inventory contains an unrecognised row")
    assert "bopr--ORS4" not in reason
    assert not device.applied_blocks


def test_after_an_own_port_bounce_the_next_preview_is_ready(monkeypatch, tmp_path):
    # 4220 (2026-12-05): disable/enable ports leaves the prompt marked unsaved, show configuration unchanged.
    device = SavedSwitchEngine("4220")
    bounce(device, monkeypatch, tmp_path)
    assert device.unsaved and device.saves == 0
    assert device.answer(COUNTED) == "Total lines: 0\n"
    result = vlan_preview()
    assert result["result"] == "ready", result["reasons"]
    assert result["commands"] == ["create vlan test-vlan tag 3999"]
    # The model of show switch completes firmware_support of the reply and the Core comparison: 33.7.1.6-patch1-32 on
    # the 4220-12P-4X has live evidence, so no firmware warning (1.0.19), and a VLAN change on it has live Admin
    # evidence (4220-aaa-and-startup-save-1.0.18), so the profile reports it tested (live_admin_builds, 1.0.19).
    assert result["firmware_support"]["status"] == "tested"
    assert result["firmware_support"]["model"] == MODELS["4220"]
    assert not [item for item in result.get("warnings", ())
                if isinstance(item, dict) and str(item.get("code", "")).startswith("firmware_")]


@pytest.mark.parametrize("comparison", ["foreign-change", "unreadable", "refused", "two-selected-files", "uncounted",
                                        "count-mismatch"])
def test_the_marker_with_a_change_or_an_unproven_comparison_is_still_refused(monkeypatch, tmp_path, comparison):
    device = SavedSwitchEngine("4220")
    bounce(device, monkeypatch, tmp_path)
    if comparison == "foreign-change":
        assert device._command(["create", "vlan", "foreign", "tag", "77"], False)
        assert device.answer(COUNTED).startswith("--- primary.cfg")
    elif comparison == "unreadable":
        device.counted_answer = counted("+configure vlan foreign tag 77\n�\n")
    elif comparison == "refused":
        # a firmware without the output filter | count
        device.counted_answer = "%% Invalid input detected at '^' marker.\n"
    elif comparison == "uncounted":
        # the empty one-shot answer of X440-G2 above about 8 KB, without Total lines
        device.counted_answer = ""
    elif comparison == "count-mismatch":
        # a cut answer: fewer lines than Total lines counts
        device.counted_answer = "Total lines: 4\n"
    else:
        device.model = MODELS["4220"] + "\nConfig Selected:  secondary.cfg"
    result = vlan_preview("swe-vlan-" + comparison)
    assert result["result"] == "rejected"
    assert exec_exos.UNSAVED in result["reasons"]
    assert "test-vlan" not in device.vlans


def test_prechecks_take_the_marker_as_saved_only_with_an_empty_comparison():
    device = SavedSwitchEngine("5320")
    spec = exec_exos.prompt_spec(device.hostname)
    device.unsaved = True
    assert exec_exos.prechecks(device, SimpleNamespace(firmware=BUILD), "", spec) == []
    device.vlans["foreign"] = {"tag": "77"}
    with pytest.raises(Rejected) as refused:
        exec_exos.prechecks(device, SimpleNamespace(firmware=BUILD), "", spec)
    assert (refused.value.reasons, refused.value.reason_codes) == ([exec_exos.UNSAVED], ["unsaved_configuration"])
