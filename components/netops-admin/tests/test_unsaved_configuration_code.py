"""A change refused because of unsaved changes on the device carries the reason code unsaved_configuration.

Every CLI platform that compares the running with the saved configuration before a change: Cisco IOS, IOS XE and
NX-OS, Arista EOS and ExtremeXOS / Switch Engine. Another reason in the same refusal keeps its own code.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
import test_eos
import test_execute_exos
import test_ios
import test_nxos
from approved_apply import approved_apply
from fake_eos import FakeEos
from fake_exos import FakeExos
from fake_ios import FakeIos
from fake_nxos import FakeNxos
from test_changeset import call, document, lab  # noqa: F401

from netops_admin import execute, plugin_host, readiness
from netops_admin.errors import Rejected
from netops_core import registry
from netops_core.api import Family

exec_module = registry.layer(Family.CISCO, "adapter.exec_nxos")

UNSAVED, OTHER = "unsaved_configuration", "precondition_failed"
FOREIGN = "ip host foreign 192.0.2.77"
PLATFORMS = ("ios", "iosxe", "eos", "nxos", "exos")
TEXT = {
    "ios": "the device has unsaved configuration changes of someone else (1 lines differ between startup-config and "
           "running-config); Admin saves the configuration after its change",
    "eos": "the switch has unsaved configuration changes of someone else (show running-config diffs)",
    "nxos": "the switch has unsaved configuration changes (show running-config diff is not empty); the timed return "
            "would roll them back too",
    "exos": plugin_host.xt_layer("adapter.exec_exos").UNSAVED,
}
TEXT["iosxe"] = TEXT["ios"]


def _line(lines):
    lines.insert(lines.index("end"), FOREIGN)


@pytest.fixture
def subject(request, tmp_path, monkeypatch):
    """The device with its runtime, a change and the two states: foreign unsaved changes and another firmware."""
    platform = request.param
    if platform in ("ios", "iosxe"):
        device = FakeIos({"ios": "iosvl2", "iosxe": "iolxe"}[platform])
        build = device.firmware
        # the snapshot names only the release, so another build or platform is found by the prechecks
        other = {"firmware": "15.2(20200924:000000)"} if platform == "ios" else {"platform": "ios"}
        return SimpleNamespace(
            platform=platform, device=device, name="lab-ios", change=test_ios.request(device),
            runtime=lambda mixed=False: test_ios.make_runtime(
                tmp_path, device, **({"firmware": build} | other if mixed else {})),
            unsave=lambda: _line(device.lines), other_firmware=lambda: None)
    if platform == "exos":
        device, module, name = FakeExos(), test_execute_exos, "sw"
        unsave, firmware = lambda: setattr(device, "unsaved", True), "33.6.1"
    elif platform == "eos":
        device, module, name = FakeEos(), test_eos, "lab-ceos"
        unsave, firmware = lambda: _line(device.lines), "4.35.0F"
    else:
        device, module, name = FakeNxos(), test_nxos, "lab-nxos"
        monkeypatch.setattr(exec_module, "PAUSE", device.advance)
        unsave, firmware = lambda: device.body.append(FOREIGN), "10.3(4a)"
    return SimpleNamespace(platform=platform, device=device, name=name, change=module.request(),
                           runtime=lambda mixed=False: module.make_runtime(tmp_path, device), unsave=unsave,
                           other_firmware=lambda: setattr(device, "firmware", firmware))


def prechecks(report):
    return next(check for check in report["checks"] if check["check"] == "device prechecks")


every_platform = pytest.mark.parametrize("subject", PLATFORMS, indirect=True)


@every_platform
def test_a_preview_names_unsaved_changes_by_code_and_keeps_the_text(subject):
    runtime = subject.runtime()
    subject.unsave()
    refused = execute.preview(runtime, subject.name, subject.change)
    assert (refused["result"], refused["reasons"]) == ("rejected", [TEXT[subject.platform]])
    assert refused["reason_codes"] == [UNSAVED]
    assert subject.device.applied_blocks == []


@every_platform
def test_an_apply_refuses_changes_left_unsaved_after_the_preview_with_the_code(subject):
    runtime = subject.runtime()
    approved = execute.preview(runtime, subject.name, subject.change)
    assert approved["result"] == "ready", approved
    subject.unsave()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, subject.name, subject.change, expected_plan_sha256=approved["plan_sha256"])
    assert (caught.value.reasons, caught.value.reason_codes) == ([TEXT[subject.platform]], [UNSAVED])
    assert subject.device.applied_blocks == []


@every_platform
def test_an_undo_preview_names_unsaved_changes_by_code(subject):
    runtime = subject.runtime()
    record = approved_apply(runtime, subject.name, subject.change)
    assert record["result"] == "confirmed", record
    subject.unsave()
    refused = execute.preview_undo(runtime, record["change_id"], "return the change")
    assert (refused["result"], refused["reason_codes"]) == ("rejected", [UNSAVED]), refused
    assert refused["reasons"] == [TEXT[subject.platform]]


@every_platform
def test_several_reasons_carry_all_their_codes(subject):
    runtime = subject.runtime(mixed=True)
    subject.other_firmware()
    subject.unsave()
    refused = execute.preview(runtime, subject.name, subject.change)
    assert refused["result"] == "rejected"
    if subject.platform == "nxos":
        # the configuration names the release that runs, so the preview stops at the snapshot; the doctor reads on
        assert refused["reasons"] == ["snapshot was taken on NX-OS 10.3(4a), not on the configured 9.3(12)"]
        found = prechecks(readiness.doctor(runtime, subject.name))
        assert (found["status"], found["reason_codes"]) == ("refused", [UNSAVED, OTHER])
        assert TEXT["nxos"] in found["detail"] and "not the configured" in found["detail"]
        return
    assert len(refused["reasons"]) == 2 and "not the configured" in refused["reasons"][0], refused
    assert refused["reasons"][1] == TEXT[subject.platform]
    assert refused["reason_codes"] == [UNSAVED, OTHER]
    found = prechecks(readiness.doctor(runtime, subject.name))
    assert (found["status"], found["reason_codes"]) == ("refused", [UNSAVED, OTHER])
    assert found["detail"] == "; ".join(refused["reasons"])


@every_platform
def test_another_reason_alone_keeps_its_own_code(subject):
    runtime = subject.runtime(mixed=True)
    subject.other_firmware()
    refused = execute.preview(runtime, subject.name, subject.change)
    # NX-OS stops at the snapshot firmware mismatch before the device prechecks.
    code = "admin_configuration_invalid" if subject.platform == "nxos" else OTHER
    assert (refused["result"], refused["reason_codes"]) == ("rejected", [code]), refused
    found = prechecks(readiness.doctor(runtime, subject.name))
    assert (found["status"], found["reason_codes"]) == ("refused", [OTHER])


@every_platform
def test_doctor_names_unsaved_changes_by_code(subject):
    runtime = subject.runtime()
    subject.unsave()
    report = readiness.doctor(runtime, subject.name)
    found = prechecks(report)
    assert not report["ready"]
    assert (found["status"], found["detail"], found["reason_codes"]) == (
        "refused", TEXT[subject.platform], [UNSAVED])


@pytest.mark.parametrize("subject", ("eos", "nxos"), indirect=True)
def test_a_foreign_configuration_session_still_comes_before_unsaved_changes(subject):
    runtime = subject.runtime()
    subject.unsave()
    if subject.platform == "eos":
        subject.device.sessions["operator"] = {"state": "pending", "user": ""}
    else:
        subject.device.config_sessions.append("operator")
    refused = execute.preview(runtime, subject.name, subject.change)
    assert (refused["result"], refused["reason_codes"]) == ("rejected", ["foreign_config_session"]), refused


def test_a_changeset_step_carries_the_code(lab, document):  # noqa: F811
    _runtime, fortigate, switch, _ = lab
    switch.unsaved = True
    answer = call("admin_changeset_preview", **document)
    assert answer["result"] == "rejected", answer
    assert UNSAVED in answer["reason_codes"] and OTHER not in answer["reason_codes"], json.dumps(answer)
    assert [step["reason_codes"] for step in answer["steps"] if step["device"] == "sw"] == [[UNSAVED]]
    assert not switch.applied_blocks
