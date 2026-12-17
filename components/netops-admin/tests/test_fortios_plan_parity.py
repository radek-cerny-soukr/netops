"""Re-use the scoped SSH transport and the synthetic disclosure fixture."""
import json

import pytest

from netops_admin import approval, execute, mcp_server
from netops_admin.errors import Rejected
from test_af2_fortios_redaction import CANARY, RedactingFortiOS, _keyed_runtime, _request
from test_execute import audit_lines, make_runtime, request
from test_fortios_firewall_commit import Lab, STEPS, batch, runtime as batch_runtime
from test_fortios_write_scope import create, runtime_for, scoped  # noqa: F401


@pytest.mark.parametrize("change", ["os", "model", "scope"])
def test_same_build_does_not_authorize_another_target(scoped, change):
    approved = execute.preview(scoped, "lab", create())
    assert approved["result"] == "ready"
    device = scoped.lab.device
    assert device.firmware == ("7.6.8", "3744")
    if change == "scope":
        device.status_mode = "Virtual domain configuration: disable"
    else:
        product = "FortiADC-VM" if change == "os" else "FortiGate-80F"
        device.system_status_banner = f"Version: {product} v7.6.8,build3744,260420 (GA.F)"
    scoped.lab.store(device)

    try:
        result = execute.apply(scoped, "lab", create(), expected_plan_sha256=approved["plan_sha256"])
    except Rejected as error:
        codes = error.reason_codes
    else:
        assert result["result"] == "rejected"
        codes = result["reason_codes"]
    assert codes == ["plan_changed" if change == "model" else "fortios_vdom_scope"]
    current = scoped.lab.device
    assert current.applied_blocks == []
    assert all(domain.applied_blocks == [] for domain in current.domains.values())


def test_canaries_stay_out_of_preview_error_audit_and_short_approval(tmp_path, monkeypatch):
    monkeypatch.setattr(approval, "DEFAULT", approval.ENFORCE)
    device = RedactingFortiOS()
    runtime = _keyed_runtime(tmp_path, device)
    assert CANARY.search(device.raw_snapshot())
    preview = execute.preview(runtime, "lab", _request())
    assert preview["result"] == "ready"
    # Cross the real summary limit using the commands returned by the planner.
    commands = preview["commands"] * (approval.MAX_SUMMARY_BYTES // len(json.dumps(preview["commands"])) + 2)
    issued = approval.issue(runtime.store, "admin_apply", "lab", {"device": "lab"}, dict(preview, commands=commands))
    [short] = approval.listing(runtime.store)
    assert short["preview_id"] == issued["preview_id"]
    assert short["summary"]["truncated"] and short["summary"]["commands"] == len(commands)
    device.snapshot_extra = [CANARY.sub("CANARY-SECRET-81", line) for line in device.snapshot_extra]
    assert CANARY.search("CANARY-SECRET-81")
    assert "CANARY-SECRET-81" in device.raw_snapshot()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", _request(), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert not device.applied_blocks
    # A refused hash precedes the change journal. Exercise a real audited write too.
    fresh = execute.preview(runtime, "lab", _request())
    record = execute.apply(runtime, "lab", _request(), expected_plan_sha256=fresh["plan_sha256"])
    assert record["result"] == "confirmed"
    events = audit_lines(tmp_path)
    assert any(event["event"] == "start" for event in events)
    for channel in (preview, short, str(caught.value), vars(caught.value), record, events):
        if CANARY.search(json.dumps(channel, default=str)):
            pytest.fail("unmasked synthetic value")


def replace_model(device):
    device.system_status_banner = "Version: FortiGate-80F v%s,build%s,260420 (GA.F)" % device.firmware


class Replacement(Lab):
    def snapshot(self):
        text = super().snapshot()
        return text.replace("FGT60F", "FGT80F", 1) if self.system_status_banner else text


@pytest.mark.parametrize("is_batch", [False, True], ids=["single", "batch"])
def test_same_build_does_not_authorize_another_single_vdom_model(tmp_path, is_batch):
    device = Replacement()
    runtime = (batch_runtime if is_batch else make_runtime)(tmp_path, device)
    change = batch(*STEPS) if is_batch else request()
    approved = execute.preview(runtime, "lab", change)
    assert approved["result"] == "ready"
    replace_model(device)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", change, expected_plan_sha256=approved["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert not device.applied_blocks


def test_approved_mcp_request_cannot_follow_a_model_change(tmp_path, monkeypatch):
    from test_mcp_server import arguments, call

    device = Replacement()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(approval, "DEFAULT", approval.ENFORCE)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    body = arguments()
    preview = call("admin_preview", body)
    assert preview["result"] == "ready"
    approved = approval.approve(runtime.store, runtime.audit, preview["approval"]["preview_id"])
    assert approved["state"] == "approved"
    replace_model(device)
    result = call("admin_apply", dict(body, expected_plan_sha256=approved["plan_sha256"]))
    assert result["result"] == "rejected"
    assert result["reason_codes"] == ["plan_changed"]
    assert not device.applied_blocks


def writes(device):
    return [len(device.applied_blocks), *(len(domain.applied_blocks) for domain in device.domains.values())]


@pytest.mark.parametrize("issued", [False, True], ids=["operator", "approved-preview"])
def test_undo_refuses_a_replacement_model(scoped, issued):
    preview = execute.preview(scoped, "lab", create())
    result = execute.apply(scoped, "lab", create(), expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    change_id = result["change_id"]
    back = execute.preview_undo(scoped, change_id, "undo", issue=issued)
    assert back["result"] == "ready"
    device = scoped.lab.device
    before = writes(device)
    replace_model(device)
    scoped.lab.store(device)
    with pytest.raises(Rejected) as caught:
        execute.undo(scoped, change_id, "undo", expected_plan_sha256=back["plan_sha256"] if issued else None)
    assert caught.value.reason_codes == ["plan_changed"]
    assert writes(scoped.lab.device) == before


def test_replacement_model_is_rejected_before_arming_timed_inverse(scoped):
    from test_fortios_write_scope import FIRST, KEY, TABLE

    device = scoped.lab.device
    device.domains[FIRST].drop_comment = True
    scoped.lab.store(device)
    change = request(table=TABLE, key=KEY, op="create",
                     changes={"subnet": "192.0.2.90/32", "comment": "must be read back"})
    preview = execute.preview(scoped, "lab", change)
    assert preview["result"] == "ready"
    device = scoped.lab.device
    replace_model(device)
    scoped.lab.store(device)
    with pytest.raises(Rejected) as caught:
        execute.apply(scoped, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert not any(writes(scoped.lab.device))


def test_batch_undo_refuses_a_replacement_model(tmp_path):
    device = Replacement()
    runtime = batch_runtime(tmp_path, device)
    change = batch(*STEPS)
    preview = execute.preview(runtime, "lab", change)
    result = execute.apply(runtime, "lab", change, expected_plan_sha256=preview["plan_sha256"])
    assert result["result"] == "confirmed"
    before = len(device.applied_blocks)
    replace_model(device)
    with pytest.raises(Rejected) as caught:
        execute.undo(runtime, result["change_id"], "undo")
    assert caught.value.reason_codes == ["plan_changed"]
    assert len(device.applied_blocks) == before
