"""cfg-save manual or revert: FortiOS forgets a change at its next restart, so Admin refuses it before the write.

Every path runs the real preview, apply, undo or recover against the simulated devices of the other FortiOS tests. The
mode is in the system global section that the snapshot of the plan already holds."""
from pathlib import Path
import re

import pytest

from approved_apply import UNISSUED_PLAN, approved_apply
from fake_fortios import FakeFortiOS
from fake_fortios_af34 import FakeFortiOSAF34
from test_af34_secrets import GATEWAY, PHASE1, PHASE1_CHANGES, ask, created, lab, removal  # noqa: F401 (fixture)
from test_execute import make_runtime, request
from test_fortios_maintenance import FortiOS as Maintained, bench, firmware_request, run  # noqa: F401 (fixture)
from test_fortios_oneshot import Switch, apply as apply_oneshot, prepare, runtime_for as switch_runtime
from test_fortios_scoped_actions import CLIENT, actions, approved, request as runtime_request, served  # noqa: F401
from test_fortios_restore import BOUND, CONFIG_A, CONFIG_B, bench as restore_bench  # noqa: F401 (fixture)
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)
from test_fortios_write_scope import create as vdom_create, scoped  # noqa: F401 (fixture)
import test_fortios_write_scope as write_scope
import test_schema_execute as schema_lab

from netops_admin import enrollment, execute
from netops_admin.errors import Rejected
from netops_admin.fortinet_execution import exec_fortios
from netops_core import api as plugin_api
from netops_core.plugins.ft.adapter import fortios_cfg_save, fortios_maintenance as maintenance, fortios_restore

CODE = "fortios_cfg_save_not_automatic"
UNREADABLE = "fortios_cfg_save_unreadable"
CFG_SAVE = "get system global | grep cfg-save"
UNSAFE = ("manual", "revert")
FIXTURES = Path(__file__).parent / "fixtures" / "fortios_cfg_save"


def shown(text, mode):
    """The configuration with cfg-save; None: the line is absent, as show leaves out the default."""
    if mode is None:
        return text
    head, section, rest = text.partition("config system global\n")
    assert section
    return head + section + f"    set cfg-save {mode}\n" + rest


def save_mode(device, mode):
    """Set cfg-save on a simulated device of this process."""
    device.snapshot = lambda: shown(type(device).snapshot(device), mode)


class SecretDevice(FakeFortiOSAF34):
    """A device behind the production access: its state is pickled between the SSH sessions, so the mode is a field."""
    cfg_save = None

    def snapshot(self):
        return shown(super().snapshot(), self.cfg_save)


class VdomDevice(write_scope.ScopedFortiOS):
    cfg_save = "automatic"

    def scope_query(self, domain, scope, check, command):
        answer = super().scope_query(domain, scope, check, command)
        if command != "show full-configuration system global":
            return answer
        assert scope == "global"
        return shown(answer, self.cfg_save)


def store_mode(runtime, mode):
    device = runtime.lab.device
    device.cfg_save = mode
    runtime.lab.store(device)


@pytest.fixture
def vdoms(monkeypatch, request):
    monkeypatch.setattr(write_scope, "ScopedFortiOS", VdomDevice)
    return request.getfixturevalue("scoped")


def refused(runtime, req, mode, device=None):
    """The preview and the apply refuse with the code, the mode and the remedy; nothing is written or journaled."""
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "rejected", preview
    assert preview["reason_codes"] == [CODE] and "plan_sha256" not in preview
    explained(preview["reasons"], mode)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=UNISSUED_PLAN)
    assert caught.value.reason_codes == [CODE]
    explained(caught.value.reasons, mode)
    device = device or runtime.lab.device
    assert device.applied_blocks == [] and runtime.store.records() == []


def unreadable_warned(preview):
    assert preview["result"] == "ready", preview
    assert [warning["code"] for warning in preview["warnings"]] == [UNREADABLE]


def undo_warned(preview, code, mode=None):
    """A ready undo preview warns in the shape of every other preview."""
    assert preview["result"] == "ready", preview
    warning, = preview["warnings"]
    assert warning.keys() == {"code", "message"} and warning["code"] == code
    assert f"cfg-save is {mode}" in warning["message"] if mode else "could not read cfg-save" in warning["message"]
    assert "undo" in warning["message"] or not mode


def explained(reasons, mode):
    reason, = reasons
    assert f"cfg-save is {mode}" in reason and "config system global / set cfg-save automatic" in reason
    assert ("restart by itself" if mode == "revert" else "next restart") in reason


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_profile_change_is_refused_before_the_write(tmp_path, mode):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    save_mode(device, mode)
    refused(runtime, request(), mode, device)


@pytest.mark.parametrize("mode", [None, "automatic"])
def test_a_change_with_automatic_saving_has_no_warning(tmp_path, mode):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    save_mode(device, mode)
    assert "warnings" not in execute.preview(runtime, "lab", request())
    assert approved_apply(runtime, "lab", request())["result"] == "confirmed"


def test_the_mode_set_after_the_preview_refuses_the_apply(tmp_path):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    preview = execute.preview(runtime, "lab", request())
    save_mode(device, "manual")
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", request(), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == [CODE] and device.applied_blocks == []


def test_an_unreadable_mode_only_warns_in_the_preview(tmp_path):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    save_mode(device, "unknown-mode")
    warning, = execute.preview(runtime, "lab", request())["warnings"]
    assert warning["code"] == UNREADABLE and "cfg-save" in warning["message"]
    record = approved_apply(runtime, "lab", request())
    assert record["result"] == "confirmed"
    undo_warned(execute.preview_undo(runtime, record["change_id"], "return the change", issue=True), UNREADABLE)


def test_a_batch_warns_of_an_unreadable_mode(tmp_path):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    save_mode(device, "unknown-mode")
    steps = [{"table": "firewall address", "op": "create", "key": key, "changes": {"subnet": "192.0.2.30/32"}}
             for key in ("new-host", "second-host")]
    unreadable_warned(execute.preview(runtime, "lab", request(table="batch", key="batch", op="update", changes=steps)))


def test_a_schema_transaction_warns_of_an_unreadable_mode(tmp_path, monkeypatch):
    runtime, device = schema_lab.runtime(tmp_path, monkeypatch)
    save_mode(device, "unknown-mode")
    change = schema_lab.request([schema_lab.op(changes={"comment": "final"})])
    unreadable_warned(execute.preview(runtime, "lab", change))


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_batch_is_refused(tmp_path, mode):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    save_mode(device, mode)
    steps = [{"table": "firewall address", "op": "create", "key": key, "changes": {"subnet": "192.0.2.30/32"}}
             for key in ("new-host", "second-host")]
    refused(runtime, request(table="batch", key="batch", op="update", changes=steps), mode, device)


@pytest.mark.parametrize("mode", UNSAFE)
def test_the_enrollment_self_test_is_refused(tmp_path, mode):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    runtime.require_export = False
    save_mode(device, mode)
    with pytest.raises(Rejected) as caught:
        enrollment.run(runtime, "lab", "192.0.2.252/30")
    assert caught.value.reason_codes == [CODE] and device.applied_blocks == []


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_schema_transaction_is_refused_and_its_undo_is_not(tmp_path, monkeypatch, mode):
    runtime, device = schema_lab.runtime(tmp_path, monkeypatch)
    save_mode(device, mode)
    refused(runtime, schema_lab.request([schema_lab.op(changes={"comment": "final"})]), mode, device)
    save_mode(device, None)
    record = approved_apply(runtime, "lab", schema_lab.request([schema_lab.op(changes={"comment": "final"})]))
    assert record["result"] == "confirmed", record
    save_mode(device, mode)
    assert execute.undo(runtime, record["change_id"], "operator undo")["result"] == "confirmed"
    assert device.addresses["source"]["comment"] == "source text"


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_vdom_change_reads_the_mode_in_the_global_context(vdoms, mode):
    store_mode(vdoms, mode)
    refused(vdoms, vdom_create(), mode)
    assert all(domain.applied_blocks == [] for domain in vdoms.lab.device.domains.values())


def test_a_vdom_change_without_a_readable_mode_warns_and_passes(vdoms):
    assert "warnings" not in execute.preview(vdoms, "lab", vdom_create())
    store_mode(vdoms, None)
    preview = execute.preview(vdoms, "lab", vdom_create())
    assert preview["result"] == "ready", preview
    assert [warning["code"] for warning in preview["warnings"]] == [UNREADABLE]
    record = execute.apply(vdoms, "lab", vdom_create(), expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record


@pytest.mark.parametrize("mode", UNSAFE)
def test_an_undo_is_never_refused_and_its_preview_warns(tmp_path, mode):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    record = approved_apply(runtime, "lab", request())
    save_mode(device, mode)
    preview = execute.preview_undo(runtime, record["change_id"], "return the change", issue=True)
    assert preview["result"] == "ready", preview
    warning, = preview["warnings"]
    assert warning["code"] == CODE and f"cfg-save is {mode}" in warning["message"] and "undo" in warning["message"]
    undone = execute.undo(runtime, record["change_id"], "return the change", preview["plan_sha256"])
    assert undone["result"] == "confirmed" and "new-host" not in device.addresses
    assert not device.actions and not device.triggers and not device.stitches


def written_anyway(runtime, monkeypatch):
    """A change that reached the device although the mode is unsafe, as one written by an earlier release."""
    with monkeypatch.context() as patch:
        patch.setattr(fortios_cfg_save, "require", lambda plan, text: None)
        return approved_apply(runtime, "lab", request())


@pytest.mark.parametrize("mode", UNSAFE)
def test_recover_returns_an_interrupted_change(tmp_path, monkeypatch, mode):
    device = FakeFortiOS()
    save_mode(device, mode)
    runtime = make_runtime(tmp_path, device)

    def crash(fake, lines):
        if len(fake.applied_blocks) == 2:
            fake._run(lines)
            raise KeyboardInterrupt

    device.on_apply = crash
    with pytest.raises(KeyboardInterrupt):
        written_anyway(runtime, monkeypatch)
    assert "new-host" in device.addresses
    device.on_apply = None
    settled, = execute.recover(runtime, "lab")
    assert settled["result"] == "reverted", settled
    assert "new-host" not in device.addresses and not device.stitches and not device.actions


@pytest.mark.parametrize("mode", UNSAFE)
def test_an_expired_window_returns_the_change(tmp_path, monkeypatch, mode):
    device = FakeFortiOS()
    save_mode(device, mode)
    runtime = make_runtime(tmp_path, device)

    def lose_the_check_account(fake, lines):
        fake.check_unreadable = len(fake.applied_blocks) == 2

    device.on_apply = lose_the_check_account
    record = written_anyway(runtime, monkeypatch)
    assert record["result"] == "reverted", record
    assert "new-host" not in device.addresses and not device.stitches and not device.actions


@pytest.mark.parametrize("mode", UNSAFE)
def test_an_object_with_a_secret_is_refused_and_its_removal_is_not(lab, mode):  # noqa: F811
    runtime = lab(SecretDevice())
    store_mode(runtime, mode)
    refused(runtime, ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES)), mode)
    store_mode(runtime, None)
    _, record = created(runtime)
    assert record["result"] == "confirmed", record
    store_mode(runtime, mode)
    preview = removal(runtime, record)
    undo_warned(preview, CODE, mode)
    undone = execute.undo(runtime, record["change_id"], "remove the AF3/AF4 test object", preview["plan_sha256"])
    assert undone["result"] == "removed", undone


def test_the_removal_of_an_object_with_a_secret_warns_of_an_unreadable_mode_and_passes(lab):  # noqa: F811
    runtime = lab(SecretDevice())
    store_mode(runtime, "unknown-mode")
    unreadable_warned(execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES))))
    store_mode(runtime, None)
    _, record = created(runtime)
    assert "warnings" not in removal(runtime, record)
    store_mode(runtime, "unknown-mode")
    preview = removal(runtime, record)
    undo_warned(preview, UNREADABLE)
    undone = execute.undo(runtime, record["change_id"], "remove the AF3/AF4 test object", preview["plan_sha256"])
    assert undone["result"] == "removed", undone


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_port_bounce_writes_the_configuration_and_is_refused(tmp_path, mode):
    switch = Switch("fg60")
    runtime = switch_runtime(tmp_path, switch)
    bounce, approval = prepare(runtime, switch, "port-bounce")
    save_mode(switch, mode)
    with pytest.raises(Rejected) as caught:
        apply_oneshot(runtime, "port-bounce", bounce, approval)
    assert caught.value.reason_codes == [CODE]
    preview = exec_fortios.preview(runtime, "lab", "port-bounce", bounce)
    assert preview["result"] == "rejected" and preview["reason_codes"] == [CODE], preview
    assert switch.applied_blocks == [] and switch.admin == "up"


def test_a_port_bounce_warns_of_an_unreadable_mode(tmp_path):
    switch = Switch("fg60")
    runtime = switch_runtime(tmp_path, switch)
    save_mode(switch, "unknown-mode")
    unreadable_warned(prepare(runtime, switch, "port-bounce")[1])


def test_a_poe_cycle_writes_no_configuration(tmp_path):
    switch = Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = switch_runtime(tmp_path, switch)
    save_mode(switch, "manual")
    cycle, approval = prepare(runtime, switch, "poe-cycle")
    assert "warnings" not in approval
    assert apply_oneshot(runtime, "poe-cycle", cycle, approval)["result"] == "confirmed"


def test_a_runtime_action_and_a_clear_are_not_checked(served):  # noqa: F811
    device, _ = served
    save_mode(device, "manual")
    ban = runtime_request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 600}, impact=False)
    assert approved(ban)["result"] == "confirmed"
    assert approved(runtime_request(actions.ARP, "port-desc-01", label="arp"))["result"] == "confirmed"


@pytest.mark.parametrize("mode", UNSAFE)
def test_maintenance_names_the_mode_and_the_remedy(mode):
    device = Maintained("peer")
    state = maintenance._identity(device)
    device.transcript[CFG_SAVE] = f"cfg-save            : {mode}\n"
    with pytest.raises(plugin_api.Rejected) as caught:
        maintenance._guard_gate(device, state)
    assert caught.value.reason_codes == [CODE]
    explained(caught.value.reasons, mode)


def test_the_restart_firmware_and_restore_of_the_fortigate_need_a_readable_mode():
    device = Maintained("peer")
    state = maintenance._identity(device)
    del device.transcript[CFG_SAVE]
    with pytest.raises(plugin_api.Rejected) as caught:
        maintenance._guard_gate(device, state)
    assert caught.value.reason_codes == ["fortios_maint_unreadable"]


AP = "FP231KEXAMPLE01"


def ap_firmware(monkeypatch):
    """A FortiAP upgrade, which sets image-download in the FortiGate configuration; the AP reads are not the subject."""
    monkeypatch.setattr(maintenance, "_managed", lambda *_: (
        {"model": "FP231K", "version": "7.6.8", "build": 3744, "serial_sha256": maintenance._serial(AP)},
        {"ssid_interfaces": [], "profile": "profile", "fortiswitches": []}, None))
    return {**firmware_request(), "serial": AP, "endpoint_impact": AP, "compatibility_verified": True,
            "image": "FAP_231K-v7-build3800-FORTINET.out"}


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_fortiap_upgrade_through_the_fortigate_is_refused(bench, monkeypatch, mode):  # noqa: F811
    body = ap_firmware(monkeypatch)
    bench.device.transcript[CFG_SAVE] = f"cfg-save            : {mode}\n"
    with pytest.raises(Rejected) as caught:
        run(bench, "firmware-ap", body)
    assert caught.value.reason_codes == [CODE] and bench.device.writes == []
    explained(caught.value.reasons, mode)


@pytest.mark.parametrize(("answer", "noted"), [("cfg-save            : automatic\n", False), (None, True)])
def test_a_fortiap_upgrade_without_a_readable_mode_says_so(bench, monkeypatch, answer, noted):  # noqa: F811
    body = ap_firmware(monkeypatch)
    bench.device.transcript.pop(CFG_SAVE)
    if answer:
        bench.device.transcript[CFG_SAVE] = answer
    preview = run(bench, "firmware-ap", body)
    assert preview["result"] == "ready", preview
    assert ("could not read cfg-save" in preview["plan"]["return_note"]) is noted
    assert [warning["code"] for warning in preview.get("warnings", [])] == ([UNREADABLE] if noted else [])


def mode_from_the_configuration(device, monkeypatch):
    """The device reads cfg-save from the configuration that it holds, the one that its checksum follows."""
    answer = device.answer

    def reading(command):
        if command != CFG_SAVE:
            return answer(command)
        held = re.search(rb"set cfg-save (\S+)", device.config)
        return 0, "cfg-save            : %s \n" % (held[1].decode() if held else "automatic")

    monkeypatch.setattr(device, "answer", reading)


def restore_undo_warned(preview, code, mode=None):
    """The undo of a restore needs the verified state, so its warning never asks for a change of cfg-save."""
    undo_warned(preview, code, mode)
    message = preview["warnings"][0]["message"]
    assert fortios_cfg_save.REMEDY not in message and "cfg-save of the pre-image" in message
    assert ("Do not change it before this undo" in message) is bool(mode)


@pytest.mark.parametrize("mode", UNSAFE)
def test_a_restore_is_refused_and_its_undo_is_not(restore_bench, monkeypatch, mode):  # noqa: F811
    lab, device = restore_bench, restore_bench.device
    mode_from_the_configuration(device, monkeypatch)
    bound = lab.seal("a.netops-backup", shown(CONFIG_A.decode(), mode).encode(), BOUND)
    device.config = shown(CONFIG_B.decode(), mode).encode()
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios_restore._device_state(device)
    assert caught.value.reason_codes == [CODE]
    device.config = CONFIG_B
    _, _, sent = lab.apply("restore-002", source=bound)
    lab.restart()
    assert lab.verify(sent)[1]["result"] == "confirmed"
    restored = device.config
    assert f"set cfg-save {mode}\n".encode() in restored
    undo = lab.arguments("undo-001", "--undo", sent["change_id"])
    _, preview = lab.run(undo)
    restore_undo_warned(preview, CODE, mode)
    # another cfg-save is another configuration: neither the approved undo nor a new preview passes
    device.config = shown(CONFIG_A.decode(), "automatic").encode()
    lab.advance(fortios_restore.RECONNECT_SECONDS)
    for arguments in ([*undo, "--confirm", preview["plan_sha256"]], undo):
        _, answer = lab.run(arguments)
        assert answer["result"] == "rejected", answer
        assert answer["reason_codes"] == ["fortios_restore_undo_unavailable"]
    assert len(device.uploads) == 1
    device.config = restored
    preview, _, undone = lab.apply("undo-002", "--undo", sent["change_id"])
    restore_undo_warned(preview, CODE, mode)
    assert undone["result"] == "restarting" and len(device.uploads) == 2
    lab.restart()
    assert lab.verify(undone)[1]["result"] == "confirmed"
    assert device.held(device.config) == device.held(CONFIG_B)      # with the automatic cfg-save of the pre-image


@pytest.mark.parametrize("failure", [None, "refused", "timeout"])
def test_the_undo_of_a_restore_survives_a_failed_read_of_the_mode(  # noqa: F811
        restore_bench, monkeypatch, failure):
    lab, bound = restore_bench, restore_bench.seal("a.netops-backup", CONFIG_A, BOUND)
    lab.device.config = CONFIG_B
    restored, _, sent = lab.apply("restore-003", source=bound)
    assert "warnings" not in restored
    lab.restart()
    assert lab.verify(sent)[1]["result"] == "confirmed"
    query = lab.device.query_status

    def failing(command):
        if command == CFG_SAVE and failure == "timeout":
            raise plugin_api.AccessError("read timed out")
        return (1, "") if command == CFG_SAVE and failure else query(command)

    monkeypatch.setattr(lab.device, "query_status", failing)
    preview, _, undone = lab.apply("undo-003", "--undo", sent["change_id"])
    if failure:
        restore_undo_warned(preview, UNREADABLE)
    else:
        assert "warnings" not in preview
    assert undone["result"] == "restarting" and len(lab.device.uploads) == 2


@pytest.mark.parametrize("mode", ["automatic", "manual"])
def test_the_measured_answers_agree(tmp_path, mode):
    """FortiOS 8.0.3: get names the mode, show leaves out the default automatic."""
    answer = (FIXTURES / f"get-{mode}.txt").read_text()
    line = (FIXTURES / f"show-{mode}.txt").read_text()
    assert fortios_cfg_save.mode_of(f"config system global\n{line}end\n", full=False) == mode
    device = Maintained("peer")
    state = maintenance._identity(device)
    device.transcript[CFG_SAVE] = answer
    if mode == "automatic":
        assert maintenance._guard_gate(device, state)["flash"]
        return
    with pytest.raises(plugin_api.Rejected) as caught:
        maintenance._guard_gate(device, state)
    explained(caught.value.reasons, mode)
