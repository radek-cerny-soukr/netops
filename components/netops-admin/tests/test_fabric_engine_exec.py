from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from golden_meta import FABRIC_ENGINE_GOLDEN_META
from netops_admin import plugin_host
from netops_admin.errors import Rejected
from netops_core import api, registry, session
from netops_core.host import role_callback
from netops_core.plugins.xt.identity import fabric_engine, fabric_engine_ssh

enrollment = plugin_host.xt_layer("plan.fabric_engine_enrollment")
execute = plugin_host.xt_layer("adapter.exec_fabric_engine")
save = plugin_host.xt_layer("adapter.fabric_engine_save")

FIXTURES = Path(__file__).parent / "fixtures" / "fabric_engine_exec"
RESET = "reset -in 1"
CREATE = "vlan create 3999 name test-vlan type port-mstprstp 0"
STARTUP = "more /intflash/config.cfg"
PROMPT = fabric_engine_ssh.parse_prompt("example-switch:1#")


def fixture(name):
    return (FIXTURES / (name + ".txt")).read_text(encoding="utf-8")


@pytest.mark.parametrize("filename", FABRIC_ENGINE_GOLDEN_META)
def test_virtual_capture_integrity(filename):
    _, length, digest = FABRIC_ENGINE_GOLDEN_META[filename]
    data = (FIXTURES / filename).read_bytes()
    assert len(data) == length and sha256(data).hexdigest() == digest


class Shell:
    def __init__(self, *, login="example-admin", role="rwa"):
        self.login = login
        self.commands = []
        self.after = {}
        self.reads = {
            fabric_engine.SYS_INFO: fixture("sys-info"),
            fabric_engine.SOFTWARE: fixture("software-idle"),
            fabric_engine.CLI_INFO: "more            : true\nscreen-lines    : 23\n",
            fabric_engine.BOOT_FLAGS: fixture("boot-flags"),
            fabric_engine.account_query(login): f"{login} {role}\n",
            save.BOOT_CHOICE: fixture("boot-choice"),
            execute.UPTIME: fixture("uptime-before"),
            save.RUNNING: fixture("running-derived"),
            STARTUP: fixture("startup-derived"),
        }

    def enable(self):
        self.commands.append("enable")
        return PROMPT

    def _result(self, value):
        if isinstance(value, Exception):
            raise value
        rc = int(value == fixture("refused"))
        return fabric_engine_ssh.Result(rc, value.encode(), "", "t0", "t1",
                                       prompt=PROMPT, complete=not rc)

    def run(self, command):
        self.commands.append(command)
        return self._result(self.reads[command])

    def arm_reset(self, minutes):
        assert minutes == 1
        self.commands.append(RESET)
        self.reads[fabric_engine.SOFTWARE] = self.after.get("armed", fixture("software-armed"))
        return self._result(self.after.get("arm_answer", ""))

    def configure(self, commands):
        assert commands == (CREATE,)
        self.commands.extend(("configure terminal", *commands, "end"))
        self.reads[save.RUNNING] = self.after.get("running", fixture("running-changed-derived"))
        return self._result(self.after.get("apply_answer", ""))

    def execute(self, command):
        self.commands.append(command)
        if command == execute.CANCEL:
            self.reads[fabric_engine.SOFTWARE] = self.after.get("canceled", fixture("software-idle"))
            return self._result(self.after.get("cancel_answer", fixture("canceled")))
        assert command == save.COMMAND
        self.reads[STARTUP] = self.after.get("saved", self.reads[save.RUNNING])
        return self._result(self.after.get("save_answer", ""))


def example_enrollment(shell, checker=None, firmware="9.3.1.0"):
    return enrollment.enroll(shell, checker=checker, target="pinned-example-target", firmware=firmware)


class Journal(list):
    now = 10000.0
    lease = True

    def load(self):
        return self[-1] if self else None


@pytest.fixture
def prepared():
    shell = Shell()
    enrolled = example_enrollment(shell)
    journal = Journal()
    with plugin_host.converting():
        executor = execute.Executor(shell, enrolled, load=role_callback(journal.load),
                                    journal=role_callback(journal.append),
                                    exclusive=role_callback(lambda: journal.lease), clock=role_callback(lambda: journal.now))
    plan = execute.plan_change(enrolled, save.snapshot(shell), fixture("running-changed-derived"),
                               [CREATE], timer_minutes=1)
    return shell, journal, executor, plan


def arm(executor, plan):
    with plugin_host.converting():
        return executor.arm(plan, expected_plan_sha256=plan.plan_sha256)


def approve_save(shell, executor):
    return save.preview(save.snapshot(shell), target=executor.enrolled.binding)["plan_sha256"]


def test_read_only_enrollment_and_check_role():
    writer, checker = Shell(), Shell(login="example-reader", role="ro")
    result = example_enrollment(writer, checker)
    assert result.identity.build == "FEGNS3.9.3.1.0.GA"
    assert result.check_login == checker.login
    assert result == example_enrollment(writer, checker, firmware=result.identity.build)
    assert result.binding != example_enrollment(writer).binding
    assert all(command == "enable" or command.startswith("show ") for command in writer.commands + checker.commands)


@pytest.mark.parametrize("role", ["ro", "rw", "l2"])
def test_enrollment_rejects_unproven_roles(role):
    with pytest.raises(Rejected, match="classic rwa"):
        example_enrollment(Shell(role=role))


@pytest.mark.parametrize("version,build", [
    ("9.3.1.0", "Other.9.3.1.0.GA"),
    ("9.3.3.0", "FE.9.3.3.0.GA"),
])
def test_enrollment_rejects_unverified_guard_build(version, build):
    shell = Shell()
    shell.reads[fabric_engine.SYS_INFO] = fixture("sys-info").replace("9.3.1.0", version)
    shell.reads[fabric_engine.SOFTWARE] = fixture("software-idle").replace("FEGNS3.9.3.1.0.GA", build)
    with pytest.raises(Rejected) as error:
        example_enrollment(shell, firmware=version)
    assert error.value.reason_codes == ["fabric_engine_guard_unverified"]
    assert set(shell.commands) == {"enable", fabric_engine.SYS_INFO, fabric_engine.SOFTWARE}


HW = Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.3.0"


def test_hardware_5320_guard_build_enrolls_and_reads_the_measured_countdown():
    shell = Shell()
    shell.reads[fabric_engine.SYS_INFO] = (HW / "sys-info.txt").read_text()
    shell.reads[fabric_engine.SOFTWARE] = (HW / "software.txt").read_text()
    result = example_enrollment(shell, firmware="9.3.3.0.GA")
    assert result.identity == fabric_engine.Identity("5320-48T-8XE", "9.3.3.0", "9.3.3.0.GA")
    assert execute.countdown((HW / "software.txt").read_text()) is None
    assert execute.countdown((HW / "software-reset.txt").read_text()) == 300
    # The same release on a model without its own measurement keeps the guard refusal.
    other = Shell()
    other.reads[fabric_engine.SYS_INFO] = shell.reads[fabric_engine.SYS_INFO].replace("5320-48T-8XE", "5420F-24P-4XE")
    other.reads[fabric_engine.SOFTWARE] = shell.reads[fabric_engine.SOFTWARE]
    with pytest.raises(Rejected) as error:
        example_enrollment(other, firmware="9.3.3.0.GA")
    assert error.value.reason_codes == ["fabric_engine_guard_unverified"]


def test_hardware_4220_guard_build_enrolls_and_reads_the_measured_countdown():
    # Measured on a physical 4220-12P-4X, 9.3.3.0: same question, countdown and cancel reply as on 5320.
    shell = Shell()
    shell.reads[fabric_engine.SYS_INFO] = (HW / "sys-info-4220.txt").read_text()
    shell.reads[fabric_engine.SOFTWARE] = (HW / "software-4220.txt").read_text()
    result = example_enrollment(shell, firmware="9.3.3.0.GA")
    assert result.identity == fabric_engine.Identity("4220-12P-4X", "9.3.3.0", "9.3.3.0.GA")
    assert execute.countdown((HW / "software-4220.txt").read_text()) is None
    assert execute.countdown((HW / "software-reset-4220.txt").read_text()) == 300


@pytest.mark.parametrize("line", [
    "sav", "res", "del", "ren", "rename",
    "exit", " EXIT ", "exit-vrf", "end", "logout", "logou",
    "reset", "save", "copy", "delete", "boot", "source", "software",
    "CO", "no re", "default sa", "no", "default",
    "configure terminal", "show sys-info", "sh sys-info", "more", "do", "unsupported",
    "vla", CREATE + "\n", CREATE + "\r", CREATE + "\t", CREATE + "\x1a",
    CREATE + ";", CREATE + "|", CREATE + "?", "", "  ",
])
def test_plan_refuses_non_configuration_commands(prepared, line):
    shell, journal, executor, _ = prepared
    configs = save.snapshot(shell)
    previous_commands = shell.commands.copy()
    with pytest.raises(Rejected) as error:
        execute.plan_change(executor.enrolled, configs, fixture("running-changed-derived"), [CREATE, line])
    assert error.value.reason_codes == ["fabric_engine_config_commands_invalid"]
    assert shell.commands == previous_commands
    assert not journal


def test_plan_accepts_exact_configuration_verbs(prepared):
    shell, _, executor, _ = prepared
    commands = (CREATE, "interface vlan 3999", "NO shutdown", "default mtu")
    plan = execute.plan_change(executor.enrolled, save.snapshot(shell), fixture("running-changed-derived"), commands)
    assert plan.commands == commands


def test_arm_validates_commands_on_supplied_plan(prepared):
    shell, journal, executor, plan = prepared
    with pytest.raises(Rejected) as error:
        arm(executor, replace(plan, commands=("exit",)))
    assert error.value.reason_codes == ["fabric_engine_config_commands_invalid"]
    assert not journal and RESET not in shell.commands


def test_apply_validates_commands_at_write_boundary(prepared):
    shell, journal, executor, plan = prepared
    armed = arm(executor, plan)
    invalid = replace(plan, commands=("reset",))
    armed = replace(armed, plan_sha256=invalid.plan_sha256)
    journal.append(armed)
    executor._armed_plan = invalid.plan_sha256
    previous_commands = shell.commands.copy()
    with pytest.raises(Rejected, match="invalid configuration commands"):
        with plugin_host.converting():
            executor.apply(armed, invalid)
    assert shell.commands == previous_commands


def test_refused_pre_command_arm_allows_next_arm(prepared):
    shell, journal, executor, plan = prepared

    def interrupt(record):
        journal.append(record)
        if record.phase == "arming" and len(journal) == 1:
            journal.lease = False

    with plugin_host.converting():
        executor = execute.Executor(shell, executor.enrolled, load=role_callback(journal.load),
                                    journal=role_callback(interrupt), exclusive=role_callback(lambda: journal.lease),
                                    clock=role_callback(lambda: journal.now))
    with pytest.raises(Rejected, match="exclusive"):
        arm(executor, plan)
    assert journal.load().phase == "refused" and RESET not in shell.commands
    journal.lease = True
    assert arm(executor, plan).phase == "armed" and shell.commands.count(RESET) == 1


@pytest.mark.parametrize("name,seconds", [("idle", None), ("armed", 60), ("remaining", 57), ("replaced", 120)])
def test_countdown_measured(name, seconds):
    assert execute.countdown(fixture("software-" + name)) == seconds


@pytest.mark.parametrize("value", ["", "Reset in : 1 month\n", "Reset in : 60 seconds\n",
                                  "Reset in : 57 seconds\nReset in : 58 seconds\n"])
def test_countdown_rejects_incomplete_or_ambiguous_status(value):
    text = fixture("software-idle") + value if value else fixture("software-idle").splitlines()[0]
    with pytest.raises(Rejected, match="countdown|incomplete"):
        execute.countdown(text)


def test_confirm_preserves_plan_changed_for_snapshot_drift_only(prepared):
    shell, _, executor, plan = prepared
    with plugin_host.converting():
        verified = executor.apply(arm(executor, plan), plan)
    assert verified.phase == "verified"
    shell.reads[save.RUNNING] = fixture("running-derived")
    with plugin_host.converting():
        refused = executor.confirm(verified)
    assert (refused.phase, refused.reason) == ("recovery_pending", "plan_changed")
    assert execute.CANCEL not in shell.commands


def test_confirm_records_timer_failure_without_reason_codes(prepared, monkeypatch):
    shell, _, executor, plan = prepared
    with plugin_host.converting():
        verified = executor.apply(arm(executor, plan), plan)
    assert verified.phase == "verified"

    def unreadable(self, record):
        raise Rejected(["status unavailable"], reason_codes=[])

    cls = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine").Executor
    monkeypatch.setattr(cls, "_owned", role_callback(unreadable))
    with plugin_host.converting():
        refused = executor.confirm(verified)
    assert (refused.phase, refused.reason) == ("unknown", "fabric_engine_timer_unreadable")
    assert execute.CANCEL not in shell.commands


def test_confirm_preserves_plan_changed_with_tuple_reason_codes(prepared, monkeypatch):
    shell, _, executor, plan = prepared
    with plugin_host.converting():
        verified = executor.apply(arm(executor, plan), plan)
    refused = Rejected(["state changed"], reason_codes=["plan_changed"])
    refused.reason_codes = ("plan_changed",)

    def changed(self, record):
        raise refused

    cls = registry.layer(api.Family.EXTREME, "adapter.exec_fabric_engine").Executor
    monkeypatch.setattr(cls, "confirmable", role_callback(changed))
    with plugin_host.converting():
        result = executor.confirm(verified)
    assert (result.phase, result.reason) == ("recovery_pending", "plan_changed")
    assert execute.CANCEL not in shell.commands


@pytest.mark.parametrize(("boot_output", "uptime_output"), [
    ("boot-choice", "uptime-before"),
    ("boot-choice-live", "uptime-live"),
])
def test_full_order_and_optional_save(prepared, boot_output, uptime_output):
    shell, journal, executor, plan = prepared
    shell.reads[save.BOOT_CHOICE] = fixture(boot_output)
    shell.reads[execute.UPTIME] = fixture(uptime_output)
    assert plan.diff == ('+ vlan create 3999 name "test-vlan" type port-mstprstp 0',)
    armed = arm(executor, plan)
    assert armed.phase == "armed"
    journal.now += 3
    shell.reads[fabric_engine.SOFTWARE] = fixture("software-remaining")
    with plugin_host.converting():
        verified = executor.apply(armed, plan)
    with plugin_host.converting():
        confirmed = executor.confirm(verified)
    assert confirmed.phase == "confirmed"
    assert shell.commands.index(RESET) < shell.commands.index(CREATE) < shell.commands.index(execute.CANCEL)
    assert shell.commands[shell.commands.index(execute.CANCEL) + 1] == fabric_engine.SOFTWARE
    assert save.COMMAND not in shell.commands
    with pytest.raises(Rejected, match="missing or stale"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=None)
    with plugin_host.converting():
        executor.save(expected_plan_sha256=approve_save(shell, executor))
    assert journal.load().phase == "saved"
    assert shell.commands.index(execute.CANCEL) < shell.commands.index(save.COMMAND)
    assert save.snapshot(shell).running_sha256 == save.snapshot(shell).startup_sha256
    assert [record.phase for record in journal] == ["arming", "armed", "applying", "verified", "canceling",
                                                    "confirmed", "saving", "saved"]


def test_boot_choice_rejects_unexpected_text_after_banner(prepared):
    shell, _, executor, plan = prepared
    response = fixture("boot-choice-live").replace("choice primary config-file", "unexpected config-file")
    shell.reads[save.BOOT_CHOICE] = response
    with pytest.raises(Rejected, match="choices are unclear"):
        arm(executor, plan)
    assert RESET not in shell.commands


def test_uptime_rejects_unexpected_text_after_banner(prepared):
    shell, journal, executor, plan = prepared
    shell.reads[execute.UPTIME] = fixture("uptime-live") + "unexpected status\n"
    with pytest.raises(Rejected) as error:
        arm(executor, plan)
    assert error.value.reason_codes == ["fabric_engine_uptime_unverified"]
    assert not journal and RESET not in shell.commands


def test_approval_and_lease_required(prepared):
    shell, journal, executor, plan = prepared
    with pytest.raises(Rejected, match="missing or stale"):
        with plugin_host.converting():
            executor.arm(plan, expected_plan_sha256=None)
    journal.lease = False
    with pytest.raises(Rejected, match="exclusive"):
        arm(executor, plan)
    assert RESET not in shell.commands


def test_foreign_timer_is_untouched(prepared):
    shell, journal, executor, plan = prepared
    shell.reads[fabric_engine.SOFTWARE] = fixture("software-replaced")
    with pytest.raises(Rejected, match="already has") as error:
        arm(executor, plan)
    assert error.value.reason_codes == ["fabric_engine_foreign_timer"]
    with pytest.raises(Rejected, match="already has"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approve_save(shell, executor))
    assert RESET not in shell.commands and execute.CANCEL not in shell.commands and save.COMMAND not in shell.commands
    assert not journal


@pytest.mark.parametrize("overrides", [{"armed": fixture("software-idle")},
                                       {"arm_answer": fixture("replaced")},
                                       {"arm_answer": fixture("refused")},
                                       {"arm_answer": session.SessionError("transport lost", code="disconnected")}])
def test_ambiguous_arming_blocks_all_mutation(prepared, overrides):
    shell, journal, executor, plan = prepared
    shell.after.update(overrides)
    record = arm(executor, plan)
    assert record.phase == "unknown"
    with pytest.raises(Rejected, match="phase"):
        with plugin_host.converting():
            executor.apply(record, plan)
    with pytest.raises(Rejected, match="unresolved"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approve_save(shell, executor))
    with pytest.raises(Rejected, match="unresolved"):
        arm(executor, plan)
    assert shell.commands.count(RESET) == 1 and CREATE not in shell.commands


def test_failed_arm_waits_until_latest_possible_deadline(prepared, monkeypatch):
    shell, journal, executor, plan = prepared
    started = journal.now
    original_arm = shell.arm_reset

    def delayed_arm(minutes):
        journal.now += 8
        return original_arm(minutes)

    shell.after["arm_answer"] = session.SessionError("transport lost", code="disconnected")
    monkeypatch.setattr(shell, "arm_reset", delayed_arm)
    record = arm(executor, plan)
    assert record.phase == "unknown"
    assert record.deadline_earliest == started + 60
    assert record.deadline_latest == started + 68
    journal.now = record.deadline_earliest
    shell.commands.clear()
    with plugin_host.converting():
        assert executor.observe_recovery(record) == record
    assert not shell.commands


@pytest.mark.parametrize("when", ["before apply", "before cancel"])
def test_replacement_blocks_next_step(prepared, when):
    shell, journal, executor, plan = prepared
    armed = arm(executor, plan)
    if when == "before apply":
        shell.reads[fabric_engine.SOFTWARE] = fixture("software-replaced")
        with plugin_host.converting():
            assert executor.apply(armed, plan).phase == "unknown"
        assert CREATE not in shell.commands
    else:
        with plugin_host.converting():
            verified = executor.apply(armed, plan)
        shell.reads[fabric_engine.SOFTWARE] = fixture("software-replaced")
        with plugin_host.converting():
            assert executor.confirm(verified).phase == "unknown"
    assert execute.CANCEL not in shell.commands


@pytest.mark.parametrize("overrides", [{"cancel_answer": ""},
                                       {"canceled": fixture("software-armed")},
                                       {"cancel_answer": session.SessionError("transport lost", code="disconnected")}])
def test_ambiguous_cancel_blocks_save_and_retry(prepared, overrides):
    shell, journal, executor, plan = prepared
    with plugin_host.converting():
        verified = executor.apply(arm(executor, plan), plan)
    shell.after.update(overrides)
    with plugin_host.converting():
        record = executor.confirm(verified)
    assert record.phase == "unknown"
    with pytest.raises(Rejected, match="phase"):
        with plugin_host.converting():
            executor.confirm(verified)
    with pytest.raises(Rejected, match="unresolved"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approve_save(shell, executor))
    assert shell.commands.count(execute.CANCEL) == 1 and save.COMMAND not in shell.commands


@pytest.mark.parametrize("change", ["timeout", "wrong"])
def test_partial_apply_leaves_timer_and_requires_recovery(prepared, change):
    shell, journal, executor, plan = prepared
    armed = arm(executor, plan)
    if change == "timeout":
        shell.after["apply_answer"] = session.SessionError("transport lost", code="disconnected")
    else:
        shell.after["running"] = fixture("running-derived")
    with plugin_host.converting():
        record = executor.apply(armed, plan)
    assert record.phase == "recovery_pending"
    assert execute.CANCEL not in shell.commands
    assert execute.countdown(shell.reads[fabric_engine.SOFTWARE]) == 60
    with plugin_host.converting():
        assert executor.observe_recovery(record) == record


def test_expiry_needs_availability_reboot_and_startup_match(prepared):
    shell, journal, executor, plan = prepared
    with plugin_host.converting():
        applied = executor.apply(arm(executor, plan), plan)
    lost = session.SessionError("connection timed out", code="timeout")
    shell.reads[fabric_engine.SOFTWARE] = lost
    with plugin_host.converting():
        assert executor.observe_recovery(applied) == applied
    journal.now += 300
    with plugin_host.converting():
        waiting = executor.observe_recovery(applied)
    assert waiting.phase == "recovery_pending" and waiting.reason == "fabric_engine_read_timeout"
    shell.reads[fabric_engine.SOFTWARE] = fixture("software-idle")
    with plugin_host.converting():
        waiting = executor.observe_recovery(waiting)
    assert waiting.reason == "fabric_engine_restart_unverified"
    shell.reads[execute.UPTIME] = fixture("uptime-after")
    with plugin_host.converting():
        waiting = executor.observe_recovery(waiting)
    assert waiting.reason == "fabric_engine_recovery_mismatch"
    shell.reads[save.RUNNING] = fixture("running-derived")
    with plugin_host.converting():
        assert executor.observe_recovery(waiting).phase == "recovered"
    assert execute.CANCEL not in shell.commands and save.COMMAND not in shell.commands


def test_crash_checkpoint_prevents_replaying_mutations(prepared):
    shell, journal, executor, plan = prepared
    armed = arm(executor, plan)
    journal.append(replace(armed, phase="applying"))
    with pytest.raises(Rejected, match="phase"):
        with plugin_host.converting():
            executor.apply(armed, plan)
    with pytest.raises(Rejected, match="unresolved"):
        arm(executor, plan)
    assert shell.commands.count(RESET) == 1 and CREATE not in shell.commands


@pytest.mark.parametrize("variant", ["truncate", "unknown", "bad-path"])
def test_incomplete_or_unrecognized_startup_refused(prepared, variant):
    shell, journal, executor, plan = prepared
    if variant == "truncate":
        shell.reads[STARTUP] = fixture("startup-derived").removesuffix("end\n")
    elif variant == "unknown":
        shell.reads[STARTUP] = fixture("startup-derived").replace("end\n", "unknown-feature on\nend\n")
    else:
        shell.reads[save.BOOT_CHOICE] = fixture("boot-choice").replace("config.cfg", "../config.cfg")
    with pytest.raises(Rejected, match="configuration"):
        arm(executor, plan)
    assert RESET not in shell.commands


def test_unsaved_baseline_and_stale_save_rejected(prepared):
    shell, journal, executor, plan = prepared
    approved = approve_save(shell, executor)
    shell.reads[save.RUNNING] = fixture("running-changed-derived")
    with pytest.raises(Rejected, match="rollback baseline"):
        arm(executor, plan)
    with pytest.raises(Rejected, match="must agree"):
        execute.plan_change(executor.enrolled, save.snapshot(shell), fixture("running-derived"), [CREATE])
    with pytest.raises(Rejected, match="stale"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approved)
    assert RESET not in shell.commands and save.COMMAND not in shell.commands


def test_redacted_diff_still_binds_secret_changes(prepared):
    shell, _, executor, plan = prepared
    shell.reads[save.RUNNING] = fixture("running-changed-derived").replace(
        "end\n", 'snmp-server community "sensitive1" ro\nend\n')
    first = save.preview(save.snapshot(shell), target=executor.enrolled.binding)
    shell.reads[save.RUNNING] = shell.reads[save.RUNNING].replace("sensitive1", "sensitive2")
    second = save.preview(save.snapshot(shell), target=executor.enrolled.binding)
    assert first["diff"] == second["diff"] == [plan.diff[0], '+ snmp-server community "<REDACTED>" ro']
    assert first["plan_sha256"] != second["plan_sha256"]
    assert "sensitive" not in repr(second)
    assert first["snapshot_input"] == save.SNAPSHOT_INPUT == "redacted-v2"


def test_save_plan_of_redaction_version_1_is_refused_with_a_new_preview(prepared):
    """A save previewed under redaction version 1 had another public diff and no snapshot input: its plan_sha256
    is recognized as an earlier format and a new preview is required."""
    shell, _, executor, _ = prepared
    shell.reads[save.RUNNING] = fixture("running-changed-derived").replace(
        "end\n", 'snmp-server community "sensitive1" ro\nend\n')
    current = save.preview(save.snapshot(shell), target=executor.enrolled.binding)
    legacy = {key: value for key, value in current.items() if key not in ("plan_sha256", "snapshot_input")}
    legacy["diff"] = [line if "snmp-server" not in line else "+ [redacted]" for line in current["diff"]]
    legacy_sha256 = save.digest(legacy)
    assert legacy_sha256 != current["plan_sha256"]
    with pytest.raises(Rejected, match="new preview") as refused:
        save.verify_plan(save.snapshot(shell), executor.enrolled.binding, legacy_sha256)
    assert refused.value.reason_codes == ["redaction_version_changed"]


def test_save_diff_shows_typed_vist_rows_and_redacts_adjacent_secret_syntax():
    before = save._parsed("config terminal\nrouter isis\nexit\nend\n", "running")[0]
    after = save._parsed(
        "config terminal\nrouter isis\n"
        "spbm 1 smlt-peer-system-id 02ff.0000.0010\n"
        "spbm 1 smlt-virtual-bmac 00:00:5e:00:53:3e\nexit\n"
        "virtual-ist peer-ip 198.51.100.2 vlan 3993\n"
        'snmp-server community "sensitive" ro\nend\n', "running")[0]
    assert save.diff(before, after)["diff"] == [
        "+ spbm 1 smlt-peer-system-id 02ff.0000.0010",
        "+ spbm 1 smlt-virtual-bmac 00:00:5e:00:53:3e",
        "+ virtual-ist peer-ip 198.51.100.2 vlan 3993",
        '+ snmp-server community "<REDACTED>" ro',
    ]


def test_save_diff_returns_every_changed_line_with_only_secret_values_masked():
    before = save._parsed("config terminal\nrouter isis\nexit\nend\n", "running")[0]
    after = save._parsed(
        "config terminal\nip vrf blue-vrf vrfid 2\n"
        "ip route 198.51.100.0 255.255.255.0 192.0.2.1 weight 10\n"
        "ntp server 192.0.2.123 auth-enable authentication-key 1\n"
        "router isis\nsystem-id 0200.0000.0001\n"
        "isis hello-auth type hmac-sha-256 key Ksecretvalue1 key-id 3\nexit\n"
        "username op level rwa password Ksecretvalue2\n"
        "snmp-server user netops-ro sha Ksecretvalue3 aes Ksecretvalue4\nend\n", "running")[0]
    result = save.diff(before, after)
    assert result["diff"] == [
        "+ ip vrf blue-vrf vrfid 2",
        "+ ip route 198.51.100.0 255.255.255.0 192.0.2.1 weight 10",
        "+ ntp server 192.0.2.123 auth-enable authentication-key 1",
        "+ system-id 0200.0000.0001",
        "+ isis hello-auth type hmac-sha-256 key <REDACTED> key-id 3",
        "+ username op level rwa password <REDACTED>",
        "+ snmp-server user netops-ro sha <REDACTED> aes <REDACTED>",
    ]
    assert "Ksecretvalue" not in repr(result)


def test_save_preview_keeps_opaque_and_comment_lines(prepared):
    shell, _, executor, _ = prepared
    shell.reads[save.RUNNING] = fixture("running-derived").replace(
        "end\n", "# new switch setting\nnew-format 192.0.2.17\n# snmp-server host 192.0.2.9 v2c synthetic\nend\n")
    configs = save.snapshot(shell, allow_unparsed=True)
    plan = save.preview(configs, target=executor.enrolled.binding)
    assert plan["diff"] == [
        "+ # new switch setting",
        "+ new-format 192.0.2.17",
        "+ # snmp-server host 192.0.2.9 v2c <REDACTED>",
    ]
    assert configs.running_sha256 != configs.startup_sha256
    with pytest.raises(Rejected, match="unrecognized"):
        save.snapshot(shell)


@pytest.mark.parametrize("overrides", [{"saved": fixture("startup-derived")},
                                       {"save_answer": session.SessionError("transport lost", code="disconnected")}])
def test_save_failure_never_retries(prepared, overrides):
    shell, journal, executor, plan = prepared
    shell.reads[save.RUNNING] = fixture("running-changed-derived")
    shell.after.update(overrides)
    approved = approve_save(shell, executor)
    with pytest.raises(Rejected, match="persistence"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approved)
    assert journal.load().phase == "save_unknown"
    with pytest.raises(Rejected, match="unresolved"):
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approved)
    assert shell.commands.count(save.COMMAND) == 1


@pytest.mark.parametrize("previous", [None, "confirmed"])
def test_save_preflight_refusal_leaves_valid_journal(prepared, monkeypatch, previous):
    shell, journal, executor, plan = prepared
    if previous is not None:
        with plugin_host.converting():
            prior = executor.confirm(executor.apply(arm(executor, plan), plan))
        assert prior.phase == previous
    else:
        prior = None
        shell.reads[save.RUNNING] = fixture("running-changed-derived")
    approved = approve_save(shell, executor)
    original_read = shell.run

    def timer_appears_after_journal(command):
        if command == fabric_engine.SOFTWARE and journal.load() and journal.load().phase == "saving":
            shell.reads[command] = fixture("software-replaced")
        return original_read(command)

    monkeypatch.setattr(shell, "run", timer_appears_after_journal)
    with pytest.raises(Rejected) as error:
        with plugin_host.converting():
            executor.save(expected_plan_sha256=approved)
    assert error.value.reason_codes == ["fabric_engine_foreign_timer"]
    assert save.COMMAND not in shell.commands
    assert journal[-2].phase == "saving"
    assert journal.load() == (prior or execute.SaveRecord(executor.enrolled.binding, approved, "refused",
                                                          "fabric_engine_foreign_timer"))


def test_expiry_blocks_apply_before_opening_configuration(prepared):
    shell, journal, executor, plan = prepared
    armed = arm(executor, plan)
    journal.now = armed.deadline_latest
    with plugin_host.converting():
        record = executor.apply(armed, plan)
    assert record.phase == "recovery_pending"
    assert record.reason == "fabric_engine_timer_elapsed"
    assert "configure terminal" not in shell.commands and execute.CANCEL not in shell.commands


def test_new_writer_cannot_resume_a_pending_write(prepared):
    shell, journal, executor, plan = prepared
    with plugin_host.converting():
        verified = executor.apply(arm(executor, plan), plan)
    new_session = Shell()
    with plugin_host.converting():
        resumed = execute.Executor(new_session, executor.enrolled, load=role_callback(journal.load),
                                   journal=role_callback(journal.append),
                                   exclusive=role_callback(lambda: True), clock=role_callback(lambda: journal.now))
    with plugin_host.converting():
        record = resumed.confirm(verified)
    assert record.phase == "recovery_pending"
    assert record.reason == "fabric_engine_writer_session_lost"
    assert execute.CANCEL not in shell.commands + new_session.commands
