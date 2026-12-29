"""Direct adapter contracts for native EOS."""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api
from netops_core.disclosure import secret_syntax_indented as indented
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins.ar.adapter import backup_eos, eos_clear, eos_cycle, eos_maintenance, eos_save
from netops_core.plugins.ar.disclosure import kmask


def admin(**services):
    return converting_errors(lambda error: error, role=Role.ADMIN, host=lambda: SimpleNamespace(**services))


def test_import_without_registration():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.adapter import backup_eos, eos_clear, eos_cycle, eos_maintenance, eos_save
assert eos_clear.ethernet("Et2") == "Ethernet2"
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
assert "netops_core.plugins.ar.adapter.exec_eos" not in sys.modules
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_backup_plan_and_confirmation_do_not_read_device():
    backup = Mock()
    directory = Path("/private")
    backup.backup_destination.return_value = directory
    backup.reject.side_effect = rejection
    args = ("leaf", 22, "reader", "pin", directory, 2)
    with admin(backup=backup):
        preview = backup_eos.run(*args, None)
        with pytest.raises(api.Rejected) as refused:
            backup_eos.run(*args, "changed")
    assert refused.value.reason_codes == ["plan_changed"]
    plan = dict(platform="arista_eos", host="leaf", port=22, login="reader", ssh_host_key="pin",
                directory=str(directory), keep=2)
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    assert preview == dict(result="ready", plan=plan, plan_sha256=digest)
    assert backup.mock_calls == [call.checked_pin("pin"), call.backup_destination(directory)] * 2 + [
        call.reject("plan_changed", "The backup confirmation does not match the current plan")]


def rejection(code, text):
    return api.Rejected([text], reason_codes=[code])


CONFIG = b"! device: leaf (cEOSLab, EOS-4.36.1F)\nhostname leaf\ninterface Ethernet1\nend\n"


def test_backup_read_order_and_framing():
    backup = Mock()
    backup.reject.side_effect = rejection
    backup.run_command.side_effect = [
        SimpleNamespace(rc=0, stdout=data) for data in (
            b"Current privilege level is 15\n",
            b"Arista cEOSLab\nSoftware image version: 4.36.1F\n",
            b"! Command: show running-config\n" + CONFIG)]
    with admin(backup=backup):
        config, metadata = backup_eos._export("leaf", 22, "reader", "pin")
        with pytest.raises(api.Rejected) as refused:
            backup_eos._verify_config(config[:-4], metadata["model"], metadata["version"])
    assert refused.value.reason_codes == ["backup_incomplete"]
    assert config == CONFIG
    assert metadata == dict(model="cEOSLab", version="4.36.1F", build="4.36.1F")
    assert [item.args[-1] for item in backup.run_command.call_args_list] == [
        "show privilege", "show version", "show running-config"]


def test_publish_verifies_before_retention_and_preserves_unverified_archives():
    directory = Path("/private")
    target = "a" * 32
    stamp = "20250101T000000Z"
    metadata = dict(target_id=target, model="cEOSLab", version="4.36.1F", build="4.36.1F",
                    created_at="2025-01-01T00:00:00Z", bytes=len(CONFIG))
    old, foreign, invalid = [directory / f"eos-{target}-{stamp}-{digit * 32}.netops-backup" for digit in "123"]
    events = []

    @contextmanager
    def lock(path):
        assert path == directory
        events.append("lock")
        yield
        events.append("unlock")

    def archive(meta):
        return json.dumps(meta, sort_keys=True).encode() + b"\n" + CONFIG

    def read(path, key, *, magic, maximum):
        events.append(("read", path.name))
        assert magic == backup_eos.MAGIC and maximum == backup_eos.MAX_BYTES + backup_eos.MAX_METADATA
        if path == invalid:
            raise rejection("backup_invalid", "invalid")
        return archive(dict(metadata, target_id="b" * 32) if path == foreign else metadata)

    backup = Mock(locked_directory=lock, read_backup=read)
    backup.candidates.return_value = [old, foreign, invalid]
    backup.write_private.side_effect = lambda path, data: events.append(("write", path.name))
    backup.remove.side_effect = lambda path: events.append(("remove", path.name))
    backup.sync_directory.side_effect = lambda path: events.append("sync")
    backup.metrics.return_value = {"bytes": 17}
    with admin(backup=backup):
        result = backup_eos._publish(directory, None, CONFIG, metadata, 1, stamp)
    backup.seal.assert_called_once_with(archive(metadata), None, backup_eos.MAGIC)
    assert result == dict(result="confirmed", artifact=result["artifact"], retention_ok=False, bytes=17)
    assert events == ["lock", ("write", result["artifact"]), ("read", result["artifact"]),
                      ("read", old.name), ("read", foreign.name), ("read", invalid.name),
                      ("remove", old.name), "sync", "unlock"]


def test_clear_one_port_and_verify_age():
    target = eos_clear.target(eos_clear.COUNTERS, "Et1/2", {})
    assert target.read == "show interfaces Ethernet1/2"
    before = dict(port=target.key, link="up", clearing=120, counters=dict.fromkeys(eos_clear.COUNTER_NAMES, 100))
    after, _, command = eos_clear.prediction(eos_clear.COUNTERS, target, before)
    assert command == "clear counters Ethernet1/2"
    plan = dict(table=eos_clear.COUNTERS, predicted=dict(before=before, after=after))
    assert eos_clear.readback(plan, after, since_send=1) == (True, after)
    assert eos_clear.readback(plan, before, since_send=1) == (False, before)
    with pytest.raises(api.Rejected) as refused:
        eos_clear.target(eos_clear.COUNTERS, "*", {})
    assert refused.value.reason_codes == ["clear_invalid_target"]


@pytest.mark.parametrize("action,off,on,wait", [
    (eos_cycle.BOUNCE, "shutdown", "no shutdown", 30),
    (eos_cycle.POE, "poe disabled", "no poe disabled", 60),
])
def test_cycle_commands_and_return(action, off, on, wait):
    oneshot = Mock()
    with admin(oneshot=oneshot):
        plan = eos_cycle.oneshot_plan(SimpleNamespace(action=action), "Ethernet2", {})
    assert plan is oneshot.off_on_plan.return_value
    prefix = ["configure terminal", "interface Ethernet2"]
    oneshot.off_on_plan.assert_called_once_with(action, [*prefix, off, "end"], [*prefix, on, "end"],
                                               pause=5, on_seconds=wait)
    assert not eos_cycle._action_restored(action, dict(status="connected", state="powered"),
                                          dict(status="notconnect", configured="enabled", state="off"))


def test_recover_failed_power_return_preserves_failure_after_save_error():
    execute = Mock()
    execute.persist.return_value = False
    record = dict(kind=eos_cycle.POE, steps=[{"step": "confirm_start"}, {"step": "safeguard_confirmed"}],
                  cycle={"before": {"state": "powered"}, "after": {"state": "off"}})
    with admin(execute=execute):
        result = eos_cycle.recover_disarmed(None, None, None, record, True)
    assert result is execute.finish.return_value
    assert execute.mock_calls == [call.persist(None, None, None, record),
                                  call.finish(None, record, "reverted", eos_cycle.PD_NOT_BACK + "; not persisted")]


@pytest.mark.parametrize("recover", [eos_maintenance.recover_boot, eos_maintenance.recover_restore])
def test_recover_before_mutation(recover):
    execute = Mock()
    record = {"steps": []}
    with admin(execute=execute):
        assert recover(None, None, record) is execute.finish.return_value
    execute.finish.assert_called_once_with(None, record, "rejected", "interrupted before any mutation",
                                           reason_code="interrupted_before_mutation")


def test_boot_requires_return_image():
    image, current = "EOS-4.36.1F.swi", "EOS-4.35.1F.swi"
    args = dict(boot_config="Software image: flash:/" + current, dir_flash="-rw- 1 a b c " + image,
                verify=f"verify /sha512 (flash:/{image}) = " + "a" * 128, unsaved=False)
    with pytest.raises(api.Rejected) as refused:
        eos_maintenance.boot_plan(image, "a" * 128, **args)
    assert refused.value.reason_codes == ["eos_maintenance_no_return_image"]
    args["dir_flash"] += "\n-rw- 1 a b c " + current
    plan = eos_maintenance.boot_plan(image, "a" * 128, **args)
    assert plan["inverse"] == ["configure terminal", "boot system flash:" + current, "end", "write memory"]


def test_save_redacts_display_and_hashes_original(monkeypatch):
    monkeypatch.setattr(indented, "_dialect_rules", kmask.dialect_rules)
    indented._rules.cache_clear()
    text = "\n".join((*eos_save.DIFF_HEADERS, "@@ -1 +1 @@", "-hostname leaf", "+description sample"))
    try:
        with admin(configuration=SimpleNamespace(cisco_masker=indented.Masker)):
            state = eos_save.parse_diff(text.replace("\n", "\r\n"), secrets=("sample",))
    finally:
        indented._rules.cache_clear()
    assert state["diff"] == [*eos_save.DIFF_HEADERS, "@@ -1 +1 @@", "-hostname leaf", "+description <REDACTED>"]
    assert state["diff_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert state["snapshot_input"] == eos_save.SNAPSHOT_INPUT


def test_save_read_timeout_keeps_refusal():
    access = Mock()
    access.check_query_status.side_effect = api.AccessError("timeout")
    with pytest.raises(api.Rejected) as refused:
        eos_save.read_diff(access, check=True)
    assert refused.value.reason_codes == ["eos_save_read_timeout"]


def test_driver_is_only_available_after_host_binding():
    script = """
from netops_core.plugins.ar.adapter import eos_cycle
assert not hasattr(eos_cycle, "ONESHOT_DRIVER")
driver = object()
def off_on(read, off, restored, ready, send, instruction, **neighbors):
    assert off is eos_cycle._action_off and restored is eos_cycle._action_restored
    assert ready is eos_cycle._action_ready and send is eos_cycle._action_send
    assert "no shutdown" in instruction and "no poe disabled" in instruction
    assert set(neighbors) == {"read_neighbors", "read_link", "neighbor_ages"}
    return driver
eos_cycle.bind_oneshot(eos_cycle, off_on, lambda access: access)
assert eos_cycle.ONESHOT_DRIVER is driver
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)
