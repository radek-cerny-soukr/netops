"""Junos backup, operational reads and guarded actions without a role or registry."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins.ju.adapter import (
    backup_junos as backup, exec_junos_dhcp as dhcp, exec_junos_filter as filters, exec_junos_g140 as link,
    exec_junos_routing as routing, exec_junos_srx as srx, junos_clear as clear, junos_cycle as cycle,
    junos_maintenance as maintenance,
)


def test_imports_without_registration():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.adapter import (
    backup_junos, exec_junos_dhcp, exec_junos_filter, exec_junos_g140, exec_junos_routing,
    exec_junos_srx, junos_clear, junos_cycle, junos_maintenance,
)
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"ju"}
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
assert "netops_core.plugins.ju.adapter.exec_junos" not in sys.modules
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def layer(module, **services):
    return ConvertingObject(module, lambda exc: exc, role=Role.ADMIN, host=lambda: SimpleNamespace(**services))


def reject(code, text):
    return Rejected([text], reason_codes=[code])


def test_backup_plan_and_confirmation_do_not_contact_device():
    services = SimpleNamespace(backup_destination=Path, reject=reject)
    target = layer(backup, backup=services)
    pin = "SHA256:" + "A" * 43
    args = ("switch", 22, "operator", pin, "/archive", 2)
    callbacks = dict(scan=pytest.fail, run_command=pytest.fail, rescue=True)
    plan = dict(host="switch", port=22, login="operator", ssh_sha256=pin, directory="/archive",
                keep=2, rescue=True, platform="junos")
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    assert target.run(*args, None, **callbacks) == {"result": "ready", "plan_sha256": digest, "plan": plan}
    with pytest.raises(Rejected) as refused:
        target.run(*args, "changed", **callbacks)
    assert refused.value.reason_codes == ["plan_changed"]
    assert refused.value.reasons == ["The backup confirmation does not match the current plan"]


def test_restore_seals_undo_before_write_and_reverts_failed_readback(monkeypatch):
    events = []
    current = "## Last commit: now\nversion 26.2R1.7;\nsystem {\n    host-name current;\n}\n"
    wanted = current.replace("current", "wanted")
    changed = current.replace("current", "different")
    answers = iter([current, current, changed, current])
    prefix = backup._target_prefix("switch", 22)
    source = Path("/archive") / (prefix + "-20260101T000000Z-" + "0" * 32 + ".netops-backup")
    marker = object()

    def read(path, key, *, magic):
        assert path == source and key is marker and magic == backup.MAGIC
        events.append("read")
        return wanted.encode()

    def save(directory, name, data, keep, key, *, magic):
        assert (directory, name, data, keep, key, magic) == (
            source.parent, prefix, current.encode(), 365, marker, backup.MAGIC)
        events.append("undo")
        return "saved", True, False, b""

    def configure(steps):
        events.append(steps)
        return [1] if steps[1][0] == "count" else []

    def commits():
        return [SimpleNamespace(comment="netops-restore-example", pending="undo" in events)]

    device = SimpleNamespace(identity=lambda: ("ex9214", "26.2R1.7"), configuration=lambda: (next(answers), "26.2R1.7"),
                             commits=commits, configure=configure)
    monkeypatch.setattr(backup, "_Device", lambda *args, **kwargs: device)
    monkeypatch.setattr(backup.secrets, "token_hex", lambda size: "example")
    storage = SimpleNamespace(backup_destination=Path, read_backup=read, save=save, key=lambda: marker, reject=reject)
    gate = SimpleNamespace(restore_kind=lambda *args: None, decide=lambda *args, **kwargs: None)
    target = layer(backup, backup=storage, gate=gate)
    args = ("switch", 22, "operator", "SHA256:" + "A" * 43, source, 5)
    services = dict(scan=pytest.fail, run_command=pytest.fail, open_session=pytest.fail, monotonic=lambda: 0)
    preview = target.restore(*args, None, **services)
    assert events == ["read"]
    result = target.restore(*args, preview["plan_sha256"], **services)
    assert result["result"] == "reverted" and result["undo_artifact"] == "saved"
    assert result["reason_codes"] == ["backup_restore_refused"]
    assert events == [
        "read", "read", "undo",
        [("load", wanted), ("commit", 'commit confirmed 5 comment "netops-restore-example"')],
        [("load", wanted), ("count", "show | compare | count")],
        [("load", current), ("commit", 'commit comment "netops-restore-example-revert"')],
    ]


def test_operational_reads_and_refusals():
    assert link.lacp(link.LACP_OFF + "\n", "ae1") == {}
    assert routing._bgp_answer("BGP is not running\n") is None
    with pytest.raises(Rejected) as failure:
        filters._management_read(SimpleNamespace(query=lambda command: "error: denied\n"), "show interfaces")
    assert failure.value.reason_codes == ["junos_filter_readback_unreadable"]
    assert dhcp._unreadable().reason_codes == ["junos_dhcp_readback_unreadable"]
    status = "Cluster ID: 1\nRedundancy group: 2, Failover count: 3\nnode0 100 primary no no\nnode1 90 secondary no no\n"
    assert srx.cluster_status(status, "2") == dict(cluster="1", group="2", failover_count=3, primary="node0",
                                                   manual=False)
    with pytest.raises(Rejected) as failure:
        srx.cluster_status(status.replace("secondary", "primary"), "2")
    assert failure.value.reason_codes == ["junos_srx_readback_unreadable"]


def test_targeted_clear_needs_evidence_for_one_port():
    target = clear.clear_target(clear.PORT_COUNTERS, "ge-0/0/1", {})
    assert target.read == "show interfaces ge-0/0/1 extensive | no-more"
    assert target.write == "clear interfaces statistics ge-0/0/1"
    before = dict(port=target.key, admin="up", link="up", cleared="old", counters=dict.fromkeys(clear.COUNTER_NAMES, 200))
    after = dict(before, cleared="new", counters=dict.fromkeys(clear.COUNTER_NAMES, 0))
    plan = dict(table=target.table, predicted={"before": before})
    assert clear.stable(target.table, before) == clear.stable(target.table, after)
    assert clear.readback(plan, after) == (True, after)
    assert not clear.readback(plan, dict(after, cleared="old"))[0]
    with pytest.raises(Rejected) as failure:
        clear.clear_target(target.table, "all", {})
    assert failure.value.reason_codes == ["clear_invalid_target"]


@pytest.mark.parametrize("confirmed", [True, False])
def test_reboot_disconnect_restores_line_tracker(confirmed):
    sent = []
    previous = sent.append

    def apply(steps, spec):
        assert steps == [("ask", "request system reboot", maintenance.PROMPT), "yes"]
        access.line_sent(1)
        if confirmed:
            access.line_sent(2)
        raise AccessError("disconnected")

    access = SimpleNamespace(line_sent=previous, apply=apply)
    assert maintenance.send(access, None) is confirmed
    assert sent == ([1, 2] if confirmed else [1])
    assert access.line_sent is previous
    assert maintenance.new_boot({"boot_time": 11}, {"boot_time": 9}, 11)
    assert not maintenance.new_boot({"boot_time": 10}, {"boot_time": 9}, 11)


def test_port_action_admission_and_return():
    calls = []
    runtime = SimpleNamespace(config=SimpleNamespace(devices={}))
    target = layer(cycle, execute=SimpleNamespace(count_rejection=calls.append))
    with pytest.raises(Rejected) as failure:
        target.apply(runtime, "switch", cycle.BOUNCE, object())
    assert failure.value.reason_codes == ["plan_changed"] and calls == [runtime]
    up = dict(admin="up", link="up")
    assert cycle._action_off(cycle.BOUNCE, dict(admin="down", link="down"))
    assert not cycle._action_restored(cycle.BOUNCE, up, dict(admin="up", link="down"))
    powered = dict(configured="enabled", state="powered")
    assert cycle._action_restored(cycle.POE, powered, powered)
    assert not cycle._action_restored(cycle.POE, powered, dict(configured="enabled", state="off"))
