"""The devices, runtimes and state files shared by the upgrade replay from Admin 1.0.20.

fixtures/upgrade_1_0_20/make_fixture.py runs these helpers with the released Admin 1.0.20 to write the state of an
instance of 1.0.20 (enrollments, journal, changesets, audit); test_upgrade_1_0_20.py restores that state unchanged
and continues with the current Admin. Only interfaces present in both versions are used here.
"""
from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

from fake_fortios import FakeFortiOS
from test_execute import make_runtime

from netops_admin import cli, config as admin_config, execute

FIXTURE = Path(__file__).parent / "fixtures" / "upgrade_1_0_20"
# The notification configuration of the upgraded instance; the topic file is a path only (the tests send nothing).
NOTIFY = admin_config.Notify("https://ntfy.example.test", "/var/lib/netops/admin/notification-topic", 10, True)
# The scoped FortiSwitch controller of test_fortios_oneshot.test_scoped_enrollment_without_a_webhook (management-ip).
SCOPED_ADDRESS = "192.0.2.204"
# The secret-tag key of the replayed state directories (fixed test bytes): the FortiOS account fingerprints that an
# enrollment binds are keyed with it, so the generator and the replay must use the same key. It tags only the invented
# accounts of the simulated devices and is not stored in the fixture files.
TAG_KEY = bytes(range(32))
SCOPED_STATUS = "Version: FortiGate-80F v8.0.3,build0253\nSerial-Number: FOSLABEXAMPLE001\nCurrent virtual domain: root\n"


def _tag_key(tmp_path):
    root = tmp_path / "state"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = root / "secret-tag.key"
    if not key.exists():
        key.write_bytes(TAG_KEY)
        key.chmod(0o600)


def fortios_runtime(tmp_path, device=None, *, notify=NOTIFY, notifier=None, **device_fields):
    """The FortiOS runtime of test_execute with a local operation audit (unified product) and ``notify``."""
    device = FakeFortiOS() if device is None else device
    _tag_key(tmp_path)
    runtime = make_runtime(tmp_path, device, **device_fields)
    runtime.require_export = False
    runtime.config = dataclasses.replace(runtime.config, notify=notify)
    runtime.notifier = notifier
    return device, runtime


def scoped_switch(tmp_path, *, notify=NOTIFY, notifier=None):
    """The FortiGate-managed FortiSwitch of the scoped enrollment test, reached through its management IP."""
    from test_fortios_oneshot import DHCP_CAPTURES, Switch

    switch = Switch("fg80-spare")
    switch.snapshot_extra += (DHCP_CAPTURES / "interface_wan1.txt").read_text().splitlines()
    switch.firmware = ("8.0.3", "0253")
    addresses = (DHCP_CAPTURES / "diagnose_ip_address_list.txt").read_text()
    write_query, own_query = switch.query, switch.own_query

    def query(command):
        if command == "get system status":
            return SCOPED_STATUS
        if command == "diagnose ip address list":
            return addresses
        return write_query(command)

    def check(command):
        if command == "get system status":
            return SCOPED_STATUS
        if command == 'show firewall address "all"':
            return FakeFortiOS.check_query(switch, command)
        return Switch.check_query(switch, command)

    profile = ('config system accprofile\n    edit "netops-write"\n        set wifi read-write\n'
               '        set cli-config enable\n        set cli-exec enable\n    next\nend\n')
    switch.query, switch.check_query = query, check
    switch.own_query = lambda command, check=False: (
        profile if command == 'show full-configuration system accprofile "netops-write"' and not check
        else own_query(command, check))
    _tag_key(tmp_path)
    # the export status path is part of the binding: the replay uses the local operation audit, as fortios_runtime
    runtime = make_runtime(tmp_path, switch, address=SCOPED_ADDRESS)
    runtime.require_export = False
    start = switch.clock
    runtime.monotonic = lambda: (switch.clock - start).total_seconds()
    runtime.config = dataclasses.replace(runtime.config, notify=notify)
    runtime.notifier = notifier
    runtime.store.clear_enrollment("lab")
    return switch, runtime


def changeset_lab(tmp_path, notify, notifier):
    """Two enrolled FortiOS devices, lab and lab3, for a changeset (as test_changeset.lab, without the switch)."""
    from enrollment_helpers import certify

    fakes = {"lab": FakeFortiOS(), "lab3": FakeFortiOS("lab3")}
    _device, planned = fortios_runtime(tmp_path, fakes["lab"], notify=notify)
    devices = {"lab": planned.config.devices["lab"],
               "lab3": dataclasses.replace(planned.config.devices["lab"], name="lab3",
                                           host_key_fingerprint="SHA256:" + "C" * 43)}
    cfg = dataclasses.replace(planned.config, devices=devices)

    def sleep(seconds):
        for fake in fakes.values():
            fake.advance(seconds)

    runtime = execute.Runtime(cfg, lambda device: fakes[device.name], notifier=notifier, sleep=sleep,
                              require_export=False)
    for name, fake in fakes.items():
        certify(runtime, fake, name)
    return fakes, runtime


CHANGESET = {"changeset_id": "g7-upgrade", "reason": "replay of an upgrade", "user_request": "two lab hosts",
             "steps": [{"device": "lab", "table": "firewall address", "op": "create", "key": "g7-cs-host",
                        "changes": {"subnet": "192.0.2.92/32"}},
                       {"device": "lab3", "table": "firewall address", "op": "create", "key": "g7-cs-host",
                        "changes": {"subnet": "192.0.2.93/32"}}]}


def fortios_state(device):
    """The state of FakeFortiOS that restore_fortios sets again."""
    return {"addresses": device.addresses, "actions": device.actions, "triggers": device.triggers,
            "stitches": device.stitches, "trigger_types": device.trigger_types, "fired": sorted(device.fired),
            "clock": device.clock.isoformat()}


def restore_fortios(device, state):
    import datetime

    device.addresses, device.actions, device.triggers = state["addresses"], state["actions"], state["triggers"]
    device.stitches, device.trigger_types = state["stitches"], state["trigger_types"]
    device.fired = set(state["fired"])
    device.clock = datetime.datetime.fromisoformat(state["clock"])
    return device


def _state_files(runtime):
    root = Path(runtime.config.state_dir)
    files = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        # JSON documents only: locks, the host budget clock and the local secret-tag key are not part of the replay
        if path.is_file() and path.suffix == ".json" and "locks" not in path.parts and relative != "budget-clock.json":
            files[relative] = path.read_text()
    return files


def save_state(runtime, name, **extra):
    """Write the state directory and the operation audit of ``runtime`` to the fixture ``name``."""
    out = Path(os.environ["NETOPS_FIXTURE_OUT"])
    out.mkdir(parents=True, exist_ok=True)
    document = {"state": _state_files(runtime), "audit": Path(runtime.config.audit_file).read_text(), **extra}
    (out / (name + ".json")).write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")


def load_state(name):
    return json.loads((FIXTURE / (name + ".json")).read_text())


def restore_state(runtime, document):
    """Replace the enrollments, journal and audit of ``runtime`` by the stored ones of Admin 1.0.20."""
    root = Path(runtime.config.state_dir)
    for path in (root / "enrollments").glob("*"):
        path.unlink()
    for relative, text in document["state"].items():
        path = root / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o600)
    audit = Path(runtime.config.audit_file)
    audit.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    audit.write_text(document["audit"])
    audit.chmod(0o600)
    return runtime


def run_cli(monkeypatch, capsys, runtime, *argv):
    """The operator CLI (cli.main) on ``runtime``: the configuration and the runtime are those of the test."""
    monkeypatch.setattr(admin_config, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    code = cli.main([argv[0], "--config", "admin.json", *argv[1:]])
    return code, json.loads(capsys.readouterr().out)


def write_request(tmp_path, key, subnet, request_id):
    path = tmp_path / ("%s.json" % request_id)
    path.write_text(json.dumps({"table": "firewall address", "op": "create", "key": key, "changes": {"subnet": subnet},
                                "reason": "next prepared change", "user_request": "add the next host",
                                "request_id": request_id}))
    return path


def preview_and_apply(monkeypatch, capsys, runtime, tmp_path, key="g7-after", subnet="192.0.2.41/32",
                      request_id="req-g7-after-1"):
    path = write_request(tmp_path, key, subnet, request_id)
    code, preview = run_cli(monkeypatch, capsys, runtime, "preview", "--device", "lab", "--request", str(path))
    if preview["result"] != "ready":
        return code, preview, None
    code, applied = run_cli(monkeypatch, capsys, runtime, "apply", "--device", "lab", "--request", str(path),
                            "--expect-plan-sha256", preview["plan_sha256"])
    return code, preview, applied


def undo(monkeypatch, capsys, runtime, change_id):
    code, preview = run_cli(monkeypatch, capsys, runtime, "undo", "--change-id", change_id, "--reason", "return it",
                            "--preview")
    assert code == 0 and preview["result"] == "ready", preview
    return run_cli(monkeypatch, capsys, runtime, "undo", "--change-id", change_id, "--reason", "return it",
                   "--expect-plan-sha256", preview["plan_sha256"])


def bounce(monkeypatch, capsys, runtime, switch, request_id):
    arguments = ("--device", "lab", "--port", switch.key, "--reason", "upgrade replay", "--user-request",
                 "bounce the spare port", "--request-id", request_id)
    code, preview = run_cli(monkeypatch, capsys, runtime, "port-bounce", *arguments, "--preview")
    if preview["result"] != "ready":
        return preview
    code, applied = run_cli(monkeypatch, capsys, runtime, "port-bounce", *arguments,
                            "--expect-plan-sha256", preview["plan_sha256"])
    return applied
