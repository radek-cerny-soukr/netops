"""Fabric Engine Admin workflows through inventory, durable state and MCP dispatch."""

from contextlib import contextmanager
from base64 import b64encode
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys
import tempfile
from threading import Lock
import time
from types import SimpleNamespace

import pytest

from netops_admin import audit_gate, cli, config, enrollment, execute, mcp_server
from netops_admin import readiness
# The transaction in the plugin reads these modules directly, so the tests replace their names there.
from netops_core.plugins.xt.adapter import (backup_fabric_engine as backup_module, fabric_engine_restore as restore_module,
                                            transaction_fabric_engine as transaction_module)
from netops_core.plugins.xt.plan import fabric_engine_fabric
from netops_admin.access import AccessError, FabricEngineAdminShell
from netops_admin import plugin_host
from netops_core.plugins.xt.plan.fabric_engine_accounts import SNMP_USER_QUERY
from netops_admin.errors import BudgetExhausted, Rejected
from netops_admin.request import fabric_engine_restore_request, parse_request
from netops_core import hostkey, session
from netops_core.plugins.xt.identity import fabric_engine as fe, fabric_engine_ssh

backup_fabric_engine = plugin_host.xt_layer("adapter.backup_fabric_engine")
exec_fabric_engine = plugin_host.xt_layer("adapter.exec_fabric_engine")
fabric_engine_save = plugin_host.xt_layer("adapter.fabric_engine_save")

FIXTURES = Path(__file__).resolve().parent / "fixtures/fabric_engine_exec"
PROFILE_FIXTURES = FIXTURES.with_name("fabric_engine_profiles")
PRIVILEGED = fabric_engine_ssh.parse_prompt("example:1#")
STARTUP = "more /intflash/config.cfg"
VLAN = "3999"
VLAN_MEMBERS = "show vlan members " + VLAN
VLAN_BASIC = "show vlan basic " + VLAN
ACCOUNT = "example-observer"


def replace_service(monkeypatch, name, function):
    """The role reads the name in netops_admin.execute, the transaction in the plugin through the host of the role."""
    monkeypatch.setattr(execute, name, function)
    monkeypatch.setattr(plugin_host.host().execute, name.removeprefix("_"), plugin_host._service(function))


def fixture(name):
    return (FIXTURES / (name + ".txt")).read_bytes()


class Wire:
    def __init__(self):
        self.commands = []
        self.writes = []
        self.startup = fixture("startup-derived")
        self.running = fixture("running-changed-derived")
        self.armed = False
        self.clock = time.time()
        self.deadline = None
        self.credential = object()
        self.checker_running = None
        self.primary = b"/intflash/config.cfg"
        self.uptime = fixture("uptime-before")
        self.ambiguous_cancel = False
        self.configure_profile = None
        self.profile_reads = {}
        self.configure_account = None
        self.account_present = False
        self.account_login = True

    def advance(self, seconds):
        self.clock += seconds

    def use_clock(self, monkeypatch, runtime):
        """Keep the executor and the polling loop on the clock of the simulated countdown."""
        create = transaction_module._fabric_engine_executor

        def executor(*args, **kwargs):
            created = create(*args, **kwargs)
            created.clock = runtime.monotonic
            return created

        runtime.monotonic = lambda: self.clock
        runtime.sleep = self.advance
        monkeypatch.setattr(transaction_module, "_fabric_engine_executor", executor)

    def software(self):
        if not self.armed:
            return fixture("software-idle")
        if self.deadline is None:
            # A test set armed itself: a foreign timer that shows the full interval.
            return fixture("software-armed")
        minutes, seconds = divmod(int(self.deadline - self.clock), 60)
        armed = fixture("software-armed")
        assert armed.count(b"1 minute and 0 seconds") == 1
        return armed.replace(b"1 minute and 0 seconds", b"%d minutes and %d seconds" % (minutes, seconds))

    def fabric_engine_account_login(self, login, password):
        return login == ACCOUNT and bool(password) and self.account_present and self.account_login

    def fabric_engine_account_login_refused(self, login, password):
        return login == ACCOUNT and bool(password) and not self.account_present

    @contextmanager
    def fabric_engine_shell(self, *, check=False):
        wire = self

        class Shell:
            login = "example-reader" if check else "example-writer"

            def enable(self):
                return PRIVILEGED

            def run(self, command):
                wire.commands.append((self.login, command))
                replies = {
                    fe.SYS_INFO: fixture("sys-info"),
                    fe.SOFTWARE: wire.software(),
                    fe.BOOT_FLAGS: fixture("boot-flags"),
                    fe.CLI_INFO: b"more : true\nscreen-lines : 23\n",
                    exec_fabric_engine.UPTIME: wire.uptime,
                    fe.account_query(self.login): f"{self.login} {'ro' if check else 'rwa'}\n".encode(),
                    fabric_engine_save.BOOT_CHOICE: fixture("boot-choice").replace(
                        b'choice primary config-file "/intflash/config.cfg"',
                        b'choice primary config-file "' + wire.primary + b'"',
                    ),
                    fabric_engine_save.RUNNING: (wire.checker_running if check and wire.checker_running is not None
                                                 else wire.running),
                    STARTUP: wire.startup,
                    VLAN_MEMBERS: membership_capture().replace("\n1\n", f"\n{VLAN}\n").encode(),
                }
                replies.update(wire.profile_reads)
                if command == VLAN_BASIC:
                    return fabric_engine_ssh.Result(1, b"Error: invalid vlan id 3999\n", "", "t0", "t1",
                                                    prompt=PRIVILEGED, complete=False, refusal="device_cli_error")
                return fabric_engine_ssh.Result(0, replies[command], "", "t0", "t1",
                                                prompt=PRIVILEGED)

            def execute(self, command):
                assert not check
                wire.writes.append(command)
                wire.commands.append((self.login, command))
                if command == "reset -cancel":
                    assert wire.armed
                    wire.armed, wire.deadline = False, None
                    if wire.ambiguous_cancel:
                        raise session.SessionError("connection closed", code="disconnected")
                    return fabric_engine_ssh.Result(0, fixture("canceled"), "", "t0", "t1", prompt=PRIVILEGED)
                assert command == fabric_engine_save.COMMAND
                wire.startup = wire.running
                return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

            def arm_reset(self, minutes):
                assert not check and not wire.armed and minutes == 1
                wire.armed = True
                wire.deadline = wire.clock + minutes * 60
                wire.writes.append("reset -in 1")
                wire.commands.append((self.login, "reset -in 1"))
                return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

            def select_primary_startup(self, path):
                assert not check
                wire.commands.append((self.login, "select startup"))
                wire.primary = path.encode()
                return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

            def boot_selected_startup(self):
                assert not check
                wire.commands.append((self.login, "reboot"))
                raise session.SessionError("connection closed", code="disconnected")

            def run_config(self, command, *, confirmation):
                assert not check and wire.armed
                wire.writes.append(command)
                wire.commands.append((self.login, command))
                return wire.configure_profile(command)

            def run_interactive_config(self, command, plan, *, undo, credentials, confirmation):
                assert not check and not wire.armed
                wire.commands.append((self.login, command))
                return wire.configure_account(command, undo=undo, credentials=credentials, confirmation=confirmation)

            def finish_config(self):
                pass

            def recover_config(self, command):
                assert not check and wire.armed
                wire.commands.append((self.login, command))
                return wire.configure_profile(command)

            def configure(self, commands):
                assert not check and wire.armed and commands == ("vlan delete " + VLAN,)
                wire.commands.append((self.login, commands[0]))
                wire.running = fixture("running-derived")
                return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

        yield Shell()


@pytest.fixture
def admin(tmp_path, monkeypatch):
    key = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"a" * 32).decode()
    cfg = {
        "version": 1,
        "state_dir": str(tmp_path / "changes"),
        "audit_file": str(tmp_path / "audit.jsonl"),
        "mcp_undo": True,
        "devices": {
            "example": {
                "platform": "fabric_engine",
                "address": "192.0.2.1",
                "host_key_fingerprint": hostkey.fingerprint_of(key),
                "host_key": "ssh-ed25519 " + key,
                "vault": str(tmp_path / "vault.json"),
                "credential": "setter",
                "check_credential": "reader",
                "firmware": "9.3.1.0",
                "safeguard_seconds": 60,
                "confirm_margin_seconds": 20,
                "fabric_engine_isolated": {"vlan": [VLAN], "interface": ["vlan " + VLAN],
                                           "spbm": ["global"], "isis": ["global"], "local-account": [ACCOUNT],
                                           "snmpv3-user": ["exampleusm"]},
            },
        },
    }
    source = tmp_path / "admin.json"
    source.write_text(json.dumps(cfg), encoding="utf-8")
    wire = Wire()
    runtime = execute.Runtime(config.load_config(source), lambda _: wire, require_export=False)
    wire.use_clock(monkeypatch, runtime)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(cli, "build_runtime", lambda *_args, **_kwargs: runtime)
    return runtime, wire, source


def save_body(**updates):
    return dict(device="example", table="startup-config", key="startup-config", op="save", changes={},
                request_id="save-example", reason="Approved separate save", user_request="Save the configuration") | updates


@pytest.mark.parametrize("profile", ("smlt", "virtual-ist"))
def test_pair_profile_evidence_change_requires_reenrollment(admin, tmp_path, monkeypatch, profile):
    runtime, wire, _ = admin
    device = runtime.config.devices["example"]
    package = enrollment.resources.files(enrollment.plugin_host.xt_layer("plan"))
    profiles = tmp_path / "profiles"
    shutil.copytree(package / "profiles", profiles)
    profile_file = profiles / f"fabric-engine-{profile}.json"
    previous = json.loads(profile_file.read_text())
    # The text names the paired return and then its prerequisites, no qualification status
    assert previous["rollback_evidence"].startswith("The delayed reset guards both peers: ")
    assert ". Requires " in previous["rollback_evidence"]
    assert ("both peers" in previous["rollback_evidence"]
            and ("isolated MLT on both peers and an established vIST" if profile == "smlt" else "isolated IST VLAN") in previous["rollback_evidence"])
    assert "virtual lab" not in previous["rollback_evidence"].lower()
    previous["rollback_evidence"] = "Example previous prerequisites"
    profile_file.write_text(json.dumps(previous), encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(enrollment, "resources", SimpleNamespace(files=lambda _: tmp_path))
        enrollment.run(runtime, device.name, None, fabric_engine=True)
    old_binding = runtime.store.enrollment(device.name)["binding"]

    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        with pytest.raises(Rejected) as caught:
            enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    assert caught.value.reason_codes == ["enrollment_required"]

    enrollment.run(runtime, device.name, None, fabric_engine=True)
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
    assert runtime.store.enrollment(device.name)["binding"] == proof.binding != old_binding


def test_save_via_mcp_has_standalone_hash_and_durable_audit(admin, capsys):
    runtime, wire, source = admin
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    assert json.loads(capsys.readouterr().out)["enrollment"] == "valid"
    assert runtime.store.enrollment("example")["protocol"] == "netops-fabric-engine-enrollment/1"

    ready = mcp_server.admin_doctor("example")
    assert "save (separate approval)" == ready["operations"]["startup-config"]
    denied = mcp_server.admin_apply(**save_body())
    assert denied["reason_codes"] == ["plan_changed"]
    plan = mcp_server.admin_preview(**save_body())
    result = mcp_server.admin_apply(**save_body(), expected_plan_sha256=plan["plan_sha256"])
    assert result["result"] == "confirmed"
    assert result["transaction_phase"] == "saved"
    assert wire.commands.count(("example-writer", fabric_engine_save.COMMAND)) == 1
    assert ("example-reader", fe.SOFTWARE) in wire.commands
    assert wire.running == wire.startup

    repeated = mcp_server.admin_apply(**save_body(), expected_plan_sha256=plan["plan_sha256"])
    assert repeated["change_id"] == result["change_id"]
    assert wire.commands.count(("example-writer", fabric_engine_save.COMMAND)) == 1
    events = [json.loads(line) for line in Path(runtime.config.audit_file).read_text().splitlines()]
    history = [event for event in events if event.get("change_id") == result["change_id"]]
    assert [event["event"] for event in history] == ["start", "step", "step", "result"]
    assert [event.get("step") for event in history[1:3]] == ["fabric_engine_saving", "fabric_engine_saved"]


@pytest.mark.parametrize("protected_port_visible", [True, False])
def test_fabric_engine_policy_is_loaded_and_requires_protected_port_evidence(admin, tmp_path, protected_port_visible):
    runtime, wire, source = admin
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps({"version": 1, "platform": "fabric_engine", "protected_ports": ["1/2"]}))
    inventory = json.loads(source.read_text())
    inventory["devices"]["example"]["audit_policy"] = str(policy_path)
    source.write_text(json.dumps(inventory))
    runtime = execute.Runtime(config.load_config(source), lambda _: wire, require_export=False)
    enrollment.run(runtime, "example", None, fabric_engine=True)
    request = parse_request(json.dumps(save_body()).encode())
    if not protected_port_visible:
        audit_check = next(check for check in readiness.doctor(runtime, "example")["checks"]
                           if check["check"] == "audit policy")
        assert audit_check["status"] == "refused"
        with pytest.raises(audit_gate.Incomplete) as denied:
            execute.preview(runtime, "example", request)
        assert any("fabric-engine.ports.protected-disabled" in reason for reason in denied.value.reasons)
        assert ("example-writer", fabric_engine_save.COMMAND) not in wire.commands
        return
    port = b"# PORT CONFIGURATION\ninterface gigabitethernet 1/2\n no shutdown\nexit\n"
    wire.running = wire.running.replace(b"end\n", port + b"end\n")
    wire.startup = wire.startup.replace(b"end\n", port + b"end\n")
    audit_check = next(check for check in readiness.doctor(runtime, "example")["checks"]
                       if check["check"] == "audit policy")
    assert audit_check["status"] == "ok"
    preview = execute.preview(runtime, "example", request)
    assert preview["plan"]["audit_coverage"]["fabric-engine.ports.protected-disabled"] == "evaluated"
    assert execute.apply(runtime, "example", request, expected_plan_sha256=preview["plan_sha256"])["result"] == "confirmed"


def test_new_blocking_fabric_engine_finding_refuses_prewrite(admin):
    runtime, wire, _ = admin
    enrollment.run(runtime, "example", None, fabric_engine=True)
    wire.running = wire.running.replace(b"config terminal\n", b"config terminal\nboot config flags telnetd\n")
    with pytest.raises(Rejected, match="fabric-engine.mgmt.telnet-enabled") as caught:
        execute.preview(runtime, "example", parse_request(json.dumps(save_body()).encode()))
    assert caught.value.reason_codes == ["fabric_engine_audit_findings"]
    assert ("example-writer", fabric_engine_save.COMMAND) not in wire.commands


def test_recovery_verifies_ambiguous_save_without_sending_it_again(admin, capsys):
    runtime, wire, source = admin
    device = runtime.config.devices["example"]
    enrollment.run(runtime, device.name, None, fabric_engine=True)
    request = parse_request(json.dumps(save_body()).encode())
    preview = execute.preview(runtime, device.name, request)
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)

    operation, created = plugin_host.xt_layer("adapter.transaction_fabric_engine")._fabric_engine_start(runtime, device, request, preview["plan"])
    assert created
    operation["fabric_engine_transaction"] = {
        "binding": proof.binding, "plan_sha256": preview["plan_sha256"], "phase": "saving",
    }
    runtime.store.save(operation)
    assert cli.main(["recover", "--config", str(source), "--device", device.name],
                    require_export=False) == cli.EXIT_NOT_CONFIRMED
    pending, = json.loads(capsys.readouterr().out)["settled"]
    assert pending["status"] == "running" and pending["result"] == "unknown"
    wire.startup = wire.running
    confirmed, = execute.recover(runtime, device.name)
    assert confirmed["status"] == "finished" and confirmed["result"] == "confirmed"
    assert ("example-writer", fabric_engine_save.COMMAND) not in wire.commands


def test_changeset_rejects_fabric_engine_before_access(admin):
    from netops_admin.changeset.model import eligibility

    runtime, wire, _ = admin
    device = runtime.config.devices["example"]
    request = parse_request(json.dumps(save_body()).encode())
    with pytest.raises(Rejected, match="standalone safeguard"):
        eligibility(runtime, device, request, 1)
    assert wire.commands == []


def membership_capture():
    sample = FIXTURES.parents[3] / "netops-helper/tests/fixtures/fabric_engine/vm-9.3.1.json"
    return json.loads(sample.read_text())["vlan_members_id"]["text"]


@pytest.mark.parametrize("suffix", ["", "    1/1", "\n1/1"])
def test_guarded_restore_checks_all_membership_columns(suffix):
    output = membership_capture().removesuffix("\n") + suffix + "\n"

    class Reader:
        def run(self, command):
            assert command == "show vlan members 1"
            return fabric_engine_ssh.Result(0, output.encode(), "", "t0", "t1", prompt=PRIVILEGED)

    if suffix:
        with pytest.raises(Rejected, match="verified empty membership"):
            plugin_host.xt_layer("adapter.transaction_ops_fabric_engine").require_empty_fabric_engine_vlan(Reader(), "1")
    else:
        plugin_host.xt_layer("adapter.transaction_ops_fabric_engine").require_empty_fabric_engine_vlan(Reader(), "1")


@pytest.mark.parametrize("checker_output, outcome, code", [
    (None, "confirmed", None),
    (b"config terminal\nboot config flags telnetd\nend\n", "unknown", "fabric_engine_audit_findings"),
    (b"config terminal\n", "unknown", "fabric_engine_audit_incomplete"),
])
def test_guarded_restore_verifies_running_and_leaves_save_separate(admin, monkeypatch, checker_output, outcome, code):
    runtime, wire, source = admin
    device = replace(runtime.config.devices["example"], confirm_margin_seconds=1)
    runtime.config.devices["example"] = device
    enrollment.run(runtime, device.name, None, fabric_engine=True)
    wire.startup = wire.running
    original = backup_fabric_engine.accept_configuration(fixture("running-derived"), "startup")
    current = backup_fabric_engine.accept_configuration(wire.running, "running")
    started = backup_fabric_engine.Snapshot(
        "192.0.2.1:22", device.host_key_fingerprint, fe.identity(fixture("sys-info"), fixture("software-idle")),
        "2026-12-02T00:00:00Z", (("primary", "config-file", "/intflash/config.cfg"),),
        current, current, (), False,
    )
    saved = replace(started, startup=original)
    native = restore_module.run

    def restore(*args, **kwargs):
        assert kwargs["guarded"].confirm_margin_seconds == exec_fabric_engine._CANCEL_MARGIN
        return native(*args, **kwargs, collect=lambda *_: started, load=lambda *_: saved,
                      read_candidate=lambda *_: original)

    monkeypatch.setattr(restore_module, "run", restore)
    request = fabric_engine_restore_request(device.name, "/intflash/maintenance.cfg", "Restore the switch",
                                            "Return the standalone VLAN", "restore-example")
    preview = execute.fabric_engine_restore(runtime, device, source, request)
    assert preview["activation"] == "guarded-running"
    approval = preview["plan_sha256"]
    with pytest.raises(Rejected, match="independent console"):
        execute.fabric_engine_restore(runtime, device, source, request, expected_plan=approval)
    assert ("example-writer", "reset -in 1") not in wire.commands

    console = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    wire.checker_running = checker_output
    finished = execute.fabric_engine_restore(runtime, device, source, request, expected_plan=approval,
                                             console_verified_at=console)
    assert finished["result"] == outcome
    if code:
        assert finished["reason_codes"] == [code]
        assert wire.armed and ("example-writer", "reset -cancel") not in wire.commands
        return
    assert finished["fabric_engine_transaction"]["phase"] == "confirmed"
    assert finished["audit_coverage"]["fabric-engine.mgmt.telnet-enabled"] in ("evaluated", "not-evaluated")
    write = wire.commands.index(("example-writer", "vlan delete " + VLAN))
    cancel = wire.commands.index(("example-writer", "reset -cancel"))
    assert wire.commands.index(("example-writer", "reset -in 1")) < write < cancel
    assert ("example-reader", VLAN_BASIC) in wire.commands[write:cancel]
    assert ("example-writer", fabric_engine_save.COMMAND) not in wire.commands
    assert not wire.armed and wire.running != wire.startup


def test_restore_requires_the_approved_hash_before_any_journal_or_write(admin, monkeypatch):
    runtime, wire, source = admin
    device = replace(runtime.config.devices["example"], confirm_margin_seconds=1)
    runtime.config.devices["example"] = device
    enrollment.run(runtime, device.name, None, fabric_engine=True)
    wire.startup = wire.running
    original = backup_fabric_engine.accept_configuration(fixture("running-derived"), "startup")
    current = backup_fabric_engine.accept_configuration(wire.running, "running")
    started = backup_fabric_engine.Snapshot(
        "192.0.2.1:22", device.host_key_fingerprint, fe.identity(fixture("sys-info"), fixture("software-idle")),
        "2026-12-02T00:00:00Z", (("primary", "config-file", "/intflash/config.cfg"),),
        current, current, (), False,
    )
    saved = replace(started, startup=original)
    observed = {"snapshot": started}
    native = restore_module.run
    monkeypatch.setattr(restore_module, "run", lambda *args, **kwargs: native(
        *args, **kwargs, collect=lambda *_: observed["snapshot"], load=lambda *_: saved,
        read_candidate=lambda *_: original,
    ))
    known = []
    real_known = execute._known
    replace_service(monkeypatch, "_known", lambda *args, **kwargs: known.append(args) or real_known(*args, **kwargs))
    request = fabric_engine_restore_request(device.name, "/intflash/maintenance.cfg", "Restore the switch",
                                            "Return the standalone VLAN", "restore-approval")
    console = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    enrolled = len(runtime.store.records())

    # None is the read-only preview: no write, no record and no journal lookup
    preview = execute.fabric_engine_restore(runtime, device, source, request, console_verified_at=console)
    assert preview["result"] == "ready" and preview["activation"] == "guarded-running"
    approval = preview["plan_sha256"]
    assert wire.writes == [] and known == [] and len(runtime.store.records()) == enrolled

    # empty, non-string or malformed: refused before the journal and before the device is opened
    commands = len(wire.commands)
    for supplied in ("", 0, b"0" * 64, ["0" * 64], approval.upper(), approval[:-1], " " + approval):
        with pytest.raises(Rejected) as refused:
            execute.fabric_engine_restore(runtime, device, source, request, expected_plan=supplied,
                                          console_verified_at=console)
        assert refused.value.reason_codes == ["plan_changed"], supplied
    assert known == [] and len(wire.commands) == commands

    # a well-formed but different hash, or the approved hash after the switch changed: no write, no record
    for supplied in ("0" * 64, approval):
        if supplied == approval:
            observed["snapshot"] = replace(started, choices=started.choices + (
                ("primary", "backup-config-file", "/intflash/other.cfg"),))
        with pytest.raises(Rejected) as refused:
            execute.fabric_engine_restore(runtime, device, source, request, expected_plan=supplied,
                                          console_verified_at=console)
        assert refused.value.reason_codes == ["plan_changed"], supplied
    assert wire.writes == [] and len(runtime.store.records()) == enrolled
    assert ("example-writer", "vlan delete " + VLAN) not in wire.commands
    assert runtime.store.operation_for_request(request.request_id) is None

    # the approved hash of the unchanged switch writes; a repeat with another hash is refused without a write
    observed["snapshot"] = started
    finished = execute.fabric_engine_restore(runtime, device, source, request, expected_plan=approval,
                                             console_verified_at=console)
    assert finished["result"] == "confirmed", finished
    assert known
    assert wire.commands.count(("example-writer", "vlan delete " + VLAN)) == 1
    writes = list(wire.writes)
    for supplied in ("", "0" * 64):
        with pytest.raises(Rejected) as refused:
            execute.fabric_engine_restore(runtime, device, source, request, expected_plan=supplied,
                                          console_verified_at=console)
        assert refused.value.reason_codes == ["plan_changed"]
    again = execute.fabric_engine_restore(runtime, device, source, request, expected_plan=approval,
                                          console_verified_at=console)
    assert again["change_id"] == finished["change_id"]
    assert wire.writes == writes and wire.commands.count(("example-writer", "vlan delete " + VLAN)) == 1


def test_restart_restore_requires_approval_and_recovers_without_replaying_boot(admin, monkeypatch, capsys):
    runtime, wire, source = admin
    device = runtime.config.devices["example"]
    enrollment.run(runtime, device.name, None, fabric_engine=True)
    wire.startup = wire.running
    original = backup_fabric_engine.accept_configuration(fixture("running-derived"), "startup")
    current = backup_fabric_engine.accept_configuration(wire.running, "running")
    boot = (("primary", "backup-config-file", "/intflash/config.cfg"),
            ("primary", "config-file", "/intflash/config.cfg"))
    started = backup_fabric_engine.Snapshot(
        "192.0.2.1:22", device.host_key_fingerprint, fe.identity(fixture("sys-info"), fixture("software-idle")),
        "2026-12-02T00:00:00Z", boot, current, current, (), False,
    )
    saved = replace(started, startup=original)
    native = restore_module.run
    monkeypatch.setattr(restore_module, "run", lambda *args, **kwargs: native(
        *args, **kwargs, collect=lambda *_: started, load=lambda *_: saved, read_candidate=lambda *_: original,
    ))
    monkeypatch.setattr(backup_module, "read_startup", lambda *_: original)
    request = fabric_engine_restore_request(device.name, "/intflash/maintenance.cfg", "Restore the switch",
                                            "Restart from the sealed configuration", "restart-example")
    preview = execute.fabric_engine_restore(runtime, device, source, request, restart=True)
    assert preview["activation"] == "restart"
    assert "interrupts service" in preview["warning"]
    approval = preview["plan_sha256"]
    with pytest.raises(Rejected, match="independent console"):
        execute.fabric_engine_restore(runtime, device, source, request, restart=True, expected_plan=approval)
    assert ("example-writer", "select startup") not in wire.commands

    console = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pending = execute.fabric_engine_restore(runtime, device, source, request, restart=True,
                                            expected_plan=approval, console_verified_at=console)
    assert pending["result"] == "unknown"
    args = ["recover", "--config", str(source), "--device", device.name]
    assert cli.main(args, require_export=False) == cli.EXIT_NOT_CONFIRMED
    assert json.loads(capsys.readouterr().out)["settled"][0]["result"] == "unknown"
    wire.running = original.data
    wire.uptime = b"SysUpTime    : 0 day(s), 00:00:02\n"
    assert cli.main(args, require_export=False) == 0
    assert json.loads(capsys.readouterr().out)["settled"][0]["result"] == "confirmed"
    assert wire.commands.count(("example-writer", "select startup")) == 1
    assert wire.commands.count(("example-writer", "reboot")) == 1


@pytest.mark.parametrize(("requested", "result", "reason", "codes"), [
    (False, "rejected", "interrupted before any mutation", ["interrupted_before_mutation"]),
    (True, "reverted", None, None)])
def test_recovery_on_the_original_startup_names_a_restart_that_was_never_sent(
        admin, monkeypatch, requested, result, reason, codes):
    class Crash(BaseException):
        """An interruption of the process, which nothing of Admin catches."""

    runtime, wire, source = admin
    device = runtime.config.devices["example"]
    enrollment.run(runtime, device.name, None, fabric_engine=True)
    wire.startup = wire.running
    original = backup_fabric_engine.accept_configuration(fixture("running-derived"), "startup")
    current = backup_fabric_engine.accept_configuration(wire.running, "running")
    started = backup_fabric_engine.Snapshot(
        "192.0.2.1:22", device.host_key_fingerprint, fe.identity(fixture("sys-info"), fixture("software-idle")),
        "2026-12-02T00:00:00Z", (("primary", "backup-config-file", "/intflash/config.cfg"),
                                 ("primary", "config-file", "/intflash/config.cfg")),
        current, current, (), False,
    )
    native = restore_module.run
    monkeypatch.setattr(restore_module, "run", lambda *args, **kwargs: native(
        *args, **kwargs, collect=lambda *_: started, load=lambda *_: replace(started, startup=original),
        read_candidate=lambda *_: original,
    ))
    monkeypatch.setattr(backup_module, "read_startup", lambda _device, _credential, path: (
        current if path == "/intflash/config.cfg" else original))
    request = fabric_engine_restore_request(device.name, "/intflash/maintenance.cfg", "Restore the switch",
                                            "Restart from the sealed configuration", "restart-interrupted")
    preview = execute.fabric_engine_restore(runtime, device, source, request, restart=True)
    interrupted = "fabric_engine_restart_requested" if requested else "fabric_engine_selecting_startup"
    step = execute._step

    def crash(runtime_, record, name, *detail):
        step(runtime_, record, name, *detail)
        if name == interrupted:
            raise Crash()

    with monkeypatch.context() as patch:
        replace_service(patch, "_step", crash)
        with pytest.raises(Crash):
            execute.fabric_engine_restore(
                runtime, device, source, request, restart=True, expected_plan=preview["plan_sha256"],
                console_verified_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    wire.primary = b"/intflash/config.cfg"
    settled, = execute.recover(runtime, device.name)
    assert (settled["result"], settled["reason"], settled.get("reason_codes")) == (result, reason, codes)
    assert ("example-writer", "reboot") not in wire.commands


@pytest.mark.parametrize("challenge", [
    b"Are you sure you want to perform a scheduled reset? (y/n) ?",
    # Measured on a physical 5320-48T-8XE, 9.3.3.0: the question ends with a space.
    b"Are you sure you want to perform a scheduled reset? (y/n) ? ",
    b"Are you sure you want to erase the startup file? (y/n) ?",
])
def test_acli_adapter_answers_only_the_scheduled_reset_challenge(challenge):
    sent = []
    responses = iter((b"reset -in 1\r\n" + challenge, b"y\r\nexample:1#"))
    terminal = SimpleNamespace(timeout_seconds=2, max_transcript_bytes=1024, send=sent.append,
                               close=lambda: None)

    def expect(patterns, _deadline, _budget):
        response = next(responses)
        for index, pattern in enumerate(patterns):
            if pattern.search(response):
                return index, response
        raise session.SessionError("unrecognized prompt", code="timeout")

    transport = SimpleNamespace(_terminal=terminal, _operation=Lock(), _prompt_raw=b"example:1#",
                                _clock=lambda: datetime.now(timezone.utc), _expect_step=expect,
                                _accept=lambda _: None, login="example-writer", prompt=PRIVILEGED)
    shell = FabricEngineAdminShell(transport)
    if b"scheduled reset" in challenge:
        result = shell.arm_reset(1)
        assert result.complete and result.stdout == b"" and sent == ["reset -in 1", "y"]
    else:
        with pytest.raises(session.SessionError, match="unrecognized prompt"):
            shell.arm_reset(1)
        assert sent == ["reset -in 1"]


def vlan_body():
    return dict(device="example", table="vlan", key=VLAN, op="create", changes={"name": "Guarded"},
                request_id="profile-vlan", reason="Approved VLAN", user_request="Create isolated VLAN")


def configure_vlan(wire, command):
    baseline = fixture("running-derived")
    if command == f'vlan create {VLAN} name "Guarded" type port-mstprstp 0':
        # The device may place new VLAN rows in its own VLAN block.
        wire.running = baseline.replace(b"config terminal", b"config terminal\nvlan create 3999 name \"Guarded\" type port-mstprstp 0", 1)
    else:
        assert command == f"vlan delete {VLAN}"
        wire.running = baseline
    return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)


@pytest.mark.parametrize("body_factory", [save_body, vlan_body])
@pytest.mark.parametrize("supplied", [None, "", "0" * 64, "approved"], ids=["missing", "empty", "wrong", "approved"])
def test_fabric_engine_apply_requires_approved_hash(admin, body_factory, supplied):
    runtime, wire, _ = admin
    if body_factory is vlan_body:
        wire.running = fixture("running-derived")
        wire.configure_profile = lambda command: configure_vlan(wire, command)
    enrollment.run(runtime, "example", None, fabric_engine=True)
    request = parse_request(json.dumps(body_factory()).encode())
    plan = execute.preview(runtime, "example", request)
    assert wire.writes == []
    if supplied != "approved":
        with pytest.raises(Rejected) as refused:
            execute.apply(runtime, "example", request, expected_plan_sha256=supplied)
        assert wire.writes == []
        assert runtime.store.request(request.request_id) is None
        assert refused.value.reason_codes == ["plan_changed"]
        return
    result = execute.apply(runtime, "example", request, expected_plan_sha256=plan["plan_sha256"])
    assert result["result"] == "confirmed"
    expected_writes = plan["plan"]["commands"]
    if body_factory is vlan_body:
        expected_writes = ["reset -in 1", *expected_writes, "reset -cancel"]
    assert wire.writes == expected_writes


def applied_vlan(runtime, wire):
    wire.running = fixture("running-derived")
    wire.configure_profile = lambda command: configure_vlan(wire, command)
    enrollment.run(runtime, "example", None, fabric_engine=True)
    request = parse_request(json.dumps(vlan_body()).encode())
    plan = execute.preview(runtime, "example", request)
    result = execute.apply(runtime, "example", request, expected_plan_sha256=plan["plan_sha256"])
    return request, plan, result


@pytest.mark.parametrize("delay, foreign", [(2.51, False), (2.69, False), (2.51, True)])
def test_fabric_engine_countdown_after_a_slow_write(admin, delay, foreign):
    runtime, wire, _ = admin
    wire.running = fixture("running-derived")
    started = wire.clock

    def slow_write(command):
        result = configure_vlan(wire, command)
        wire.advance(delay)
        if foreign:
            # A replacement timer shows the full interval again after the write.
            wire.deadline = wire.clock + 60
        return result

    wire.configure_profile = slow_write
    enrollment.run(runtime, "example", None, fabric_engine=True)
    plan = mcp_server.admin_preview(**vlan_body())
    result = mcp_server.admin_apply(**vlan_body(), expected_plan_sha256=plan["plan_sha256"])
    assert wire.clock == started + delay
    if foreign:
        assert (result["result"], result["reason_codes"]) == ("unknown", ["fabric_engine_timer_ownership_unknown"])
        assert wire.armed and "reset -cancel" not in wire.writes
    else:
        assert result["result"] == "confirmed", result.get("reason_codes")
        assert not wire.armed and wire.writes == ["reset -in 1", *plan["plan"]["commands"], "reset -cancel"]
    assert runtime.store.operation(result["change_id"])["fabric_engine_transaction"]["arming_started"] == started


def test_fabric_engine_repeated_request_id_checks_the_recorded_hash(admin):
    runtime, wire, _ = admin
    request, plan, result = applied_vlan(runtime, wire)
    assert result["result"] == "confirmed"
    writes = list(wire.writes)
    for supplied in (None, "", "0" * 64):
        with pytest.raises(Rejected) as refused:
            execute.apply(runtime, "example", request, expected_plan_sha256=supplied)
        assert refused.value.reason_codes == ["plan_changed"]
    again = execute.apply(runtime, "example", request, expected_plan_sha256=plan["plan_sha256"])
    assert again["change_id"] == result["change_id"] and again["result"] == "confirmed"
    # an older record without a plan is returned as it is, never a KeyError and never run again
    record = runtime.store.operation(result["change_id"])
    del record["plan"]
    runtime.store.save(record)
    legacy = execute.apply(runtime, "example", request, expected_plan_sha256=plan["plan_sha256"])
    assert legacy["change_id"] == result["change_id"] and "plan" not in legacy
    assert wire.writes == writes


def test_fabric_engine_undo_requires_the_approved_undo_hash(admin):
    runtime, wire, _ = admin
    _, _, result = applied_vlan(runtime, wire)
    assert result["result"] == "confirmed"
    save = mcp_server.admin_preview(**save_body())
    assert mcp_server.admin_apply(**save_body(), expected_plan_sha256=save["plan_sha256"])["result"] == "confirmed"
    inverse = mcp_server.admin_undo_preview(result["change_id"], "Restore baseline")
    assert inverse["result"] == "ready", inverse
    writes = list(wire.writes)
    for supplied in (None, "", "0" * 64):
        with pytest.raises(Rejected) as refused:
            execute.undo(runtime, result["change_id"], "Restore baseline", supplied)
        assert refused.value.reason_codes == ["plan_changed"]
        assert wire.writes == writes
    assert [record["change_id"] for record in runtime.store.records() if record.get("undo_of")] == []
    undone = mcp_server.admin_undo(result["change_id"], "Restore baseline", inverse["plan_sha256"])
    assert undone["result"] == "confirmed", undone
    assert wire.writes[len(writes):] == ["reset -in 1", *inverse["plan"]["commands"], "reset -cancel"]
    assert wire.running == fixture("running-derived")
    # the same undo again with another hash: the recorded undo plan refuses it without a write
    writes = list(wire.writes)
    with pytest.raises(Rejected) as refused:
        execute.undo(runtime, result["change_id"], "Restore baseline", "0" * 64)
    assert refused.value.reason_codes == ["plan_changed"]
    assert wire.writes == writes


def test_fabric_engine_recover_settles_without_running_the_plan(admin):
    runtime, wire, _ = admin
    wire.ambiguous_cancel = True
    request, plan, result = applied_vlan(runtime, wire)
    assert result["result"] == "unknown"
    assert runtime.store.operation(result["change_id"])["status"] == "running"
    writes = list(wire.writes)
    assert writes.count(plan["plan"]["commands"][0]) == 1
    wire.ambiguous_cancel = False
    execute.recover(runtime, "example")
    after = wire.writes[len(writes):]
    assert not set(after) & set(plan["plan"]["commands"])
    assert execute.apply(runtime, "example", request,
                         expected_plan_sha256=plan["plan_sha256"])["change_id"] == result["change_id"]
    assert wire.writes[len(writes):] == after


@pytest.mark.parametrize("ambiguous_cancel", (False, True))
def test_profile_vlan_dispatch_and_inverse_or_ambiguous_cancel(admin, capsys, ambiguous_cancel):
    runtime, wire, source = admin
    wire.running = fixture("running-derived")
    wire.configure_profile = lambda command: configure_vlan(wire, command)
    wire.ambiguous_cancel = ambiguous_cancel
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    capsys.readouterr()

    body = vlan_body()
    plan = mcp_server.admin_preview(**body)
    assert plan["result"] == "ready", plan
    result = mcp_server.admin_apply(**body, expected_plan_sha256=plan["plan_sha256"])
    save = mcp_server.admin_preview(**save_body())
    assert save["result"] == "ready", save
    saved = mcp_server.admin_apply(**save_body(), expected_plan_sha256=save["plan_sha256"])
    if ambiguous_cancel:
        assert result["result"] == "unknown"
        assert not wire.armed
        assert saved["reason_codes"] == ["fabric_engine_recovery_required"]
        assert ("example-writer", fabric_engine_save.COMMAND) not in wire.commands
        return

    assert result["result"] == saved["result"] == "confirmed", (result, saved)
    inverse = mcp_server.admin_undo_preview(result["change_id"], "Restore baseline")
    assert inverse["result"] == "ready", inverse
    undone = mcp_server.admin_undo(result["change_id"], "Restore baseline", inverse["plan_sha256"])
    assert undone["result"] == "confirmed", undone
    assert wire.running == fixture("running-derived")
    commands = list(wire.commands)
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, undone["change_id"], "Request an inverse of the undo")
    assert refused.value.reason_codes == ["undo_not_applicable"]
    assert wire.commands == commands


@pytest.mark.parametrize("settled", ("rejected", "reverted"))
def test_fabric_engine_undo_retries_a_settled_failure_with_fresh_approval(admin, settled):
    runtime, wire, source = admin
    wire.running = fixture("running-derived")
    wire.configure_profile = lambda command: configure_vlan(wire, command)
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    body = vlan_body()
    preview = mcp_server.admin_preview(**body)
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    original = runtime.store.operation(applied["change_id"])
    wire.startup = wire.running
    old = mcp_server.admin_undo_preview(original["change_id"], "Original undo")
    device, request = execute._fabric_engine_undo_request(runtime, original, "Original undo", None)
    attempted, created = plugin_host.xt_layer("adapter.transaction_fabric_engine")._fabric_engine_start(runtime, device, request, old["plan"], undo_of=original["change_id"])
    assert created
    execute._finish(runtime, attempted, settled)
    stale = mcp_server.admin_undo(original["change_id"], "Original undo", old["plan_sha256"])
    assert stale["reason_codes"] == ["plan_changed"]
    fresh = mcp_server.admin_undo_preview(original["change_id"], "Retry undo")
    # the first approval, late, does not use the new preview
    writes = list(wire.writes)
    late = mcp_server.admin_undo(original["change_id"], "Original undo", old["plan_sha256"])
    assert late["reason_codes"] == ["plan_changed"] and wire.writes == writes
    assert fresh["plan"]["request_id"] == "undo-" + attempted["change_id"]
    undone = mcp_server.admin_undo(original["change_id"], "Retry undo", fresh["plan_sha256"])
    assert undone["result"] == "confirmed"
    assert undone["change_id"] != attempted["change_id"]
    duplicate = mcp_server.admin_undo(original["change_id"], "Retry undo", fresh["plan_sha256"])
    assert duplicate["change_id"] == undone["change_id"]
    assert wire.running == fixture("running-derived")


def test_fabric_engine_budget_refusal_is_not_counted(admin, monkeypatch):
    runtime, wire, source = admin
    wire.running = fixture("running-derived")
    wire.configure_profile = lambda command: configure_vlan(wire, command)
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    body = vlan_body()
    preview = mcp_server.admin_preview(**body)
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed"
    wire.startup = wire.running
    inverse = mcp_server.admin_undo_preview(applied["change_id"], "Restore baseline")
    assert inverse["result"] == "ready"

    def exhausted(*args, **kwargs):
        raise BudgetExhausted(["Budget exhausted"])

    counted = []
    replace_service(monkeypatch, "_budgets", exhausted)
    monkeypatch.setattr(execute, "_count_rejection", counted.append)
    commands = list(wire.commands)
    with pytest.raises(BudgetExhausted):
        execute.preview_undo(runtime, applied["change_id"], "Restore baseline")
    with pytest.raises(BudgetExhausted):
        execute.undo(runtime, applied["change_id"], "Restore baseline", expected_plan_sha256=inverse["plan_sha256"])
    request = parse_request(json.dumps(dict(body, request_id="second-vlan")).encode())
    with pytest.raises(BudgetExhausted):
        execute.preview(runtime, "example", request)
    with pytest.raises(BudgetExhausted):
        execute.apply(runtime, "example", request, expected_plan_sha256=preview["plan_sha256"])
    assert counted == []
    assert wire.commands == commands


def test_fabric_engine_checker_timeout_refuses_preview_before_reading_the_plan(admin, monkeypatch):
    runtime, wire, source = admin
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    open_shell = wire.fabric_engine_shell

    def checker_timeout(*, check=False):
        if check:
            raise session.SessionError("synthetic checker timeout", code="timeout")
        return open_shell()

    monkeypatch.setattr(wire, "fabric_engine_shell", checker_timeout)
    request = parse_request(json.dumps(vlan_body()).encode())
    commands = list(wire.commands)

    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, "example", request)

    assert refused.value.reason_codes == ["fabric_engine_read_timeout"]
    assert wire.commands == commands


@pytest.mark.parametrize(("table", "op", "key", "changes"), (
    ("vlan", "update", VLAN, {"name": "Guarded"}),
    ("lacp", "update", "1/1", {"enabled": "yes"}),
    ("vlan-membership", "create", VLAN + ":1/1", {}),
))
def test_fabric_engine_automated_only_operations_are_closed(admin, table, op, key, changes):
    runtime, wire, source = admin
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    body = dict(vlan_body(), table=table, op=op, key=key, changes=changes)
    planned = mcp_server.admin_preview(**body)
    denied = mcp_server.admin_apply(**body, expected_plan_sha256="0" * 64)
    assert planned["reason_codes"] == denied["reason_codes"] == ["fabric_engine_profile_unverified"]
    request = parse_request(json.dumps(body).encode())
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, "example", request, allow_lab=True)
    assert refused.value.reason_codes == ["fabric_engine_profile_unverified"]
    assert ("example-writer", "reset -in 1") not in wire.commands and runtime.store.records() == []
    if table != "vlan":
        assert mcp_server.admin_doctor("example")["operations"][table] == "automated tests only"


@pytest.mark.parametrize("failure", [None, "login", "audit", "session", "inverse", "unexpected", "worker-stopped"])
def test_fabric_engine_account_compensation(admin, monkeypatch, failure):
    runtime, wire, source = admin
    wire.running = wire.startup
    lookup = fe.account_query(ACCOUNT)
    absent = b"Username does not exist.\n"
    present = (PROFILE_FIXTURES / "account-present.txt").read_bytes().replace(b"example-reader", ACCOUNT.encode())
    wire.profile_reads[lookup] = absent
    wire.profile_reads["show boot config flags"] = fixture("boot-flags")
    wire.account_login = failure not in {"login", "inverse"}
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_ACCOUNT_PASSWORD", "Example-Test-Only")

    def change_account(command, *, undo, credentials, confirmation):
        if undo:
            assert credentials is None and confirmation.command == command == "no username " + ACCOUNT
            if failure == "inverse" and wire.commands.count(("example-writer", command)) == 1:
                raise session.SessionError("connection closed before inverse", code="disconnected")
        else:
            assert command == f"username add {ACCOUNT} level ro enable"
            assert credentials == {"password": "Example-Test-Only"}
        wire.account_present = not undo
        wire.profile_reads[lookup] = present if wire.account_present else absent
        if not undo and failure == "session":
            raise session.SessionError("connection closed after create", code="disconnected")
        if not undo and failure == "unexpected":
            raise RuntimeError("unexpected failure after create")
        if not undo and failure == "worker-stopped":
            raise KeyboardInterrupt()
        return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

    wire.configure_account = change_account
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    if failure == "audit":
        audit_after, refused = execute._fabric_engine_audit_after, []

        def fail_audit(*args):
            if wire.account_present:
                refused.append(args)
                raise audit_gate.Incomplete(["missing test evidence"], {"test-rule": "unverified"})
            return audit_after(*args)

        replace_service(monkeypatch, "_fabric_engine_audit_after", fail_audit)
    body = dict(vlan_body(), table="local-account", op="create", key=ACCOUNT, changes={"role": "ro"})
    preview = mcp_server.admin_preview(**body)
    assert preview["result"] == "ready"
    assert preview["plan"]["safeguard"] == "explicit-inverse" and preview["plan"]["timer_minutes"] is None
    assert mcp_server.admin_apply(**body)["reason_codes"] == ["plan_changed"]
    if failure == "worker-stopped":
        assert not issubclass(KeyboardInterrupt, Exception)
        with pytest.raises(KeyboardInterrupt):
            mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
        assert wire.account_present and ("example-writer", "no username " + ACCOUNT) not in wire.commands
        pending, = runtime.store.running("example")
        assert pending["fabric_engine_transaction"]["phase"] == "applying"
        assert execute.recover(runtime, "example")[0]["result"] == "reverted"
        assert not wire.account_present
        return
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    if failure is None:
        assert applied["result"] == "confirmed"
        assert wire.account_present
        inverse = mcp_server.admin_undo_preview(applied["change_id"], "Remove the test account")
        undone = mcp_server.admin_undo(applied["change_id"], "Remove the test account", inverse["plan_sha256"])
        assert undone["result"] == "confirmed"
    elif failure == "inverse":
        assert applied["result"] == "unknown" and applied["recovery_required"] and wire.account_present
        monkeypatch.delenv("NETOPS_FABRIC_ENGINE_ACCOUNT_PASSWORD")
        monkeypatch.setattr(wire, "fabric_engine_account_login_refused",
                            lambda *_: pytest.fail("SSH refusal without the original password proves nothing"))
        assert execute.recover(runtime, "example")[0]["result"] == "reverted"
    else:
        assert applied["result"] == "reverted"
        assert failure != "audit" or refused
    assert not wire.account_present and wire.running == wire.startup
    assert all(not command.startswith("reset ") for _, command in wire.commands)
    assert "Example-Test-Only" not in repr(runtime.store.records())


@pytest.mark.parametrize("failure", ["immediate", "recover", "target-changed", "undo"])
def test_fabric_engine_snmp_compensation_scopes_removal_despite_other_usm_changes(admin, monkeypatch, failure):
    runtime, wire, source = admin
    wire.running = wire.startup
    present = (PROFILE_FIXTURES / "snmp-users.txt").read_bytes()
    absent = b"\n".join(line for line in present.split(b"\n") if not line.startswith(b"exampleusm"))
    absent = absent.replace(b"2 out of 2", b"1 out of 1")
    wire.profile_reads[SNMP_USER_QUERY] = absent
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_SNMP_AUTH_PASSWORD", "Example-Test-Auth")
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_SNMP_PRIV_PASSWORD", "Example-Test-Priv")
    inverse = "no snmp-server user exampleusm"

    def change_user(command, *, undo, credentials, confirmation):
        assert confirmation is None
        if undo:
            assert credentials is None and command == inverse
            if failure == "recover" and wire.commands.count(("example-writer", inverse)) == 1:
                raise session.SessionError("connection lost before inverse", code="disconnected")
            wire.profile_reads[SNMP_USER_QUERY] = absent.replace(b"existing", b"new-user")
        else:
            assert command == "snmp-server user exampleusm sha aes"
            assert credentials == {"authentication": "Example-Test-Auth", "privacy": "Example-Test-Priv"}
            wire.profile_reads[SNMP_USER_QUERY] = present if failure == "undo" else present.replace(b"existing", b"new-user")
            if failure == "target-changed":
                wire.profile_reads[SNMP_USER_QUERY] = wire.profile_reads[SNMP_USER_QUERY].replace(
                    b"HMAC_SHA, AES PRIVACY,", b"NO AUTH,  NO  PRIVACY")
        return fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=PRIVILEGED)

    wire.configure_account = change_user
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    body = dict(vlan_body(), table="snmpv3-user", op="create", key="exampleusm", changes={"security-level": "authPriv"})
    preview = mcp_server.admin_preview(**body)
    assert preview["result"] == "ready", preview
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    if failure == "undo":
        assert applied["result"] == "confirmed"
        reason = "Remove the test USM user"
        preview = mcp_server.admin_undo_preview(applied["change_id"], reason)
        applied = mcp_server.admin_undo(applied["change_id"], reason, preview["plan_sha256"])
    if failure == "target-changed":
        assert applied["result"] == "unknown" and applied["recovery_required"]
        assert applied["reason_codes"] == ["plan_changed"]
        assert ("example-writer", inverse) not in wire.commands
        assert b"exampleusm" in wire.profile_reads[SNMP_USER_QUERY]
        return
    if failure == "recover":
        assert applied["result"] == "unknown" and applied["recovery_required"]
        assert b"exampleusm" in wire.profile_reads[SNMP_USER_QUERY]
        applied = execute.recover(runtime, "example")[0]
    assert applied["result"] == ("confirmed" if failure == "undo" else "reverted")
    assert not applied.get("recovery_required") and applied["warnings"]
    assert applied["reason_codes"] == ["fabric_engine_account_usm_changed"]
    assert b"exampleusm" not in wire.profile_reads[SNMP_USER_QUERY]
    assert b"new-user" in wire.profile_reads[SNMP_USER_QUERY]
    attempts = wire.commands.count(("example-writer", inverse))
    assert execute.recover(runtime, "example") == []
    assert runtime.store.running("example") == []
    assert wire.commands.count(("example-writer", inverse)) == attempts
    assert all(not command.startswith("reset ") for _, command in wire.commands)
    assert "Example-Test-" not in repr(runtime.store.records())


@pytest.mark.parametrize("recovery_fails", (False, True))
def test_spbm_admin_recovers_isis_after_a_middle_refusal(admin, capsys, recovery_fails):
    runtime, wire, source = admin
    row = b"router isis enable\n"
    running = (b"config terminal\nrouter isis\nexit\n" + row
               + b"mgmt oob\nip address 192.0.2.1/24\nenable\nexit\nend\n")
    wire.running = wire.startup = running
    wire.profile_reads = {
        fabric_engine_fabric.SPBM_QUERY: (PROFILE_FIXTURES / "spbm-instance.txt").read_bytes().replace(
            b"a.00.01  enable", b"a.00.01  disable"),
        fabric_engine_fabric.ISIS_ADJACENCY_QUERY: (PROFILE_FIXTURES / "isis-adjacencies.txt").read_bytes(),
        "show mgmt interface oob": (
            b"Mgmt Interface Information\nINST DESCR TYPE ADMIN VLAN ISID PORT VRF PHYSICAL\n"
            b"1 Mgmt-oob1 OOB enable - - oob - 00:00:5e:00:53:02\n"
            b"1 out of 1 Total Num of mgmt interfaces displayed\n"),
    }

    def send(command):
        if command == fabric_engine_fabric.ISIS_DISABLE:
            wire.running = wire.running.replace(row, b"")
        if command == fabric_engine_fabric.ISIS_ENABLE:
            if recovery_fails:
                raise session.SessionError("live channel lost", code="disconnected")
            wire.running = running
        refused = command == "spbm 1 lsdb-trap enable"
        return fabric_engine_ssh.Result(int(refused), b"", "", "t0", "t1", prompt=PRIVILEGED,
                                         complete=not refused, refusal="device_cli_error" if refused else None)

    wire.configure_profile = send
    notices = []
    runtime.notifier = lambda record: notices.append(record["reason_codes"]) or "sent"
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    capsys.readouterr()
    body = dict(device="example", table="spbm", key="global", op="update", changes={"lsdb-trap": "yes"},
                endpoint_impact="global", request_id="profile-spbm", reason="Approved fabric change",
                user_request="Set LSDB traps")
    plan = mcp_server.admin_preview(**body)
    assert plan["result"] == "ready", plan
    result = mcp_server.admin_apply(**body, expected_plan_sha256=plan["plan_sha256"])
    assert result["result"] == "unknown"
    assert result["transaction_phase"] == "recovery_pending"
    assert [command for login, command in wire.commands if login == "example-writer" and command in {
        fabric_engine_fabric.ISIS_DISABLE, "router isis", "spbm 1 lsdb-trap enable", fabric_engine_fabric.ISIS_ENABLE
    }] == [fabric_engine_fabric.ISIS_DISABLE, "router isis", "spbm 1 lsdb-trap enable", fabric_engine_fabric.ISIS_ENABLE]
    assert wire.armed
    assert ("example-writer", "reset -cancel") not in wire.commands
    if recovery_fails:
        assert result["reason_codes"] == ["fabric_engine_recovery_failed"]
        assert notices == [["fabric_engine_recovery_failed"]]
    else:
        assert result["reason_codes"] == ["fabric_engine_command_failed"]
        assert wire.running == running


@pytest.mark.parametrize("error", [AccessError("unavailable"), OSError("unavailable"),
                                    UnicodeDecodeError("utf8", b"\xff", 0, 1, "invalid")])
def test_fabric_engine_startup_falls_back_to_pinned_cli(error):
    def start(_):
        raise error

    def run(command):
        assert command == STARTUP
        return fabric_engine_ssh.Result(0, fixture("startup-derived"), "", "t0", "t1", prompt=PRIVILEGED)

    shell = FabricEngineAdminShell(SimpleNamespace(login="example-writer", _run=run), startup_reader=start)
    assert shell.read_startup(STARTUP.removeprefix("more ")) == fixture("startup-derived").decode()


def _interactive_shell(start, responses):
    sent = []
    replies = iter(responses)
    terminal = SimpleNamespace(timeout_seconds=2, max_transcript_bytes=1024, send=sent.append, _closed=False,
                               close=lambda: None)

    def expect(patterns, _deadline, _budget):
        response = next(replies)
        if fabric_engine_ssh.parse_prompt(response) is not None:
            response = sent[-1].encode("ascii") + b"\r\n" + response  # the switch echoes every line
        for index, pattern in enumerate(patterns):
            if pattern.search(response):
                return index, response
        raise session.SessionError("unrecognized prompt", code="timeout")

    wire = SimpleNamespace(_terminal=terminal, _operation=Lock(), _prompt_raw=start, login="example-writer",
                           _clock=lambda: datetime.now(timezone.utc), _expect_step=expect,
                           prompt=fabric_engine_ssh.parse_prompt(start))

    def accept(raw):
        wire._prompt_raw = raw
        wire.prompt = fabric_engine_ssh.parse_prompt(raw)

    wire._accept = accept
    return FabricEngineAdminShell(wire), sent


@pytest.mark.parametrize("refused", [False, True])
def test_vist_recovery_exits_and_reenters_global_config_through_acli(refused):
    fabric_engine_execution = plugin_host.xt_layer("adapter.fabric_engine_execution")
    from netops_core.plugins.xt.identity.fabric_engine_config import parse_config

    fabric_engine_l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
    fabric = fabric_engine_fabric
    rows = json.loads((PROFILE_FIXTURES / "rows.json").read_text(encoding="utf-8"))
    running = parse_config("\n".join(("config terminal", *rows["vlan"], *rows["vlan-binding"], *rows["ip-interface"],
        "router isis", "system-id 02ff.0000.0010", "spbm 1", "spbm 1 smlt-peer-system-id 02ff.0000.0020",
        "spbm 1 smlt-virtual-bmac 00:00:5e:00:53:11", "exit", "router isis enable",
        "virtual-ist peer-ip 198.51.100.2 vlan 3993", "end", "")), origin="running")

    def output(name):
        return fabric_engine_ssh.Result(0, (PROFILE_FIXTURES / f"{name}.txt").read_bytes(),
                                        "", "t0", "t1", prompt=PRIVILEGED)

    protection = fabric_engine_l2.Protection(
        frozenset({("virtual-ist", "global"), ("spbm", "global"), ("isis", "global"), ("vlan", "3993"),
                   ("interface", "vlan 3993"), ("i-sid", "399333")}),
        frozenset({("management-address", "192.0.2.1")}), True)
    plan = fabric.plan(running, "virtual-ist", "global", "update", {"peer-ip": "198.51.100.3"},
                       protection=protection, endpoint_impact=True, operational=output("vist-up"),
                       spbm_operational=output("spbm-instance"))
    config_prompt = b"example:1(config)#"
    exec_prompt = b"example:1#"
    update = "virtual-ist peer-ip 198.51.100.3 vlan 3993"
    responses = (
        config_prompt,
        fabric.ISIS_DISABLE_WARNING + b"\r\n" + fabric.ISIS_CONFIRMATION.question.encode("ascii"),
        config_prompt,
        config_prompt,
        (fixture("refused").strip() + b"\r\n" if refused else b"") + config_prompt,
        exec_prompt,
        config_prompt,
        config_prompt,
        exec_prompt,
    )
    shell, sent = _interactive_shell(exec_prompt, responses)
    if refused:
        with pytest.raises(fabric_engine_l2.Refused, match="fabric_engine_command_failed"):
            fabric_engine_execution.execute_plan(shell, plan)
    else:
        fabric_engine_execution.execute_plan(shell, plan)
    assert sent == ["configure terminal", fabric.ISIS_DISABLE, "y", "no virtual-ist peer-ip", update,
                    "end", "configure terminal", fabric.ISIS_ENABLE, "end"]
    assert shell.shell.prompt.mode == "privileged_exec"


@pytest.mark.parametrize("unexpected", (False, True))
def test_sysname_transport_accepts_only_the_approved_prompt(unexpected):
    l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
    Observation, Plan = l2.Observation, l2.Plan

    before = Observation((("name", "example"),), "before")
    after = Observation((("name", "target"),), "before")
    command = "snmp-server name target"
    plan = Plan("system-name", "global", before, after, (command,), ("snmp-server name example",),
                prompt_transition=("example", "target"), requires_g7=True)
    hostname = b"unexpected" if unexpected else b"target"
    shell, sent = _interactive_shell(b"example:1(config)#", (command.encode() + b"\r\n" + hostname + b":1(config)#",))
    if unexpected:
        with pytest.raises(session.SessionError, match="identity changed"):
            shell.run_interactive_config(command, plan, undo=False, credentials=None, confirmation=None)
    else:
        result = shell.run_interactive_config(command, plan, undo=False, credentials=None, confirmation=None)
        assert result.complete and result.prompt.host == "target"
    assert sent == [command]


@pytest.mark.parametrize("echo", ("absent", "masked", "framed", "visible"))
def test_snmp_transport_uses_hidden_prompts_and_rejects_visible_echo(echo):
    from netops_core.plugins.xt.plan.fabric_engine_accounts import SnmpUserPlan

    command = "snmp-server user sample sha aes"
    plan = SnmpUserPlan("sample", None, "authPriv", "other", (command,), ("no snmp-server user sample",))
    values = {"authentication": "synthetic-auth", "privacy": "synthetic-priv"}
    prompts = tuple(text.encode() for _, text in plan.credential_prompts)
    auth_mask = b"*" * len(values["authentication"]) if echo in ("masked", "framed") else b""
    priv_mask = b"*" * len(values["privacy"]) if echo in ("masked", "framed") else b""
    last_output = values["privacy"].encode() if echo == "visible" else priv_mask
    if echo == "framed":
        last_output += b"\r\n*****\r\nCommand Execution Time: Wed Dec 2 22:00:00 2026 UTC\r\n*****"
    responses = (command.encode() + b"\r\n" + prompts[0], auth_mask + b"\r\n" + prompts[1],
                 auth_mask + b"\r\n" + prompts[2], priv_mask + b"\r\n" + prompts[3],
                 last_output + b"\r\nexample:1(config)#")
    shell, sent = _interactive_shell(b"example:1(config)#", responses)
    result = shell.run_interactive_config(command, plan, undo=False, credentials=values, confirmation=None)
    assert result.complete is (echo != "visible") and result.stdout == b""
    assert sent == [command, "synthetic-auth", "synthetic-auth", "synthetic-priv", "synthetic-priv"]


@pytest.mark.parametrize("hidden", (False, True))
def test_no_profile_response_after_unexpected_output(hidden):
    from netops_core.plugins.xt.plan.fabric_engine_accounts import DELETE_QUESTION, SnmpUserPlan
    Confirmation = plugin_host.xt_layer("plan.fabric_engine_l2").Confirmation

    command = "snmp-server user sample sha aes" if hidden else "no username sample"
    plan = SnmpUserPlan("sample", None, "authPriv", "other", (command,), ())
    question = plan.credential_prompts[0][1] if hidden else DELETE_QUESTION
    transcript = f"{command}\r\nUnexpected affected objects\r\n{question}".encode()
    shell, sent = _interactive_shell(b"example:1(config)#", (transcript,))
    with pytest.raises(session.SessionError) as raised:
        if hidden:
            shell.run_interactive_config(command, plan, undo=False, credentials={
                "authentication": "synthetic-auth", "privacy": "synthetic-priv",
            }, confirmation=None)
        else:
            shell.run_config(command, confirmation=Confirmation(command, question))
    assert raised.value.code == "unexpected_prompt"
    assert sent == [command]


@pytest.mark.parametrize("extra", (b"", b"Unexpected affected objects\r\n"))
def test_isis_confirmation_accepts_only_the_measured_warning(extra):
    confirmation = fabric_engine_fabric.ISIS_CONFIRMATION
    warning = fabric_engine_fabric.ISIS_DISABLE_WARNING
    question = confirmation.question.encode()
    transcript = confirmation.command.encode() + b"\r\n" + warning + b"\r\n" + extra + question
    shell, sent = _interactive_shell(b"example:1(config)#", (transcript, b"y\r\nexample:1(config)#"))
    if extra:
        with pytest.raises(session.SessionError, match="Unexpected output"):
            shell.run_config(confirmation.command, confirmation=confirmation)
        assert sent == [confirmation.command]
    else:
        assert shell.run_config(confirmation.command, confirmation=confirmation).complete
        assert sent == [confirmation.command, "y"]


def test_hidden_responses_do_not_persist_in_the_real_pty(tmp_path, monkeypatch, capsys, caplog):
    from netops_core.plugins.xt.plan.fabric_engine_accounts import SnmpUserPlan
    from netops_core.vault import Credential

    command = "snmp-server user sample sha aes"
    plan = SnmpUserPlan("sample", None, "authPriv", "other", (command,), ())
    prompts = tuple(text.encode() for _, text in plan.credential_prompts)
    fake = tmp_path / "ssh"
    fake.write_text(f"#!{sys.executable}\nCOMMAND = {command.encode()!r}\nPROMPTS = {prompts!r}\n" + r"""
import os
import sys
import tty
tty.setraw(0)
os.write(1, b'example:1(config)#')
assert sys.stdin.buffer.readline().rstrip(b'\n') == COMMAND
os.write(1, b'\r\n' + COMMAND)
for prompt in PROMPTS:
    os.write(1, b'\r\n' + prompt)
    answer = sys.stdin.buffer.readline().rstrip(b'\n')
    assert answer
    os.write(1, b'\r\n' + b'*' * len(answer))
os.write(1, b'\r\nexample:1(config)#')
sys.stdin.buffer.readline()
""")
    fake.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    host_key = b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + b"a" * 32).decode()
    device = SimpleNamespace(platform="fabric_engine", address="192.0.2.10", port=22, legacy_ssh=None,
                             host_key="ssh-ed25519 " + host_key, host_key_fingerprint=hostkey.fingerprint_of(host_key))
    credentials = {"authentication": "canary-auth-response", "privacy": "canary-privacy-response"}
    native = fabric_engine_ssh.open_session(device, Credential("writer", "password", "login-value", "example-writer"))
    try:
        result = FabricEngineAdminShell(native).run_interactive_config(
            command, plan, undo=False, credentials=credentials, confirmation=None)
        assert result.complete and result.stdout == b""
        terminal = native._terminal
        workspace = Path(terminal.workspace())
        assert terminal._pending == b""
        persisted = b"".join(path.read_bytes() for path in workspace.rglob("*") if path.is_file())
        out = capsys.readouterr()
        for value in credentials.values():
            assert value.encode() not in persisted
            assert value not in out.out + out.err + caplog.text
    finally:
        native._terminal.close()
    assert not workspace.exists()


def test_profile_vlan_and_save_with_apply_commands_after_the_end(admin, capsys):
    runtime, wire, source = admin
    apply = b"isis apply redistribute direct\n"
    real = (Path(__file__).resolve().parents[2] / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
            / "running-ip-redistribute.txt").read_bytes()
    tail = real[real.index(b"end\n"):]
    assert apply in tail
    original = fixture("running-derived")
    assert original.count(b"end\n") == 1
    wire.running = original.replace(b"end\n", tail)
    wire.startup = fixture("startup-derived").replace(b"end\n", tail)
    before = wire.running

    def configure(command):
        result = configure_vlan(wire, command)
        wire.running = wire.running.replace(b"end\n", tail)
        return result

    wire.configure_profile = configure
    assert cli.main(["enroll", "--config", str(source), "--device", "example", "--fabric-engine"],
                    require_export=False) == 0
    capsys.readouterr()
    body = vlan_body()
    plan = mcp_server.admin_preview(**body)
    assert plan["result"] == "ready", plan
    result = mcp_server.admin_apply(**body, expected_plan_sha256=plan["plan_sha256"])
    assert result["result"] == "confirmed", result
    save = mcp_server.admin_preview(**save_body())
    assert save["result"] == "ready", save
    assert mcp_server.admin_apply(**save_body(), expected_plan_sha256=save["plan_sha256"])["result"] == "confirmed"
    inverse = mcp_server.admin_undo_preview(result["change_id"], "Restore baseline")
    assert inverse["result"] == "ready", inverse
    undone = mcp_server.admin_undo(result["change_id"], "Restore baseline", inverse["plan_sha256"])
    assert undone["result"] == "confirmed" and wire.running == before
