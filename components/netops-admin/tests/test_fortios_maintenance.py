from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from netops_admin import execute, mcp_server, plugin_host
from netops_core.plugins.ft.adapter import fortios_maintenance as maintenance
from netops_admin.access import AccessError, DeviceAccess
from netops_admin.config import Config, DEFAULT_LIMITS, Device
from netops_core import api as plugin_api
from netops_admin.errors import Rejected
from netops_core.session import SessionError


FIXTURES = Path(__file__).parent / "fixtures" / "fortios_maintenance"
UPTIME = "get system performance status | grep Uptime"
HA_AGE = "diagnose sys ha dump-by group | grep uptime/reset_cnt"
SERIAL = "FGTEXAMPLE0000001"
PRIMARY = "FGTEXAMPLE0000002"
SECONDARY = "FGTEXAMPLE0000003"
RECOVERY = "Console was checked before the window"


class FortiOS:
    def __init__(self, fixture):
        self.transcript = json.loads((FIXTURES / (fixture + ".json")).read_text())
        self.credential = SimpleNamespace(login="operator")
        self.transcript[maintenance.SESSIONS] = (
            "username local device vdom profile remote started\n"
            "operator ssh wan1:192.0.2.1:22 root super_admin 192.0.2.2:52000 2026-01-02 12:00:00\n"
        )
        self.writes = []
        self.failure = None

    def query_status(self, command):
        if command not in self.transcript:
            return 1, ""
        return 0, self.transcript[command]

    def fortios_maintenance_command(self, command, *, question, required, sent, seconds):
        self.writes.append(command)
        if self.failure == "before":
            raise SessionError("session ended", code="disconnected")
        if sent is not None:
            sent()
        if self.failure == "after":
            raise SessionError("session ended", code="disconnected")
        if self.failure == "timeout":
            raise SessionError("session timed out", code="timeout")
        if self.failure == "unsigned":
            return "unsigned", ""
        if self.failure == "transfer":
            return "accepted", "TFTP transfer failed\n"
        if self.failure == "unsigned-after-transfer":
            return "interrupted", "Get image from tftp server OK.\nThis firmware failed signature validation.\n"
        if command.startswith("execute restore image"):
            return "interrupted", "Firmware image signature verified\n"
        assert question
        return "accepted", ""


@pytest.fixture
def bench(tmp_path):
    device = FortiOS("standalone")
    now = [time.time()]
    when = datetime.fromtimestamp(now[0] - 1, timezone.utc).isoformat()
    backup = tmp_path / "backup"
    backup.write_bytes(b"synthetic configuration artifact")
    digest = sha256(backup.read_bytes()).hexdigest()
    console = tmp_path / "console.json"
    capture = backup.with_suffix(".json")
    checksum = maintenance._configuration_checksum(device)
    capture.write_text(json.dumps({"device": "gate", "backup_sha256": digest, "version": "7.6.8", "build": 3744,
                                  "serial_sha256": sha256(SERIAL.encode()).hexdigest(),
                                  "configuration_checksum": checksum, "captured_at": when}))
    console.write_text(json.dumps({"device": "gate", "backup_sha256": digest, "verified_at": when}))
    for artifact in (backup, console, capture):
        artifact.chmod(0o600)
    target = Device(name="gate", platform="fortios", address="192.0.2.1", port=22, protected={},
                    host_key_fingerprint="SHA256:" + "A" * 43, vault="/dev/null", credential="writer", firmware=None,
                    safeguard_seconds=180, confirm_margin_seconds=45, fortios_maintenance={
                        "backup": str(backup), "console_evidence": str(console), "allow_restart": True,
                        "allow_firmware": True,
                    })
    config = Config(str(tmp_path / "state"), str(tmp_path / "audit" / "events"), None, None,
                    dict(DEFAULT_LIMITS), {"gate": target})

    def advance(seconds):
        now[0] += seconds

    runtime = execute.Runtime(config, lambda _: device, sleep=advance)
    runtime.store.budget_now = lambda: now[0]
    return SimpleNamespace(runtime=runtime, device=device, advance=advance, console=console)


def ha_age(primary, secondary):
    return (
        f"    '{PRIMARY}': ha_prio/o=0/0, link_failure=0, pingsvr_failure=0, flag=0x00000001, "
        f"mem_failover=0, uptime/reset_cnt={primary}/1\n"
        f"    '{SECONDARY}': ha_prio/o=1/1, link_failure=0, pingsvr_failure=0, flag=0x00000000, "
        f"mem_failover=0, uptime/reset_cnt={secondary}/2\n"
    )


@pytest.fixture
def secondary_restart(bench):
    primary, secondary = FortiOS("primary"), FortiOS("peer")
    config = bench.runtime.config
    member = config.devices["gate"]
    for name, other, device, suffix in (("gate", "peer", secondary, 1), ("peer", "gate", primary, 2)):
        identity = maintenance._identity(device)
        backup = Path(config.state_dir).parent / (name + ".backup")
        backup.write_bytes(b"synthetic HA backup")
        evidence = backup.with_name(backup.name + ".json")
        evidence.write_text(json.dumps({
            "device": name, "backup_sha256": sha256(backup.read_bytes()).hexdigest(),
            **{key: identity[key] for key in ("serial_sha256", "version", "build")},
            "configuration_checksum": maintenance._ha(device, identity)["checksum"],
            "captured_at": datetime.fromtimestamp(bench.runtime.store.budget_now() - 1, timezone.utc).isoformat(),
        }))
        backup.chmod(0o600)
        evidence.chmod(0o600)
        config.devices[name] = replace(member, name=name, address=f"192.0.2.{suffix}",
            host_key="test-pin-" + name, host_key_fingerprint="SHA256:" + chr(64 + suffix) * 43,
            fortios_maintenance={"backup": str(backup), "ha_peer": other, "allow_restart": True})
        device.transcript[HA_AGE] = ha_age(60, 0)
        device.transcript[maintenance.HA_DIAG] = device.transcript[maintenance.HA_DIAG].replace(
            "usr_priority=100", "usr_priority=250")
    members = {"gate": secondary, "peer": primary}
    bench.runtime.access_factory = lambda device: members[device.name]
    group = maintenance._ha(primary, maintenance._identity(primary))["group_name"]
    return bench, primary, secondary, request(endpoint_impact=group)


def request(**changes):
    return {"request_id": "restart-001", "reason": "maintenance window", "user_request": "Restart the gateway",
            "endpoint_impact": "gate", "management_path_declared": RECOVERY, **changes}


def firmware_request(**changes):
    return request(target_version="7.6.9", target_build=3800, source="tftp", server="192.0.2.19",
                   image="FGT_60F-v7-build3800-FORTINET.out", image_sha256="b" * 64, image_size_bytes=1000000,
                   upgrade_path=["7.6.8-build3744", "7.6.9-build3800"], upgrade_path_verified=True, **changes)


def run(bench, action, body=None, **options):
    return execute.run_maintenance(bench.runtime, "gate", action, body, **options)


def apply(bench, action, body):
    preview = run(bench, action, body)
    bench.advance(20)
    return run(bench, action, body, expected_plan_sha256=preview["plan_sha256"])


def verify(bench, completed):
    return run(bench, "verify", change_id=completed["change_id"], expected_plan_sha256=completed["plan_sha256"])


def test_restart_is_approved_then_confirmed_only_with_a_new_uptime(bench):
    status = run(bench, "status")
    assert status["members"][0]["model"] == "FortiGate-60F"
    preview = run(bench, "restart", request())
    assert preview["result"] == "ready" and bench.device.writes == []
    assert preview["plan"]["commands"] == ["execute reboot", "y"]
    assert preview["plan"]["firmware_support"]["status"] == "untested"
    assert preview["plan"]["management_path_declared"] == RECOVERY
    bench.device.transcript[UPTIME] = "Uptime: 1 days, 16 hours, 5 minutes\n"
    bench.advance(20)
    sent = run(bench, "restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting" and sent["restart_sent"]
    assert verify(bench, sent)["result"] == "restarting"
    target = bench.runtime.config.devices["gate"]
    with pytest.raises(Rejected, match="requires verification"):
        execute._write_preflight(bench.runtime, target)
    bench.device.transcript[UPTIME] = "Uptime: 0 days,  0 hours,  0 minutes\n"
    assert verify(bench, sent)["result"] == "confirmed"
    execute._write_preflight(bench.runtime, target)
    summary = mcp_server.summary(bench.runtime.store.operation(sent["change_id"]))
    assert (summary["operation"], summary["result"], summary["readback"]["uptime_seconds"]) == ("restart", "confirmed", 0)
    assert run(bench, "restart", request(), expected_plan_sha256=preview["plan_sha256"])["result"] == "confirmed"
    assert bench.device.writes == ["execute reboot"]


def test_early_apply_keeps_the_approved_preview_and_protected_port_allows_restart(bench):
    devices = bench.runtime.config.devices
    devices["gate"] = replace(devices["gate"], protected={"interface": ["wan1"]})
    preview = run(bench, "restart", request())
    with pytest.raises(Rejected, match="20 seconds"):
        run(bench, "restart", request(), expected_plan_sha256=preview["plan_sha256"])
    assert bench.device.writes == []
    bench.advance(20)
    assert run(bench, "restart", request(), expected_plan_sha256=preview["plan_sha256"])["result"] == "restarting"


def test_changed_management_declaration_cannot_redeem_the_plan(bench):
    ahead = run(bench, "restart", request())
    bench.advance(20)
    with pytest.raises(Rejected, match="hash") as caught:
        run(bench, "restart", request(management_path_declared="another path"),
            expected_plan_sha256=ahead["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert bench.device.writes == []


@pytest.mark.parametrize(("which", "result", "sent"), [
    ("before", "unknown", False), ("after", "restarting", True), ("timeout", "restarting", True),
])
def test_disconnect_on_either_side_of_confirmation(bench, which, result, sent):
    bench.device.failure = which
    response = apply(bench, "restart", request())
    assert (response["result"], response["restart_sent"]) == (result, sent)


def test_console_expires_and_malformed_evidence_is_refused(bench):
    bench.console.write_text('{"device": "unrelated"}')
    with pytest.raises(Rejected) as caught:
        run(bench, "restart", request())
    assert caught.value.reason_codes == ["fortios_console_unverified"]
    assert bench.device.writes == []


def test_upgrade_requires_a_fresh_console_even_if_a_backup_is_current(bench):
    bench.console.unlink()
    with pytest.raises(Rejected) as caught:
        run(bench, "firmware", firmware_request())
    assert caught.value.reason_codes == ["fortios_console_unverified"]


def test_fortigate_without_revision_on_logout_can_pass_restart_preflight():
    gate = FortiOS("peer")
    state = maintenance._identity(gate)
    assert maintenance._guard_gate(gate, state)["revision_backup_on_logout"] is None
    gate.transcript["get system global | grep revision-backup-on-logout"] = "unexpected output"
    with pytest.raises(plugin_api.Rejected, match="unambiguous answer"):
        maintenance._guard_gate(gate, state)


@pytest.mark.parametrize(("failure", "reason"), [
    ("unsigned", "fortios_image_unsigned"), ("transfer", "fortios_maint_write_failed"),
    ("unsigned-after-transfer", "fortios_image_unsigned"),
])
def test_firmware_failure_is_never_restarting(bench, failure, reason):
    bench.device.failure = failure
    response = apply(bench, "firmware", firmware_request())
    assert response["result"] == "unknown"
    assert response["reason_codes"] == [reason]


def test_upgrade_readback_proves_certification_target_and_old_partition(bench):
    sent = apply(bench, "firmware", firmware_request())
    assert sent["result"] == "restarting"
    assert verify(bench, sent)["result"] == "restarting"
    status = bench.device.transcript[maintenance.STATUS]
    bench.device.transcript[maintenance.STATUS] = status.replace("v7.6.8,build3744", "v7.6.9,build3800")
    rows = bench.device.transcript[maintenance.FLASH].splitlines()
    bench.device.transcript[maintenance.FLASH] = "\n".join(
        line.replace("build3704", "build3800").replace("No", "Yes") if line.startswith("1 ")
        else line.replace("Yes", "No") if line.startswith("2 ") else line for line in rows)
    bench.advance(maintenance.VERIFY_SECONDS + 1)
    assert verify(bench, sent)["result"] == "confirmed"


def test_federated_upgrade_is_refused(bench):
    bench.device.transcript[maintenance.FEDERATED] = "config system federated-upgrade\n    set status scheduled\nend\n"
    with pytest.raises(Rejected) as caught:
        run(bench, "firmware", firmware_request())
    assert caught.value.reason_codes == ["fortios_auto_upgrade_pending"]


@pytest.mark.parametrize(("state", "permitted"), [("done", True), ("cancelled", True), ("confirmed", False)])
def test_federated_history_is_distinguished_from_active_reboots(bench, state, permitted):
    bench.device.transcript[maintenance.FEDERATED] = (
        "config system federated-upgrade\n    set status %s\n    set upgrade-schedule 1234\nend\n" % state)
    bench.device.transcript["execute federated-upgrade status"] = "Includes this FortiGate: yes\nLocal status: %s\n" % state
    if permitted:
        assert run(bench, "firmware", firmware_request())["result"] == "ready"
    else:
        with pytest.raises(Rejected) as caught:
            run(bench, "firmware", firmware_request())
        assert caught.value.reason_codes == ["fortios_auto_upgrade_pending"]


@pytest.mark.parametrize("asymmetry", ["none", "out-of-sync", "different-checksum"])
def test_both_pinned_ha_views_used_for_identity_and_sync(asymmetry):
    primary, peer = FortiOS("primary"), FortiOS("peer")
    if asymmetry == "out-of-sync":
        peer.transcript[maintenance.HA_STATUS] = peer.transcript[maintenance.HA_STATUS].replace(": in-sync", ": out-of-sync", 1)
    if asymmetry == "different-checksum":
        lines = peer.transcript[maintenance.HA_CHECKSUM].splitlines()
        peer.transcript[maintenance.HA_CHECKSUM] = "\n".join(
            "all: " + "01 " * 15 + "01" if line.startswith("all: ") else line for line in lines)
    if asymmetry != "none":
        with pytest.raises(plugin_api.Rejected) as caught:
            maintenance._states([primary, peer])
        assert caught.value.reason_codes == ["fortios_ha_config_unsynced"]
    else:
        identities, states = maintenance._states([primary, peer])
        assert [item["mode"] for item in identities] == ["a-p, primary", "a-p, secondary"]
        assert states[0]["roles"] == states[1]["roles"]
        assert states[0]["vcluster"] == 1
        assert maintenance._commands("ha-failover", states, None, None, {})[0] == "execute ha failover set 1"


def test_managed_device_outputs_and_redundant_topology():
    gate = FortiOS("primary")
    serial = "S224EEXAMPLE001"
    state = maintenance._switch(gate, serial)
    assert state["online"] and state["poe_ports"] == ["port3"]
    assert state["version"] == "8.0.1" and state["build"] == 69
    assert len(maintenance._aps(gate)) == 3
    link, downstream, graph = maintenance._topology(gate, serial, maintenance._identity(gate)["serial_sha256"])
    assert link == "fortilink" and downstream == [] and len(graph) == 3


def test_targeted_maintenance_fields_keep_the_fortios_redaction_boundary(monkeypatch):
    from contextlib import nullcontext

    access = DeviceAccess.__new__(DeviceAccess)
    access.device = SimpleNamespace(name="fixture", platform="fortios", address="192.0.2.1")
    access.credential = object()
    monkeypatch.setattr(access, "_fortinet", lambda *_: nullcontext(object()))
    monkeypatch.setattr(access, "_fortinet_read", lambda *_, **__: SimpleNamespace(rc=0,
        stdout=b"    set image-download enable\n    set password ENC synthetic-secret\n"))
    rc, public = access.query_status("show full-configuration wireless-controller global | grep image-download")
    assert rc == 0 and "set image-download enable" in public and "synthetic-secret" not in public


@pytest.mark.parametrize(("progress", "images", "permitted"), [
    (0, "There is no WTP Images stored on the AC.", True),
    (1, "There is no WTP Images stored on the AC.", False),
    (0, "image.out", False),
])
def test_ap_restart_needs_no_download_or_staged_image_when_auto_download_is_enabled(progress, images, permitted):
    gate = FortiOS("primary")
    serial = "FP231KEXAMPLE01"
    wtp = "wireless-controller wtp " + serial
    gate.transcript[maintenance.AP_STATUS] = gate.transcript[maintenance.AP_STATUS].replace(
        "    connection-state : Connected", f"    image-download-progress: {progress}\n    connection-state : Connected", 1)
    gate.transcript[maintenance.AP_IMAGES] = images
    for path in (wtp, "wireless-controller global"):
        gate.transcript[f"show full-configuration {path} | grep image-download"] = "        set image-download enable\n"
    gate.transcript[f"show full-configuration {wtp} | grep wtp-profile"] = '        set wtp-profile "profile"\n'
    gate.transcript["show full-configuration wireless-controller wtp-profile profile | grep vaps"] = (
        'config wireless-controller wtp-profile\n    edit "profile"\n        config radio-1\n'
        '            set vaps "ssid"\n        end\n    next\nend\n')
    parameters = (gate, maintenance._identity(gate), "restart-ap", serial, request())
    if permitted:
        identity, impact, _ = maintenance._managed(*parameters)
        assert identity["serial_sha256"] == maintenance._serial(serial)
        assert impact["ssid_interfaces"] == ["ssid"]
    else:
        with pytest.raises(plugin_api.Rejected) as caught:
            maintenance._managed(*parameters)
        assert caught.value.reason_codes == ["fortios_auto_upgrade_pending"]


def test_ha_return_clears_the_flag_and_reports_roles_without_new_failover():
    primary, peer = FortiOS("primary"), FortiOS("peer")
    devices = [SimpleNamespace(name=name, address=address) for name, address in (
        ("gate", "192.0.2.1"), ("peer", "192.0.2.2"))]
    for gate, device in zip((primary, peer), devices, strict=True):
        gate.transcript["get system ha | grep ha-mgmt-status"] = "ha-mgmt-status: enable\n"
        gate.transcript["show system ha"] = 'config system ha\n    config ha-mgmt-interfaces\n        edit 1\n            set interface "wan2"\n        next\n    end\nend\n'
        gate.transcript[maintenance.SESSIONS] = gate.transcript[maintenance.SESSIONS].replace(
            "wan1:192.0.2.1", "wan2:" + device.address)
    primary.transcript["execute ha failover status 1"] = "failover status: set\n"
    identities, states = maintenance._states([primary, peer])
    body = {"return_to": "peer"}
    impact, _ = maintenance._plan_cluster(devices, [primary, peer], identities, states, "ha-return", body)
    assert impact["predicted_primary_sha256"] is None
    assert maintenance._commands("ha-return", states, None, None, body)[0] == "execute ha failover unset 1"
    plan = {"op": "ha-return", "before": identities, "cluster": states, "endpoint_impact": impact,
            "configuration_checksum": states[0]["checksum"], "inventory": [{"device": d.name} for d in devices]}
    assert not maintenance._check_readback(None, [primary, peer], {"plan": plan})[0]
    primary.transcript["execute ha failover status 1"] = "failover status: unset\n"
    confirmed, readback = maintenance._check_readback(None, [primary, peer], {"plan": plan})
    assert confirmed and readback["return_to"] == {"device": "peer", "role": "Secondary"}
    assert set(readback["ha_forced"].values()) == {False}
    assert maintenance._commands("ha-return", maintenance._states([primary, peer])[1], None, None, body) == []


@pytest.mark.parametrize(("action", "secondary", "declared", "allowed"), [
    ("ha-failover", False, True, True),
    ("ha-failover", False, False, False),
    ("ha-clear", True, True, True),
    ("ha-return", True, True, True),
    ("restart", True, True, True),
    ("restart", True, False, False),
    ("restart", False, True, False),
    ("firmware", False, True, False),
])
def test_declared_cluster_management_limits_which_actions_can_use_in_band_ssh(action, secondary, declared, allowed):
    primary, peer = FortiOS("primary"), FortiOS("peer")
    if action in ("ha-clear", "ha-return"):
        peer.transcript["execute ha failover status 1"] = "failover status: set\n"
    devices = [SimpleNamespace(name=name, address=address) for name, address in (
        ("gate", "192.0.2.1"), ("peer", "192.0.2.2"))]
    accesses = [primary, peer]
    for access in accesses:
        access.transcript[HA_AGE] = ha_age(301, 0)
    if secondary:
        devices.reverse()
        accesses.reverse()
    identities, states = maintenance._states(accesses)
    body = {"return_to": "peer"}
    if declared:
        body["management_path_declared"] = RECOVERY
    parameters = (devices, accesses, identities, states, action, body)
    if allowed:
        impact, _ = maintenance._plan_cluster(*parameters)
        assert impact["management_path"] == "operator-declared cluster management"
        if action == "restart":
            assert impact["predicted_primary_sha256"] == identities[1]["serial_sha256"]
            for state in states:
                state["settings"]["override"] = "enable"
                state["priorities"][identities[0]["serial_sha256"]] = 250
            with pytest.raises(plugin_api.Rejected, match="can become primary"):
                maintenance._plan_cluster(*parameters)
    else:
        with pytest.raises(plugin_api.Rejected) as caught:
            maintenance._plan_cluster(*parameters)
        assert caught.value.reason_codes == ["fortios_mgmt_path_lost"]


@pytest.mark.parametrize(("primary_age", "secondary_age", "margin", "peer_margin", "stays"), [
    (63, 3, "300", "300", False),
    (300, 0, "300", "300", False),
    (51203, 3, "300", "300", True),
    (301, 0, "600", "600", False),
    (0, 301, "300", "300", False),
    (None, None, "300", "300", False),
    (301, 0, "300", "truncated", False),
    (301, 0, "300", "400", False),
])
def test_secondary_restart_hashes_preemption_impact(secondary_restart, primary_age, secondary_age,
                                                    margin, peer_margin, stays):
    bench, primary, secondary, body = secondary_restart
    for member, value in ((primary, margin), (secondary, peer_margin)):
        member.transcript[HA_AGE] = ha_age(primary_age, secondary_age) if primary_age is not None else ""
        member.transcript["get system ha | grep ha-uptime-diff-margin"] = f"ha-uptime-diff-margin: {value}\n"
    preview = run(bench, "restart", body)
    impact = preview["plan"]["endpoint_impact"]
    assert impact["outage_primary"] == maintenance._serial(PRIMARY)
    assert impact["predicted_primary_sha256"] == (maintenance._serial(PRIMARY) if stays else None)
    assert impact["controller_interrupted"] is (not stays)
    if not stays:
        notice = impact["management_warning"]
        assert all(term in notice for term in ("primary", "SSH", "host key"))
        plan = dict(preview["plan"])
        del plan["plan_sha256"]
        assert maintenance._digest({**plan, "request": body}) == preview["plan_sha256"]
        with pytest.raises(Rejected, match="declare a verified recovery path"):
            run(bench, "restart", {key: value for key, value in body.items() if key != "management_path_declared"})
    assert secondary.writes == []


def test_secondary_restart_reports_inconclusive_priority_with_reserved_management(secondary_restart):
    bench, primary, secondary, body = secondary_restart
    del body["management_path_declared"]
    for member, host in ((primary, "192.0.2.2"), (secondary, "192.0.2.1")):
        member.transcript["get system ha | grep ha-mgmt-status"] = "ha-mgmt-status: enable\n"
        member.transcript["show system ha"] = (
            'config system ha\n    config ha-mgmt-interfaces\n        edit 1\n'
            '            set interface "wan2"\n        next\n    end\nend\n')
        member.transcript[maintenance.SESSIONS] = member.transcript[maintenance.SESSIONS].replace(
            "wan1:192.0.2.1", "wan2:" + host)
    primary.transcript[maintenance.HA_DIAG] = "HA diagnostic detail is unavailable\n"
    preview = run(bench, "restart", body)
    assert preview["plan"]["rescue"] == "reserved HA management"
    impact = preview["plan"]["endpoint_impact"]
    assert impact["controller_interrupted"] is True and impact["predicted_primary_sha256"] is None
    bench.advance(20)
    sent = run(bench, "restart", body, expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting" and secondary.writes == ["execute reboot"]


def test_secondary_restart_rechecks_preemption_at_apply(secondary_restart):
    bench, primary, secondary, body = secondary_restart
    for member in (primary, secondary):
        member.transcript[HA_AGE] = ha_age(301, 0)
    preview = run(bench, "restart", body)
    bench.advance(20)
    primary.transcript[HA_AGE] = ha_age(60, 0)
    with pytest.raises(Rejected) as caught:
        run(bench, "restart", body, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert secondary.writes == []


def test_secondary_restart_verifies_only_with_fresh_pinned_members_after_management_moves(secondary_restart):
    bench, primary, secondary, body = secondary_restart
    secondary.failure = "after"
    preview = run(bench, "restart", body)
    bench.advance(20)
    sent = run(bench, "restart", body, expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting" and sent["restart_sent"]

    original_access = bench.runtime.access_factory

    def moved_access(device):
        if device.name == "peer":
            raise AccessError("host key check failed")
        return original_access(device)

    bench.runtime.access_factory = moved_access
    pending = verify(bench, sent)
    assert pending["result"] == "restarting" and pending["plan_sha256"] == preview["plan_sha256"]

    # Even a connection that reports the other member's identity cannot confirm the restart.
    bench.runtime.access_factory = lambda _: secondary
    assert verify(bench, pending)["result"] == "restarting"
    with pytest.raises(Rejected, match="exact plan_sha256"):
        run(bench, "verify", change_id=sent["change_id"], expected_plan_sha256="0" * 64)

    # Fresh reads at the original, pinned inventory addresses now see swapped roles.
    bench.runtime.access_factory = original_access
    for member in (primary, secondary):
        for command in (maintenance.STATUS, maintenance.HA_STATUS, maintenance.HA_DIAG):
            updated = member.transcript[command]
            for old, new in (("Primary", "Secondary"), ("primary", "secondary"), ("work", "standby")):
                updated = updated.replace(old, "TEMP_ROLE").replace(new, old).replace("TEMP_ROLE", new)
            member.transcript[command] = updated
    assert verify(bench, pending)["result"] == "restarting"
    secondary.transcript[UPTIME] = "Uptime: 0 days, 0 hours, 0 minutes\n"
    confirmed = verify(bench, pending)
    assert confirmed["result"] == "confirmed" and confirmed["plan_sha256"] == preview["plan_sha256"]
    assert confirmed["readback"]["ha_roles"][maintenance._serial(SECONDARY)] == "Primary"
    assert secondary.writes == ["execute reboot"] and primary.writes == []


def test_management_path_checks_downstream_even_when_target_mac_table_is_unreadable():
    gate = FortiOS("primary")
    gate.transcript["get system arp"] = "192.0.2.2 1 00:00:5e:00:53:55 wan1\n"
    downstream = "S224EEXAMPLE002"
    gate.transcript["diagnose switch-controller switch-info mac-table " + downstream] = (
        "MAC: 00:00:5e:00:53:55 port: port3\nTotal Displayed: 1\n")
    assert maintenance._management_path(gate, "S224EEXAMPLE009", [downstream], RECOVERY) == "through"


def test_managed_restart_reports_observed_impact_and_confirms_a_new_join_without_polling_offline(bench, monkeypatch):
    gate = bench.device
    gate.transcript.update({key: value for key, value in FortiOS("primary").transcript.items()
                            if key.startswith(maintenance.SWITCH_STATUS) and "EXAMPLE001" in key})
    serial = "S224EEXAMPLE001"
    command = maintenance.SWITCH_STATUS + " " + serial
    original = gate.transcript[command]
    state = maintenance._switch(gate, serial)
    target = {key: state[key] for key in ("model", "version", "build", "serial_sha256")}
    monkeypatch.setattr(plugin_host.native("admin.fortios_maintenance"), "_managed", lambda *_: (
        target, {"ports": state["ports"], "poe_ports": state["poe_ports"], "fortilink": "fortilink"}, state["joined"]))
    devices = bench.runtime.config.devices
    devices["gate"] = replace(devices["gate"], protected={"interface": [serial + ":port3"]})
    body = request(serial=serial, endpoint_impact=serial)
    bench.console.unlink()
    with pytest.raises(Rejected) as caught:
        run(bench, "restart-switch", body)
    assert caught.value.reason_codes == ["clear_protected_target"]
    devices["gate"] = replace(devices["gate"], protected={"interface": ["wan1"]})
    preview = run(bench, "restart-switch", body)
    assert preview["plan"]["observed_impact"] == {"poe_ports": ["port3"]}
    assert preview["plan"]["commands"][0] == "execute switch-controller switch-action restart swtp switch-id " + serial
    state["poe_ports"] = []
    bench.advance(20)
    sent = run(bench, "restart-switch", body, expected_plan_sha256=preview["plan_sha256"])
    assert sent["result"] == "restarting"
    assert verify(bench, sent)["result"] == "restarting"
    gate.transcript[command] = original.replace("23:21:04", "23:21:05")
    assert verify(bench, sent)["result"] == "restarting"
    gate.transcript[command] = original.replace("23:21:04", "23:22:05")
    confirmed = verify(bench, sent)
    assert confirmed["result"] == "confirmed" and "23:22:05" in confirmed["readback"]["joined"]


@pytest.mark.parametrize(("fragment", "status", "reply"), [
    (b"Firmware image signature verified\r\n", "interrupted", "Firmware image signature verified\n"),
    (b"Firmware image signature verified", "interrupted", ""),
    (b"Firmware image signature verified\r\nDo you want to continue? (y/n)", "unsigned", ""),
])
def test_firmware_dialog_preserves_complete_lines_before_disconnect(fragment, status, reply):
    from contextlib import nullcontext
    import re
    from threading import Lock

    from netops_admin.access import DeviceAccess

    question = b"This operation will replace the current firmware version and reboot the system!\r\n"
    sent = []
    def output(frame, *_):
        if sent[-1] == b"y\n":
            frame.feed(fragment)
            raise SessionError("session ended", code="disconnected")
        frame.feed(question + b"Do you want to continue? (y/n)")
    shell = SimpleNamespace(context=None, close=lambda: None, _alive=lambda: None,
                            _limits=(None, None, 1000, 3), _platform="fortios", _command_lock=Lock(),
                            _prompt_pattern=re.compile(rb"gate # "), _last_prompt=b"gate # ",
                            _expected_prompt=lambda *_, **__: b"gate # ",
                            _write_input=lambda data, _: sent.append(data), _read_output=output)
    transport = DeviceAccess.__new__(DeviceAccess)
    transport.credential = object()
    transport._fortinet = lambda _: nullcontext(shell)
    command = "execute restore image tftp image.out 192.0.2.19"
    assert DeviceAccess.fortios_maintenance_command(transport, command,
        question=maintenance.QUESTIONS["firmware"], required=True) == (status, reply)
    assert sent == [(command + "\n").encode(), b"y\n"]


def test_unexpected_dialog_is_never_answered_affirmatively(monkeypatch):
    from contextlib import nullcontext
    from netops_admin import access
    from netops_core.plugins.ft.identity import fortinet_cli

    lines = []
    shell = SimpleNamespace(context=None, close=lambda: lines.append("closed"))
    transport = DeviceAccess.__new__(DeviceAccess)
    transport.credential = object()
    transport._fortinet = lambda _: nullcontext(shell)

    def dialog(_shell, command, *args, **kwargs):
        lines.append(command)
        return fortinet_cli.Reply(0, b"Unexpected prompt line\n", None, False, False, confirmation=True)

    monkeypatch.setattr(plugin_host.native("admin.fortinet_cli"), "dialog", dialog)
    with pytest.raises(AccessError):
        access.DeviceAccess.fortios_maintenance_command(transport, "execute reboot",
            question=maintenance.QUESTIONS["restart"], required=True)
    assert lines == ["execute reboot", "closed"]


def test_recovery_of_an_interrupted_ha_restart_opens_no_member(secondary_restart):
    """execute.recover settles the journal of an interrupted HA maintenance (gate with its peer) without opening
    either member: the plugin's recover only completes the journal, so unlike run_maintenance it needs no wrapped
    access_factory. A later verification of the pair goes through run_maintenance."""
    from netops_admin.access import AuditSessionLost

    bench, primary, secondary, body = secondary_restart
    preview = run(bench, "restart", body)
    bench.advance(20)
    send = secondary.fortios_maintenance_command

    def interrupt(*args, **kwargs):
        send(*args, **kwargs)
        raise AuditSessionLost()

    secondary.fortios_maintenance_command = interrupt
    with pytest.raises(AuditSessionLost):
        run(bench, "restart", body, expected_plan_sha256=preview["plan_sha256"])
    record = bench.runtime.store.operation_for_request(body["request_id"])
    assert record["status"] == "running"
    assert [item["device"] for item in record["plan"]["inventory"]] == ["gate", "peer"]
    opened = []

    def forbidden(device):
        opened.append(device.name)
        raise AssertionError("recovery opened " + device.name)

    bench.runtime.access_factory = forbidden
    settled = execute.recover(bench.runtime, "gate")
    assert [(item["change_id"], item["result"]) for item in settled] == [(record["change_id"], "unknown")]
    assert opened == []
    assert bench.runtime.store.operation(record["change_id"])["status"] != "running"
    assert secondary.writes == ["execute reboot"] and primary.writes == []
