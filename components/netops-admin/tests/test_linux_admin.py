"""Linux Admin (netplan family): the guarded change, its recovery, the protections and the enrollment self-test.

Only the SSH transport under DeviceAccess.linux_command is simulated (fake_linux): every command of both accounts,
including the device scripts of the transaction, runs with /bin/sh on the simulated host; its reads use the real
formats of fixtures/linux_admin (PROVENANCE.md).
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import hashlib
import json
import re
import shlex
import shutil
from pathlib import Path

import pytest

from fake_linux import FIXTURES, Killed, FakeLinux, copy_tree, write_vault
from fake_linux_network import netplan_calls
from netops_admin import access, enrollment, execute, gate, plugin_host, readiness
from netops_admin.config import ADMIN_PLATFORMS, DEFAULT_LIMITS, PLATFORM_NAMES as CONFIG_NAMES, Config, Device
from netops_admin.errors import BudgetExhausted, Rejected
from netops_admin.profiles import PLATFORM_NAMES, load_profiles
from netops_admin.request import parse_request

linux_admin = plugin_host.lx_layer("adapter.linux_admin")
lx_ntp = plugin_host.lx_layer("adapter.ntp_io")
lx_reads = plugin_host.lx_layer("adapter.reads")
lx_transaction = plugin_host.lx_layer("adapter.transaction")
linux_netplan = plugin_host.lx_layer("plan.common")
NETPLAN = linux_netplan.NETPLAN_FILE
DEVICE = "lab-linux"


def make_runtime(tmp_path, fake, **fields):
    device = Device(name=DEVICE, platform="linux", address="203.0.113.9", port=22,
                    host_key_fingerprint="SHA256:" + "L" * 43, vault=write_vault(tmp_path / "vault.json"),
                    credential="netops-admin", check_credential="netops-check", firmware=None,
                    safeguard_seconds=fields.pop("safeguard_seconds", 180), confirm_margin_seconds=45,
                    protected=fields.pop("protected", {}))
    config = Config(state_dir=str(tmp_path / "state"), audit_file=str(tmp_path / "audit" / "audit.jsonl"),
                    export_status_file=None, notify=None, limits=dict(DEFAULT_LIMITS), devices={DEVICE: device})
    # the real device access: only ssh.run_command and the host key scan under it are the simulated host
    runtime = execute.Runtime(config, access.DeviceAccess, sleep=fake.advance, require_export=False)
    runtime.monotonic = fake.monotonic
    return runtime


@pytest.fixture(scope="module")
def enrolled(tmp_path_factory):
    """One enrollment (with its self-test) per module; each test that uses runtime gets its own copy of the enrolled
    host and of the Admin state and audit directories (the tests of the enrollment itself use fake alone)."""
    base = tmp_path_factory.mktemp("enrolled")
    with pytest.MonkeyPatch.context() as patch:
        host = FakeLinux(base / "device")
        host.install(patch)
        result = enrollment.run(make_runtime(base, host), DEVICE, None)
    assert result["enrollment"] == "valid" and result["self_test"] == "reverted"
    return base, host


@pytest.fixture
def fake(tmp_path, monkeypatch, request):
    if "runtime" in request.fixturenames:
        host = FakeLinux.copy(request.getfixturevalue("enrolled")[1], tmp_path / "device")
    else:
        host = FakeLinux(tmp_path / "device")
    host.install(monkeypatch)
    yield host
    host.stop_hung()


@pytest.fixture
def runtime(tmp_path, fake, enrolled):
    base, _host = enrolled
    for name in ("state", "audit"):
        copy_tree(base / name, tmp_path / name)
    runtime = make_runtime(tmp_path, fake)
    fake.log.clear()
    fake.check_log.clear()
    return runtime


def request(table, op, key, changes=None, **fields):
    body = {"device": DEVICE, "table": table, "op": op, "key": key, "changes": changes or {},
            "reason": "operator asked for it", "user_request": "change the Linux host",
            "request_id": fields.pop("request_id", "req-%s" % hashlib.sha256(
                (table + op + key).encode()).hexdigest()[:16]), **fields}
    return parse_request(json.dumps(body).encode())


def approved(runtime, item):
    preview = execute.preview(runtime, DEVICE, item)
    assert preview["result"] == "ready"
    return execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])


def undo_change(runtime, record, key):
    preview = execute.preview_undo(runtime, record["change_id"], "return", issue=True, endpoint_impact=key)
    return execute.undo(runtime, record["change_id"], "return", preview["plan_sha256"], endpoint_impact=key)


def device_writes(fake):
    return [command for command in fake.log if any(label in command for label in (
        "netops-stage", "netops-write", "netops-confirm", "netops-fire", "netplan apply", "systemctl start",
        "systemctl restart"))]


def addresses(fake):
    return {item.get("local") for link in json.loads(fake.linux_command(lx_reads.ADDRESSES)[1])
            for item in link["addr_info"]}


def steps(record):
    return [step["step"] for step in record["steps"]]


def clean(fake):
    assert fake.guard_units() == []
    assert fake.staged() == []


# --- real formats ----------------------------------------------------------------------------------------------------

class Shell:
    def __init__(self, answers):
        self.answers = answers

    def run(self, command):
        return self.answers[command]


def test_real_outputs_parse():
    timers = (FIXTURES / "systemctl-list-timers-armed.json").read_text()
    rows = lx_reads.guards(Shell({lx_reads.GUARDS: (0, timers, "")}))
    assert rows[0]["unit"] == "netops-guard-f1.timer" and rows[0]["next"] == 1796337977925340
    assert lx_reads.guards(Shell({lx_reads.GUARDS: (0, "[]\n", "")})) == []
    route = (FIXTURES / "ip-j-route-get-connected.json").read_text()
    assert lx_reads.route_get(Shell({"ip -j route get 203.0.113.50": (0, route, "")}), "203.0.113.50")["dev"] == "eth2"
    assert lx_ntp.ntp_servers(Shell({lx_ntp.NTP_SERVERS: (
        0, (FIXTURES / "timedatectl-show-timesync-empty.txt").read_text(), "")})) == ()
    release = linux_netplan.os_release((FIXTURES / "os-release").read_text())
    assert release["ID"] == "ubuntu" and linux_netplan.os_version(release) == "24.04.5"
    reads = {"addresses": json.loads((FIXTURES / "ip-j-addr-show.json").read_text()),
             "links": json.loads((FIXTURES / "ip-j-d-link-show.json").read_text()),
             "routes": json.loads((FIXTURES / "ip-j-route-show.json").read_text())}
    assert linux_netplan.observed({"kind": "address", "interface": "eth1", "address": "192.0.2.20/24",
                                   "present": True}, reads)
    assert linux_netplan.observed({"kind": "address", "interface": "eth1", "address": "192.0.2.30/24",
                                   "present": False}, reads)
    assert linux_netplan.observed({"kind": "vlan", "name": "eth1.100", "link": "eth1", "id": 100, "present": True},
                                  reads)
    assert not linux_netplan.observed({"kind": "vlan", "name": "eth1.100", "link": "eth1", "id": 101,
                                       "present": True}, reads)
    assert linux_netplan.observed({"kind": "route", "to": "198.51.100.128/25", "via": "192.0.2.1", "dev": "eth1",
                                   "present": True}, reads)


def test_simulated_reads_keep_the_real_key_sets(fake):
    real = json.loads((FIXTURES / "ip-j-addr-show.json").read_text())
    simulated = json.loads(fake.linux_command(lx_reads.ADDRESSES)[1])
    assert set(simulated[1]) == set(real[1])
    assert set(simulated[1]["addr_info"][0]) == set(real[1]["addr_info"][0])
    assert set(simulated[1]["addr_info"][-1]) == set(real[1]["addr_info"][-1])
    real_links = json.loads((FIXTURES / "ip-j-d-link-show.json").read_text())
    simulated_links = json.loads(fake.linux_command(lx_reads.LINKS)[1])
    assert set(simulated_links[1]) == set(real_links[1])
    real_routes = json.loads((FIXTURES / "ip-j-route-show.json").read_text())
    simulated_routes = json.loads(fake.linux_command(lx_reads.ROUTES)[1])
    assert set(simulated_routes[0]) == set(real_routes[0]) and set(simulated_routes[1]) == set(real_routes[1])
    real_timers = json.loads((FIXTURES / "systemctl-list-timers-armed.json").read_text())
    fake.path("/etc/systemd/system/netops-guard-x.timer").write_text("OnActiveSec=60\n")
    fake.linux_command("sudo -n systemctl enable --now netops-guard-x.timer")
    assert set(json.loads(fake.linux_command(lx_reads.GUARDS)[1])[0]) == set(real_timers[0])


def test_drop_in_renders_and_refuses_foreign_content():
    model = {"ethernets": {"eth1": {"addresses": ["192.0.2.20/24"]}}}
    data = linux_netplan.render("netplan", model)
    assert data.startswith(b"# NetOps Admin drop-in") and linux_netplan.parse_own("netplan", data) == model
    assert linux_netplan.render("netplan", {}) is None
    # each service renders and reads its own drop-in in its own module of the plugin
    for layer, family, content in (
            ("plan.netplan", "netplan", model), ("plan.ntp", "timesyncd", ["192.0.2.123", "ntp.example.net"]),
            ("plan.syslog", "rsyslog", [{"target": "192.0.2.50", "port": 514, "protocol": "udp"}])):
        service = plugin_host.lx_layer(layer)
        own = service.render(content)
        assert own == linux_netplan.render(family, content) and linux_netplan.parse_own(family, own) == content
        assert service.parse_model(own.decode("ascii").split("\n", 1)[1]) == content
    with pytest.raises(Rejected) as refused:
        linux_netplan.parse_own("netplan", data.replace(b", ", b","))
    assert refused.value.reason_codes == ["linux_dropin_foreign"]


# the services whose files Admin returns, and the logins
RESTORED_SERVICES = ("ssh.service", "sshd.service", "rsyslog.service", "systemd-timesyncd.service", "chrony.service",
                     "chronyd.service", "nftables.service")
# multi-user.target waits for pve-guests.service (all guests of Proxmox VE with their delays, no time limit),
# systemd-user-sessions.service for remote file systems, network-online.target up to 120 s for every interface
SLOW_BOOT = {"multi-user.target": 360, "pve-guests.service": 360, "systemd-user-sessions.service": 210,
             "remote-fs.target": 210, "network-online.target": 120}


def test_the_guard_units_of_the_next_boot():
    guard_id = "0" * 32
    timer = lx_transaction.timer_unit(guard_id, 180).decode()
    assert re.findall(r"^On\w+=.*$", timer, re.M) == ["OnStartupSec=180"] and "WantedBy=timers.target" in timer
    after, = re.findall(r"^After=(.*)$", lx_transaction.service_unit(guard_id).decode(), re.M)
    assert set(after.split()) == {"network.target", *RESTORED_SERVICES}
    assert "ExecStart=/bin/sh /var/lib/netops-admin/%s/restore" % guard_id in lx_transaction.service_unit(guard_id).decode()
    with pytest.raises(ValueError):
        lx_transaction.timer_unit("../x", 180)
    # NTP and syslog hand their reload and files to the transaction
    for layer, family in (("adapter.ntp_io", "timesyncd"), ("adapter.syslog_io", "rsyslog")):
        operation = plugin_host.lx_layer(layer)
        path = linux_netplan.OWN_FILES[family]
        restore = lx_transaction.restore_script("0" * 32, family, path).decode()
        assert shlex.quote(operation.RELOAD) in restore, family
        write = lx_transaction.write_script(family)
        assert all("h %s %s %s; " % (directory, directory.lstrip("/"), shlex.quote(pattern)) in write
                   for directory, pattern in operation.OTHER_DIRECTORIES), family
        removed = "restore_file \"$d\" %s %s" % (path, "remove-dir" if family == "timesyncd" else "keep")
        assert removed in restore, family


def test_registration_and_profiles():
    assert "linux" in ADMIN_PLATFORMS and PLATFORM_NAMES["linux"] == CONFIG_NAMES["linux"] == "Linux"
    profiles = {table: profile for (platform, table), profile in load_profiles().items() if platform == "linux"}
    assert set(profiles) == {*linux_netplan.TABLES, "local-user", "ssh-key", "firewall-rule"}
    # measured live on 2026-12-04: every table on Ubuntu 26.04.1, the network tables also on Debian 13.7
    assert all(profile.measured and set(profile.versions) == {item.version for item in profile.measured_evidence}
               for profile in profiles.values())
    measured = {table: {(item.platform, item.version) for item in profile.measured_evidence}
                for table, profile in profiles.items()}
    assert all(("Ubuntu", "26.04.1") in records for records in measured.values())
    for table in ("ip-address", "static-route", "vlan"):
        assert profiles[table].versions == ("26.04.1", "13.7")
        assert ("Debian", "13.7") in measured[table]
    assert "rollback" in profiles["ip-address"].measured_evidence[0].operations
    assert profiles["local-user"].ops == ("create", "update")


# --- enrollment -----------------------------------------------------------------------------------------------------

def test_cli_enrollment_rejects_zoneflex_scope_for_linux(tmp_path, fake, monkeypatch, capsys):
    from netops_admin import cli, config

    runtime = make_runtime(tmp_path, fake)
    monkeypatch.setattr(config, "load_config", lambda _path: runtime.config)
    assert cli.main(["enroll", "--config", str(tmp_path / "admin.json"), "--device", DEVICE, "--zoneflex"],
                    require_export=False) == cli.EXIT_REJECTED
    assert "--zoneflex requires a Ruckus ZoneFlex standalone device" in json.loads(capsys.readouterr().out)["reasons"]
    assert runtime.store.enrollment(DEVICE) is None and not fake.log


def test_enrollment_self_test_expires_by_itself(tmp_path, fake):
    runtime = make_runtime(tmp_path, fake)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["enrollment_required"]
    before = fake.clock
    result = enrollment.run(runtime, DEVICE, None)
    assert result["self_test"] == "reverted" and result["enrollment"] == "valid"
    assert fake.clock - before >= lx_transaction.SELF_TEST_SECONDS
    assert not any("systemctl start" in command for command in fake.log), "the guard fired by itself"
    assert result["baseline"] == {"users": 3, "sudo_members": 1, "sudoers_files": 0}
    stored = runtime.store.enrollment(DEVICE)
    assert stored["self_test"]["steps"][-1] == "reverted" and stored["baseline"]["users"] == [
        "netops-admin", "netops-check", "operator"]
    assert fake.read(NETPLAN) is None
    clean(fake)


@pytest.mark.parametrize("setup", [{"check_sudo": "all"}, {"check_sudo": "extra"},
                                   {"check_groups": ["netops-check", "docker"]},
                                   # an ACL (or a group outside the list) lets it write the netplan directory
                                   {"check_writable": ["/etc/netplan"]}])
def test_enrollment_refuses_a_privileged_check_account(tmp_path, fake, setup):
    # a further sudo entry (even one with a password) or a group that grants root is a privilege
    runtime = make_runtime(tmp_path, fake)
    fake.update(**setup)
    with pytest.raises(Rejected) as refused:
        enrollment.run(runtime, DEVICE, None)
    assert refused.value.reason_codes == ["linux_check_account_privileged"]
    assert device_writes(fake) == []
    report = readiness.doctor(runtime, DEVICE)
    checks = {item["check"]: item["status"] for item in report["checks"]}
    assert checks["write account and host key"] != readiness.OK


@pytest.mark.parametrize(("entry", "allowed"), [("(ALL : ALL) ALL", False), ("(ALL : ALL) NOPASSWD: ALL", True)])
def test_the_simulated_sudo_runs_a_command_only_without_a_password(fake, entry, allowed):
    fake.path("/etc/netplan/90-netops.yaml").write_text("{}\n")
    fake.update(check_sudo=[entry])
    rc, out, err = fake.linux_command("sudo -n /usr/bin/sha256sum /etc/netplan/90-netops.yaml", check=True)
    if allowed:
        assert rc == 0 and out.startswith(hashlib.sha256(b"{}\n").hexdigest()), err
    else:
        assert (rc, out, err) == (1, "", "sudo: a password is required\n")


# --- guarded changes ------------------------------------------------------------------------------------------------

def test_address_create_is_confirmed_and_undo_returns_the_absent_drop_in(runtime, fake):
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert record["result"] == "confirmed", record
    order = ["linux_staging", "linux_armed", "linux_writing", "linux_reloaded",
             "linux_login_verified", "linux_confirming", "linux_confirmed"]
    assert [step for step in steps(record) if step in order] == order
    data = fake.read(NETPLAN)
    assert json.loads(data.decode().split("\n", 1)[1])["network"]["ethernets"]["eth1"]["addresses"] == [
        "192.0.2.20/24"]
    assert record["plan"]["after_sha256"] == hashlib.sha256(data).hexdigest()
    assert "192.0.2.20" in addresses(fake)
    clean(fake)
    stage = next(command for command in fake.log if "netops-stage" in command)
    assert fake.log.index(stage) < next(index for index, command in enumerate(fake.log) if "netops-write" in command)
    with pytest.raises(Rejected) as impact:
        execute.preview_undo(runtime, record["change_id"], "return it")
    assert impact.value.reason_codes == ["endpoint_impact_required"]
    key = "eth1:192.0.2.20/24"
    undo_preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=True, endpoint_impact=key)
    assert undo_preview["plan"]["op"] == "delete" and undo_preview["plan"]["after_sha256"] is None
    undone = execute.undo(runtime, record["change_id"], "return it", undo_preview["plan_sha256"],
                          endpoint_impact=key)
    assert undone["result"] == "confirmed"
    assert fake.read(NETPLAN) is None
    assert "192.0.2.20" not in addresses(fake)
    clean(fake)


@pytest.mark.parametrize(("table", "key", "changes", "path"), [
    ("vlan", "eth1.100", {}, NETPLAN),
    ("static-route", "198.51.100.128/25", {"via": "192.0.2.1", "interface": "eth1"}, NETPLAN),
])
def test_each_operation_is_confirmed_and_undone(runtime, fake, table, key, changes, path):
    change_is_confirmed_and_undone(runtime, fake, table, key, changes, path)


def change_is_confirmed_and_undone(runtime, fake, table, key, changes, path):
    record = approved(runtime, request(table, "create", key, changes))
    assert record["result"] == "confirmed", record
    assert fake.read(path) is not None
    if table == "vlan":
        assert key in fake.kernel_links()
    impact = key if table != "vlan" else None
    preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=True, endpoint_impact=impact)
    undone = execute.undo(runtime, record["change_id"], "return it", preview["plan_sha256"], endpoint_impact=impact)
    assert undone["result"] == "confirmed", undone
    assert fake.read(path) is None
    if table == "vlan":
        # netplan apply does not remove a VLAN that left the configuration; the write step deletes it
        assert key not in fake.kernel_links()
        assert "ip link delete" in lx_transaction.WRITE
    clean(fake)


def test_failed_verification_returns_through_the_guard(runtime, fake):
    fake.update(ignore=["192.0.2.20/24"])
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"]
    assert "linux_reverting" in steps(record)
    assert fake.read(NETPLAN) is None
    assert any("netops-fire" in command for command in fake.log)
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_lost_session_requesting_return_waits_for_the_guard(runtime, fake):
    from netops_core import ssh

    def disconnect():
        raise ssh.SshError("Connection closed by remote host", rc=255)

    fake.update(ignore=["192.0.2.20/24"])
    fake.hooks.append(("netops-fire", disconnect))
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))

    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"]
    assert "linux_awaiting_expiry" in steps(record)
    assert fake.read(NETPLAN) is None
    clean(fake)


def test_unreadable_device_clock_cancels_the_safeguard_before_writing(runtime, fake, monkeypatch):
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)

    def broken_clock(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == lx_reads.CLOCK and fake.guard_units():
            result.stdout = b"\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", broken_clock)
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])

    assert record["result"] == "rejected" and record["reason_codes"] == ["linux_guard_unverified"]
    assert not any("netops-write" in command for command in fake.log)
    assert fake.read(NETPLAN) is None
    clean(fake)


def test_invalid_candidate_is_refused_before_any_write(runtime, fake):
    fake.path("/etc/netplan/00-installer-config.yaml").write_text(
        "# administrator file\n" + json.dumps({"network": {"version": 2, "ethernets": {
            "eth0": {"addresses": ["203.0.113.9/24"], "routes": [{"to": "default", "via": "203.0.113.1"}]},
            "eth1": {"addresses": ["192.0.2.10/24"]}, "eth2": {"addresses": ["198.51.100.10/24"]}},
            "vlans": {"eth9.5": {"id": 5, "link": "eth9"}}}}) + "\n")
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_netplan_invalid"]
    assert "file 00-installer-config.yaml line 2" in refused.value.reasons[0]
    assert "eth9" not in refused.value.reasons[0]
    assert device_writes(fake) == []


def test_apply_needs_the_approved_hash(runtime, fake):
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, DEVICE, item)
    assert refused.value.reason_codes == ["linux_preview_required"]
    with pytest.raises(Rejected) as changed:
        execute.apply(runtime, DEVICE, item, expected_plan_sha256="0" * 64)
    assert changed.value.reason_codes == ["plan_changed"]
    assert device_writes(fake) == []


# --- interruptions ----------------------------------------------------------------------------------------------------

def _killed_apply(tmp_path, runtime, fake, pattern):
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)
    fake.kill_after = pattern
    with pytest.raises(Killed):
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    running, = runtime.store.running(DEVICE)
    # a new Admin process on the same journal
    return make_runtime(tmp_path, fake), running


def test_sigkill_after_the_change_is_recovered_as_reverted(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    assert running["linux_transaction"]["phase"] == "writing"
    assert fake.read(NETPLAN) is not None and fake.guard_units()
    with pytest.raises(Rejected) as busy:
        execute.preview(restarted, DEVICE, request("ip-address", "create", "eth2:198.51.100.20/24"))
    assert busy.value.reason_codes == ["linux_recovery_required"]
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted", settled
    assert fake.read(NETPLAN) is None
    clean(fake)


def test_a_journal_with_the_bare_netplan_commands_is_recovered_as_it_is(tmp_path, runtime, fake):
    # a change of an older version: its guard and its journal name netplan without a path; the recovery runs the
    # stored guard and does not write the commands again
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    script = fake.path("/var/lib/netops-admin/%s/restore" % running["change_id"])
    script.write_text(script.read_text().replace("/usr/sbin/netplan ", "netplan "))
    old = ["netplan generate", "netplan apply"]
    running["linux_change"]["reload"] = running["plan"]["reload"] = old
    restarted.store.save(running)
    (fake.root / "netplan-calls").unlink()
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted" and settled["linux_change"]["reload"] == old, settled
    assert netplan_calls(fake) == old and fake.read(NETPLAN) is None
    clean(fake)


def test_sigkill_and_expired_guard_is_recovered_as_reverted(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.advance(200)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None, "the guard returned without Admin"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted" and not any("systemctl start" in command for command in fake.log)
    clean(fake)


def reload_units(fake):
    """Another program of the host runs systemctl daemon-reload."""
    assert fake.linux_command("sudo -n systemctl daemon-reload")[0] == 0


@pytest.mark.parametrize("pauses", [(90,), (60, 60), (1, 100, 70)])
def test_a_reload_of_the_host_does_not_move_the_end_of_the_window(tmp_path, runtime, fake, pauses):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    for pause in pauses:
        fake.advance(pause)
        reload_units(fake)
    fake.advance(179 - sum(pauses))
    assert fake.guard_units() and fake.read(NETPLAN) is not None
    fake.advance(1)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None, "the guard returned without Admin"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted"
    clean(fake)


def test_a_reload_after_a_restart_does_not_move_the_end_of_the_window(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.advance(100)
    reload_units(fake)
    fake.reboot()
    for _ in range(2):
        fake.advance(60)
        reload_units(fake)
    fake.advance(59)
    assert fake.guard_units() and fake.read(NETPLAN) is not None
    fake.advance(1)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None, "the guard returned without Admin"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted"
    clean(fake)


def test_a_reload_during_the_enrollment_does_not_fail_the_self_test(tmp_path, fake):
    started = []

    def reload_later():
        # the polling of Admin: the first one 30 s or more after the safeguard was armed meets the reload
        started.append(fake.clock)
        if fake.clock - started[0] >= 30:
            reload_units(fake)
        else:
            fake.hooks.append(("netops-guard ", reload_later))
    fake.hooks.append(("netops-guard ", reload_later))
    result = enrollment.run(make_runtime(tmp_path, fake), DEVICE, None)
    assert result["enrollment"] == "valid" and result["self_test"] == "reverted"
    assert fake.hooks == [] and 30 <= started[-1] - started[0] < 60, "the reload came inside the self-test"
    clean(fake)


@pytest.mark.parametrize("restart", [False, True])
def test_an_open_guard_of_1_0_26_is_still_recovered(tmp_path, runtime, fake, restart):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    unit = "netops-guard-%s" % running["linux_transaction"]["guard_id"]
    timer = fake.path("/etc/systemd/system/%s.timer" % unit)
    timer.write_text(timer.read_text().replace("OnStartupSec=", "OnActiveSec="))
    shutil.rmtree(fake.path("/run/systemd/system"), ignore_errors=True)
    reload_units(fake)
    if restart:
        fake.reboot()
    fake.advance(60)
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted" and fake.read(NETPLAN) is None
    clean(fake)


def test_restart_inside_the_window_returns_after_the_safeguard_time_from_boot(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.reboot()
    assert fake.read(NETPLAN) is not None
    assert "192.0.2.20" in addresses(fake), "networkd applied the drop-in at boot"
    fake.advance(179)
    assert fake.guard_units(), "the enabled timer starts again at boot and waits OnStartupSec"
    fake.advance(1)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted"
    assert "192.0.2.20" not in addresses(fake)
    clean(fake)


def test_a_slow_start_of_the_guests_does_not_delay_the_return(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.reboot(starting=SLOW_BOOT)
    fake.advance(179)
    assert fake.guard_units() and fake.read(NETPLAN) is not None
    fake.advance(1)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None, "the guard returned while the boot goes on"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted"
    clean(fake)


def test_a_recovery_right_after_a_restart_does_not_wait_for_the_guests(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.reboot(starting=SLOW_BOOT)
    fake.advance(10)
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted", settled
    assert fake.read(NETPLAN) is None
    clean(fake)


@pytest.mark.parametrize("unit", ["network.target", *RESTORED_SERVICES])
def test_the_return_after_a_restart_waits_for_the_network_and_the_restored_services(tmp_path, runtime, fake, unit):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.reboot(starting={unit: 190})
    fake.advance(189)
    assert fake.guard_units() and fake.read(NETPLAN) is not None, "the unit still starts"
    fake.advance(1)
    assert fake.guard_units() == [] and fake.read(NETPLAN) is None
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted"
    clean(fake)


def test_sigkill_after_the_confirmation_is_recovered_as_confirmed(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-confirm")
    assert running["linux_transaction"]["phase"] == "confirming"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "confirmed"
    assert fake.read(NETPLAN) is not None
    clean(fake)


def test_sigkill_before_the_write_is_refused_without_change(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-stage")
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "rejected" and settled["reason_codes"] == ["linux_interrupted_before_write"]
    assert fake.read(NETPLAN) is None
    clean(fake)


# --- protections (3.5) and ownership ------------------------------------------------------------------------------------

@pytest.mark.parametrize(("table", "key", "changes", "code"), [
    ("ip-address", "eth0:203.0.113.77/24", {}, "linux_management_interface"),
    # a static route into the definition of the management interface
    ("static-route", "198.51.100.128/25", {"via": "203.0.113.1", "interface": "eth0"}, "linux_management_interface"),
    ("ip-address", "eth1:203.0.113.77/25", {}, "linux_management_path"),
    ("vlan", "eth0.10", {}, "linux_management_interface"),
    ("static-route", "0.0.0.0/0", {"via": "192.0.2.1", "interface": "eth1"}, "linux_default_route"),
    ("static-route", "203.0.113.0/26", {"via": "192.0.2.1", "interface": "eth1"}, "linux_management_path"),
    ("static-route", "198.51.100.128/25", {"via": "203.0.113.200", "interface": "eth1"}, "linux_gateway_unreachable"),
    ("ip-address", "docker0:198.51.100.200/26", {}, "linux_interface_not_netplan"),
    ("ip-address", "eth1:192.0.2.10/24", {}, "linux_object_exists"),
    ("ip-address", "eth1:192.0.2.30/24", {}, None),
])
def test_protections_refuse_without_a_write(runtime, fake, table, key, changes, code):
    item = request(table, "create", key, changes)
    if code is None:
        assert execute.preview(runtime, DEVICE, item)["result"] == "ready"
        return
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, item)
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []


@pytest.mark.parametrize(("setup", "table", "key", "code"), [
    ({"ifupdown": "auto eth2\niface eth2 inet manual\n"}, "ip-address", "eth2:198.51.100.20/24",
     "linux_mixed_ownership"),
    ({"backend": {"eth2": "NetworkManager"}}, "ip-address", "eth2:198.51.100.20/24", "linux_mixed_ownership"),
    ({"pve": "yes"}, "ip-address", "eth2:198.51.100.20/24", "linux_family_unsupported"),
])
def test_ownership_and_family_refusals(runtime, fake, setup, table, key, code):
    fake.update(**setup)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request(table, "create", key))
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []


def test_inventory_protected_interface_is_refused(tmp_path, fake):
    runtime = make_runtime(tmp_path, fake, protected={"interface": ["eth2"]})
    enrollment.run(runtime, DEVICE, None)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("vlan", "create", "eth2.30"))
    assert refused.value.reason_codes == ["linux_protected"]


def test_admin_never_writes_outside_its_drop_ins(runtime, fake):
    for table, key, changes in (("ip-address", "eth1:192.0.2.20/24", {}), ("vlan", "eth2.30", {}),
                                ("ntp-server", "192.0.2.123", {}), ("syslog-host", "192.0.2.50", {})):
        assert approved(runtime, request(table, "create", key, changes))["result"] == "confirmed"
    forbidden = ("sshd", "pam.d", "sudoers", "/etc/pve", "apt", "dpkg", "reboot", "nft", "iptables", "passwd",
                 "useradd", "usermod", "visudo", "/etc/network", "resolv", "hostname", "shutdown", "corosync")
    writes = [command for command in fake.log if any(label in command for label in (
        "netops-stage", "netops-write", "netops-confirm", "netops-cleanup", "sudo -n netplan",
        "sudo -n /usr/sbin/netplan", "sudo -n systemctl", "sudo -n rsyslogd"))]
    assert lx_reads.NETPLAN_DIFF in writes
    for command in writes:
        for token in shlex.split(command):
            texts = [token]
            if re.fullmatch(r"[0-9a-f]+", token):
                continue
            # a path such as /usr/sbin/netplan is no base64: no text begins with a byte that is encoded as "/"
            if re.fullmatch(r"[A-Za-z0-9+][A-Za-z0-9+/]{15,}={0,2}", token):
                # the order of the guard service after other units names them and writes nothing
                texts = [re.sub(r"(?m)^After=.*$", "", base64.b64decode(token).decode())]
            assert not any(word in text for text in texts for word in forbidden), (command, texts)
    written = {shlex.split(command)[shlex.split(command).index("netops-write") + 2]
               for command in fake.log if "netops-write" in command}
    assert written <= set(linux_netplan.OWN_FILES.values())


# --- undo and foreign changes --------------------------------------------------------------------------------------

def test_undo_is_refused_after_a_foreign_change_of_the_drop_in(runtime, fake):
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    path = fake.path(NETPLAN)
    path.write_bytes(path.read_bytes() + b"# edited by hand\n")
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it")
    assert refused.value.reason_codes == ["linux_dropin_foreign"]
    path.write_bytes(linux_netplan.render("netplan", {"ethernets": {"eth1": {"addresses": ["192.0.2.20/24",
                                                                                         "192.0.2.21/24"]}}}))
    with pytest.raises(Rejected) as changed:
        execute.preview_undo(runtime, record["change_id"], "return it")
    assert changed.value.reason_codes == ["linux_dropin_changed"]
    assert not any("netops-stage" in command for command in fake.log[-40:])


def test_undo_is_refused_when_the_object_changed_on_the_device(runtime, fake):
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    fake.update(foreign_removed=[["eth1", "192.0.2.20/24"]])
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it", endpoint_impact="eth1:192.0.2.20/24")
    assert refused.value.reason_codes == ["linux_object_changed"]


def test_undo_hash_must_be_the_issued_undo_preview(runtime, fake):
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    key = "eth1:192.0.2.20/24"
    preview = execute.preview_undo(runtime, record["change_id"], "return it", issue=False, endpoint_impact=key)
    with pytest.raises(Rejected) as refused:
        execute.undo(runtime, record["change_id"], "return it", preview["plan_sha256"], endpoint_impact=key)
    assert refused.value.reason_codes == ["plan_changed"]
    assert fake.read(NETPLAN) is not None


# --- concurrent plans ---------------------------------------------------------------------------------------------

def test_undo_preview_and_apply_refuse_an_exhausted_device_budget(runtime, fake):
    key = "eth1:192.0.2.20/24"
    item = request("ip-address", "create", key)
    record = approved(runtime, item)
    change_id = record["change_id"]
    preview = execute.preview_undo(runtime, change_id, "return it", issue=True, endpoint_impact=key)
    runtime.config.limits["changes_per_device_per_hour"] = 1
    fake.log.clear()

    with pytest.raises(BudgetExhausted):
        execute.preview_undo(runtime, change_id, "return it", endpoint_impact=key)
    with pytest.raises(BudgetExhausted):
        execute.undo(runtime, change_id, "return it", expected_plan_sha256=preview["plan_sha256"],
                     endpoint_impact=key)
    assert "192.0.2.20" in addresses(fake)
    assert device_writes(fake) == []
    clean(fake)


def test_a_returned_undo_can_run_again_until_one_is_confirmed(runtime, fake):
    key = "eth1:192.0.2.20/24"
    record = approved(runtime, request("ip-address", "create", key))
    started = []

    def guard_runs():
        fake.update(slow_apply=2)
        started.append(fake.guard_in_background())
        fake.update(slow_apply=0)
    fake.hooks.append(("netops-confirm", guard_runs))
    first = undo_change(runtime, record, key)
    started[0].wait(30)
    assert (first["result"], first["request_id"]) == ("reverted", "undo-" + record["change_id"])
    assert "192.0.2.20" in addresses(fake)

    # the approval of the returned attempt is used up: without a new preview nothing is sent
    fake.log.clear()
    with pytest.raises(Rejected) as stale:
        execute.undo(runtime, record["change_id"], "return", first["plan"]["plan_sha256"], endpoint_impact=key)
    assert stale.value.reason_codes == ["plan_changed"] and device_writes(fake) == []

    second = undo_change(runtime, record, key)
    assert (second["result"], second["request_id"]) == ("confirmed", "undo-%s-2" % record["change_id"])
    assert second["undo_of"] == record["change_id"] and "192.0.2.20" not in addresses(fake)
    fake.log.clear()
    # the confirmed undo is the last one: the same request returns it, another one is refused
    again = execute.undo(runtime, record["change_id"], "return", second["plan"]["plan_sha256"], endpoint_impact=key)
    assert again["change_id"] == second["change_id"]
    for reason in ("return", "another reason"):
        with pytest.raises(Rejected) as done:
            execute.preview_undo(runtime, record["change_id"], reason, endpoint_impact=key)
        assert done.value.reason_codes == ["undo_already_done"]
    assert device_writes(fake) == []
    clean(fake)


def undo_tools(runtime, change_id, key, monkeypatch, mcp):
    """(preview, apply) of the undo: the functions of the CLI, or the MCP tools through a client."""
    if not mcp:
        def redeemed(digest):
            try:
                return execute.undo(runtime, change_id, "return", digest, endpoint_impact=key)
            except Rejected as refused:
                return {"result": "rejected", "reason_codes": refused.reason_codes}
        return (lambda: execute.preview_undo(runtime, change_id, "return", issue=True, endpoint_impact=key)), redeemed
    fastmcp = pytest.importorskip("fastmcp")
    from netops_admin import mcp_server

    runtime.config = dataclasses.replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)

    def call(name, **arguments):
        async def run():
            async with fastmcp.Client(mcp_server.mcp) as client:
                return (await client.call_tool(name, {"change_id": change_id, "reason": "return", "endpoint_impact": key,
                                                      **arguments}, raise_on_error=False)).structured_content
        return asyncio.run(run())
    return (lambda: call("admin_undo_preview")), (lambda digest: call("admin_undo", expected_plan_sha256=digest))


def late_undo_does_not_use_the_next_preview(tmp_path, fake, runtime, monkeypatch, table, key, mcp):
    """Two previews of one undo at the same state of the host: the first approval never starts the second attempt."""
    record = approved(runtime, request(table, "create", key))
    assert record["result"] == "confirmed", record
    change_id = record["change_id"]
    first = execute.preview_undo(runtime, change_id, "return", issue=True, endpoint_impact=key)
    device, early = linux_admin.undo_request(runtime, record, "return", key)
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        execute.undo(runtime, change_id, "return", first["plan_sha256"], endpoint_impact=key)
    runtime = make_runtime(tmp_path, fake)
    settled, = execute.recover(runtime, DEVICE)
    assert (settled["result"], settled["request_id"]) == ("reverted", "undo-" + change_id)

    preview, undo = undo_tools(runtime, change_id, key, monkeypatch, mcp)
    second = preview()
    assert second["result"] == "ready", second
    fake.log.clear()
    late = undo(first["plan_sha256"])
    assert late["reason_codes"] == ["plan_changed"] and device_writes(fake) == [], late
    assert second["plan"]["request_id"] == "undo-%s-2" % change_id
    assert first["plan_sha256"] != second["plan_sha256"]
    # a request made before the first attempt ended gets the ID of the current attempt under the device lock
    with pytest.raises(Rejected) as stale:
        linux_admin.apply(runtime, device, early, first["plan_sha256"], original=record)
    assert stale.value.reason_codes == ["plan_changed"] and device_writes(fake) == []
    again = linux_admin.preview(runtime, device, early, original=record, issue=True)
    assert again["plan_sha256"] == second["plan_sha256"]

    done = undo(second["plan_sha256"])
    assert (done["result"], done["request_id"]) == ("confirmed", "undo-%s-2" % change_id), done
    fake.log.clear()
    assert undo(first["plan_sha256"])["reason_codes"] == ["plan_changed"]
    assert undo(second["plan_sha256"])["change_id"] == done["change_id"]
    with pytest.raises(Rejected) as over:
        linux_admin.preview(runtime, device, early, original=record, issue=True)
    assert over.value.reason_codes == ["undo_already_done"] and device_writes(fake) == []
    clean(fake)


@pytest.mark.parametrize("mcp", [False, True], ids=["cli", "mcp"])
@pytest.mark.parametrize(("table", "key"), [("ip-address", "eth1:192.0.2.20/24"), ("ntp-server", "192.0.2.123")])
def test_a_late_undo_does_not_use_the_next_preview(tmp_path, runtime, fake, monkeypatch, table, key, mcp):
    late_undo_does_not_use_the_next_preview(tmp_path, fake, runtime, monkeypatch, table, key, mcp)


def test_the_plan_of_a_change_names_no_request(runtime, fake):
    plan = execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))["plan"]
    assert "request_id" not in plan and "undo_of" not in plan


def test_an_open_undo_is_not_repeated_before_recover_settles_it(tmp_path, runtime, fake):
    key = "eth1:192.0.2.20/24"
    record = approved(runtime, request("ip-address", "create", key))
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        undo_change(runtime, record, key)
    runtime = make_runtime(tmp_path, fake)
    fake.log.clear()
    with pytest.raises(Rejected) as open_record:
        execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact=key)
    assert open_record.value.reason_codes == ["undo_already_done"] and device_writes(fake) == []
    settled, = execute.recover(runtime, DEVICE)
    assert settled["result"] == "reverted"
    assert undo_change(runtime, record, key)["result"] == "confirmed"
    clean(fake)


def test_refused_requests_do_not_block_an_undo_and_a_question_for_the_impact_is_not_counted(runtime, fake):
    key = "eth1:192.0.2.20/24"
    record = approved(runtime, request("ip-address", "create", key))

    def refused():
        return runtime.store.rejections_since(runtime.store.budget_now() - execute.HOUR)
    before = refused()
    with pytest.raises(Rejected) as asks:
        execute.preview_undo(runtime, record["change_id"], "return")
    assert asks.value.reason_codes == ["endpoint_impact_required"] and refused() == before
    with pytest.raises(Rejected) as wrong:
        execute.preview_undo(runtime, record["change_id"], "return", endpoint_impact="eth2")
    assert not isinstance(wrong.value, BudgetExhausted) and refused() == before + 1
    runtime.config.limits["rejections_per_hour"] = 1
    with pytest.raises(BudgetExhausted) as exhausted:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth2:198.51.100.20/24"))
    assert exhausted.value.reason_details == [{"code": "budget_exhausted", "budget": "rejected_hour"}]
    assert undo_change(runtime, record, key)["result"] == "confirmed"
    clean(fake)


def test_a_second_plan_on_the_same_drop_in_is_stale_after_the_first(runtime, fake):
    first = request("ip-address", "create", "eth1:192.0.2.20/24")
    second = request("ip-address", "create", "eth2:198.51.100.20/24")
    first_hash = execute.preview(runtime, DEVICE, first)["plan_sha256"]
    second_hash = execute.preview(runtime, DEVICE, second)["plan_sha256"]
    assert execute.apply(runtime, DEVICE, first, expected_plan_sha256=first_hash)["result"] == "confirmed"
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, DEVICE, second, expected_plan_sha256=second_hash)
    assert refused.value.reason_codes == ["plan_changed"]
    assert approved(runtime, second)["result"] == "confirmed"
    data = json.loads(fake.read(NETPLAN).decode().split("\n", 1)[1])
    assert set(data["network"]["ethernets"]) == {"eth1", "eth2"}


def test_a_foreign_pending_guard_refuses_a_plan(runtime, fake):
    fake.path("/etc/systemd/system/netops-guard-%s.timer" % ("f" * 32)).write_text("OnActiveSec=600\n")
    fake.linux_command("sudo -n systemctl enable --now netops-guard-%s.timer" % ("f" * 32))
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_guard_pending"]


# --- doctor ---------------------------------------------------------------------------------------------------------

def test_doctor_reports_the_linux_host(runtime):
    report = readiness.doctor(runtime, DEVICE)
    assert report["platform"] == "linux" and report["firmware"] == "ubuntu 24.04.5"
    assert (report["disclosure"], report["strict_coverage"]) == ("strict", "none")
    assert report["strict_coverage_remediation"] == f'netops mode set --device {DEVICE} --disclosure standard --reason "No strict allowlist for this device"'
    checks = {item["check"]: item["status"] for item in report["checks"]}
    assert {name: checks[name] for name in ("credentials", "write account and host key", "check account",
                                            "enrollment", "leftover safeguards")} == dict.fromkeys(
        ("credentials", "write account and host key", "check account", "enrollment", "leftover safeguards"),
        readiness.OK), report["checks"]
    assert {"ip-address:create", "ip-address:delete", "ntp-server:create@timesyncd", "ntp-server:delete@timesyncd",
            "local-user:update"} <= set(report["operations"]["tested"])
    assert report["operations"]["untested"] == report["operations"]["unsupported"] == []
    assert report["firmware_support"]["vlan"]["status"] == "tested"


def test_doctor_reports_the_linux_standard_exception(runtime):
    with gate.use(gate.Input(document={"devices": {DEVICE: {"disclosure": "standard"}}})):
        report = readiness.doctor(runtime, DEVICE)
    assert (report["disclosure"], report["disclosure_source"], report["strict_coverage"]) == (
        "standard", "device", "none")
    assert "strict_coverage_remediation" not in report


def test_linux_results_carry_no_connection_firmware_warning(tmp_path, fake):
    """Connection firmware warnings (1.0.17) wrap every Admin result; Linux has no firmware notion, so an OS release
    outside the profile versions keeps its internal firmware_support status and adds no warnings entry."""
    from netops_core.firmware_warnings import firmware_result

    fake.path("/etc/os-release").write_text(
        (FIXTURES / "os-release").read_text().replace("24.04.5 LTS", "24.04.9 LTS"))
    runtime = make_runtime(tmp_path, fake)
    with firmware_result() as finish:
        enrolled = finish(enrollment.run(runtime, DEVICE, None))
    assert enrolled["enrollment"] == "valid" and "warnings" not in enrolled
    assert enrolled["firmware"] == "ubuntu 24.04.9" and enrolled["firmware_support"]["vlan"]["status"] == "untested"
    with firmware_result() as finish:
        preview = finish(execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24")))
    assert preview["result"] == "ready" and "warnings" not in preview
    assert preview["plan"]["firmware_support"]["status"] == "untested"
    with firmware_result() as finish:
        report = finish(readiness.doctor(runtime, DEVICE))
    assert report["firmware"] == "ubuntu 24.04.9" and "warnings" not in report


@pytest.mark.parametrize(("message", "code"), [("timed out after 30 s", "linux_read_timeout"),
                                               ("connection refused", "linux_read_unavailable")])
def test_a_failed_read_has_its_own_reason_code(runtime, fake, monkeypatch, message, code):
    from netops_core import ssh

    original = fake.run_command

    def failing(address, port, login, credential, host_key_line, command, **options):
        if command == lx_reads.STATUS:
            raise ssh.SshError(message)
        return original(address, port, login, credential, host_key_line, command, **options)
    monkeypatch.setattr(access.ssh, "run_command", failing)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []


def test_an_incomplete_read_is_not_a_plan(runtime, fake, monkeypatch):
    original = fake.run_command

    def cut(address, port, login, credential, host_key_line, command, **options):
        result = original(address, port, login, credential, host_key_line, command, **options)
        if command == lx_reads.ADDRESSES:
            result.stdout = result.stdout[: len(result.stdout) // 2]
        return result
    monkeypatch.setattr(access.ssh, "run_command", cut)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_read_incomplete"]


@pytest.mark.parametrize(("command", "reply", "code"), [
    (lx_reads.SESSION, b"203.0.113.50 50000\n", "linux_management_unknown"),
    (lx_reads.NETPLAN_DIFF, b'{"interfaces":{"eth1":{"netplan_state":{"missing_addresses":["?"]}}}}',
     "linux_netplan_pending"),
])
def test_malformed_management_or_netplan_status_refuses_a_plan(runtime, fake, monkeypatch, command, reply, code):
    def malformed_reply(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == command:
            assert result.rc == 0
            result.stdout = reply
        return result

    monkeypatch.setattr(access.ssh, "run_command", malformed_reply)
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, item)
    assert refused.value.reason_codes == [code]
    assert device_writes(fake) == []
    clean(fake)


def test_corrupt_encoded_drop_in_refuses_a_plan(runtime, fake, monkeypatch):
    def corrupt_read(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query.endswith(" netops-read " + NETPLAN):
            result.rc = 0
            result.stdout = b"not valid base64\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", corrupt_read)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_read_incomplete"]
    assert device_writes(fake) == []


def test_unparseable_second_address_cannot_hide_the_management_interface(runtime, fake, monkeypatch):
    def malformed_addr(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query == lx_reads.ADDRESSES:
            links = json.loads(result.stdout)
            management = next(link for link in links if link["ifname"] == "eth0")
            management["addr_info"].append({**management["addr_info"][0], "local": "?"})
            result.stdout = json.dumps(links).encode()
        return result

    monkeypatch.setattr(access.ssh, "run_command", malformed_addr)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth0:203.0.113.20/24"))
    assert refused.value.reason_codes == ["linux_management_interface"]
    assert device_writes(fake) == []


@pytest.mark.parametrize(("table", "key", "changes"), [
    ("ip-address", "eth1:192.0.2.999/24", {}),
    ("static-route", "198.51.100.129/25", {"interface": "eth1", "via": "192.0.2.1"}),
])
def test_malformed_ipv4_requests_are_refused_before_writing(runtime, fake, table, key, changes):
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request(table, "create", key, changes))
    assert refused.value.reason_codes == ["linux_request_invalid"]
    assert device_writes(fake) == []


# --- regressions of the safeguard protocol, the planning and the reads, through the SSH transport ----------------

def test_staging_on_a_running_host_does_not_fire_the_guard(runtime, fake):
    # the host is up for an hour; the passed OnStartupSec point would run the guard at once without the drop-in
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)
    seen = {}

    def armed():
        state = fake.state
        timer, = state["timers"].values()
        seen.update(left=timer["next"] - state["clock"], units=fake.guard_units(), staged=fake.staged())
    fake.hooks.append(("netops-write", armed))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert seen["left"] == 180 and len(seen["units"]) == 2 and len(seen["staged"]) == 1
    clean(fake)


@pytest.mark.parametrize("pause", [200, 140])
def test_no_write_after_the_guard_expired_or_without_the_margin(runtime, fake, pause):
    # Admin pauses after "armed"; 200 s: the guard ran and removed itself; 140 s: 40 s left < margin 45
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)
    fake.hooks.append(("netops-write", lambda: fake.advance(pause)))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "rejected" and record["reason_codes"] == ["linux_guard_expired"], record
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)
    assert "192.0.2.20/24" not in json.dumps(fake.state["applied"]), "the candidate was never applied"
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_a_confirmation_waits_for_a_running_guard(runtime, fake):
    # the timer elapses and the guard runs its netplan apply while Admin confirms
    started = []

    def guard_runs():
        fake.update(slow_apply=2)
        started.append(fake.guard_in_background())
        fake.update(slow_apply=0)
    fake.hooks.append(("netops-confirm", guard_runs))
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    started[0].wait(30)
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_guard_fired"], record
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_power_loss_inside_the_confirmation_is_recovered_as_confirmed(tmp_path, runtime, fake):
    # the host loses power after the units are removed and before the saved state is
    fake.hooks.append(("netops-confirm", lambda: fake.update(crash_on="daemon-reload", power_loss=True)))
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert record["result"] == "unknown" and record["reason_codes"] == ["linux_session_lost"], record
    assert fake.guard_units() == [] and len(fake.staged()) == 1
    fake.reboot()
    fake.advance(300)
    assert fake.read(NETPLAN) is not None, "the guard never restores after the confirmation marker"
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "confirmed", settled
    assert "192.0.2.20" in addresses(fake)
    clean(fake)


def test_vlan_return_deletes_the_link_it_created(tmp_path, runtime, fake):
    # SIGKILL after the write; the guard restores the drop-in and deletes the VLAN netplan apply left
    item = request("vlan", "create", "eth2.30")
    preview = execute.preview(runtime, DEVICE, item)
    assert preview["plan"]["link_delete_on_return"] == ["eth2.30"]
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert "eth2.30" in fake.kernel_links()
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted", settled
    assert "eth2.30" not in fake.kernel_links() and fake.read(NETPLAN) is None
    clean(fake)


def test_unapplied_changes_of_another_file_refuse_a_netplan_change(runtime, fake):
    # the administrator prepared a route in another file and has not applied it
    fake.path("/etc/netplan/50-pending.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "ethernets": {"eth2": {"routes": [{"to": "203.0.113.128/25", "via": "198.51.100.1"}]}}}}) + "\n")
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_netplan_pending"]
    assert "eth2: missing_routes" in refused.value.reasons[0] and "203.0.113.128" not in refused.value.reasons[0]
    assert device_writes(fake) == []
    # NTP does not reload netplan: not refused
    assert execute.preview(runtime, DEVICE, request("ntp-server", "create", "192.0.2.123"))["result"] == "ready"


def test_the_plan_binds_the_other_netplan_files(runtime, fake):
    # an applied edit of another file after the preview changes the plan
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)
    assert re.fullmatch(r"[0-9a-f]{64}", preview["plan"]["netplan_files_sha256"])
    fake.path("/etc/netplan/50-more.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "ethernets": {"eth2": {"addresses": ["198.51.100.11/24"]}}}}) + "\n")
    fake.linux_command("sudo -n netplan apply")
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert refused.value.reason_codes == ["plan_changed"]
    assert fake.read(NETPLAN) is None


def test_removing_the_last_netplan_item_is_validated(runtime, fake):
    # the removal of the own drop-in is validated with the other files as well
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    fake.path("/etc/netplan/60-broken.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "vlans": {"eth7.5": {"id": 5, "link": "eth7"}}}}) + "\n")
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it", endpoint_impact="eth1:192.0.2.20/24")
    assert refused.value.reason_codes == ["linux_netplan_invalid"]
    assert "file 60-broken.yaml line 2" in refused.value.reasons[0]


def test_a_definition_of_several_interfaces_is_refused(runtime, fake):
    # one definition (match) configures eth1 and eth2
    fake.update(netplan_ids={"eth1": "lan", "eth2": "lan"})
    for key in ("eth2:198.51.100.20/24", "eth1:192.0.2.20/24"):
        with pytest.raises(Rejected) as refused:
            execute.preview(runtime, DEVICE, request("ip-address", "create", key))
        assert refused.value.reason_codes == ["linux_definition_shared"]
        # the concrete reason only: which ID configures which interfaces
        assert refused.value.reasons == ["netplan definition lan configures eth1, eth2"]
    assert device_writes(fake) == []


def test_validation_reason_never_carries_the_other_files(runtime, fake):
    # netplan prints the source line and the values of the failing file
    canary = "canary-S3cr3t-wifi"
    fake.path("/etc/netplan/50-wifi.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "wifis": {"wlan0": {"access-points": {"lab": {"password": canary}}, "bogus": 1}}}}) + "\n")
    rc, _out, err = fake.linux_command(lx_reads._sh(lx_reads.VALIDATE_NETPLAN, "probe", NETPLAN, ""))
    assert rc == 1 and canary in err, "the simulated netplan prints the source line like netplan 1.1.2"
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_netplan_invalid"]
    assert refused.value.reasons == ["the netplan configuration with the new drop-in does not validate (netplan "
                                     "generate exit status 1, file 50-wifi.yaml line 2)"]
    assert canary not in json.dumps(runtime.store.records()) and canary not in Path(
        runtime.config.audit_file).read_text()


def test_validation_reads_run_netplan_too(runtime, fake):
    # the real validation script copies /run/netplan into its private root
    fake.path("/run/netplan").mkdir(parents=True)
    fake.path("/run/netplan/10-runtime.yaml").write_text("# runtime\n" + json.dumps({"network": {
        "version": 2, "vlans": {"eth8.8": {"id": 8, "link": "eth8"}}}}) + "\n")
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reasons[0].endswith("file 10-runtime.yaml line 2)")


def test_only_the_ssh_transport_is_simulated(runtime, fake):
    # Admin's DeviceAccess runs; the check account reads through its own credential and pinned key
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    assert approved(runtime, item)["result"] == "confirmed"
    assert fake.check_log and all(not command.startswith("sudo -n /bin/sh") for command in fake.check_log)
    write = next(command for command in fake.log if "netops-write" in command)
    assert "flock -w" in write and "ip link delete" in write
    assert isinstance(runtime.access_factory(runtime.config.devices[DEVICE]), access.DeviceAccess)


def test_lost_session_after_the_reload_returns_through_the_guard(runtime, fake):
    # the reload cuts the management path; the guard returns by itself and Admin proves it afterwards
    fake.update(breaks=["192.0.2.20/24"])
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_session_lost"], record
    assert "linux_awaiting_expiry" in steps(record)
    assert not any("netops-fire" in command for command in fake.log), "the guard expired by itself"
    assert fake.read(NETPLAN) is None and not fake.state["cut"]
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_lost_readback_after_the_write_leaves_the_return_to_the_guard(runtime, fake, monkeypatch):
    from netops_core import ssh

    def disconnect_readback(address, port, login, credential, host_key_line, query, **options):
        if credential.login == "netops-check" and query == lx_reads.ADDRESSES and fake.read(NETPLAN) is not None:
            raise ssh.SshError("Connection closed by remote host", rc=255)
        return fake.run_command(address, port, login, credential, host_key_line, query, **options)

    monkeypatch.setattr(access.ssh, "run_command", disconnect_readback)
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))

    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_session_lost"]
    assert "linux_reloaded" in steps(record) and "linux_awaiting_expiry" in steps(record)
    assert not any("netops-fire" in command for command in fake.log)
    assert fake.read(NETPLAN) is None
    clean(fake)


def test_recover_keeps_a_change_pending_without_a_management_session(tmp_path, runtime, fake):
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.update(cut=True)

    (pending,) = execute.recover(restarted, DEVICE)

    assert pending["change_id"] == running["change_id"]
    assert pending["result"] == "unknown" and pending["reason_codes"] == ["linux_read_timeout"]
    assert fake.read(NETPLAN) is not None
    assert fake.guard_units()


@pytest.mark.parametrize(("setup", "code"), [({"pve": "yes"}, "linux_family_unsupported"),
                                             ({"services": {"systemd-networkd": "inactive", "NetworkManager": "active",
                                                            "systemd-timesyncd": "active", "chrony": "inactive",
                                                            "rsyslog": "active"}}, "enrollment_required")])
def test_refusals_carry_no_qualification_text(runtime, fake, setup, code):
    # the reason and the stable code, the qualification is in the documentation; another network manager than at the
    # enrollment needs a new enrollment
    fake.update(**setup)
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == [code]
    for word in ("yet", "this version", "supported"):
        assert word not in refused.value.reasons[0]


def test_enrollment_on_another_distribution_names_the_reason_only(tmp_path, fake):
    release = fake.path("/etc/os-release")
    release.write_text(release.read_text().replace("ID=ubuntu", "ID=alpine"))
    with pytest.raises(Rejected) as refused:
        enrollment.run(make_runtime(tmp_path, fake), DEVICE, None)
    assert refused.value.reason_codes == ["linux_system_unknown"]
    assert refused.value.reasons == ["/etc/os-release names a system that NetOps does not know"]


def test_an_absent_drop_in_is_read_independent_of_the_host_language(tmp_path, fake):
    # sha256sum answers in German; the absence comes from test -e
    stub = fake.root / "stub-bin" / "sha256sum"
    stub.write_text('#!/bin/sh\nfor a; do case "$a" in /*) [ -e "$a" ] || { echo "sha256sum: $a: Datei oder '
                    'Verzeichnis nicht gefunden" >&2; exit 1; };; esac; done\nexec /usr/bin/sha256sum "$@"\n')
    stub.chmod(0o755)
    runtime = make_runtime(tmp_path, fake)
    checker = lx_transaction.Session(access.DeviceAccess(runtime.config.devices[DEVICE]), check=True)
    assert linux_admin.check_file(checker, linux_netplan.TIMESYNCD_FILE) is None
    assert linux_admin.check_file(checker, linux_netplan.RSYSLOG_FILE) is None
    rc, _out, err = fake.linux_command("sha256sum -- " + linux_netplan.RSYSLOG_FILE, check=True)
    assert rc == 1 and "nicht gefunden" in err
    assert enrollment.run(runtime, DEVICE, None)["enrollment"] == "valid"


# --- regressions of a delta review (findings 2-6, 8-12 there), through the SSH transport ---------------------------

def test_a_hanging_reload_is_stopped_and_the_guard_returns(runtime, fake, monkeypatch):
    # finding 2: netplan apply hangs after the write; the reload runs under timeout without the lock descriptor, so
    # the write step ends (reload failed) and the guard takes the lock and returns the drop-in
    import time

    from netops_core.plugins.lx.adapter import transaction

    monkeypatch.setattr(transaction, "RELOAD_SECONDS", 2)
    fake.update(hang_apply=1)
    durations = []
    original = fake.run_command

    def timed(address, port, login, credential, host_key_line, command, **options):
        # the duration of each write-step exec on the SSH transport (the hanging reload sleeps 60 s)
        started = time.monotonic()
        try:
            return original(address, port, login, credential, host_key_line, command, **options)
        finally:
            if "netops-write" in command:
                durations.append(time.monotonic() - started)
    monkeypatch.setattr(access.ssh, "run_command", timed)
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert len(durations) == 1 and durations[0] < 30, ("the write step waited for the hanging reload", durations)
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"], record
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)
    clean(fake)
    write = next(command for command in fake.log if "netops-write" in command)
    assert "timeout -k 5 2 /bin/sh -c" in write and "9>&-" in write
    # the guard service has time for the lock wait and its own bounded reload
    unit = lx_transaction.service_unit("0" * 32).decode()
    seconds = int(re.search(r"TimeoutStartSec=([0-9]+)", unit).group(1))
    assert seconds > lx_transaction.GUARD_LOCK_SECONDS + lx_transaction.RELOAD_SECONDS
    assert "timeout -k 5" in lx_transaction.restore_script("0" * 32, "netplan", NETPLAN).decode()


def test_a_guard_stopped_after_restored_is_settled_with_its_units_removed(runtime, fake):
    # findings 3 and 10: the guard wrote "restored" and was stopped before systemd reloaded (its timer stays loaded,
    # list-timers --all shows it without a next elapse): the cleanup removes it under the lock, the result is reverted
    fake.update(ignore=["192.0.2.20/24"])
    fake.hooks.append(("netops-fire", lambda: fake.update(crash_on="daemon-reload")))
    record = approved(runtime, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"], record
    assert fake.read(NETPLAN) is None
    assert json.loads(fake.linux_command(lx_reads.GUARDS)[1]) == []
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_a_restart_between_disabling_and_removing_the_units_is_cleaned(tmp_path, runtime, fake):
    # finding 3: the guard returned, disabled its timer and lost power before it removed the unit files; reverted only
    # when the cleanup removed the units and the saved state, so the next change is not blocked by them
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    fake.update(crash_on="disabled", power_loss=True)
    fake.advance(200)
    assert fake.guard_units() and fake.staged(), "the guard stopped before it removed its units"
    fake.reboot()
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted", settled
    assert fake.read(NETPLAN) is None
    clean(fake)
    assert approved(restarted, request("ip-address", "create", "eth2:198.51.100.20/24"))["result"] == "confirmed"


def test_elapsed_guard_timers_are_listed_like_systemd(fake):
    # finding 10: systemctl list-timers --all lists a loaded timer without a next elapse (next and left null)
    unit = "netops-guard-%s.timer" % ("e" * 32)
    fake.path("/etc/systemd/system/" + unit).write_text("OnActiveSec=60\n")
    fake.linux_command("sudo -n systemctl enable --now " + unit)
    fake.linux_command("sudo -n systemctl disable --now " + unit)
    rows = json.loads(fake.linux_command(lx_reads.GUARDS)[1])
    assert [(row["unit"], row["next"], row["left"]) for row in rows] == [(unit, None, None)]
    assert lx_reads.guards(Shell({lx_reads.GUARDS: fake.linux_command(lx_reads.GUARDS)}))[0]["unit"] == unit


def test_removing_a_vlan_another_netplan_file_defines_is_refused(runtime, fake):
    # finding 4: the administrator defined the NetOps VLAN in an applied file as well; deleting the link after the
    # reload would remove an interface that configuration still requires
    record = approved(runtime, request("vlan", "create", "eth2.30"))
    assert record["result"] == "confirmed", record
    fake.path("/etc/netplan/50-vlan.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "vlans": {"eth2.30": {"id": 30, "link": "eth2"}}}}) + "\n")
    fake.linux_command("sudo -n netplan apply")
    fake.log.clear()
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it", issue=True)
    assert refused.value.reason_codes == ["linux_mixed_ownership"]
    assert refused.value.reasons == ["VLAN eth2.30 is also defined by another netplan file"]
    assert "eth2.30" in fake.kernel_links()
    assert device_writes(fake) == []


def test_an_unapplied_edit_status_does_not_compare_refuses_a_netplan_change(runtime, fake):
    # finding 5: an MTU of another file that was not applied; netplan status --diff-only does not compare it, the
    # generated networkd configuration differs from the running one
    fake.path("/etc/netplan/50-mtu.yaml").write_text("# administrator\n" + json.dumps({"network": {
        "version": 2, "ethernets": {"eth0": {"mtu": 9000}}}}) + "\n")
    assert fake.state["applied"]["ethernets"]["eth0"].get("mtu") is None
    with pytest.raises(Rejected) as refused:
        execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))
    assert refused.value.reason_codes == ["linux_netplan_pending"]
    assert "generated file 10-netplan-eth0.network differs" in refused.value.reasons[0]
    assert "9000" not in refused.value.reasons[0]
    assert device_writes(fake) == []
    fake.linux_command("sudo -n netplan apply")
    assert execute.preview(runtime, DEVICE, request("ip-address", "create", "eth1:192.0.2.20/24"))["result"] == "ready"


def test_an_edit_of_the_other_files_after_the_plan_is_not_applied(runtime, fake):
    late_edit_is_not_applied(
        runtime, fake, "ip-address", "eth1:192.0.2.20/24", {}, NETPLAN, "/etc/netplan/50-late.yaml",
        "# administrator\n" + json.dumps({"network": {"version": 2, "ethernets": {
            "eth2": {"addresses": ["198.51.100.11/24"]}}}}) + "\n")


def late_edit_is_not_applied(runtime, fake, table, key, changes, path, target, text):
    # finding 5: the write step checks the digest of the other files its reload reads under the lock, before it
    # writes and reloads; an edit after the plan refuses the change with nothing written
    item = request(table, "create", key, changes)
    preview = execute.preview(runtime, DEVICE, item)
    digest = preview["plan"].get("netplan_files_sha256") or preview["plan"].get("other_files_sha256")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    fake.hooks.append(("netops-write", lambda: fake.path(target).write_text(text)))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "rejected" and record["reason_codes"] == ["plan_changed"], record
    assert fake.read(path) is None
    assert "198.51.100.11" not in addresses(fake) and fake.state["restarts"] == []
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_deleting_a_route_of_a_definition_shared_since_its_creation_is_refused(runtime, fake):
    # finding 6: the definition of the route's interface configures another interface since the route was created;
    # the delete is refused like a create, it does not pick one interface of the definition
    record = approved(runtime, request("static-route", "create", "198.51.100.128/25",
                                       {"via": "192.0.2.1", "interface": "eth1"}))
    assert record["result"] == "confirmed", record
    fake.update(netplan_ids={"eth2": "eth1"})
    with pytest.raises(Rejected) as refused:
        execute.preview_undo(runtime, record["change_id"], "return it", endpoint_impact="198.51.100.128/25")
    assert refused.value.reason_codes == ["linux_definition_shared"]
    assert refused.value.reasons == ["netplan definition eth1 configures eth1, eth2"]


def test_a_drop_in_under_a_directory_the_check_account_cannot_search_is_not_absent(tmp_path, fake):
    # finding 12: /etc/netplan 0700 (here 000 for the test user): test -e is false for an existing drop-in; the
    # netplan drop-in is read through the allowed sudo sha256sum, another file is an unproven read
    data = linux_netplan.render("netplan", {"ethernets": {"eth1": {"addresses": ["192.0.2.20/24"]}}})
    fake.path(NETPLAN).write_bytes(data)
    runtime = make_runtime(tmp_path, fake)
    checker = lx_transaction.Session(access.DeviceAccess(runtime.config.devices[DEVICE]), check=True)
    timesyncd = fake.path("/etc/systemd/timesyncd.conf.d")
    timesyncd.mkdir(parents=True)
    fake.update(check_unsearchable=["/etc/netplan", "/etc/systemd/timesyncd.conf.d"])
    for directory in (fake.path("/etc/netplan"), timesyncd):
        directory.chmod(0o000)
    try:
        assert linux_admin.check_file(checker, NETPLAN) == hashlib.sha256(data).hexdigest()
        fake.update(check_unsearchable=[])
        fake.path("/etc/netplan").chmod(0o755)
        fake.path(NETPLAN).unlink()
        fake.path("/etc/netplan").chmod(0o000)
        fake.update(check_unsearchable=["/etc/netplan"])
        assert linux_admin.check_file(checker, NETPLAN) is None
        with pytest.raises(Rejected) as refused:
            linux_admin.check_file(checker, linux_netplan.TIMESYNCD_FILE)
        assert refused.value.reason_codes == ["linux_check_read_failed"]
    finally:
        for directory in (fake.path("/etc/netplan"), timesyncd):
            directory.chmod(0o755)
    # a readable directory proves the absence by exit statuses, as before
    assert linux_admin.check_file(checker, linux_netplan.RSYSLOG_FILE) is None


# --- the last review round of Admin Linux (framework findings 3, 8, 9, 13), through the SSH transport ---------------

@pytest.mark.parametrize("loss", ["session", "sigkill"])
def test_the_proof_of_a_return_survives_a_loss_after_the_cleanup(tmp_path, runtime, fake, loss):
    # the cleanup removes the only "restored" marker with the saved state; a session lost (or Admin killed) during the
    # reads after it must not turn a proven return into unknown: the proof is journaled before the cleanup
    fake.update(ignore=["192.0.2.20/24"])
    item = request("ip-address", "create", "eth1:192.0.2.20/24")
    preview = execute.preview(runtime, DEVICE, item)
    if loss == "session":
        fake.hooks.append(("netops-cleanup", lambda: fake.hooks.append(
            ("list-timers", lambda: fake.update(cut=True)))))
        record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
        assert record["result"] == "unknown" and record["reason_codes"] == ["linux_session_lost"], record
        fake.update(cut=False)
        restarted = runtime
    else:
        fake.kill_after = "netops-cleanup"
        with pytest.raises(Killed):
            execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
        restarted = make_runtime(tmp_path, fake)
    running, = restarted.store.running(DEVICE)
    assert running["linux_transaction"]["phase"] == "restored"
    assert running["linux_transaction"]["restored_proven"] is True
    assert fake.staged() == [] and fake.guard_units() == [], "the cleanup ran before the loss"
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "reverted", settled
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)
    clean(fake)
    assert restarted.store.blocked(DEVICE) is None


def test_a_guard_state_removed_without_a_journaled_proof_stays_unproven(tmp_path, runtime, fake):
    # the absence of the saved state alone proves nothing: without the journaled proof the recovery is unknown
    restarted, running = _killed_apply(tmp_path, runtime, fake, "netops-write")
    assert running["linux_transaction"]["restored_proven"] is False
    fake.advance(200)
    fake.linux_command(lx_reads._sudo(lx_transaction.CLEANUP, "netops-cleanup", running["change_id"]))
    assert fake.staged() == []
    settled, = execute.recover(restarted, DEVICE)
    assert settled["result"] == "unknown" and settled["reason_codes"] == ["linux_recovery_unverified"], settled


@pytest.mark.parametrize(("writable", "named"), [
    # the example of the review: an ACL directly on the NetOps nftables file
    (["/etc/nftables.d/netops.nft"], "/etc/nftables.d/netops.nft"),
    # a file below a managed directory (the networkd drop-in of an interface)
    (["/etc/systemd/network/20_eth1.network.d/50-netops-eth1.conf"],
     "/etc/systemd/network/20_eth1.network.d/50-netops-eth1.conf"),
    (["/var/lib/netops-admin/guard.lock"], "/var/lib/netops-admin/guard.lock"),
    (["/etc/passwd"], "/etc/passwd"),
    # chrony on Fedora: the directory of the NetOps file, and only the file in it
    (["/etc/chrony.d"], "/etc/chrony.d"),
    (["/etc/chrony.d/90-netops.conf"], "/etc/chrony.d/90-netops.conf"),
    (["/etc/chrony/conf.d"], "/etc/chrony/conf.d"), (["/etc/chrony.conf"], "/etc/chrony.conf"),
    (["/etc/sysconfig/nftables.conf"], "/etc/sysconfig/nftables.conf"),
    (["/etc/sysconfig/rsyslog"], "/etc/sysconfig/rsyslog"),
    (["/usr/local/libexec/netops-linux-verify"], "/usr/local/libexec/netops-linux-verify"),
])
def test_enrollment_refuses_a_check_account_that_can_write_any_managed_file(tmp_path, fake, writable, named):
    # framework finding 9: the write check covers every file and directory Admin manages in all families
    runtime = make_runtime(tmp_path, fake)
    fake.update(check_writable=writable)
    with pytest.raises(Rejected) as refused:
        enrollment.run(runtime, DEVICE, None)
    assert refused.value.reason_codes == ["linux_check_account_privileged"]
    assert refused.value.reasons == ["the check account can write " + named]
    assert device_writes(fake) == []


def raspberry_masks():
    """The links to /dev/null in the image of Raspberry Pi OS 13."""
    rows = (FIXTURES / "systems/rpios13/systemd-network").read_text().splitlines()
    masks = [row.split()[1] for row in rows if row.startswith("l ") and row.split()[2] == "/dev/null"]
    assert len(masks) == 2
    return masks


MASKS = ["/etc/systemd/timesyncd.conf.d/10-vendor.conf", "/etc/systemd/timesyncd.conf", "/etc/rsyslog.d/50-default.conf",
         "/etc/chrony.d/pool.conf", "/etc/chrony/conf.d/pool.conf", "/etc/netplan/50-cloud-init.yaml"]


@pytest.mark.parametrize("masks", [raspberry_masks(), MASKS], ids=["raspberry-pi-os", "other files"])
def test_a_link_to_dev_null_is_not_a_path_the_check_account_can_write(tmp_path, fake, masks):
    # access(2) follows the link to /dev/null, which everyone may write; the mask itself cannot be changed that way
    runtime = make_runtime(tmp_path, fake)
    fake.update(check_masks=masks)
    assert enrollment.run(runtime, DEVICE, None)["enrollment"] == "valid"


@pytest.mark.parametrize("writable", ["/etc/systemd/network", "/etc/systemd/network/70-shared.link"])
def test_a_mask_hides_neither_its_directory_nor_a_link_to_a_writable_file(tmp_path, fake, writable):
    runtime = make_runtime(tmp_path, fake)
    fake.update(check_masks=raspberry_masks(), check_writable=[writable])
    with pytest.raises(Rejected) as refused:
        enrollment.run(runtime, DEVICE, None)
    assert refused.value.reason_codes == ["linux_check_account_privileged"]
    assert refused.value.reasons == ["the check account can write " + writable]
    assert device_writes(fake) == []


def test_the_check_account_may_write_only_its_own_home():
    for path in ("/etc/nftables.d", "/etc/netops-admin", "/var/lib/netops-admin", "/etc/systemd/network"):
        assert path in linux_admin.MANAGED_TREES
    for path in ("/etc/passwd", "/etc/shadow", "/usr/local/libexec/netops-linux-account",
                 "/home/*/.ssh/authorized_keys", *linux_netplan.OWN_FILES.values()):
        assert path in linux_admin.MANAGED_PATHS
    keys = "/home/%s/.ssh/authorized_keys"
    answer = keys % "netops-check" + "\n" + keys % "someone" + "\n"
    assert linux_admin._writable(Shell({linux_admin.CHECK_WRITABLE: (0, answer, "")}), "netops-check") == [
        keys % "someone"]
