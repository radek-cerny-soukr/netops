"""Linux Admin confirms only after two new logins, and after a lost session reports only what the host proved.

Everything runs through the simulated SSH transport of fake_linux with the real device scripts.
"""

from __future__ import annotations

import errno
import re
import shlex
import shutil

import pytest

from conftest import WARN_MODES
from fake_linux import FakeLinux, Killed, copy_tree
from netops_admin import access, approval, enrollment, execute, gate, state
from netops_admin.errors import Rejected
from netops_core import api, ssh
from netops_core.plugins.lx.adapter import linux_account_host, linux_admin, ntp_io, reads, transaction
from netops_core.plugins.lx.plan import linux_accounts
from support.linux_window_login import external_login
from test_linux_accounts import helper_restored, staged_key
from test_linux_admin import (  # noqa: F401
    DEVICE, NETPLAN, addresses, approved, clean, device_writes, enrolled, fake, make_runtime, request, runtime, steps)

KEY = "eth1:192.0.2.20/24"
PROBE = "^id -un && "
CONFIRM = "netops-confirm"
GUARD_READ = " netops-guard [0-9a-f]{32}$"
# the fields of a transaction in a journal of 1.0.26
JOURNAL_1_0_26 = {
    "guard_id", "family", "path", "before_sha256", "after_sha256", "seconds", "reload", "phase", "deadline", "reason",
    "links_created", "links_removed", "extra_files", "restore_reload", "files_sha256", "other_paths",
    "restored_proven", "warnings"}


@pytest.fixture(autouse=True)
def account_entry(request):
    """The check account has the sudo entries of the accounts (both forms of the check) beside the one of netplan."""
    if "fake" in request.fixturenames:
        request.getfixturevalue("fake").update(check_sudo=[
            linux_admin.CHECK_SUDO_ENTRY, linux_accounts.OLD_CHECK_ENTRY, linux_accounts.CHECK_ENTRY])


def change():
    return request("ip-address", "create", KEY)


def confirmations(fake):
    """The confirmations sent to the host (a command sudo only lists is none)."""
    return [command for command in fake.log if command.startswith("sudo -n /bin/sh ") and CONFIRM in command]


def fired(fake):
    return any("netops-fire" in command for command in fake.log)


def phases(record):
    names = ("writing", "reloaded", "login_verified", "confirming", "confirmed")
    return [step.removeprefix("linux_") for step in steps(record) if step.removeprefix("linux_") in names]


def lost():
    raise ssh.SshError("Connection closed by remote host", rc=255)


def path_returns(runtime, fake, *, after=0):
    """The management path works again while Admin waits, after that many seconds."""
    until = []

    def sleep(seconds):
        fake.advance(seconds)
        until[:] = until or [fake.clock + after]
        if fake.clock >= until[0]:
            fake.update(cut=False)
    runtime.sleep = sleep


def unreadable(monkeypatch, fake, pattern, *, broken=True):
    """The commands of the check account with this pattern fail while broken; returns the switch."""
    def switch(value):
        state["broken"] = value

    def run_command(address, port, login, credential, host_key_line, command, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, command, **options)
        if state["broken"] and credential.login == "netops-check" and re.search(pattern, command):
            result.rc, result.stdout = 1, b""
        return result
    state = {"broken": broken}
    monkeypatch.setattr(access.ssh, "run_command", run_command)
    return switch


def journal(runtime):
    running, = runtime.store.running(DEVICE)
    return running["linux_transaction"]


def assert_reverted(runtime, fake, record, code):
    assert record["result"] == "reverted" and record["reason_codes"] == [code], record
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def assert_open(record, runtime, phase, code="linux_session_lost"):
    assert record["result"] == "unknown" and record["reason_codes"] == [code], record
    assert journal(runtime)["phase"] == phase


# --- two new logins --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("table", "key"), [("ip-address", KEY), ("vlan", "eth2.30"), ("ntp-server", "192.0.2.123"),
                                            ("syslog-host", "192.0.2.50"), ("local-user", "testuser")])
def test_each_change_is_confirmed_after_one_new_login_of_each_account(runtime, fake, monkeypatch, table, key):
    seen = {}

    def exec_request(*args, **options):
        assert not options.get("session"), "every command is a connection of its own"
        return fake.run_command(*args, **options)
    monkeypatch.setattr(access.ssh, "run_command", exec_request)
    fake.hooks.append(("netops-write", lambda: seen.update(write=len(fake.log), check=len(fake.check_log))))
    fake.hooks.append(("^sudo .*" + CONFIRM, lambda: seen.update(confirm=len(fake.log), checked=len(fake.check_log))))
    record = approved(runtime, request(table, "create", key))
    assert record["result"] == "confirmed", record
    assert phases(record) == ["writing", "reloaded", "login_verified", "confirming", "confirmed"]
    window = fake.log[seen["write"]:seen["confirm"] - 1]
    assert [item for item in window if item.startswith("id -un")] == [transaction.login_probe(record["change_id"])]
    logins = [item for item in fake.check_log[seen["check"]:] if item.startswith("id -un")]
    assert logins == ["id -un"] and "id -un" in fake.check_log[seen["check"]:seen["checked"]]
    assert len(confirmations(fake)) == 1
    clean(fake)


def test_the_login_of_the_write_account_asks_for_the_exact_confirmation():
    guard_id = "0" * 32
    words = shlex.split(transaction.login_probe(guard_id))
    probe = shlex.split(reads.SUDO_PROBE)
    listed = ["sudo", "-n", "-l", "/bin/sh", "-c", transaction.CONFIRM, "netops-confirm", guard_id]
    assert words == ["id", "-un", "&&", *probe, "&&", *listed, ">/dev/null"]


@pytest.mark.parametrize(("account", "fault", "code"), [
    ("admin", "cut", "linux_login_failed"), ("admin", "name", "linux_login_failed"),
    ("admin", "empty", "linux_login_failed"),
    ("check", "cut", "linux_login_failed"), ("check", "name", "linux_login_failed"),
    ("check", "empty", "linux_login_failed"), ("check", "status", "linux_login_failed"),
    # no sudo at all; only the confirmation is no longer allowed; sudo lists the confirmation but runs nothing
    ("admin", "sudo", "linux_sudo_lost"), ("admin", "confirm", "linux_sudo_lost"),
    ("admin", "probe", "linux_sudo_lost"),
])
def test_a_lost_access_is_never_confirmed_and_the_guard_returns_it(runtime, fake, account, fault, code):
    fake.hooks.append((PROBE, lambda: fake.access_fault(account, fault)))
    record = approved(runtime, change())
    assert_reverted(runtime, fake, record, code)
    assert phases(record) == ["writing", "reloaded"] and "linux_awaiting_expiry" in steps(record)
    assert confirmations(fake) == [] and not fired(fake), "the guard expired by itself"


@pytest.mark.parametrize(("account", "fault"), [("admin", "cut"), ("admin", "empty"), ("check", "cut"),
                                                ("check", "empty"), ("check", "status")])
def test_a_login_name_that_cannot_be_read_refuses_before_the_guard(runtime, fake, account, fault):
    fake.hooks.append(("^id -un$", lambda: fake.access_fault(account, fault)))
    record = approved(runtime, change())
    assert record["result"] == "rejected" and record["reason_codes"] == ["linux_read_unavailable"], record
    assert device_writes(fake) == [] and "linux_staging" not in steps(record)
    fake.update(access_faults={})
    assert fake.read(NETPLAN) is None
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


# --- the participant's own check -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("command", "code"), [
    (None, None), ("/bin/echo ready", None),
    ("/bin/echo not-ready", "linux_account_not_ready"), ("/bin/echo 'ready now'", "linux_account_not_ready"),
    ("/bin/sh -c 'echo ready; exit 1'", "linux_account_not_ready"),
])
def test_an_account_that_is_not_ready_is_returned_at_once(runtime, fake, monkeypatch, command, code):
    asked = []
    monkeypatch.setattr(linux_accounts, "ready_command", lambda guard_id: asked.append(guard_id) or command)
    record = approved(runtime, request("local-user", "create", "testuser"))
    assert asked == [record["change_id"]]
    if command is not None:
        assert fake.log.count("sudo -n " + command) == 1
    if code is None:
        assert record["result"] == "confirmed", record
        assert "testuser" in fake.state["accounts"]
    else:
        assert record["result"] == "reverted" and record["reason_codes"] == [code], record
        assert fired(fake) and "linux_awaiting_expiry" not in steps(record)
        assert "testuser" not in fake.state.get("accounts", {}) and confirmations(fake) == []
    clean(fake)


def test_a_session_lost_in_the_readiness_check_waits_for_the_guard(runtime, fake, monkeypatch):
    monkeypatch.setattr(linux_accounts, "ready_command", lambda guard_id: "/bin/echo ready")
    fake.hooks.append(("^sudo -n /bin/echo ready$", lost))
    record = approved(runtime, request("local-user", "create", "testuser"))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_session_lost"], record
    assert not fired(fake) and confirmations(fake) == []
    assert "testuser" not in fake.state.get("accounts", {})
    clean(fake)


# --- a session lost during the confirmation --------------------------------------------------------------------------

def test_a_confirmation_that_never_ran_is_returned_by_the_guard(runtime, fake):
    fake.hooks.append((CONFIRM, lost))
    record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_session_lost")
    assert len(confirmations(fake)) == 1, "without its marker the confirmation is not sent again"
    assert not fired(fake)


@pytest.mark.parametrize("loss", ["answer", "reads"])
def test_a_finished_confirmation_with_a_lost_answer_is_confirmed(runtime, fake, loss):
    if loss == "answer":
        fake.hooks.append((CONFIRM, lambda: fake.update(cut=True)))
        path_returns(runtime, fake)
    else:
        fake.hooks.append((CONFIRM, lambda: fake.hooks.append(("list-timers", lost))))
    record = approved(runtime, change())
    assert record["result"] == "confirmed", record
    assert "192.0.2.20" in addresses(fake) and len(confirmations(fake)) == 1
    clean(fake)


@pytest.mark.parametrize("point", ["disabled", "daemon-reload"])
def test_a_confirmation_cut_in_its_cleanup_is_finished(runtime, fake, point):
    # the marker "confirmed" is written, the script died and the session with it
    fake.hooks.append((CONFIRM, lambda: fake.update(crash_on=point, power_loss=True)))
    path_returns(runtime, fake)
    record = approved(runtime, change())
    assert record["result"] == "confirmed", record
    assert "192.0.2.20" in addresses(fake) and len(confirmations(fake)) == 2
    clean(fake)


def crash_with_a_stubborn_timer(fake, seconds):
    fake.update(crash_on="daemon-reload", power_loss=True, timers_stay=fake.clock + seconds)


def test_an_unfinished_cleanup_after_exit_status_0_is_waited_for(runtime, fake):
    # the second confirmation ends with 0, systemd still lists the timer: confirmed only after both reads are empty
    fake.hooks.append((CONFIRM, lambda: crash_with_a_stubborn_timer(fake, 30)))
    path_returns(runtime, fake)
    before = fake.clock
    record = approved(runtime, change())
    assert record["result"] == "confirmed", record
    assert fake.clock - before >= 30 and len(confirmations(fake)) == 2
    clean(fake)


def test_the_confirmation_is_repeated_only_for_a_marker_read_again(runtime, fake):
    # the saved state with its marker is still there after exit status 0
    def crash():
        fake.update(crash_on="daemon-reload", power_loss=True)
        fake.hooks.append((CONFIRM, lambda: fake.hooks.append((GUARD_READ, marker))))

    def marker():
        guard_id = re.search(GUARD_READ, fake.log[-1]).group(0).split()[-1]
        directory = fake.path("/var/lib/netops-admin/" + guard_id)
        directory.mkdir()
        (directory / "confirmed").write_text("1\n")
    fake.hooks.append((CONFIRM, crash))
    path_returns(runtime, fake)
    record = approved(runtime, change())
    assert record["result"] == "confirmed", record
    assert len(confirmations(fake)) == 3
    clean(fake)


def test_a_refused_read_after_the_loss_is_read_again(runtime, fake):
    # the confirmation never ran and sudo is gone: the reads are refused until the guard returns the change
    def both():
        fake.access_fault("admin", "sudo")
        lost()
    fake.hooks.append((CONFIRM, both))
    record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_session_lost")


def test_a_removed_guard_without_the_new_state_is_not_confirmed(runtime, fake):
    fake.hooks.append((CONFIRM, lambda: fake.update(cut=True, foreign_removed=[["eth1", "192.0.2.20/24"]])))
    path_returns(runtime, fake)
    record = approved(runtime, change())
    assert_open(record, runtime, "confirming")
    assert "linux_unknown" not in steps(record) and len(confirmations(fake)) == 1


def test_a_return_without_the_state_before_the_change_is_not_reverted(runtime, fake):
    # somebody wrote the drop-in again after the guard returned it
    def sleep(seconds):
        fake.advance(seconds)
        if not fake.guard_units():
            fake.path(NETPLAN).write_text("# foreign\n")
    runtime.sleep = sleep
    fake.hooks.append((CONFIRM, lost))
    record = approved(runtime, change())
    assert_open(record, runtime, "confirming")
    fake.path(NETPLAN).unlink()
    settled, = execute.recover(runtime, DEVICE)
    assert_reverted(runtime, fake, settled, "linux_session_lost")


def test_a_proven_failure_of_the_return_is_reported(runtime, fake):
    def damaged():
        name, = fake.staged()
        fake.path("/var/lib/netops-admin/%s/mode" % name).write_text("damaged\n")
        lost()
    fake.hooks.append((CONFIRM, damaged))
    record = approved(runtime, change())
    assert record["result"] == "revert-failed", record
    assert record["linux_transaction"]["reason"] == "linux_revert_failed" and runtime.store.blocked(DEVICE)
    assert len(confirmations(fake)) == 1


@pytest.mark.parametrize("executed", [True, False])
def test_an_undecided_confirmation_stays_open_for_the_recovery(tmp_path, runtime, fake, executed):
    def cut():
        fake.update(cut=True)
        if not executed:
            lost()
    def sleep(seconds):
        # the path stays lost, also after the guard returned the change
        fake.advance(seconds)
        fake.update(cut=True)
    runtime.sleep = sleep
    fake.hooks.append((CONFIRM, cut))
    started = fake.clock
    record = approved(runtime, change())
    assert_open(record, runtime, "confirming")
    assert 180 <= fake.clock - started <= 180 + transaction.GRACE_SECONDS + transaction.POLL_SECONDS
    fake.update(cut=False)
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    if executed:
        assert settled["result"] == "confirmed" and "192.0.2.20" in addresses(fake), settled
        clean(fake)
    else:
        assert_reverted(runtime, fake, settled, "linux_session_lost")
    assert len(confirmations(fake)) == 1


def test_the_recovery_waits_for_an_unfinished_cleanup(tmp_path, runtime, fake):
    fake.hooks.append((CONFIRM, lambda: fake.update(crash_on="daemon-reload", power_loss=True)))
    record = approved(runtime, change())
    assert_open(record, runtime, "confirming")
    fake.update(cut=False, timers_stay=fake.clock + 10)
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "confirmed", settled
    assert len(confirmations(fake)) == 2
    clean(fake)


# --- a session lost after a proven return ----------------------------------------------------------------------------

def guard_ran_first(fake, cleanup):
    """The guard returns the change just before the confirmation (exit status 33); cleanup runs with the cleanup."""
    fake.hooks.append((CONFIRM, lambda: fake.advance(200)))
    fake.hooks.append(("netops-cleanup", cleanup))


@pytest.mark.parametrize("executed", [True, False])
def test_a_session_lost_in_the_cleanup_of_a_return_finishes_the_return(runtime, fake, executed):
    guard_ran_first(fake, lambda: fake.update(cut=True) if executed else lost())
    path_returns(runtime, fake)
    record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_guard_fired")
    assert steps(record).count("linux_confirming") == steps(record).count("linux_restored") == 1
    assert len(confirmations(fake)) == 1


def test_a_proven_return_stays_open_as_restored_when_the_limit_expires(tmp_path, runtime, fake):
    guard_ran_first(fake, lambda: fake.update(cut=True))
    record = approved(runtime, change())
    assert_open(record, runtime, "restored")
    assert journal(runtime)["restored_proven"] is True and len(confirmations(fake)) == 1
    fake.update(cut=False)
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert_reverted(runtime, fake, settled, "linux_guard_fired")
    assert len(confirmations(fake)) == 1


@pytest.mark.parametrize("host", ["returned", "changed"])
def test_a_proven_return_never_turns_into_a_confirmation(tmp_path, runtime, fake, host):
    # even a host that now shows the marker of a confirmation, also with the state after the change
    def swapped():
        name, = fake.staged()
        directory = fake.path("/var/lib/netops-admin/" + name)
        (directory / "restored").rename(directory / "confirmed")
        lost()
    written = []
    fake.hooks.append((PROBE, lambda: written.append(fake.read(NETPLAN))))
    guard_ran_first(fake, swapped)
    record = approved(runtime, change())
    assert_open(record, runtime, "restored")
    assert len(confirmations(fake)) == 1
    if host == "changed":
        fake.path(NETPLAN).write_bytes(written[0])
        assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    directory = "/var/lib/netops-admin/" + record["change_id"]
    for _attempt in range(2):
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "restored", "linux_recovery_required")
        assert pending["reason"] == linux_admin.CONTRADICTED % directory and len(pending["reason"]) <= 200
        assert fake.read(directory + "/confirmed") == b"0\n" and runtime.store.blocked(DEVICE) is None
    assert len(confirmations(fake)) == 1 and not fired(fake)
    # the person follows the message
    fake.path(NETPLAN).unlink(missing_ok=True)
    assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    (fake.path(directory) / "restored").write_text("0\n")
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "linux_guard_fired")
    assert planned(runtime) == "ready"


# --- the time left and the external login ----------------------------------------------------------------------------

@pytest.mark.parametrize("answer", [False, None, OSError("no route")])
def test_a_failed_external_login_is_not_confirmed(runtime, fake, answer):
    def login():
        if isinstance(answer, Exception):
            raise answer
        return answer
    with external_login(login):
        record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_external_login_failed")
    assert phases(record)[-1] == "login_verified" and confirmations(fake) == []


def test_an_external_login_that_uses_up_the_margin_is_too_late(runtime, fake):
    with external_login(lambda: fake.advance(140) or True):
        record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_confirm_late")
    assert phases(record)[-1] == "login_verified" and confirmations(fake) == []


def test_an_external_login_runs_inside_the_open_window(runtime, fake):
    original = transaction.Executor.confirm
    seen = []
    with external_login(lambda: seen.append((fake.read(NETPLAN) is not None, len(fake.guard_units()))) or True):
        record = approved(runtime, change())
    assert record["result"] == "confirmed" and seen == [(True, 2)]
    assert transaction.Executor.confirm is original
    clean(fake)


# --- recovery --------------------------------------------------------------------------------------------------------

def test_a_change_stopped_after_the_logins_is_recovered_as_reverted(tmp_path, runtime, fake):
    def killed():
        raise Killed("after login_verified")
    with external_login(killed), pytest.raises(Killed):
        approved(runtime, change())
    assert journal(runtime)["phase"] == "login_verified"
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted" and fired(fake), settled
    assert fake.read(NETPLAN) is None and confirmations(fake) == []
    clean(fake)


@pytest.mark.parametrize(("stopped", "phase", "result"), [("netops-write", "reloaded", "reverted"),
                                                         (CONFIRM, "confirming", "confirmed")])
def test_a_journal_of_1_0_26_is_recovered(tmp_path, runtime, fake, stopped, phase, result):
    fake.kill_after = stopped
    with pytest.raises(Killed):
        approved(runtime, change())
    running, = runtime.store.running(DEVICE)
    # 1.0.26 had no login phase and its plan no network manager
    assert set(running["linux_transaction"]) == JOURNAL_1_0_26
    running["linux_transaction"]["phase"] = phase
    running["steps"] = [step for step in running["steps"] if step["step"] != "linux_login_verified"]
    running["plan"].pop("network_manager")
    running["plan"].update(firmware="24.04.5", admin_version="1.0.26")
    runtime.store.save(running)
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == result, settled
    assert (fake.read(NETPLAN) is not None) is (result == "confirmed")
    clean(fake)


# --- a return that is slow or failed, and a repeated recovery --------------------------------------------------------

def recovered(tmp_path, fake):
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    return settled


def assert_waiting(record, runtime, fake, phase):
    """The guard is still at work: the record is open and tells the person what goes on and what to run."""
    assert_open(record, runtime, phase, "linux_recovery_required")
    assert "safeguard on the host" in record["reason"] and "run admin recover" in record["reason"]
    assert "linux_unknown" not in steps(record) and runtime.store.blocked(DEVICE) is None
    assert fake.guard_units() and fake.staged()


@pytest.mark.parametrize("account", ["admin", "check"])
@pytest.mark.parametrize("ended", [True, False])
def test_a_slow_return_after_a_lost_login_stays_open_for_the_recovery(tmp_path, runtime, fake, account, ended):
    # the login works again when the guard starts, but its netplan apply takes 30 s: more than the grace time
    fake.update(return_seconds=30)
    fake.hooks.append((PROBE, lambda: fake.access_fault(account, "cut")))
    record = approved(runtime, change())
    assert_waiting(record, runtime, fake, "awaiting_expiry")
    if ended:
        fake.advance(60)
        assert fake.guard_units() == [] and fake.staged(), "the service removed its units, its proof is still there"
    settled = recovered(tmp_path, fake)
    assert_reverted(runtime, fake, settled, "linux_login_failed")
    assert confirmations(fake) == [] and fired(fake) is not ended


def test_a_recovery_before_the_end_of_the_guard_waits_and_stays_open(tmp_path, runtime, fake):
    fake.update(return_seconds=200)
    fake.hooks.append((PROBE, lambda: fake.access_fault("admin", "cut")))
    record = approved(runtime, change())
    assert_waiting(record, runtime, fake, "awaiting_expiry")
    before = fake.clock
    pending = recovered(tmp_path, fake)
    # one exec (60 s) waits for the service; its timeout decides nothing
    assert_open(pending, runtime, "awaiting_expiry", "linux_read_timeout")
    assert "run admin recover" in pending["reason"] and fake.staged()
    assert 0 < fake.clock - before <= 60 + transaction.GRACE_SECONDS + transaction.POLL_SECONDS
    fake.advance(200)
    settled = recovered(tmp_path, fake)
    assert_reverted(runtime, fake, settled, "linux_login_failed")
    assert confirmations(fake) == []


def test_a_recovery_keeps_the_proof_of_a_guard_that_still_runs(tmp_path, runtime, fake):
    # stopped before the write; the guard runs 20 s longer than the recovery waits for its lock
    fake.kill_after = "netops-stage"
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.update(return_seconds=100)
    fake.advance(180 + 50)
    pending = recovered(tmp_path, fake)
    assert_waiting(pending, runtime, fake, "staging")
    fake.advance(100)
    assert fake.staged(), "the recovery did not remove the status it had not read"
    settled = recovered(tmp_path, fake)
    assert_reverted(runtime, fake, settled, "linux_interrupted_before_write")


def test_a_confirmation_refused_by_a_slow_guard_stays_open_for_the_recovery(tmp_path, runtime, fake):
    # the guard holds the lock longer than the confirmation (exit status 35) and the polling after it wait
    fake.update(return_seconds=100)
    fake.hooks.append((CONFIRM, lambda: fake.advance(180)))
    record = approved(runtime, change())
    assert_waiting(record, runtime, fake, "confirming")
    fake.advance(100)
    settled = recovered(tmp_path, fake)
    assert_reverted(runtime, fake, settled, "linux_guard_fired")
    assert len(confirmations(fake)) == 1


def test_a_confirmation_whose_timer_is_still_listed_stays_open(tmp_path, runtime, fake):
    fake.hooks.append((CONFIRM, lambda: fake.update(timers_stay=fake.clock + 30)))
    record = approved(runtime, change())
    assert_open(record, runtime, "confirming", "linux_recovery_required")
    assert "linux_unknown" not in steps(record)
    fake.advance(30)
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "confirmed" and settled["reason"] is None, settled
    assert len(confirmations(fake)) == 1
    clean(fake)


def failed_return(fake, account="check"):
    """The change took the login of the account; netplan refuses the state the guard returns (its status is 24), so
    the login stays lost."""
    fake.access_fault(account, "cut")
    fake.path("/etc/netplan/99-foreign.yaml").write_text("network: [\n")


def assert_failed(runtime, record):
    assert record["result"] == "revert-failed" and record["reason_codes"] == ["linux_revert_failed"], record
    assert runtime.store.running(DEVICE) == [] and runtime.store.blocked(DEVICE) is not None


def repaired(runtime, fake):
    """The person repairs the host by hand and lifts the block."""
    fake.path("/etc/netplan/99-foreign.yaml").unlink(missing_ok=True)
    assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    fake.update(access_faults={})
    assert execute.unblock(runtime, DEVICE, "repaired by hand") is True


def planned(runtime, item=None):
    item = item or request("ip-address", "create", "eth1:192.0.2.21/24")
    return execute.preview(runtime, DEVICE, item)["result"]


def test_a_proven_failure_needs_no_answer_of_the_check_account(runtime, fake):
    fake.hooks.append((PROBE, lambda: failed_return(fake)))
    record = approved(runtime, change())
    assert_failed(runtime, record)
    assert confirmations(fake) == []
    clean(fake)
    repaired(runtime, fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("executed", [True, False])
def test_a_cleanup_after_a_failed_return_lost_in_apply_is_repeated(tmp_path, runtime, fake, executed):
    def cut():
        fake.update(cut=True)
        if not executed:
            lost()
    fake.hooks.append((PROBE, lambda: failed_return(fake)))
    fake.hooks.append(("netops-cleanup", cut))
    record = approved(runtime, change())
    assert_open(record, runtime, "revert-failed", "linux_recovery_required")
    assert "return of the safeguard failed" in record["reason"] and "run admin recover" in record["reason"]
    fake.update(cut=False)
    assert (fake.staged() == []) is executed
    assert_failed(runtime, recovered(tmp_path, fake))
    clean(fake)
    repaired(runtime, fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("stopped", [False, True])
def test_a_failed_return_keeps_the_only_copy_of_a_removed_key(tmp_path, runtime, fake, stopped):
    # the record has the fingerprint of the key alone; its line is in the saved state of the guard
    user, key = "testuser", "testuser:work"
    approved(runtime, request("local-user", "create", user))
    line = staged_key(fake)
    assert approved(runtime, request("ssh-key", "create", key))["result"] == "confirmed"
    fake.path("/etc/netops-admin/keys/work.pub").unlink()

    def foreign_change():
        # the helper refuses the return of an account that somebody changed
        accounts = fake.state["accounts"]
        accounts[user]["gecos"] = "changed"
        fake.update(accounts=accounts)
    item = request("ssh-key", "delete", key, endpoint_impact=key)
    if stopped:
        fake.kill_after = "netops-write"
        with pytest.raises(Killed):
            approved(runtime, item)
        foreign_change()
        record = recovered(tmp_path, fake)
    else:
        fake.hooks.append((PROBE, lambda: (foreign_change(), fake.access_fault("admin", "name"))))
        record = approved(runtime, item)
    assert_failed(runtime, record)
    directory = "/var/lib/netops-admin/" + record["change_id"]
    assert fake.path(directory + "/key").read_bytes() == line and directory in record["reason"], record["reason"]
    assert line.decode() not in record["reason"]
    fake.update(access_faults={})
    # the command of the message, as root, makes the next plan possible
    command = record["reason"].split("as root: ")[1]
    assert fake.linux_command("sudo -n /bin/sh -c " + shlex.quote(command))[0] == 0
    clean(fake)
    assert execute.unblock(runtime, DEVICE, "repaired by hand") is True
    assert planned(runtime, request("local-user", "create", "another")) == "ready"


@pytest.mark.parametrize("cause", ["account changed", "helper missing"])
def test_the_real_helper_saves_the_removed_line_where_the_message_leads(tmp_path, runtime, fake, cause):
    # the program of the product saves, removes and tries to return the key; the person finds the line in the file "key"
    user, key = "testuser", "testuser:work"
    approved(runtime, request("local-user", "create", user))
    line = staged_key(fake)
    assert approved(runtime, request("ssh-key", "create", key))["result"] == "confirmed"
    fake.path("/etc/netops-admin/keys/work.pub").unlink()
    keys = fake.path("/home/%s/.ssh/authorized_keys" % user)
    original = b"# first\n" + keys.read_bytes() + b"# last\n"
    keys.write_bytes(original)
    accounts = fake.state["accounts"]

    def spoil():
        if cause == "helper missing":
            fake.path(linux_accounts.HELPER).unlink()
        else:
            fake.update(accounts={user: dict(accounts[user], gecos="changed")})
        fake.access_fault("admin", "name")
    fake.update(real_helper=True)
    fake.hooks.append((PROBE, spoil))
    item = request("ssh-key", "delete", key, endpoint_impact=key)
    record = approved(runtime, item)
    assert_failed(runtime, record)
    assert keys.read_bytes() == b"# first\n# last\n" and fake.guard_units() == []
    directory = "/var/lib/netops-admin/" + record["change_id"]
    assert record["reason"] == linux_admin.KEPT % directory
    saved = fake.path(directory)
    assert [path.name for path in saved.rglob("*") if path.is_file() and line in path.read_bytes()] == ["key"]
    assert (saved / "key").read_bytes() == line and (saved / "restored").read_text() == "24\n"
    # a recovery has nothing to decide and leaves the line there
    assert execute.recover(make_runtime(tmp_path, fake), DEVICE) == [] and (saved / "key").read_bytes() == line
    # the person repairs the host with the file and removes it with the command of the message
    helper_restored(fake)
    fake.update(access_faults={}, accounts=accounts)
    keys.write_bytes(linux_account_host.assemble(b"# first\n", (saved / "key").read_bytes(), b"# last\n", "work"))
    assert keys.read_bytes() == original
    command = record["reason"].split("as root: ")[1]
    assert fake.linux_command("sudo -n /bin/sh -c " + shlex.quote(command))[0] == 0
    clean(fake)
    assert execute.unblock(runtime, DEVICE, "repaired by hand") is True
    assert planned(runtime, item) == "ready", "the block is the one the change removed"


@pytest.mark.parametrize("status", ["24\n", ""], ids=["failed", "empty"])
def test_an_enrollment_keeps_the_only_copy_of_a_removed_key(runtime, fake, status):
    # an instance without the record of that change (a new one after an import) finds the saved state on the host
    user, key = "testuser", "testuser:work"
    approved(runtime, request("local-user", "create", user))
    line = staged_key(fake)
    assert approved(runtime, request("ssh-key", "create", key))["result"] == "confirmed"
    fake.path("/etc/netops-admin/keys/work.pub").unlink()

    def foreign_change():
        accounts = fake.state["accounts"]
        accounts[user]["gecos"] = "changed"
        fake.update(accounts=accounts)
        fake.access_fault("admin", "name")
    fake.hooks.append((PROBE, foreign_change))
    record = approved(runtime, request("ssh-key", "delete", key, endpoint_impact=key))
    assert_failed(runtime, record)
    directory = "/var/lib/netops-admin/" + record["change_id"]
    (fake.path(directory) / "restored").write_text(status)
    fake.update(access_faults={})
    # a return that succeeded and an empty directory are removed beside it
    for name, content in (("a" * 32, "0\n"), ("b" * 32, None)):
        other = fake.path("/var/lib/netops-admin/" + name)
        other.mkdir()
        if content is not None:
            (other / "restored").write_text(content)
    assert execute.unblock(runtime, DEVICE, "checked by hand") is True
    for _attempt in range(2):
        with pytest.raises(Rejected) as refused:
            enrollment.run(runtime, DEVICE, None)
        assert refused.value.reason_codes == ["linux_guard_pending"]
        assert refused.value.reasons == [linux_admin.UNPROVEN % directory]
        assert fake.staged() == [record["change_id"]] and fake.path(directory + "/key").read_bytes() == line
    command = refused.value.reasons[0].split("as root: ")[1]
    assert fake.linux_command("sudo -n /bin/sh -c " + shlex.quote(command))[0] == 0
    assert enrollment.run(runtime, DEVICE, None)["enrollment"] == "valid"
    clean(fake)


def other_instance(tmp_path, fake):
    """An instance that manages the same host and has no record of the change."""
    root = tmp_path / "other"
    (root / "device").mkdir(parents=True)
    return make_runtime(root, fake)


def test_an_enrollment_sends_an_unfinished_removal_of_a_key_to_its_instance(tmp_path, runtime, fake):
    user, key = "testuser", "testuser:work"
    approved(runtime, request("local-user", "create", user))
    line = staged_key(fake)
    assert approved(runtime, request("ssh-key", "create", key))["result"] == "confirmed"
    keys = fake.path("/home/%s/.ssh/authorized_keys" % user)
    original = keys.read_bytes()
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("ssh-key", "delete", key, endpoint_impact=key))
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    other = other_instance(tmp_path, fake)

    def refused():
        with pytest.raises(Rejected) as found:
            enrollment.run(other, DEVICE, None)
        assert found.value.reason_codes == ["linux_guard_pending"]
        assert fake.staged() == [name] and fake.read(directory + "/key") == line
        return found.value.reasons
    # the safeguard still works: it is not reported as left behind
    assert len(fake.guard_units()) == 2
    assert refused() == ["a NetOps safeguard is pending on the device"]
    # the disk of the host is full: the safeguard cannot save its status
    stub = fake.root / "stub-bin/mv"
    stub.write_text('#!/bin/sh\ncase "$4" in */restored) exit 1;; esac\nexec /bin/mv "$@"\n')
    stub.chmod(0o755)
    fake.advance(200)
    assert fake.guard_units() == [] and not fake.path(directory + "/restored").exists()
    for _attempt in range(2):
        assert refused() == [linux_admin.UNFINISHED % directory]
    stub.unlink()
    # the instance that started the change finishes it, and the enrollment goes on
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "reverted" and keys.read_bytes() == original, settled
    clean(fake)
    assert enrollment.run(other, DEVICE, None)["enrollment"] == "valid"


def test_the_repeated_return_of_an_account_with_data_is_reverted(tmp_path, runtime, fake):
    # the first return locks the account and cannot save its status; the program of the product returns it again
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("local-user", "create", "testuser"))
    data = fake.path("/home/%s/data" % "testuser")
    data.write_text("data\n")
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    # the program of the product leaves this mark before its write, the simulated one that made the account does not
    fake.path(directory + "/mutation-started").touch()
    stub = fake.root / "stub-bin/mv"
    stub.write_text('#!/bin/sh\ncase "$4" in */restored) exit 1;; esac\nexec /bin/mv "$@"\n')
    stub.chmod(0o755)
    fake.advance(200)
    accounts = fake.state["accounts"]
    assert accounts["testuser"]["expiry"] == 1 and fake.guard_units() == []
    fake.update(real_helper=True)
    pending = recovered(tmp_path, fake)
    assert pending["status"] == "running" and pending["reason"] == linux_admin.STUCK % ("27", directory), pending
    stub.unlink()
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "reverted" and runtime.store.blocked(DEVICE) is None, settled
    assert fake.state["accounts"] == accounts and data.read_text() == "data\n"
    clean(fake)


@pytest.mark.parametrize("status", ["24\n", ""], ids=["failed", "empty"])
def test_a_recovery_keeps_the_saved_state_of_another_failed_return(tmp_path, runtime, fake, status):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    for name, content in (("a" * 32, "0\n"), ("b" * 32, status)):
        other = fake.path("/var/lib/netops-admin/" + name)
        other.mkdir()
        (other / "restored").write_text(content)
        (other / "key").write_text("the only copy\n")
    record = recovered(tmp_path, fake)
    assert record["result"] == "reverted", record
    assert fake.staged() == ["b" * 32] and fake.read("/var/lib/netops-admin/%s/key" % ("b" * 32)) == b"the only copy\n"


# --- a phase that Admin cannot save ----------------------------------------------------------------------------------

def full_disk(patch, phase, times=None):
    """The disk of Admin is full when the record is saved in this phase (the first times saves, or all of them)."""
    write, refused = state._write_atomic, []

    def save(path, document):
        if (isinstance(document, dict) and (document.get("linux_transaction") or {}).get("phase") == phase
                and (times is None or len(refused) < times)):
            refused.append(path)
            raise OSError(errno.ENOSPC, "No space left on device")
        write(path, document)
    patch.setattr(state, "_write_atomic", save)


def assert_unsaved(record):
    """The record is open and names the cause: Admin could not save its journal or its local audit."""
    assert record["status"] == "running" and record["reason_codes"] == ["linux_recovery_required"], record
    assert record["reason"] == linux_admin.UNSAVED and len(record["reason"]) <= 200


def saved_status(fake):
    """The status of the return in the only saved state on the host."""
    name, = fake.staged()
    return fake.read("/var/lib/netops-admin/%s/restored" % name)


@pytest.mark.parametrize("times", [1, None], ids=["once", "until-the-next-process"])
def test_a_failed_return_that_was_not_saved_keeps_its_proof(tmp_path, runtime, fake, monkeypatch, times):
    # the return fails and leaves the new state: without its status a recovery would take it for a confirmed change
    def damaged():
        name, = fake.staged()
        fake.path("/var/lib/netops-admin/%s/mode" % name).write_text("damaged\n")
        lost()
    fake.hooks.append((CONFIRM, damaged))
    with monkeypatch.context() as patch:
        full_disk(patch, "revert-failed", times)
        if times is None:
            with pytest.raises(OSError, match="No space left"):
                approved(runtime, change())
        else:
            assert_unsaved(approved(runtime, change()))
    assert journal(runtime)["phase"] == ("confirming" if times is None else "revert-failed")
    assert "192.0.2.20" in addresses(fake)
    kept = fake.staged() and saved_status(fake)
    assert_failed(runtime, recovered(tmp_path, fake))
    assert kept == b"23\n"
    assert len(confirmations(fake)) == 1
    clean(fake)


@pytest.mark.parametrize("times", [1, None], ids=["once", "until-the-next-process"])
def test_a_recovery_that_cannot_save_a_failed_return_keeps_its_proof(tmp_path, runtime, fake, monkeypatch, times):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    failed_return(fake)
    fake.advance(200)
    with monkeypatch.context() as patch:
        full_disk(patch, "revert-failed", times)
        if times is None:
            with pytest.raises(OSError, match="No space left"):
                recovered(tmp_path, fake)
        else:
            pending = recovered(tmp_path, fake)
            assert_unsaved(pending)
    assert saved_status(fake) == b"24\n"
    assert_failed(runtime, recovered(tmp_path, fake))
    clean(fake)


def test_a_recovery_without_the_local_audit_names_the_cause(tmp_path, runtime, fake):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    log = tmp_path / "audit/audit.jsonl"
    log.rename(tmp_path / "audit.saved")
    log.mkdir()
    for _attempt in range(2):
        assert_unsaved(recovered(tmp_path, fake))
    log.rmdir()
    (tmp_path / "audit.saved").rename(log)
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "reverted", settled
    clean(fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("phase", ["staging", "armed", "writing", "reloaded", "login_verified", "confirming",
                                   "confirmed"])
def test_a_change_that_cannot_save_its_journal_names_the_cause(tmp_path, runtime, fake, monkeypatch, phase):
    with monkeypatch.context() as patch:
        full_disk(patch, phase, 1)
        assert_unsaved(approved(runtime, change()))
    settled = recovered(tmp_path, fake)
    expected = {"confirmed": "confirmed", "staging": "rejected", "armed": "rejected"}.get(phase, "reverted")
    assert settled["result"] == expected, settled
    assert ("192.0.2.20" in addresses(fake)) is (expected == "confirmed")
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None


def test_a_change_without_the_local_audit_names_the_cause(tmp_path, runtime, fake):
    log = tmp_path / "audit/audit.jsonl"

    def broken():
        log.rename(tmp_path / "audit.saved")
        log.mkdir()
    fake.hooks.append(("netops-write", broken))
    assert_unsaved(approved(runtime, change()))
    log.rmdir()
    (tmp_path / "audit.saved").rename(log)
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "reverted", settled
    clean(fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize(("phase", "left", "result"), [
    ("restored", "confirming", "reverted"), ("reverted", "restored", "reverted"),
    ("confirmed", "confirming", "confirmed")])
def test_an_outcome_that_was_not_saved_is_proven_again(tmp_path, runtime, fake, monkeypatch, phase, left, result):
    if result == "reverted":
        guard_ran_first(fake, lambda: None)
    with monkeypatch.context() as patch:
        full_disk(patch, phase)
        with pytest.raises(OSError, match="No space left"):
            approved(runtime, change())
    assert journal(runtime)["phase"] == left
    if phase == "restored":
        assert saved_status(fake) == b"0\n", "the proof of the return is not in the journal yet"
    settled = recovered(tmp_path, fake)
    assert settled["result"] == result, settled
    assert ("192.0.2.20" in addresses(fake)) is (result == "confirmed")
    assert len(confirmations(fake)) == 1
    clean(fake)


# --- a cancellation the host cannot finish -----------------------------------------------------------------------------

def host_disk_full(fake, *, staging, copied=True):
    """The disk of the host is full: a saved state takes no new file (no backup and no marker). With staging it fills up
    right after the directory of the state was made, with copied after an empty file in it. Returns the function that
    frees the space."""
    directory = fake.path("/var/lib/netops-admin")
    stub = fake.root / "stub-bin/mkdir"
    if staging:
        stub.write_text('#!/bin/sh\n/bin/mkdir "$@" || exit\nfor last do :; done\n'
                        'case "$last" in %s/*) %schmod 500 -- "$last";; esac\n'
                        % (directory, ': > "$last/backup"; ' if copied else ""))
        stub.chmod(0o755)
    else:
        (directory / fake.staged()[0]).chmod(0o500)

    def freed():
        stub.unlink(missing_ok=True)
        for name in fake.staged():
            (directory / name).chmod(0o700)
    return freed


def assert_uncancelled(record, runtime, fake, phase, code):
    assert_open(record, runtime, phase, code)
    assert record["reason"] == linux_admin.UNCANCELLED and len(record["reason"]) <= 200
    assert "linux_refused" not in steps(record) and fake.staged() == [record["change_id"]]
    assert runtime.store.blocked(DEVICE) is None


def assert_cancelled(runtime, fake, record):
    assert record["result"] == "rejected", record
    assert record["reason_codes"] == ["linux_interrupted_before_write"]
    assert not fired(fake) and runtime.store.blocked(DEVICE) is None
    clean(fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("existing", [False, True], ids=["no-drop-in", "drop-in"])
def test_a_staging_on_a_full_disk_stays_open_until_it_is_cancelled(tmp_path, runtime, fake, existing):
    if existing:
        assert approved(runtime, request("vlan", "create", "eth2.30"))["result"] == "confirmed"
    before = fake.read(NETPLAN)
    fake.log.clear()
    freed = host_disk_full(fake, staging=True)
    record = approved(runtime, change())
    assert_uncancelled(record, runtime, fake, "staging", "linux_guard_unverified")
    assert_uncancelled(recovered(tmp_path, fake), runtime, fake, "staging", "linux_recovery_required")
    freed()
    assert_cancelled(runtime, fake, recovered(tmp_path, fake))
    assert fake.read(NETPLAN) == before and not any("netops-write" in command for command in fake.log)


def test_a_staging_that_leaves_an_empty_directory_is_cancelled_at_once(runtime, fake):
    freed = host_disk_full(fake, staging=True, copied=False)
    record = approved(runtime, change())
    assert record["result"] == "rejected" and record["reason_codes"] == ["linux_guard_unverified"], record
    freed()
    clean(fake)
    assert not any("netops-write" in command for command in fake.log)
    assert runtime.store.running(DEVICE) == [] and planned(runtime) == "ready"


def test_a_state_that_no_read_accepts_is_cancelled(tmp_path, runtime, fake):
    # the disk filled up after the directory of a further file: it has no mode, and the state cannot be read
    fake.hooks.append((CONFIRM, lost))
    freed = host_disk_full(fake, staging=True)
    record = approved(runtime, change())
    assert journal(runtime)["phase"] == "staging" and record["result"] == "unknown", record
    freed()
    fake.path("/var/lib/netops-admin/%s/extra-1" % record["change_id"]).mkdir()
    assert_cancelled(runtime, fake, recovered(tmp_path, fake))


@pytest.mark.parametrize("expired", [False, True])
def test_a_write_refused_on_a_full_disk_stays_open_until_it_is_cancelled(tmp_path, runtime, fake, expired):
    # 40 s are left, less than the margin: the write step refuses (exit status 50) and the marker cannot be written
    freed = []

    def late():
        fake.advance(140)
        freed.append(host_disk_full(fake, staging=False))
    fake.hooks.append(("netops-write", late))
    record = approved(runtime, change())
    assert_uncancelled(record, runtime, fake, "armed", "linux_guard_expired")
    if expired:
        # the guard restores the unchanged state, cannot write its status and removes its units
        fake.advance(60)
        assert fake.guard_units() == []
    freed[0]()
    assert_cancelled(runtime, fake, recovered(tmp_path, fake))
    assert fake.read(NETPLAN) is None


def test_a_cancellation_whose_cleanup_fails_stays_open(tmp_path, runtime, fake):
    # the guard ran before the write step (exit status 33); its cleanup dies after the units
    fake.hooks.append(("netops-write", lambda: fake.advance(200)))
    fake.hooks.append(("netops-cleanup", lambda: fake.update(crash_on="daemon-reload")))
    record = approved(runtime, change())
    assert_uncancelled(record, runtime, fake, "armed", "linux_guard_expired")
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "linux_interrupted_before_write")
    assert planned(runtime) == "ready"


# --- a cleanup that keeps failing after a proven outcome ----------------------------------------------------------------

def reload_fails(fake):
    fake.update(reload_fails=True)


def interrupted_removal(fake):
    """rm -rf of a saved state stops after its first entry: the marker of the outcome, or the mode of a further file.
    Returns the function that removes the fault."""
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    extra = fake.path(directory + "/extra-1")
    extra.mkdir(exist_ok=True)
    (extra / "mode").write_text("absent\n")
    stub = fake.root / "stub-bin/rm"
    stub.write_text('#!/bin/sh\nif [ "$1" = -rf ]; then case "$3" in\n'
                    '%s) /bin/rm -f -- "$3/restored" "$3/confirmed"; exit 1;;\n'
                    '%s/extra-1) /bin/rm -f -- "$3/mode"; exit 1;;\nesac; fi\nexec /bin/rm "$@"\n'
                    % ((fake.path(directory),) * 2))
    stub.chmod(0o755)
    return stub.unlink


def assert_uncleaned(record, runtime, fake, code="linux_recovery_required"):
    """The return is proven and only its cleanup failed: the record and its phase stay open, the proof on the host."""
    assert_open(record, runtime, "restored", code)
    assert record["reason"] == linux_admin.RETURNED and len(record["reason"]) <= 200
    assert journal(runtime)["restored_proven"] is True and saved_status(fake) == b"0\n"
    assert "linux_unknown" not in steps(record) and runtime.store.blocked(DEVICE) is None
    assert fake.read(NETPLAN) is None and "192.0.2.20" not in addresses(fake)


@pytest.mark.parametrize(("way", "code"), [
    ("confirmation", "linux_guard_fired"), ("verification", "linux_verification_failed"),
    ("login", "linux_login_failed")])
def test_a_return_whose_cleanup_keeps_failing_stays_open(tmp_path, runtime, fake, way, code):
    if way == "confirmation":
        fake.hooks.append((CONFIRM, lambda: fake.advance(200)))
    elif way == "verification":
        fake.update(ignore=["192.0.2.20/24"])
    else:
        fake.hooks.append((PROBE, lambda: fake.access_fault("check", "cut")))
    fake.hooks.append(("netops-cleanup", lambda: reload_fails(fake)))
    assert_uncleaned(approved(runtime, change()), runtime, fake)
    for _attempt in range(3):
        assert_uncleaned(recovered(tmp_path, fake), runtime, fake)
    fake.update(reload_fails=False)
    assert_reverted(runtime, fake, recovered(tmp_path, fake), code)
    assert planned(runtime) == "ready"


def test_a_cancellation_whose_cleanup_keeps_failing_stays_open(tmp_path, runtime, fake):
    # the guard ran before the write step; the cleanup fails in the apply and in every recovery
    fake.hooks.append(("netops-write", lambda: fake.advance(200)))
    fake.hooks.append(("netops-cleanup", lambda: reload_fails(fake)))
    assert_uncancelled(approved(runtime, change()), runtime, fake, "armed", "linux_guard_expired")
    for _attempt in range(3):
        assert_uncleaned(recovered(tmp_path, fake), runtime, fake)
    fake.update(reload_fails=False)
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "linux_interrupted_before_write")
    assert planned(runtime) == "ready"


def test_a_cancellation_that_never_ran_its_guard_stays_open(tmp_path, runtime, fake):
    # 40 s are left: the write step refuses and the removal of the armed guard fails
    fake.hooks.append(("netops-write", lambda: (fake.advance(140), reload_fails(fake))))
    assert_uncancelled(approved(runtime, change()), runtime, fake, "armed", "linux_guard_expired")
    for _attempt in range(3):
        assert_uncancelled(recovered(tmp_path, fake), runtime, fake, "armed", "linux_recovery_required")
    fake.update(reload_fails=False)
    assert_cancelled(runtime, fake, recovered(tmp_path, fake))


def test_a_confirmation_whose_cleanup_keeps_failing_stays_open(tmp_path, runtime, fake):
    fake.hooks.append((CONFIRM, lambda: reload_fails(fake)))
    assert_open(approved(runtime, change()), runtime, "confirming", "linux_recovery_required")
    for _attempt in range(3):
        assert_open(recovered(tmp_path, fake), runtime, "confirming", "linux_recovery_required")
        assert "192.0.2.20" in addresses(fake) and runtime.store.blocked(DEVICE) is None and not fired(fake)
    fake.update(reload_fails=False)
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "confirmed" and "192.0.2.20" in addresses(fake), settled
    clean(fake)
    assert planned(runtime) == "ready"


def test_a_failed_return_whose_cleanup_keeps_failing_stays_open(tmp_path, runtime, fake):
    fake.hooks.append((PROBE, lambda: failed_return(fake)))
    fake.hooks.append(("netops-cleanup", lambda: reload_fails(fake)))
    record = approved(runtime, change())
    for _attempt in range(3):
        assert_open(record, runtime, "revert-failed", "linux_recovery_required")
        assert record["reason"] == linux_admin.UNCLEANED and saved_status(fake) == b"24\n"
        record = recovered(tmp_path, fake)
    assert_open(record, runtime, "revert-failed", "linux_recovery_required")
    fake.update(reload_fails=False)
    assert_failed(runtime, recovered(tmp_path, fake))
    clean(fake)


@pytest.mark.parametrize("result", ["reverted", "confirmed"])
def test_an_interrupted_removal_keeps_the_marker_of_the_outcome(tmp_path, runtime, fake, result):
    freed = []
    if result == "reverted":
        guard_ran_first(fake, lambda: freed.append(interrupted_removal(fake)))
    else:
        fake.hooks.append((CONFIRM, lambda: freed.append(interrupted_removal(fake))))
    phase = "restored" if result == "reverted" else "confirming"
    record = approved(runtime, change())
    for _attempt in range(3):
        assert_open(record, runtime, phase, "linux_recovery_required")
        name, = fake.staged()
        marker = "restored" if result == "reverted" else "confirmed"
        assert fake.read("/var/lib/netops-admin/%s/%s" % (name, marker)) is not None
        record = recovered(tmp_path, fake)
    assert_open(record, runtime, phase, "linux_recovery_required")
    freed[0]()
    settled = recovered(tmp_path, fake)
    assert settled["result"] == result and not fired(fake), settled
    assert ("192.0.2.20" in addresses(fake)) is (result == "confirmed")
    clean(fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("returned", [False, True], ids=["changed", "returned"])
@pytest.mark.parametrize("elapsed", [False, True], ids=["timer", "no-timer"])
def test_an_empty_status_decides_and_removes_nothing(tmp_path, runtime, fake, elapsed, returned):
    # a guard of 1.0.26 on a full disk: the marker exists, its content does not
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    if elapsed:
        for unit in fake.guard_units():
            fake.path("/etc/systemd/system/" + unit).unlink()
        shutil.rmtree(fake.path("/run/systemd/system"))
        fake.update(timers={})
    if returned:
        fake.path(NETPLAN).unlink()
        assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    (fake.path(directory) / "restored").write_text("")
    saved = sorted(item.name for item in fake.path(directory).iterdir())
    for _attempt in range(3):
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "writing", "linux_recovery_required")
        assert pending["reason"] == linux_admin.STATUS_EMPTY % directory and len(pending["reason"]) <= 200
        assert sorted(item.name for item in fake.path(directory).iterdir()) == saved
        assert runtime.store.blocked(DEVICE) is None and not fired(fake)
    fake.path(NETPLAN).unlink(missing_ok=True)
    assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
    (fake.path(directory) / "restored").write_text("0\n")
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "interrupted")
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("fault", ["write", "rename"])
def test_a_status_that_cannot_be_saved_leaves_no_marker(tmp_path, runtime, fake, fault):
    # the disk of the host is full when the guard has returned the change
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    stub = fake.root / "stub-bin/mv"
    if fault == "write":
        # a write to /dev/full fails with ENOSPC after the file was opened
        fake.path(directory + "/restored.new").symlink_to("/dev/full")
    else:
        stub.write_text('#!/bin/sh\ncase "$4" in */restored) exit 1;; esac\nexec /bin/mv "$@"\n')
        stub.chmod(0o755)
    fake.advance(200)
    assert fake.read(NETPLAN) is None and fake.guard_units() == []
    assert not [item for item in fake.path(directory).iterdir() if item.name.startswith("restored")]
    if fault == "rename":
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "writing", "linux_recovery_required")
        assert pending["reason"] == linux_admin.STUCK % ("27", directory)
        stub.unlink()
    # with free space the recovery runs the script again
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "interrupted")
    assert planned(runtime) == "ready"


def stops_at_the_directory(fake):
    """The last rm -rf of a removal deletes the marker of the outcome and stops before the directory itself."""
    name, = fake.staged()
    directory = fake.path("/var/lib/netops-admin/" + name)
    stub = fake.root / "stub-bin/rm"
    stub.write_text('#!/bin/sh\nif [ "$1" = -rf ] && [ "$3" = %s ]; then /bin/rm -rf -- "$3"/*; exit 1; fi\n'
                    'exec /bin/rm "$@"\n' % directory)
    stub.chmod(0o755)
    return directory


@pytest.mark.parametrize("stopped", [False, True], ids=["answered", "session-lost"])
@pytest.mark.parametrize("result", ["reverted", "confirmed"])
def test_a_removal_that_stops_at_the_empty_directory_is_finished(tmp_path, runtime, fake, result, stopped):
    left = []

    def interrupted():
        left.append(stops_at_the_directory(fake))
        if stopped:
            # the step runs, its answer is lost and the host stays away until the recovery
            fake.update(cut=True)
    if result == "reverted":
        guard_ran_first(fake, interrupted)
    else:
        fake.hooks.append((CONFIRM, interrupted))
    record = approved(runtime, change())
    if stopped:
        assert_open(record, runtime, "restored" if result == "reverted" else "confirming")
        assert left[0].is_dir() and list(left[0].iterdir()) == []
        fake.update(cut=False)
        record = recovered(tmp_path, fake)
    assert record["result"] == result and not fired(fake), record
    assert ("192.0.2.20" in addresses(fake)) is (result == "confirmed")
    clean(fake)
    assert runtime.store.blocked(DEVICE) is None and planned(runtime) == "ready"


def test_a_proven_return_without_its_script_names_the_way_out(tmp_path, runtime, fake):
    # an older removal deleted the marker and the script first; the rest is no proof and nothing can run
    guard_ran_first(fake, lambda: fake.update(cut=True, crash_on="daemon-reload"))
    record = approved(runtime, change())
    assert_open(record, runtime, "restored")
    fake.update(cut=False)
    directory = "/var/lib/netops-admin/" + record["change_id"]
    for name in ("restored", "restore"):
        fake.path(directory + "/" + name).unlink()
    for _attempt in range(2):
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "restored", "linux_recovery_required")
        assert pending["reason"] == linux_admin.SCRIPT_MISSING % directory
    (fake.path(directory) / "restored").write_text("0\n")
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "linux_guard_fired")
    assert planned(runtime) == "ready"


def test_a_recovery_repeated_after_a_journaled_refusal(tmp_path, runtime, fake):
    fake.kill_after = "netops-stage"
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.hooks.append((re.escape(reads.STAGED), lost))
    assert_open(recovered(tmp_path, fake), runtime, "refused", "linux_read_unavailable")
    assert_cancelled(runtime, fake, recovered(tmp_path, fake))


# --- a service that systemd does not start -----------------------------------------------------------------------------

@pytest.mark.parametrize("elapsed", [False, True])
def test_a_masked_service_is_replaced_by_the_restore_script(tmp_path, runtime, fake, elapsed):
    # the timer that could not start the service stays listed as failed, also without its unit file
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.update(masked=True)
    if elapsed:
        fake.advance(200)
        assert fake.read(NETPLAN) is not None, "nothing returned the change"
    settled = recovered(tmp_path, fake)
    assert_reverted(runtime, fake, settled, "interrupted")
    assert fake.state["timers"] == {} and confirmations(fake) == []
    assert planned(runtime) == "ready"


def test_a_change_not_verified_is_returned_without_its_service(runtime, fake):
    fake.update(ignore=["192.0.2.20/24"], masked=True)
    record = approved(runtime, change())
    assert_reverted(runtime, fake, record, "linux_verification_failed")
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("fault", ["exit 7\n", None], ids=["fails", "missing"])
def test_a_guard_that_cannot_return_the_change_names_the_way_out(tmp_path, runtime, fake, fault):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.update(masked=True)
    name, = fake.staged()
    directory = "/var/lib/netops-admin/" + name
    script = fake.path(directory + "/restore")
    original = script.read_text()
    script.write_text(fault) if fault else script.unlink()
    for _attempt in range(2):
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "writing", "linux_recovery_required")
        assert ("ended with status 7" if fault else "script is missing") in pending["reason"]
        assert ("/bin/sh %s/restore;" if fault else "write 0 to %s/restored ") % directory in pending["reason"]
        assert pending["reason"].endswith("then run admin recover")
    assert fake.read(NETPLAN) is not None and confirmations(fake) == []
    if fault:
        # the cause is removed and the script of the message is run
        script.write_text(original)
        assert fake.linux_command("sudo -n /bin/sh %s/restore" % directory)[0] == 0
    else:
        fake.path(NETPLAN).unlink()
        assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
        (fake.path(directory) / "restored").write_text("0\n")
    assert_reverted(runtime, fake, recovered(tmp_path, fake), "interrupted")
    assert planned(runtime) == "ready"


def way_out(fault, directory):
    return linux_admin.STUCK % ("7", directory) if fault else linux_admin.SCRIPT_MISSING % directory


@pytest.mark.parametrize("fault", ["exit 7\n", None], ids=["fails", "missing"])
@pytest.mark.parametrize("stopped", [False, True], ids=["apply", "recover"])
def test_the_way_out_is_named_without_the_check_account(tmp_path, runtime, fake, stopped, fault):
    # the change cut the check account and nothing on the host returns it: waiting would never end
    scripts = []

    def spoil():
        name, = fake.staged()
        script = fake.path("/var/lib/netops-admin/%s/restore" % name)
        scripts.append((script, script.read_text()))
        script.write_text(fault) if fault else script.unlink()
        fake.update(masked=True)
        fake.access_fault("check", "cut")
    if stopped:
        fake.kill_after = "netops-write"
        with pytest.raises(Killed):
            approved(runtime, change())
        spoil()
        record = recovered(tmp_path, fake)
    else:
        # the verification fails and Admin starts the guard
        fake.update(ignore=["192.0.2.20/24"])
        fake.hooks.append(("netops-fire", spoil))
        record = approved(runtime, change())
    phase = "writing" if stopped else "reverting"
    directory = "/var/lib/netops-admin/" + record["change_id"]
    for pending in (record, recovered(tmp_path, fake)):
        assert_open(pending, runtime, phase, "linux_recovery_required")
        assert pending["reason"] == way_out(fault, directory)
    assert fake.staged() == [record["change_id"]] and confirmations(fake) == []
    # the person follows the message; the return gives the check account its login back
    (script, original), = scripts
    if fault:
        script.write_text(original)
        assert fake.linux_command("sudo -n /bin/sh %s/restore" % directory)[0] == 0
    else:
        fake.path(NETPLAN).unlink()
        assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0
        (fake.path(directory) / "restored").write_text("0\n")
    fake.update(access_faults={})
    assert_reverted(runtime, fake, recovered(tmp_path, fake),
                    "interrupted" if stopped else "linux_verification_failed")
    assert planned(runtime) == "ready"


def test_the_recovery_reports_a_proven_failure_without_the_check_account(tmp_path, runtime, fake):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    failed_return(fake)
    fake.advance(200)
    assert_failed(runtime, recovered(tmp_path, fake))


def stale_helper(checker):
    raise api.Rejected(["the account helper is not verified"], reason_codes=["linux_account_helper"])


@pytest.mark.parametrize("check", [stale_helper, lambda checker: checker.run("id -un")],
                         ids=["stale-helper", "check-account-cut"])
def test_a_proven_failure_of_an_account_change_goes_before_the_check_of_the_helper(tmp_path, runtime, fake,
                                                                                   monkeypatch, check):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("local-user", "create", "testuser"))
    # someone changed the new account, so the helper refuses its return (the status of the guard is 24)
    accounts = fake.state["accounts"]
    accounts["testuser"]["gecos"] = "changed"
    fake.update(accounts=accounts)
    fake.access_fault("check", "cut")
    monkeypatch.setattr(linux_accounts, "recover_check", lambda writer, checker: check(checker))
    # while the guard has not run, the check still stops the recovery and nothing is started
    pending = recovered(tmp_path, fake)
    assert pending["result"] == "unknown" and fake.guard_units() and not fired(fake), pending
    fake.advance(200)
    assert_failed(runtime, recovered(tmp_path, fake))
    assert not fired(fake)


@pytest.mark.parametrize("table", ["local-user", "ssh-key"])
@pytest.mark.parametrize("masked", [False, True], ids=["guard-armed", "guard-cannot-start"])
def test_a_recovery_of_an_account_change_asks_for_the_access_of_the_check_account(tmp_path, runtime, fake, table,
                                                                                   masked):
    item = request("local-user", "create", "testuser")
    if table == "ssh-key":
        assert approved(runtime, item)["result"] == "confirmed"
        staged_key(fake)
        item = request("ssh-key", "create", "testuser:work")
    fake.log.clear()
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, item)
    if masked:
        # the guard elapsed and systemd did not start it: nothing returns the change by itself
        fake.update(masked=True)
        fake.advance(200)
    fake.access_fault("check", "cut")
    for _attempt in range(2):
        pending = recovered(tmp_path, fake)
        assert_open(pending, runtime, "writing", "linux_login_failed")
        assert "restore the access of the check account" in pending["reason"] and len(pending["reason"]) <= 200
        assert "run admin recover again" in pending["reason"] and "wait" not in pending["reason"]
        assert "reasons" not in pending
    # the access is back: both programs are still checked before anything starts
    fake.update(access_faults={})
    name, = fake.staged()
    script = fake.path("/var/lib/netops-admin/%s/restore" % name)
    original = script.read_text()
    fake.path(linux_accounts.HELPER).unlink()
    pending = recovered(tmp_path, fake)
    assert_open(pending, runtime, "writing", "linux_account_helper_outdated")
    assert pending["reason"] == linux_admin.UNDECIDED and linux_accounts.HELPER in pending["reasons"][0]
    assert not fired(fake)
    helper_restored(fake)
    if masked:
        script.unlink()
        pending = recovered(tmp_path, fake)
        assert pending["reason"] == linux_admin.SCRIPT_MISSING % ("/var/lib/netops-admin/" + name)
        script.write_text(original)
    assert recovered(tmp_path, fake)["result"] == "reverted"
    clean(fake)


def test_a_proven_failure_is_kept_when_its_cleanup_loses_the_session(tmp_path, runtime, fake):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    failed_return(fake)
    fake.advance(200)
    fake.hooks.append(("netops-cleanup", lambda: fake.update(cut=True)))
    pending = recovered(tmp_path, fake)
    assert pending["result"] == "unknown" and journal(runtime)["phase"] == "revert-failed", pending
    fake.update(cut=False)
    assert fake.staged() == [], "the status of the guard is gone"
    assert_failed(runtime, recovered(tmp_path, fake))


@pytest.mark.parametrize(("host", "state"), [("same", None), ("changed", None), ("timer", None), ("timer", "changed"),
                                             ("timer", "running")])
def test_a_recovery_repeated_after_a_journaled_confirmation(tmp_path, runtime, fake, host, state):
    # the confirmation ran, its answer was lost; the first recovery confirms and loses the session in its last read
    fake.kill_after = CONFIRM
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.hooks.append((re.escape(reads.STAGED), lost))
    pending = recovered(tmp_path, fake)
    assert_open(pending, runtime, "confirmed", "linux_read_unavailable")
    if host == "changed":
        fake.update(foreign_removed=[["eth1", "192.0.2.20/24"]])
    if host == "timer":
        unit = "netops-guard-%s.timer" % pending["change_id"]
        # a timer whose unit file was removed while it ran: systemd lists it as failed
        fake.update(timers={unit: {"next": None, "last": None, "enabled": False, "started": fake.clock,
                                   "failed": True}})
        if state == "changed":
            fake.update(foreign_removed=[["eth1", "192.0.2.20/24"]])
        if state == "running":
            # the service is not over: nothing is removed and nothing is decided
            fake.update(running=[unit.replace(".timer", ".service")])
            assert_open(recovered(tmp_path, fake), runtime, "confirmed", "linux_recovery_required")
            assert list(fake.state["timers"]) == [unit]
            fake.update(running=[])
    settled = recovered(tmp_path, fake)
    if "changed" in (host, state):
        assert settled["result"] == "unknown" and settled["reason_codes"] == ["linux_recovery_unverified"], settled
        assert runtime.store.blocked(DEVICE) is not None
    else:
        assert settled["result"] == "confirmed", settled
        assert "192.0.2.20" in addresses(fake) and runtime.store.blocked(DEVICE) is None
        clean(fake)
        assert planned(runtime) == "ready"
    assert fake.state["timers"] == {}
    assert len(confirmations(fake)) == 1, "without its marker the confirmation is not sent again"


# --- a state the check account cannot read ----------------------------------------------------------------------------

READS = {
    "ntp-server": ("192.0.2.123", re.escape(ntp_io.NTP_SERVERS)), "syslog-host": ("192.0.2.50", " -o /dev/stdout"),
    "ip-address": (KEY, re.escape(reads.ADDRESSES)), "vlan": ("eth2.30", "sha256sum"),
    "local-user": ("testuser", "netops-linux-verify verify"),
}


def assert_unread(record, runtime, fake, phase):
    assert_open(record, runtime, phase, "linux_recovery_required")
    assert record["reason"] == linux_admin.UNREAD and len(record["reason"]) <= 200
    assert runtime.store.blocked(DEVICE) is None
    with pytest.raises(Rejected) as refused:
        planned(runtime)
    assert refused.value.reason_codes == ["linux_recovery_required"]


@pytest.mark.parametrize("table", READS)
def test_a_return_the_check_account_cannot_read_stays_open(tmp_path, runtime, fake, monkeypatch, table):
    key, pattern = READS[table]
    item = request(table, "create", key)
    preview = execute.preview(runtime, DEVICE, item)
    switch = unreadable(monkeypatch, fake, pattern, broken=False)
    # the read fails after the write, so the guard returns the change and that return cannot be read either
    fake.hooks.append(("netops-write", lambda: switch(True)))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    for pending in (record, recovered(tmp_path, fake)):
        assert_unread(pending, runtime, fake, "reverting")
        # the proof of the return stays on the host
        assert fake.guard_units() == [] and fake.staged() == [record["change_id"]]
        assert fake.read("/var/lib/netops-admin/%s/restored" % record["change_id"]) == b"0\n"
    switch(False)
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "reverted" and settled["reason_codes"] == ["linux_verification_failed"], settled
    clean(fake)
    assert planned(runtime) == "ready"


@pytest.mark.parametrize("table", READS)
def test_a_confirmation_the_check_account_cannot_read_stays_open(tmp_path, runtime, fake, monkeypatch, table):
    key, pattern = READS[table]
    item = request(table, "create", key)
    preview = execute.preview(runtime, DEVICE, item)
    switch = unreadable(monkeypatch, fake, pattern, broken=False)
    fake.hooks.append(("^sudo .*" + CONFIRM, lambda: switch(True)))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    for pending in (record, recovered(tmp_path, fake)):
        assert_unread(pending, runtime, fake, "confirming")
        clean(fake)
    switch(False)
    assert recovered(tmp_path, fake)["result"] == "confirmed"
    assert runtime.store.blocked(DEVICE) is None and runtime.store.running(DEVICE) == []


def test_a_return_that_reads_as_another_state_is_unknown(tmp_path, runtime, fake):
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, change())
    fake.advance(200)
    assert fake.read(NETPLAN) is None, "the guard returned the change"
    fake.path(NETPLAN).write_text("network: {version: 2}\n")
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "unknown" and settled["reason_codes"] == ["linux_recovery_unverified"], settled
    assert runtime.store.blocked(DEVICE) is not None and runtime.store.running(DEVICE) == []


class CheckAccount:
    """The answers of the check account by a part of the command; anything else reads an absent file."""

    def __init__(self, **answers):
        self.answers = answers

    def run(self, command):
        return next((answer for part, answer in self.answers.items() if part in command), (0, "absent\n", ""))


@pytest.mark.parametrize(("answers", "read"), [
    # chrony answers that it does not run; the rest of its reads fail
    ({"is": (3, "inactive\n", "")}, False), ({"is": (4, "", "")}, None),
    ({"is": (0, "active\n", ""), "chronyd": (1, "", "")}, None),
    ({"is": (0, "active\n", ""), "chronyd": (0, "server 192.0.2.1\n", "")}, True),
    ({"is": (0, "active\n", ""), "chronyd": (0, "server 192.0.2.123\n", "")}, False),
    ({"test": (4, "", "")}, None), ({"test": (0, "0" * 64 + "  file\n", "")}, False)])
def test_a_failed_read_is_no_other_state(answers, read):
    expect = {"kind": "ntp", "server": "192.0.2.123", "service": "chrony", "unit": "chrony.service", "present": False}
    check = linux_admin.checker_for(CheckAccount(**answers), "/etc/chrony/conf.d/90-netops.conf")
    assert check(expect, None) is read


@pytest.mark.parametrize(("answer", "read"), [
    ((1, "", "Operation not permitted"), None), ((0, '{"nftables": []}', ""), False)])
def test_a_foreign_firewall_table_is_another_state(answer, read):
    check = linux_admin.checker_for(CheckAccount(**{"list table": answer}), "/etc/nftables.d/rules")
    assert check({"kind": "nftables", "rules": {}}, None) is read


# --- every phase of the journal with every saved state -----------------------------------------------------------------

BEFORE_WRITE = ("prepared", "staging", "armed", "refused")
UNDECIDED = ("writing", "reloaded", "login_verified", "reverting", "awaiting_expiry", "unknown")
CONFIRMING = ("confirming", "confirmed")
RETURNED = ("restored", "reverted")
SAVED = ("missing", "empty", "no marker", "confirmed", "restored 0", "restored 24", "restored empty")
# the result of admin recover, the same with and without the timer; "open": the change stays open with that text
OUTCOMES = {
    BEFORE_WRITE: ("rejected", "rejected", "rejected", "rejected", "reverted", "revert-failed", "open"),
    UNDECIDED: ("unknown", "unknown", "reverted", "confirmed", "reverted", "revert-failed", "open"),
    CONFIRMING: ("confirmed", "confirmed", "reverted", "confirmed", "reverted", "revert-failed", "open"),
    RETURNED: ("reverted", "reverted", "reverted", "open", "reverted", "revert-failed", "open"),
    ("revert-failed",): ("revert-failed",) * 7,
}
TEXTS = {"confirmed": "CONTRADICTED", "restored empty": "STATUS_EMPTY"}


@pytest.fixture(scope="module")
def interrupted(enrolled, tmp_path_factory):
    """One change whose Admin was stopped after the write; every case gets its own copy."""
    base = tmp_path_factory.mktemp("interrupted")
    for name in ("state", "audit"):
        copy_tree(enrolled[0] / name, base / name)
    host = FakeLinux.copy(enrolled[1], base / "device")
    with pytest.MonkeyPatch.context() as patch:
        # the defaults that conftest.py gives every test, for this module fixture
        patch.setitem(gate._FALLBACK, "input", gate.Input(document=dict(WARN_MODES)))
        patch.setattr(approval, "DEFAULT", approval.OFF)
        host.install(patch)
        host.kill_after = "netops-write"
        with pytest.raises(Killed):
            approved(make_runtime(base, host), change())
    return base, host


def returned_by_hand(fake):
    fake.path(NETPLAN).unlink(missing_ok=True)
    assert fake.linux_command("sudo -n /usr/sbin/netplan apply")[0] == 0


@pytest.mark.parametrize("timer", [True, False], ids=["timer", "no-timer"])
@pytest.mark.parametrize(("phase", "saved", "result", "readable"), [
    (phase, saved, result, readable) for phases_, results in OUTCOMES.items() for phase in phases_
    for saved, result in zip(SAVED, results, strict=True)
    # a failed return and the open cases are decided without a read of the check account
    for readable in ((True, False) if result in ("rejected", "reverted", "confirmed", "unknown") else (True,))])
def test_a_recovery_of_every_phase_and_saved_state(tmp_path, monkeypatch, interrupted, phase, saved, result, readable,
                                                   timer):
    base, template = interrupted
    for name in ("state", "audit"):
        copy_tree(base / name, tmp_path / name)
    fake = FakeLinux.copy(template, tmp_path / "device")
    fake.install(monkeypatch)
    runtime = make_runtime(tmp_path, fake)
    record, = runtime.store.running(DEVICE)
    record["linux_transaction"].update(phase=phase, restored_proven=phase in RETURNED)
    runtime.store.save(record)
    directory = "/var/lib/netops-admin/" + record["change_id"]
    state_directory = fake.path(directory)
    if saved in ("missing", "empty"):
        shutil.rmtree(state_directory)
        if saved == "empty":
            state_directory.mkdir()
    elif saved != "no marker":
        marker, _space, content = saved.partition(" ")
        (state_directory / marker).write_text({"confirmed": "1\n", "restored": content + "\n"}[marker]
                                              if content != "empty" else "")
    if not timer:
        for unit in fake.guard_units():
            fake.path("/etc/systemd/system/" + unit).unlink()
        shutil.rmtree(fake.path("/run/systemd/system"))
        fake.update(timers={})
    if (phase in BEFORE_WRITE or saved == "restored 0"
            or phase in RETURNED and saved in ("missing", "empty")):
        returned_by_hand(fake)
    switch = unreadable(monkeypatch, fake, re.escape(reads.ADDRESSES), broken=not readable)
    settled = recovered(tmp_path, fake)
    if not readable and result != "unknown":
        # nothing is decided and the proof stays, on the host or in the journal; then the read works again
        for pending in (settled, recovered(tmp_path, fake)):
            assert pending["status"] == "running" and pending["result"] == "unknown", pending
            assert pending["reason"] == linux_admin.UNREAD and pending["reason_codes"] == ["linux_recovery_required"]
            assert runtime.store.blocked(DEVICE) is None
            assert (fake.read(directory + "/restored") == b"0\n") is (
                result == "reverted" and saved in ("no marker", "restored 0"))
        switch(False)
        settled = recovered(tmp_path, fake)
    if result == "open":
        for pending in (settled, recovered(tmp_path, fake)):
            assert pending["status"] == "running" and pending["result"] == "unknown", pending
            assert pending["reason"] == getattr(linux_admin, TEXTS[saved]) % directory and len(pending["reason"]) <= 200
            assert state_directory.is_dir() and (state_directory / "restore").exists(), "nothing was removed"
            assert runtime.store.blocked(DEVICE) is None
        # the step of the message leads to the end
        returned_by_hand(fake)
        (state_directory / "restored").write_text("0\n")
        settled, result = recovered(tmp_path, fake), "reverted"
    assert settled["status"] == "finished" and settled["result"] == result, settled
    assert runtime.store.running(DEVICE) == []
    if result in ("confirmed", "reverted", "rejected"):
        assert ("192.0.2.20" in addresses(fake)) is (result == "confirmed")
        assert runtime.store.blocked(DEVICE) is None
    else:
        assert runtime.store.blocked(DEVICE) is not None
    clean(fake)
    assert fake.state["timers"] == {}


@pytest.mark.parametrize("saved", ["missing", "empty"])
def test_a_failed_return_whose_saved_key_is_gone_names_no_directory(tmp_path, runtime, fake, saved):
    # the record has the fingerprint of the key alone, and somebody removed the saved state
    user, key = "testuser", "testuser:work"
    approved(runtime, request("local-user", "create", user))
    staged_key(fake)
    assert approved(runtime, request("ssh-key", "create", key))["result"] == "confirmed"
    fake.kill_after = "netops-write"
    with pytest.raises(Killed):
        approved(runtime, request("ssh-key", "delete", key, endpoint_impact=key))
    record, = runtime.store.running(DEVICE)
    record["linux_transaction"]["phase"] = "revert-failed"
    runtime.store.save(record)
    directory = fake.path("/var/lib/netops-admin/" + record["change_id"])
    shutil.rmtree(directory)
    if saved == "empty":
        directory.mkdir()
    settled = recovered(tmp_path, fake)
    assert settled["result"] == "revert-failed" and settled["reason"] == linux_admin.GONE, settled
    clean(fake)
