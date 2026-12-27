"""admin recover on Junos commits the inverse of an interrupted change at once while its own timer is still pending."""
import datetime

import pytest

from approved_apply import approved_apply
from fake_junos import FakeJunos
from test_junos import NAME, make_runtime, request, steps

from netops_admin import audit, execute, plugin_host

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")

BASE = datetime.datetime(2026, 12, 1, 12, 0, 0)


class Killed(BaseException):
    pass


def changes_port(block):
    return any(line.startswith("set interfaces ") for line in block)


class Lone(FakeJunos):
    """The switch without the console login that the measured session list holds."""

    console = False

    def query(self, command):
        text = super().query(command)
        if command != exec_junos.QUERY_USERS or self.console:
            return text
        rows = text.split("\n")
        return "\n".join(rows[:next(index for index, row in enumerate(rows) if row.startswith("USER")) + 1]) + "\n"


def interrupted(tmp_path, monkeypatch, *, restart_read):
    """A change killed right after its commit, before or after Admin read the timer that the commit restarted."""
    device = Lone()
    runtime = make_runtime(tmp_path, device)
    monkeypatch.setattr(audit, "now_utc", lambda: (
        BASE + datetime.timedelta(seconds=int(device.uptime))).strftime("%Y-%m-%dT%H:%M:%SZ"))
    before = list(device.lines)

    def kill(fake, block):
        if changes_port(block):
            fake.on_apply = None
            if restart_read:
                fake.check_unreadable = True
            else:
                fake.apply(block, exec_junos.prompt_spec(fake.hostname))
                raise Killed()

    check = device.check_query

    def killed_check(command):
        if device.check_unreadable:
            device.check_unreadable = False
            raise Killed()
        return check(command)

    device.on_apply, device.check_query = kill, killed_check
    with pytest.raises(Killed):
        approved_apply(runtime, NAME, request())
    assert device.lines != before and device.pending()
    return device, runtime, before


def reverting(device):
    return [block for block in device.applied_blocks if any(line.endswith('-revert"') for line in block)]


@pytest.mark.parametrize("restart_read", [False, True])
def test_recover_returns_an_interrupted_change_at_once(tmp_path, monkeypatch, restart_read):
    device, runtime, before = interrupted(tmp_path, monkeypatch, restart_read=restart_read)
    started = device.uptime
    [record] = execute.recover(runtime, NAME)
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_done" in steps(record) and device.lines == before
    # only the commit of the inverse takes time; it is a plain commit and leaves no rollback pending
    assert device.uptime - started <= device.commit_seconds
    [block] = reverting(device)
    assert not any(line.startswith("commit confirmed") for line in block)
    assert not device.pending() and not any(item["pending"] for item in device.history)
    device.advance(3600)
    assert device.lines == before


@pytest.mark.parametrize("obstacle", ["foreign session", "little time"])
def test_recover_waits_for_the_rollback_of_the_device(tmp_path, monkeypatch, obstacle):
    device, runtime, before = interrupted(tmp_path, monkeypatch, restart_read=True)
    if obstacle == "foreign session":
        device.console = True
    else:
        device.advance(600 - exec_junos.REVERT_NOW_SECONDS)
    [record] = execute.recover(runtime, NAME)
    assert (record["result"], record["reason"]) == ("reverted", "interrupted"), record["steps"]
    assert "revert_now_start" not in steps(record) and not reverting(device)
    assert (device.history[0]["user"], device.history[0]["via"]) == ("root", "other")
    assert device.lines == before and not device.pending()
