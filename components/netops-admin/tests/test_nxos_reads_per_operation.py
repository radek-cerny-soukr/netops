"""The logins and the slow reads of one NX-OS operation. The simulated switch refuses every read over the budget."""
from collections import Counter

import pytest

from netops_admin import execute, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core import registry, session, ssh
from netops_core.api import Family
from netops_core.firmware_warnings import with_firmware_warnings
from fake_nxos import FIRMWARE, FakeNxos
from test_junos_ssh_connections import wire
from test_nxos import make_runtime, request

exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
exec_module = registry.layer(Family.CISCO, "adapter.exec_nxos")

# answer times on a Nexus 9000v: show version 5 s, the rollback patch 3-4 s, show running-config diff 2-3 s, the whole
# configuration 1-1.4 s and its scheduler section 0.2-0.4 s
PREVIEW = {"show running-config": 1, "show version": 0, "show feature": 0, "show running-config diff": 1,
           "show diff rollback-patch": 0, "show running-config scheduler": 1, "dir bootflash:": 1,
           "show checkpoint summary user": 1}
CHANGE = {"show running-config": 5, "show version": 0, "show feature": 0, "show running-config diff": 2,
          "show diff rollback-patch": 1, "show running-config scheduler": 5, "dir bootflash:": 5,
          "show checkpoint summary user": 1}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "nxos")
    device, budget = transport.device, Counter()
    monkeypatch.setattr(exec_module, "PAUSE", device.advance)

    def spend(_device, command):
        for read in (command, " ".join(command.split()[:3])):
            if read in budget:
                budget[read] -= 1
                if budget[read] < 0:
                    raise AccessError("one more read: " + command)
                break

    device.on_query = spend

    def operation(allowed, run):
        budget.clear()
        budget.update(allowed)
        answer = run()
        # the budgets are exact, so an unused read shows a test that no longer guards anything
        return answer, transport.count()[0], {read: left for read, left in budget.items() if left}

    return runtime, name, item, operation


def test_the_file_lists_of_a_change_use_the_kept_session(tmp_path, monkeypatch):
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "nxos")
    channels, run = [], transport.run
    monkeypatch.setattr(transport, "run", lambda args, **kwargs: channels.append(args[-1]) or run(args, **kwargs))
    monkeypatch.setattr(ssh, "_capped_runner", lambda *_args, **_kwargs: transport.run)
    preview = execute.preview(runtime, name, item)
    channels.clear()
    change = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert change["result"] == "confirmed" and "dir bootflash:" not in channels, channels


def test_a_change_keeps_one_session_and_the_check_account_needs_none(tmp_path, monkeypatch):
    """One kept session of the write account before the change and one after it; the list of sessions logs none out."""
    runtime, name, item, transport = wire(tmp_path, monkeypatch, "nxos")
    logins, shell = [], transport.shell
    monkeypatch.setattr(session, "Session", lambda *args, **kwargs: logins.append(args[3].login) or shell(*args, **kwargs))
    preview = execute.preview(runtime, name, item)
    assert logins == ["netops-admin"], logins
    logins.clear()
    change = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert change["result"] == "confirmed" and logins == ["netops-admin"] * 2, logins


@pytest.mark.parametrize("answer", ["", "       4096    Nov 09 01:40:12 2026  .rpmstore/\n"])
def test_a_file_list_without_its_end_is_unreadable(answer):
    device = FakeNxos()
    device.query = lambda _command: answer
    with pytest.raises(Rejected, match="complete list of bootflash files"):
        exec_nxos._files(device)


def test_a_change_and_its_undo_stay_within_the_budget(lab):
    runtime, name, item, operation = lab
    preview, logins, left = operation(PREVIEW, lambda: execute.preview(runtime, name, item))
    assert (preview["result"], logins, left) == ("ready", 2, {}), preview
    change, logins, left = operation(CHANGE, lambda: execute.apply(
        runtime, name, item, expected_plan_sha256=preview["plan_sha256"]))
    assert (change["result"], logins, left) == ("confirmed", 4, {}), change["steps"]
    preview, logins, left = operation(PREVIEW, lambda: execute.preview_undo(
        runtime, change["change_id"], "restore", issue=True))
    assert (preview["result"], logins, left) == ("ready", 2, {}), preview
    undone, logins, left = operation(CHANGE, lambda: execute.undo(
        runtime, change["change_id"], "restore", preview["plan_sha256"]))
    assert (undone["result"], logins, left) == ("confirmed", 4, {}), undone["steps"]


@pytest.mark.parametrize("release", [FIRMWARE, "10.3(4a)"])
def test_an_untested_release_is_reported_without_show_version(tmp_path, release):
    device = FakeNxos()
    device.body = [line.replace(FIRMWARE, release) if line.startswith("version ") else line for line in device.body]
    device.saved = device._config()
    runtime = make_runtime(tmp_path, device, firmware=release)
    answer = with_firmware_warnings(execute.preview)(runtime, "lab-nxos", request())
    warned = [(item["code"], item["platform"], item["device_version"]) for item in answer.get("warnings", ())]
    assert warned == ([] if release == FIRMWARE else [("firmware_untested", "cisco_nxos", release)])
    assert "show version" not in device.queries


def test_only_the_rollback_line_has_a_longer_reply_budget():
    from netops_core.session_steps import LINE_TIMEOUT_SECONDS, _line_seconds

    spec = exec_nxos.prompt_spec("switch")
    assert _line_seconds(spec, "show running-config") == LINE_TIMEOUT_SECONDS
    assert LINE_TIMEOUT_SECONDS < _line_seconds(spec, exec_nxos.rollback_line("netops-example")) < exec_nxos.REVERT_NOW_SECONDS
