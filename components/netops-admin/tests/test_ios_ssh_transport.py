"""Cisco IOS and IOS XE Admin reads over a transport that the device closes after the first exec channel (1.0.18).

The live role matrix D1 (2026-12-07) measured that IOSv 15.9(3)M12, IOSvL2 15.2(20200924:215240), IOL XE and
IOL-L2 XE 17.18.2 close the SSH transport after the end of the first exec channel; IOSvL2 does so up to a second
later, so a second channel through an OpenSSH ControlMaster raced the closing transport and failed (exit 255, "the
device closed the connection"). An operation therefore keeps one interactive session per account for its reads and
writes. The fake transport below runs the real Admin access, including the real write path ``DeviceAccess.apply``; only
the ``ssh`` process and the interactive SSH terminal of the device (IosTerminal: the CLI of FakeIos line by line) are
simulated.
"""
from pathlib import Path
import subprocess

import pytest

from approved_apply import approved_apply
from fake_ios import FakeIos
from test_ios import make_runtime as ios_runtime, request as ios_request
from test_junos_ssh_connections import MATCH, Transport, series, wire

from netops_admin import access, enrollment, execute, readiness
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core import session
from netops_core.plugins.cs.adapter import exec_ios, family_cisco_device_access

NODES = ("iosv", "iosvl2", "iolxe", "iolxe-l2")
FIXTURES = Path(__file__).parent / "fixtures"
CLOSED = "Connection closed by 192.0.2.51 port 22\n"
CLOSED_DETAIL = "query failed: ssh to 192.0.2.51 failed; the device closed the connection"


class IosTerminal:
    """The interactive SSH terminal of one account: the login prompt, then per line the echo, the answer of the FakeIos
    CLI and the prompt. ``drop_after(line)`` true ends the transport after the device took the line, before its answer
    and prompt reach the client (the client then reads EOF)."""

    def __init__(self, transport, login):
        self.transport, self.device, self.login = transport, transport.device, login
        self.mode, self.block, self.closed = ["exec"], [], False
        self.pending = ("\r\n" + self.prompt()).encode()
        self.device._fire()

    def prompt(self):
        mode = "" if self.mode[0] == "exec" else "(config)"
        return self.device.hostname + mode + ("#" if self.login == self.device.credential.login else ">")

    def __enter__(self):
        return self

    def __exit__(self, *_exc_info):
        self.close()
        return False

    def close(self):
        if self.mode[0] != "exec":
            # the end of the session ends the configuration mode (the revert timer starts as after "end")
            self.device._line("end", self.mode)
            self.mode = ["exec"]
        self.written()

    def written(self):
        if self.block:
            self.device.applied_blocks.append(list(self.block))
            self.transport.written_commands.append(list(self.block))
            self.transport.writes.append(len(self.transport.events))
            self.block.clear()

    def discard(self, data):
        return len(data)

    def send(self, line):
        if self.closed:
            raise session.SessionError("the SSH session ended", code="disconnected")
        if line.startswith(("!netops-", "terminal ")):
            if self.mode[0] == "exec":
                self.written()
            answer = ""
        elif line.startswith("show ") and self.mode[0] == "exec":
            if self.transport.fail_query(line):
                self.closed = True
                return
            answer = self.transport.answer(self.login, line, interactive=True)[1]
        else:
            assert self.login == self.device.credential.login
            self.block.append(line)
            self.transport.received.append(line)
            self.device.sent_lines.append(line)
            answer = self.device._line(line, self.mode)
            if self.device.line_seconds:
                self.device.advance(self.device.line_seconds)
            if self.transport.drop_after(line):
                self.closed = True
                self.pending += (line + "\r\n").encode()
                return
        body = answer.replace("\n", "\r\n") + "\r\n" if answer else ""
        self.pending += ("%s\r\n%s%s" % (line, body, self.prompt())).encode()

    def expect(self, patterns, _seconds, **_options):
        found = MATCH(None, self.pending, patterns)
        if found is None:
            if self.closed:
                raise session.SessionError("Connection to 192.0.2.51 closed by remote host.", code="disconnected",
                                           final="Connection to 192.0.2.51 closed by remote host.")
            raise AssertionError("the terminal does not show %r in %r" % (patterns, self.pending))
        index, end = found
        data, self.pending = self.pending[:end], self.pending[end:]
        return index, data


class ClosingTransport(Transport):
    """A master connection serves its first exec channel; after it the device closes the transport. The control
    socket still answers ``ssh -O check`` for a moment (IOSvL2), and a further channel through it fails. Writes go
    through the real ``DeviceAccess.apply`` into an IosTerminal."""

    def __init__(self, monkeypatch, device):
        super().__init__(monkeypatch, device, "ios")
        self.served = set()
        self.calls = []
        self.late_channels = 0
        self.received = []
        self.drop_after = lambda _line: False

    def run(self, args, **kwargs):
        self.calls.append(list(args))
        if "-S" in args:
            path = Path(args[args.index("-S") + 1])
            if "ControlMaster=yes" not in args and path in self.served:
                self.late_channels += 1
                self.channels.append(args[args.index("-p") + 2].split("@", 1)[0])
                Path(args[args.index("-E") + 1]).write_text(CLOSED)
                return subprocess.CompletedProcess(args, 255, b"", b"")
        result = super().run(args, **kwargs)
        if "ControlMaster=yes" in args:
            self.served.add(Path(args[args.index("-S") + 1]))
        return result

    def shell(self, address, port, _login, credential, key, *, legacy_ssh, timeout_seconds, session=None,
              keepalive=False):
        assert session is None
        self.connect(credential.login, [])
        return IosTerminal(self, credential.login)

    def multiplexed(self):
        return [call for call in self.calls if "-S" in call]


# the measured VLAN listing of the switch images (the snapshot of a switch adds it, access.DeviceAccess.snapshot)
VLAN_BRIEF = {
    "iosvl2": FIXTURES / "ios_ios_static_routing" / "iosvl2" / "admin-show-vlan-brief__baseline.txt",
    "iolxe-l2": FIXTURES / "ios_xe_switchports" / "vlan-brief-before.txt",
}


def closing_wire(tmp_path, monkeypatch, node, **fields):
    device = FakeIos(node)
    if node in VLAN_BRIEF:
        device.query_override["show vlan brief"] = VLAN_BRIEF[node].read_text(encoding="utf-8")
    runtime, name, item, _ = wire(tmp_path, monkeypatch, "ios", device, **fields)
    transport = ClosingTransport(monkeypatch, device)
    # the production access with its own interactive write path (wire() replaces DeviceAccess.apply)
    runtime.access_factory = access.DeviceAccess
    return runtime, name, item, transport


@pytest.mark.parametrize("node", NODES)
def test_doctor_is_ready_when_the_device_closes_the_transport_after_each_channel(tmp_path, monkeypatch, node):
    runtime, name, _, transport = closing_wire(tmp_path, monkeypatch, node)
    report = readiness.doctor(runtime, name)
    statuses = {item["check"]: item["status"] for item in report["checks"]}
    # the fixture configures no notification, which no check requires; every check passes
    assert set(statuses.values()) == {"ok"}, report
    assert transport.late_channels == 0 and transport.multiplexed() == []
    new, channels, probes = transport.count()
    assert new == channels == 2 and probes == 0


@pytest.mark.parametrize("node", NODES)
def test_preview_apply_and_undo_keep_one_session_per_account_and_write_once(tmp_path, monkeypatch, node):
    runtime, name, item, transport = closing_wire(tmp_path, monkeypatch, node)
    before = transport.device.snapshot()
    counts = series(runtime, name, item, transport.count)
    assert transport.device.snapshot() == before
    assert transport.late_channels == 0 and transport.multiplexed() == []
    # two accounts, and both again in new sessions after the change
    assert counts == {"preview": (2, 2, 0), "apply": (4, 4, 0), "undo_preview": (2, 2, 0), "undo": (4, 4, 0)}
    change = "description netops-c45-test"
    assert sum(any(line.strip() == change for line in lines) for lines in transport.written_commands) == 1, \
        transport.written_commands


@pytest.mark.parametrize("node", NODES)
def test_a_transport_lost_after_the_device_took_the_write_line_is_not_written_again(tmp_path, monkeypatch, node):
    # the real DeviceAccess.apply sends the change; the device takes the line, then the transport ends before the
    # answer and the prompt reach Admin. Admin must not send the line again (no retry): the revert timer of the same
    # session returns the device to the state before the change.
    runtime, name, item, transport = closing_wire(tmp_path, monkeypatch, node)
    before = transport.device.snapshot()
    preview = execute.preview(runtime, name, item)
    assert preview["result"] == "ready", preview
    change = "description netops-c45-test"
    transport.drop_after = lambda line: line.strip() == change
    result = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert transport.received.count(change) == 1, transport.received
    assert sum(line.strip() == change for lines in transport.written_commands for line in lines) == 1
    assert result["result"] == "reverted", (result["result"], result.get("reason"), result["steps"])
    assert transport.device.snapshot() == before and transport.device.timer is None
    assert transport.late_channels == 0 and transport.multiplexed() == []


@pytest.mark.parametrize("node", ("iosvl2", "iolxe-l2"))
def test_enrollment_is_valid_when_the_device_closes_the_transport_after_each_channel(tmp_path, monkeypatch, node):
    runtime, name, _, transport = closing_wire(tmp_path, monkeypatch, node)
    runtime.notifier = lambda record: "sent"
    runtime.store.clear_enrollment(name)
    record = enrollment.run(runtime, name, transport.device.port)
    assert record["result"] == "reverted" and record.get("enrollment") == "valid", record["steps"]
    assert transport.late_channels == 0 and transport.multiplexed() == []


def test_postcheck_failure_keeps_the_error_text_in_the_journal_and_status(tmp_path, monkeypatch):
    runtime, name, item, transport = closing_wire(tmp_path, monkeypatch, "iosvl2")
    before = transport.device.snapshot()
    preview = execute.preview(runtime, name, item)
    assert preview["result"] == "ready", preview
    closed = []

    def close_after_write(command):
        if (command == family_cisco_device_access.IOS_SNAPSHOT and not closed
                and any("description netops-c45-test" in line for lines in transport.written_commands for line in lines)):
            closed.append(command)
            return CLOSED.encode()
        return b""

    transport.fail_query = close_after_write
    result = execute.apply(runtime, name, item, expected_plan_sha256=preview["plan_sha256"])
    assert closed and result["result"] == "reverted", result
    assert transport.device.snapshot() == before
    failed = [step for step in result["steps"] if step["step"] == "postcheck_failed"]
    assert [step["detail"] for step in failed] == ["AccessError: " + CLOSED_DETAIL]
    record = runtime.store.operation(result["change_id"])
    assert execute.status_record(runtime, record)["steps"] == record["steps"]
    audited = Path(runtime.config.audit_file).read_text(encoding="utf-8")
    assert "AccessError: " + CLOSED_DETAIL in audited


def test_error_detail_is_redacted_and_cut_like_a_change_failure():
    refused = access.AccessError("interactive login failed: unexpected answer\r\npassword: Qz9SecretValue")
    detail = execute._error_detail({"platform": "ios"}, refused, "AccessError")
    assert detail == "AccessError: interactive login failed: unexpected answer password: [REDACTED]"
    long = execute._error_detail({"platform": "ios"}, access.AccessError("query failed: " + "x" * 400), "AccessError")
    assert len(long) == execute.FAILURE_DETAIL_LIMIT and long.endswith("...")
    assert execute._error_detail({"platform": "ios"}, RuntimeError("private"), "RuntimeError") == "RuntimeError"


def test_doctor_preview_apply_and_undo_refuse_a_privilege_15_check_account_with_one_code(tmp_path):
    device = FakeIos("iosv")
    device.check_privilege = 15
    runtime = ios_runtime(tmp_path / "a", device)
    report = readiness.doctor(runtime, "lab-ios")
    check = next(item for item in report["checks"] if item["check"] == "check account")
    assert check["status"] == "refused" and check["reason_codes"] == [exec_ios.CHECK_ACCOUNT_PRIVILEGE]
    assert not report["ready"]
    refused = execute.preview(runtime, "lab-ios", ios_request(device))
    assert refused["result"] == "rejected" and refused["reason_codes"] == [exec_ios.CHECK_ACCOUNT_PRIVILEGE], refused

    device = FakeIos("iosv")
    runtime = ios_runtime(tmp_path / "b", device)
    preview = execute.preview(runtime, "lab-ios", ios_request(device))
    assert preview["result"] == "ready", preview
    device.check_privilege = 15
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab-ios", ios_request(device), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == [exec_ios.CHECK_ACCOUNT_PRIVILEGE] and device.applied_blocks == []

    device = FakeIos("iosv")
    runtime = ios_runtime(tmp_path / "c", device)
    applied = approved_apply(runtime, "lab-ios", ios_request(device))
    assert applied["result"] == "confirmed", applied
    device.check_privilege = 15
    refused = execute.preview_undo(runtime, applied["change_id"], "restore", issue=True)
    assert refused["result"] == "rejected" and refused["reason_codes"] == [exec_ios.CHECK_ACCOUNT_PRIVILEGE], refused


def test_an_unreadable_check_account_privilege_refuses_doctor_preview_and_apply_with_one_code(tmp_path):
    # only show privilege of the check account fails; every other read works. Admin does not write without a known
    # privilege below 15 (fail closed), with the reason code of doctor
    def unreadable(_device, command):
        if command == exec_ios.QUERY_PRIVILEGE and failing:
            raise AccessError("query failed: ssh to 192.0.2.51 failed with exit code 255; the device closed the connection")

    failing = [True]
    device = FakeIos("iosv")
    device.on_check_query = unreadable
    runtime = ios_runtime(tmp_path / "a", device)
    report = readiness.doctor(runtime, "lab-ios")
    check = next(item for item in report["checks"] if item["check"] == "check account")
    assert check["status"] == "refused" and check["reason_codes"] == [exec_ios.CHECK_ACCOUNT_PRIVILEGE], check
    assert "could not be read" in check["detail"] and "the device closed the connection" in check["detail"]
    refused = execute.preview(runtime, "lab-ios", ios_request(device))
    assert refused["result"] == "rejected" and refused["reason_codes"] == [exec_ios.CHECK_ACCOUNT_PRIVILEGE], refused
    assert device.applied_blocks == []

    failing.clear()
    device = FakeIos("iosv")
    device.on_check_query = unreadable
    runtime = ios_runtime(tmp_path / "b", device)
    preview = execute.preview(runtime, "lab-ios", ios_request(device))
    assert preview["result"] == "ready", preview
    failing.append(True)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab-ios", ios_request(device), expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == [exec_ios.CHECK_ACCOUNT_PRIVILEGE] and device.applied_blocks == []
    assert device.check_queries.count(exec_ios.QUERY_PRIVILEGE) >= 2 and device.sent_lines == []
