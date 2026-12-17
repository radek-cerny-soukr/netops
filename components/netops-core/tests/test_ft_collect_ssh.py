"""FortiOS SSH collection and the Core SSH argument checks.

Expected values are pinned literals (texts, digests, requests and events of the 1.0.23 Auditor
collector). The host services Snapshot, ChannelEvent, finished, moment and ssh_failure, and the role
helpers read_exec, auxiliary_visibility and described, are a local stand-in with the same contract.
"""
import hashlib
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from netops_core import hostkey, rules, ssh, transport_ssh as tssh
from netops_core.api import CollectError
from netops_core.plugins.ft.audit import collect_ssh, fortios_audit
from netops_core.session import SessionError

CONFIG = (
    "#config-version=FGT60F-7.4.3-FW-build2573-240101:opmode=0:vdom=0:user=admin\n"
    'config system global\n    set hostname "fw1"\nend\n'
)
CONFIG_SHA = "f45a16f5f15deb0fb3be998351217b899a191fcc911e601d2d28fe3c05fb4a8b"
EMPTY = hashlib.sha256(b"").hexdigest()
SOURCE = "admin@fw.example"
MOMENT = "%Y-%m-%dT%H:%M:%SZ"
CONNECT = 20.0
SECRET = "TEST_SECRET_4c7e1a"
# Every command of a FortiOS read, in the order the collector sends them (pinned independently of fortios_audit).
FORTIOS_COMMANDS = (
    "get system status", "get system console", "show", "show system admin", "show log syslogd setting",
    "show full-configuration system admin", "show full-configuration system global",
    "show full-configuration system interface", "show full-configuration system snmp sysinfo",
    "show full-configuration system snmp user", "show full-configuration system ntp",
    "show full-configuration user group", "show full-configuration user radius",
    "show full-configuration user tacacs+", "show full-configuration user ldap",
    "show full-configuration system accprofile", "show full-configuration system api-user",
    "show full-configuration system automation-action", "show full-configuration system automation-trigger",
    "show full-configuration system automation-stitch", "show full-configuration log syslogd setting",
    "show full-configuration log syslogd filter", "show full-configuration log syslogd2 setting",
    "show full-configuration log syslogd2 filter", "show full-configuration log syslogd3 setting",
    "show full-configuration log syslogd3 filter", "show full-configuration log syslogd4 setting",
    "show full-configuration log syslogd4 filter",
    "show antivirus settings | grep -c config", "show application list | grep -c config",
    "show dnsfilter profile | grep -c config", "show firewall address | grep -c config",
    "show firewall addrgrp | grep -c config", "show firewall policy | grep -c config",
    "show log eventfilter | grep -c config", "show log fortianalyzer setting | grep -c config",
    "show system auto-install | grep -c config", "show system dhcp server | grep -c config",
    "show system password-policy | grep -c config", "show system snmp community | grep -c config",
    "show vpn ipsec phase1-interface | grep -c config",
)


@dataclass(frozen=True)
class Event:
    device: str
    channel: str
    request: str
    response_sha256: str = field(repr=False)
    response_bytes: int
    started_at: str
    finished_at: str
    outcome: str


@dataclass(frozen=True)
class Snap:
    device: str
    platform: str
    channel: str
    source: str
    sha256: str = field(repr=False)
    size_bytes: int
    collected_at: str
    profile: str
    text: str = field(repr=False)
    metadata: object = field(default=None, repr=False)


def moment(clock):
    return clock().astimezone(timezone.utc).strftime(MOMENT)


def finished(device, request, started_at, clock, digest, size, outcome, channel="ssh"):
    at = moment(clock)
    return Event(device, channel, request, digest, size, started_at, max(at, started_at), outcome)


def ssh_failure(error):
    if isinstance(error, SessionError):
        return {"output_limit": "output-limit", "page_limit": "pager", "idle_timeout": "timeout",
                "auth": "authentication-failed"}.get(error.code, "transport-error")
    if isinstance(error, ssh.OutputLimitError):
        return "output-limit"
    return "timeout" if "timeout" in str(error) else "transport-error"


def ssh_source(login, address, port):
    return "%s@%s" % (login, address) if port == 22 else "%s@%s:%s" % (login, address, port)


def read_exec(execute, command):
    try:
        result = execute(command)
    except (ssh.SshError, SessionError) as error:
        return b"", "", ssh_failure(error)
    return result.stdout, result.stdout.decode("utf-8"), ""


def auxiliary_visibility(reason):
    return rules.SectionVisibility("visible" if not reason else "incomplete", reason or "auxiliary-output")


HOST = SimpleNamespace(
    collect=SimpleNamespace(
        ANSI=re.compile("\x1b\\[[0-9;]*[A-Za-z]"),
        PAGER=re.compile(r"(?:^|[\r\n]) *--[ \t]*More[ \t]*--(?=[ \t]*(?:[\r\n\x08]|$))", re.I | re.M),
        EMPTY_SHA256=EMPTY, OUTCOME_OK="ok", OUTCOME_FAILED="failed", CHANNEL_SSH="ssh",
        SSH_IDLE_TIMEOUT_SECONDS=15.0, Snapshot=Snap, ChannelEvent=Event, finished=finished, moment=moment,
        ssh_failure=ssh_failure, ssh_source=ssh_source),
    platforms=SimpleNamespace(SnapshotMetadata=rules.SnapshotMetadata),
)


def ticks():
    start = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    it = iter(range(1000))
    return lambda: start + timedelta(seconds=next(it))


class Credential:
    kind = "password"
    login = "admin"

    def use(self):
        return "unused"


class Session:
    """A pinned FortiOS session stand-in: answers by command, records the limits it was given."""

    def __init__(self, answers=None, default=b"ok\n", rc=0, failing=None):
        self.answers, self.default, self.rc, self.failing = answers or {}, default, rc, failing or {}
        self.commands, self.limits = [], []

    def run(self, command, **limits):
        self.commands.append(command)
        self.limits.append(limits)
        if command in self.failing:
            raise self.failing[command]
        data = self.answers.get(command, self.default)
        rc = self.rc if command == "show" else 0
        return SimpleNamespace(rc=rc, stdout=data, stderr=b"", transcript_bytes=len(data))


def collect(session, **kwargs):
    kwargs.setdefault("now", ticks())
    return collect_ssh.collect_fortios_ssh(
        "fw1", "fw.example", 22, Credential(), "SHA256:pin", host=HOST, read_exec=read_exec,
        auxiliary_visibility=auxiliary_visibility, described=lambda value, name: repr(value), session=session, **kwargs)


def refusal(call):
    with pytest.raises(CollectError) as caught:
        call()
    return caught.value


# --- Core checks ---------------------------------------------------------------------------------

def test_checked_command_returns_a_single_line():
    assert tssh.checked_command("show full-configuration system global") == "show full-configuration system global"


@pytest.mark.parametrize("value", ["a\nb", "a\rb", "a\x00b"])
def test_checked_command_refuses_a_line_break_or_nul(value):
    assert str(refusal(lambda: tssh.checked_command(value))) == "command must be a single line, got %s" % type(value).__name__


@pytest.mark.parametrize("value", ["", "  ", None, 7])
def test_checked_command_refuses_a_missing_text(value):
    assert str(refusal(lambda: tssh.checked_command(value))) == "command must be a non-empty string, got %s" % type(value).__name__


def test_checked_platform_returns_the_steps_and_refuses_others_naming_the_keys_in_order():
    table = {"fortios": ("a",), "linux": ("b",)}
    assert tssh.checked_platform("linux", table) == ("b",)
    assert str(refusal(lambda: tssh.checked_platform("cisco", table))) == \
        "platform must be one of fortios, linux, got str"
    assert str(refusal(lambda: tssh.checked_platform(["fortios"], table))) == \
        "platform must be one of fortios, linux, got list"


def test_field_reads_the_first_matching_key_stripped():
    text = "foo: 1\n output : standard \nother\noutput: more\n"
    assert tssh.field(text, "output") == "standard"
    assert tssh.field(text, "missing") is None
    assert tssh.field("a:b:c", "a") == "b:c"
    assert tssh.field("a", "a") is None


def test_limits_are_the_measured_defaults():
    assert (tssh.SSH_PORT, tssh.SSH_TIMEOUT_SECONDS, tssh.SSH_MAX_RESPONSE_BYTES,
            tssh.SSH_IDLE_TIMEOUT_SECONDS) == (22, 120.0, 8388608, 15.0)


# --- successful read -----------------------------------------------------------------------------

def test_collects_the_snapshot_with_every_step_in_order():
    session = Session({"show": CONFIG.encode()})
    snapshot, events = collect(session)
    assert len(FORTIOS_COMMANDS) == 41
    assert session.commands == list(FORTIOS_COMMANDS)
    assert [event.request for event in events] == [SOURCE + " " + command for command in FORTIOS_COMMANDS]
    assert [step.command for step in fortios_audit.SSH_STEPS] == list(FORTIOS_COMMANDS)
    assert [event.request for event in events[:4]] == [
        SOURCE + " get system status", SOURCE + " get system console", SOURCE + " show",
        SOURCE + " show system admin"]
    assert {event.outcome for event in events} == {"ok"}
    assert events[2].response_sha256 == CONFIG_SHA and events[2].response_bytes == 124
    assert events[0].response_sha256 == hashlib.sha256(b"ok\n").hexdigest() and events[0].response_bytes == 3
    assert (snapshot.device, snapshot.platform, snapshot.channel, snapshot.source) == \
        ("fw1", "fortios", "ssh", SOURCE)
    assert (snapshot.sha256, snapshot.size_bytes, snapshot.profile) == (CONFIG_SHA, 124, "admin")
    assert snapshot.text == CONFIG
    assert snapshot.collected_at == events[2].finished_at == "2026-12-15T12:00:06Z"
    identity = snapshot.metadata.identity
    assert (identity.vendor, identity.os, identity.version, identity.build, identity.model) == \
        ("fortinet", "fortios", "7.4.3", "2573", "FGT60F")
    assert snapshot.metadata.complete is True and snapshot.metadata.integrity_reason == ""


def test_a_session_given_by_the_caller_runs_with_the_remaining_limits():
    session = Session({"show": CONFIG.encode()})
    collect(session, timeout=60, max_response_bytes=1000)
    first = session.limits[0]
    assert first["capture_max_bytes"] == 1000 and first["respect_session_limits"] is True
    assert 59 < first["timeout_seconds"] <= 60 and first["idle_timeout_seconds"] == 15.0
    assert session.limits[1]["capture_max_bytes"] == 1000 - len(b"ok\n")


def test_the_port_shows_in_the_source_unless_it_is_the_default():
    session = Session({"show": CONFIG.encode()})
    snapshot, events = collect_ssh.collect_fortios_ssh(
        "fw1", "fw.example", 2222, Credential(), "SHA256:pin", host=HOST, read_exec=read_exec,
        auxiliary_visibility=auxiliary_visibility, described=lambda value, name: repr(value), session=session, now=ticks())
    assert snapshot.source == "admin@fw.example:2222"
    assert events[0].request == "admin@fw.example:2222 get system status"


# --- incomplete and refused answers --------------------------------------------------------------

@pytest.mark.parametrize("error,reason", [
    (ssh.OutputLimitError(), "output-limit"),
    (ssh.SshError("SSH collection timeout"), "timeout"),
    (SessionError("page", 5, code="page_limit"), "pager"),
])
def test_a_limit_during_the_snapshot_step_leaves_an_incomplete_snapshot(error, reason):
    session = Session(failing={"show": error})
    snapshot, events = collect(session)
    assert snapshot.text == "" and snapshot.sha256 == EMPTY and snapshot.size_bytes == 0
    assert snapshot.metadata == rules.SnapshotMetadata("fortios", integrity_reason=reason)
    assert snapshot.collected_at == "2026-12-15T12:00:06Z"
    assert (snapshot.platform, snapshot.channel, snapshot.source, snapshot.profile) == \
        ("fortios", "ssh", SOURCE, "admin")
    assert [event.request for event in events] == [
        SOURCE + " get system status", SOURCE + " get system console", SOURCE + " show"]
    assert events[-1].outcome == "failed" and events[-1].response_sha256 == EMPTY
    assert snapshot.collected_at == events[-1].finished_at


def test_another_error_during_the_snapshot_step_is_refused_with_the_failed_event():
    session = Session(failing={"show": SessionError("login lost", code="auth")})
    error = refusal(lambda: collect(session))
    assert str(error) == SOURCE + " show: login lost"
    assert error.event.outcome == "failed" and error.event.request == SOURCE + " show"
    assert [event.request for event in error.events] == [
        SOURCE + " get system status", SOURCE + " get system console", SOURCE + " show"]


def test_a_nonzero_exit_status_is_refused():
    error = refusal(lambda: collect(Session({"show": CONFIG.encode()}, rc=1)))
    assert str(error) == (SOURCE + " show ended with exit status 1; the auditor reads a snapshot only from a command"
                          " that reported success")
    assert error.event.response_sha256 == EMPTY and error.event.outcome == "failed"


def test_an_empty_snapshot_is_refused_with_its_digest():
    error = refusal(lambda: collect(Session({"show": b""})))
    assert str(error) == SOURCE + " show returned an empty answer"
    assert error.event.response_sha256 == EMPTY and error.event.response_bytes == 0
    assert error.event.outcome == "failed"


def test_an_invalid_utf8_snapshot_is_refused_and_marks_its_event_failed():
    error = refusal(lambda: collect(Session({"show": b"\xff\xfe"})))
    assert str(error) == "snapshot is not valid UTF-8 (%s): invalid start byte" % SOURCE
    assert error.event.outcome == "failed" and error.event.request == SOURCE + " show"
    assert [event.outcome for event in error.events].count("failed") == 1
    assert error.events[2] is error.event


def test_an_exhausted_budget_ends_the_read_as_an_output_limit():
    session = Session({"show": CONFIG.encode()})
    snapshot, events = collect(session, max_response_bytes=3)
    assert snapshot.metadata == rules.SnapshotMetadata("fortios", integrity_reason="output-limit")
    assert session.commands == ["get system status"]
    assert [(e.request, e.outcome, e.response_bytes) for e in events] == [
        (SOURCE + " get system status", "ok", 3), (SOURCE + " get system console", "failed", 0),
        (SOURCE + " show", "failed", 0)]


def test_a_spent_deadline_ends_the_read_as_a_timeout_before_any_command():
    session = Session({"show": CONFIG.encode()})
    snapshot, events = collect(session, timeout=1e-9)
    assert snapshot.metadata == rules.SnapshotMetadata("fortios", integrity_reason="timeout")
    assert session.commands == [] and {e.outcome for e in events} == {"failed"} and len(events) == 3


# --- the refusals of the arguments ---------------------------------------------------------------

def test_arguments_are_refused_with_the_collector_texts():
    session = Session()
    assert str(refusal(lambda: collect(session, max_response_bytes=0))).startswith("max_response_bytes")
    assert str(refusal(lambda: collect(session, timeout=-1))).startswith("timeout")
    assert str(refusal(lambda: collect(session, now=5))) == \
        "now must be a callable returning an aware datetime, got 5"
    assert str(refusal(lambda: collect(session, legacy_ssh="unknown-profile"))).startswith("legacy_ssh must be")
    error = refusal(lambda: collect_ssh.collect_fortios_ssh(
        "fw1", "fw.example", 22, SECRET, "SHA256:pin", host=HOST, read_exec=read_exec,
        auxiliary_visibility=auxiliary_visibility, described=lambda value, name: repr(value), session=session))
    assert str(error) == "credential must be a credential store handle with use(), got str"
    assert SECRET not in str(error) and SECRET not in repr(error.args) and error.events == ()
    assert session.commands == []


# --- opening the session -------------------------------------------------------------------------

def test_without_a_session_the_pinned_fortinet_session_is_opened_and_closed(monkeypatch):
    opened, log = [], []
    session = Session({"show": CONFIG.encode()})

    @contextmanager
    def fake(target, credential, **limits):
        opened.append((target, limits))
        yield session
        log.append("closed")

    monkeypatch.setattr(collect_ssh, "fortinet_session", fake)
    snapshot, events = collect(None, timeout=100, max_response_bytes=5000, before_open=lambda: log.append("before"),
                               host_key="ssh-ed25519 AAAA", legacy_ssh="rsa-sha1")
    target, limits = opened[0]
    assert (target.platform, target.address, target.port, target.legacy_ssh, target.host_key_fingerprint,
            target.host_key) == ("fortios", "fw.example", 22, "rsa-sha1", "SHA256:pin", "ssh-ed25519 AAAA")
    assert limits == {"connect_timeout_seconds": CONNECT, "timeout_seconds": 100, "idle_timeout_seconds": 15.0,
                      "capture_max_bytes": 5000}
    assert log == ["before", "closed"] and snapshot.text == CONFIG


@pytest.mark.parametrize("error,message", [
    (hostkey.HostKeyError("the enrolled host key does not match"), "the enrolled host key does not match"),
    (SessionError("login failed"), SOURCE + " get system status: login failed"),
])
def test_an_error_opening_the_session_is_refused_with_a_failed_event(monkeypatch, error, message):
    @contextmanager
    def fake(target, credential, **limits):
        raise error
        yield

    monkeypatch.setattr(collect_ssh, "fortinet_session", fake)
    caught = refusal(lambda: collect(None))
    assert str(caught) == message
    assert caught.event.request == SOURCE + " get system status" and caught.event.outcome == "failed"
    assert caught.event.response_sha256 == EMPTY and len(caught.events) == 1


# --- the step loop with a field check and without a snapshot step --------------------------------

def step(command, **values):
    return SimpleNamespace(**{"command": command, "section": None, "snapshot": False, "field": None,
                              "expect": None, "known": (), "remedy": "", "prompt": False, **values})


CONSOLE = step("get system console", field="output", expect="standard", remedy="set console output to standard first",
               prompt=True)


def run_steps(steps, session):
    return collect_ssh.collect_fortios_steps(
        HOST, "fw1", "fortios", steps, SOURCE, "admin", ticks(), lambda: Event("fw1", "ssh", "x", EMPTY, 0, "t", "t", "failed"),
        lambda command, **kw: session.run(command), read_exec, auxiliary_visibility, lambda value, name: repr(value))


def test_a_field_with_the_expected_value_passes_and_the_snapshot_is_taken():
    session = Session({"get system console": b"get system console\nconsole\noutput : standard\n",
                       "show": CONFIG.encode()})
    snapshot, events = run_steps((CONSOLE, step("show", snapshot=True, prompt=True)), session)
    assert snapshot.text == CONFIG and [e.request for e in events] == [SOURCE + " get system console", SOURCE + " show"]


def test_a_field_with_another_value_is_refused_with_the_described_value_and_the_remedy():
    session = Session({"get system console": b"output: more\n"})
    error = refusal(lambda: run_steps((CONSOLE, step("show", snapshot=True)), session))
    assert str(error) == (SOURCE + " reports output 'more' instead of 'standard'; the auditor does not change device"
                          " configuration - set console output to standard first")
    assert error.event.outcome == "failed" and [e.outcome for e in error.events] == ["failed"]


def test_a_secret_field_value_is_shown_only_as_the_role_describes_it():
    # The role's `described` masks a secret value; the plugin must show what it returns, around the field name.
    session = Session({"get system console": ("key: %s\n" % SECRET).encode()})
    key = step("get system console", field="key", expect="standard", remedy="set the key to standard first")

    def described(value, name):
        return "<%s masked>" % name if name == "key" else repr(value)

    error = refusal(lambda: collect_ssh.collect_fortios_steps(
        HOST, "fw1", "fortios", (key, step("show", snapshot=True)), SOURCE, "admin", ticks(),
        lambda: Event("fw1", "ssh", "x", EMPTY, 0, "t", "t", "failed"), lambda command, **kw: session.run(command),
        read_exec, auxiliary_visibility, described))
    assert str(error) == (SOURCE + " reports key <key masked> instead of 'standard'; the auditor does not change"
                          " device configuration - set the key to standard first")
    assert SECRET not in str(error) and SECRET not in repr(error.events) and SECRET not in repr(error.event)
    assert error.event.outcome == "failed"


def test_a_field_value_that_is_not_secret_is_still_shown():
    session = Session({"get system console": b"output: more\n"})

    def described(value, name):
        return "<%s masked>" % name if name == "key" else repr(value)

    error = refusal(lambda: collect_ssh.collect_fortios_steps(
        HOST, "fw1", "fortios", (CONSOLE, step("show", snapshot=True)), SOURCE, "admin", ticks(),
        lambda: Event("fw1", "ssh", "x", EMPTY, 0, "t", "t", "failed"), lambda command, **kw: session.run(command),
        read_exec, auxiliary_visibility, described))
    assert str(error).startswith(SOURCE + " reports output 'more' instead of 'standard'")


def test_a_missing_field_is_refused():
    session = Session({"get system console": b"nothing here\n"})
    error = refusal(lambda: run_steps((CONSOLE, step("show", snapshot=True)), session))
    assert str(error) == "cannot read output of %s from 'get system console'" % SOURCE
    assert error.event.outcome == "failed"


def test_steps_without_a_snapshot_step_are_refused_with_a_failed_marker():
    error = refusal(lambda: run_steps((step("get system status", section="system status"),), Session()))
    assert str(error) == "platform 'fortios' has no step that takes a snapshot"
    assert error.event.outcome == "failed" and len(error.events) == 2 and error.events[-1] is error.event


def test_an_auxiliary_section_failure_is_recorded_as_a_failed_event_without_stopping():
    session = Session({"show": CONFIG.encode()}, failing={"get system status": ssh.SshError("SSH collection timeout")})
    snapshot, events = run_steps((step("get system status", section="system status"),
                                  step("show", snapshot=True)), session)
    assert [e.outcome for e in events] == ["failed", "ok"] and snapshot.text == CONFIG


def test_a_multi_line_command_is_refused_before_it_runs():
    session = Session()
    error = refusal(lambda: run_steps((step("show\nconfig", snapshot=True),), session))
    assert str(error) == "command must be a single line, got str" and session.commands == []


# --- delegation and the incomplete snapshot ------------------------------------------------------

def test_delegation_accepts_a_pinned_ssh_target_with_a_credential():
    record = SimpleNamespace(host_key="ssh-ed25519 AAAA", legacy_ssh=None)
    assert collect_ssh.fortios_delegated_target_allowed(record, SimpleNamespace(channel="ssh"), object(), "ssh") is True


@pytest.mark.parametrize("record,section,credential", [
    (SimpleNamespace(host_key="k", legacy_ssh=None), SimpleNamespace(channel="rest"), object()),
    (SimpleNamespace(host_key="", legacy_ssh=None), SimpleNamespace(channel="ssh"), object()),
    (SimpleNamespace(host_key="k", legacy_ssh="rsa-sha1"), SimpleNamespace(channel="ssh"), object()),
    (SimpleNamespace(host_key="k", legacy_ssh=None), SimpleNamespace(channel="ssh"), None),
])
def test_delegation_refuses_everything_else(record, section, credential):
    assert collect_ssh.fortios_delegated_target_allowed(record, section, credential, "ssh") is False


def test_incomplete_snapshot_carries_the_digest_of_the_event_and_the_reason():
    event = Event("fw1", "ssh", "r", "ab" * 32, 9, "t0", "t1", "failed")
    snapshot = collect_ssh.incomplete_ssh(HOST, "fw1", "fortios", "fortios", SOURCE, "admin", "pager", event)
    assert snapshot == Snap("fw1", "fortios", "ssh", SOURCE, "ab" * 32, 9, "t1", "admin", "",
                            rules.SnapshotMetadata("fortios", integrity_reason="pager"))
