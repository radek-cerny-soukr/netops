"""FortiADC SSH collection and the FortiOS dump checks of the completeness check.

Expected values are pinned literals taken from the 1.0.23 Auditor collector (events, digests, limits,
refusal texts). The host services Snapshot, ChannelEvent, finished, moment and ssh_source are a local
stand-in with the same contract.
"""
import contextlib
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from netops_core import hostkey, rules, ssh
from netops_core.api import CollectError
from netops_core.plugins.ft.audit import collect_adc
from netops_core.session import SessionError

STATUS = b"Version: FortiADC-KVM v7.6.7,build0676,240101\n"
BLOCKS = ("system global", "system admin", "system accprofile", "system vdom", "system interface", "load-balance pool",
          "load-balance client-ssl-profile", "security web-vulnerability-scanner task",
          "security web-vulnerability-scanner integration")
EXPORT = "".join("config %s\nend\n" % block for block in BLOCKS).encode()
# The account sees everything: the collecting administrator is a system administrator, one VDOM.
BODIES = {"system admin": 'config system admin\n    edit "admin"\n        set is-system-admin yes\n    next\nend\n',
          "system vdom": 'config system vdom\n    edit "root"\n    next\nend\n'}
EXPORT_OPEN = "".join(BODIES.get(block, "config %s\nend\n" % block) for block in BLOCKS).encode()
CMD_STATUS, CMD_EXPORT = "get system status", "show full-configuration"
STATUS_SHA = "832f0e4b281ad068c1cfdd9440f90d303e46938e412cb89b57d146022ab28472"
EXPORT_SHA = "95440dee8f66068bc2e9c7ca648476511be93395728f32de4867cc1bb2e0b55a"
SOURCE = "admin@adc.example"
MOMENT = "%Y-%m-%dT%H:%M:%SZ"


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
    return Event(device, channel, request, digest, size, started_at, max(moment(clock), started_at), outcome)


HOST = SimpleNamespace(
    collect=SimpleNamespace(
        OUTCOME_OK="ok", OUTCOME_FAILED="failed", CHANNEL_SSH="ssh", Snapshot=Snap, ChannelEvent=Event,
        finished=finished, moment=moment,
        ssh_source=lambda login, address, port: "%s@%s" % (login, address) if port == 22 else "%s@%s:%s" % (login, address, port)),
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
    """A pinned FortiADC session stand-in: answers by command, counts the bytes seen, records the limits."""

    def __init__(self, answers=None, rc=None, failing=None, continuation=None):
        self.answers = {CMD_STATUS: STATUS, CMD_EXPORT: EXPORT, **(answers or {})}
        self.rc, self.failing, self.continuation = rc or {}, failing or {}, continuation or {}
        self.seen_bytes, self.commands, self.limits = 0, [], []

    def run(self, command, **limits):
        self.commands.append(command)
        self.limits.append({key: round(value) if isinstance(value, float) else value for key, value in limits.items()})
        if command in self.failing:
            raise self.failing[command]
        data = self.answers[command]
        self.seen_bytes += len(data)
        return SimpleNamespace(rc=self.rc.get(command, 0), stdout=data, continuation=self.continuation.get(command, False))


def collect(session, **kwargs):
    values = dict(address="adc.example", port=22, credential=Credential(), legacy_ssh=None, timeout=60,
                  max_response_bytes=1 << 20, now=ticks(), tls_fingerprint=None)
    values.update(kwargs)
    return collect_adc.collect_fortiadc(
        HOST, "adc1", values["address"], values["port"], values["credential"], "SHA256:pin", None, values["legacy_ssh"],
        values["timeout"], session, values["max_response_bytes"], values["now"], values["tls_fingerprint"])


def refusal(call):
    with pytest.raises(CollectError) as caught:
        call()
    return caught.value


def event(request, sha, size, outcome, started, finished_at):
    return Event("adc1", "ssh", "%s %s" % (SOURCE, request), sha, size, started, finished_at, outcome)


E_STATUS_OK = event(CMD_STATUS, STATUS_SHA, 46, "ok", "2026-12-15T12:00:01Z", "2026-12-15T12:00:02Z")
E_EXPORT_OK = event(CMD_EXPORT, EXPORT_SHA, 310, "ok", "2026-12-15T12:00:03Z", "2026-12-15T12:00:04Z")
E_EXPORT_FAILED_EMPTY = event(CMD_EXPORT, hashlib.sha256(b"").hexdigest(), 0, "failed", "2026-12-15T12:00:03Z", "2026-12-15T12:00:04Z")
LIMITS = [
    {"timeout_seconds": 60, "idle_timeout_seconds": 30, "capture_max_bytes": 1048576, "max_pages": 0},
    {"timeout_seconds": 60, "idle_timeout_seconds": 30, "capture_max_bytes": 1048530, "max_pages": 1024},
]


# --- the collection ------------------------------------------------------------------------------

def test_collects_identity_then_the_export_into_one_complete_snapshot():
    session = Session()
    snapshot, events = collect(session)
    assert session.commands == [CMD_STATUS, CMD_EXPORT]
    assert session.limits == LIMITS
    assert events == (E_STATUS_OK, E_EXPORT_OK)
    assert (snapshot.device, snapshot.platform, snapshot.channel, snapshot.source) == ("adc1", "fortiadc", "ssh", SOURCE)
    assert (snapshot.sha256, snapshot.size_bytes, snapshot.collected_at, snapshot.profile) == (
        EXPORT_SHA, 310, "2026-12-15T12:00:04Z", "admin")
    assert snapshot.text == EXPORT.decode()
    metadata = snapshot.metadata
    assert metadata.complete and metadata.integrity_reason == ""
    assert metadata.tree is not None and metadata.audit_context is not None
    identity = metadata.identity
    assert (identity.vendor, identity.os, identity.version, identity.build, identity.model) == (
        "fortinet", "fortiadc", "7.6.7", "0676", "FortiADC-KVM")


def test_a_port_other_than_22_shows_in_the_source():
    snapshot, events = collect(Session(), port=2222)
    assert snapshot.source == "admin@adc.example:2222"
    assert [e.request for e in events] == ["admin@adc.example:2222 get system status",
                                           "admin@adc.example:2222 show full-configuration"]


def test_a_truncated_export_is_kept_as_an_incomplete_snapshot_with_a_failed_event():
    snapshot, events = collect(Session({CMD_EXPORT: b"config system global\n"}))
    assert snapshot.metadata.complete is False and snapshot.metadata.integrity_reason == "truncated"
    assert snapshot.metadata.tree is None and snapshot.metadata.audit_context is None
    assert snapshot.sha256 == "119c489a55d579fe66f09316e4881b70956f43e905f320d2fd009caf6fc4f2db"
    assert [e.outcome for e in events] == ["ok", "failed"]
    assert events[1].response_bytes == 21


@pytest.mark.parametrize("answers, rc, continuation, text, events", [
    ({}, {CMD_STATUS: 1}, {}, "admin@adc.example get system status: command-refused: the device refused the command", 1),
    ({}, {CMD_EXPORT: 1}, {}, "admin@adc.example show full-configuration: command-refused: the device refused the command", 2),
    ({}, {CMD_EXPORT: 2}, {}, "admin@adc.example show full-configuration: transport-error: the transport failed during the command", 2),
    ({}, {}, {CMD_EXPORT: True}, "admin@adc.example show full-configuration: transport-error: the transport failed during the command", 2),
    ({CMD_STATUS: b"nothing\n"}, {}, {}, "admin@adc.example get system status: device identity not verified (no-version)", 1),
])
def test_a_refused_step_raises_the_class_text_with_the_events_so_far(answers, rc, continuation, text, events):
    error = refusal(lambda: collect(Session(answers, rc=rc, continuation=continuation)))
    assert str(error) == text
    assert len(error.events) == events
    assert error.event == error.events[-1] and error.event.outcome == "failed"


def test_the_refusal_of_the_export_carries_the_ok_identity_event_and_the_failed_export_event():
    error = refusal(lambda: collect(Session(rc={CMD_EXPORT: 1})))
    assert error.events[0] == E_STATUS_OK
    assert error.events[1] == event(CMD_EXPORT, EXPORT_SHA, 310, "failed", "2026-12-15T12:00:03Z", "2026-12-15T12:00:04Z")


def test_an_identity_refused_by_the_check_marks_its_event_failed():
    error = refusal(lambda: collect(Session({CMD_STATUS: b"nothing\n"})))
    assert error.events == (event(CMD_STATUS, hashlib.sha256(b"nothing\n").hexdigest(), 8, "failed",
                                  "2026-12-15T12:00:01Z", "2026-12-15T12:00:02Z"),)


@pytest.mark.parametrize("error, text", [
    (SessionError("t", 3, code="command_timeout"),
     "admin@adc.example show full-configuration: timeout: the device did not finish within the collection time budget"),
    (SessionError("p", 4, code="page_limit"),
     "admin@adc.example show full-configuration: pager: the answer exceeded the pager continuation limit"),
    (ssh.OutputLimitError(), "admin@adc.example show full-configuration: transport-error: the transport failed during the command"),
    (SessionError("o", code="output_limit"),
     "admin@adc.example show full-configuration: output-limit: the collection exceeded its byte budget"),
    (OSError("secret detail"), "admin@adc.example show full-configuration: transport-error: the transport failed during the command"),
])
def test_a_transport_error_during_the_export_is_the_fixed_class_text(error, text):
    failure = refusal(lambda: collect(Session(failing={CMD_EXPORT: error})))
    assert str(failure) == text
    assert "secret" not in str(failure)
    assert failure.events[0] == E_STATUS_OK
    assert failure.events[1].outcome == "failed" and failure.events[1].response_bytes == 0


def test_a_budget_spent_by_the_identity_answer_stops_before_the_export():
    session = Session()
    error = refusal(lambda: collect(session, max_response_bytes=len(STATUS)))
    assert str(error) == "admin@adc.example show full-configuration: output-limit: the collection exceeded its byte budget"
    assert session.commands == [CMD_STATUS]
    assert session.limits == [{"timeout_seconds": 60, "idle_timeout_seconds": 30, "capture_max_bytes": 46, "max_pages": 0}]
    assert error.events == (E_STATUS_OK, E_EXPORT_FAILED_EMPTY)


def test_a_spent_deadline_ends_the_login_step_as_a_timeout_before_any_command():
    session = Session()
    error = refusal(lambda: collect(session, timeout=1e-12))
    assert str(error) == "admin@adc.example get system status: timeout: the device did not finish within the collection time budget"
    assert session.commands == []


@pytest.mark.parametrize("kwargs, text", [
    ({"max_response_bytes": 0}, "max_response_bytes must be a positive whole number of bytes, got int"),
    ({"max_response_bytes": True}, "max_response_bytes must be a positive whole number of bytes, got bool"),
    ({"timeout": "x"}, "timeout must be a positive number of seconds, got str"),
    ({"timeout": 0}, "timeout must be a positive number of seconds, got int"),
])
def test_arguments_are_refused_with_the_collector_texts(kwargs, text):
    assert str(refusal(lambda: collect(Session(), **kwargs))) == text


# --- a session opened by the collection ------------------------------------------------------------

def fake_session(record, error=None):
    @contextlib.contextmanager
    def fake(target, credential, **limits):
        record["target"] = (target.platform, target.address, target.port, target.host_key_fingerprint)
        record["limits"] = {key: round(value) if isinstance(value, float) else value for key, value in limits.items()}
        if error is not None:
            raise error
        try:
            yield Session()
        finally:
            record["closed"] = True
    return fake


def test_without_a_session_the_pinned_fortinet_session_is_opened_and_closed(monkeypatch):
    record = {}
    monkeypatch.setattr(collect_adc, "fortinet_session", fake_session(record))
    snapshot, events = collect(None)
    assert snapshot.metadata.complete and len(events) == 2
    assert record["closed"]
    assert record["target"] == ("fortiadc", "adc.example", 22, "SHA256:pin")
    assert record["limits"] == {"connect_timeout_seconds": 20, "timeout_seconds": 60, "idle_timeout_seconds": 30,
                                "capture_max_bytes": 1048576, "max_pages": 1024}


@pytest.mark.parametrize("error, text", [
    (hostkey.HostKeyError("pin mismatch secret"),
     "admin@adc.example login: host-key-pin: the inventory pin is missing or does not match the enrolled host key; nothing was sent"),
    (SessionError("a", code="auth"), "admin@adc.example login: authentication-failed: the device refused the credential"),
    (SessionError("h", code="host_key"),
     "admin@adc.example login: host-key-mismatch: the device presented a host key other than the pinned one; no password or command was sent"),
    (OSError("secret detail"),
     "admin@adc.example login: transport-error: the connection closed before a prompt - check the network, the source address"
     " and the account's trusted hosts"),
])
def test_an_error_opening_the_session_is_the_fixed_login_class_with_a_failed_event(monkeypatch, error, text):
    monkeypatch.setattr(collect_adc, "fortinet_session", fake_session({}, error))
    failure = refusal(lambda: collect(None))
    assert str(failure) == text
    assert "secret" not in str(failure)
    assert failure.events == (event(CMD_STATUS, hashlib.sha256(b"").hexdigest(), 0, "failed",
                                    "2026-12-15T12:00:00Z", "2026-12-15T12:00:01Z"),)


# --- certificates -------------------------------------------------------------------------------

def test_the_certificate_observation_is_added_when_the_context_allows_it(monkeypatch):
    calls = []
    rows = ({"id": "c1"},)
    monkeypatch.setattr(collect_adc.fortiadc_certificates, "read",
                        lambda address, pin, credential, identity: calls.append((address, pin, identity)) or rows)
    snapshot, _ = collect(Session({CMD_EXPORT: EXPORT_OPEN}), tls_fingerprint="SHA256:tls")
    assert snapshot.sha256 == "6da3eb46d13f19b22cc3c43cd0e5afe9d6a59656f61dafa6781fc3dee9c7138a"
    assert snapshot.metadata.audit_context.complete
    assert calls == [("adc.example", "SHA256:tls", ("FortiADC-KVM", "7.6.7", "0676"))]
    ((key, observation),) = snapshot.metadata.auxiliary.items()
    assert key == "fortiadc-certificates"
    assert observation == (datetime(2026, 12, 15, 12, 0, 5, tzinfo=timezone.utc), rows)


def test_no_certificate_observation_without_a_pin_or_when_the_read_fails_or_the_account_is_limited(monkeypatch):
    monkeypatch.setattr(collect_adc.fortiadc_certificates, "read", lambda *args: None)
    snapshot, _ = collect(Session({CMD_EXPORT: EXPORT_OPEN}), tls_fingerprint="SHA256:tls")
    assert dict(snapshot.metadata.auxiliary) == {"fortiadc-certificates": None}
    monkeypatch.setattr(collect_adc.fortiadc_certificates, "read", lambda *args: pytest.fail("read without access"))
    snapshot, _ = collect(Session(), tls_fingerprint="SHA256:tls")
    assert dict(snapshot.metadata.auxiliary) == {"fortiadc-certificates": None}
    monkeypatch.setattr(collect_adc.fortiadc_certificates, "read", lambda *args: pytest.fail("read without a pin"))
    snapshot, _ = collect(Session())
    assert not snapshot.metadata.auxiliary


# --- failure classes ----------------------------------------------------------------------------

@pytest.mark.parametrize("error, login, expected", [
    (hostkey.HostKeyError("x"), True, "host-key-pin"), (hostkey.HostKeyError("x"), False, "host-key-pin"),
    (SessionError("x", code="host_key"), True, "host-key-mismatch"), (SessionError("x", code="host_key"), False, "transport-error"),
    (SessionError("x", code="auth"), True, "authentication-failed"), (SessionError("x", code="auth"), False, "transport-error"),
    (SessionError("x", code="output_limit"), True, "output-limit"), (SessionError("x", code="output_limit"), False, "output-limit"),
    (SessionError("x", code="command_timeout"), False, "timeout"), (SessionError("x", code="command_timeout"), True, "transport-error"),
    (SessionError("x", code="idle_timeout"), False, "timeout"), (SessionError("x", code="page_limit"), False, "pager"),
    (OSError(), True, "transport-error"), (ssh.SshError("x"), False, "transport-error"),
])
def test_fortiadc_failure_class(error, login, expected):
    assert collect_adc.fortiadc_failure(error, login) == expected


def test_the_class_texts_are_the_documented_ones():
    assert collect_adc.FORTIADC_CLASSES["command-refused"] == "the device refused the command"
    assert collect_adc.FORTIADC_CLASSES["pager"] == "the answer exceeded the pager continuation limit"
    assert collect_adc.FORTIADC_CLASSES["timeout"] == "the device did not finish within the collection time budget"
    assert set(collect_adc.FORTIADC_CLASSES) == {"host-key-pin", "host-key-mismatch", "authentication-failed", "transport-error",
                                                 "timeout", "pager", "output-limit", "command-refused"}
    error = collect_adc.fortiadc_error("s", "get system status", "transport-error", "E", ("E",))
    assert str(error) == "s get system status: transport-error: the transport failed during the command"
    assert (error.event, error.events) == ("E", ("E",))
    assert str(collect_adc.fortiadc_error("s", "login", "transport-error", None, ())).endswith(
        "transport-error: the connection closed before a prompt - check the network, the source address"
        " and the account's trusted hosts")


# --- the FortiOS dump checks of the completeness check ---------------------------------------------

CONFIG = ('config system global\n    set hostname "fw1"\nend\nconfig system interface\n    edit "port1"\n    next\nend\n'
          'config firewall policy\n    edit 1\n    next\nend\n')


@pytest.mark.parametrize("platform", ["fortios", "fortiadc"])
def test_missing_sections_in_the_order_of_the_request_each_once(platform):
    required = ("system interface", "firewall address", "firewall policy", "vpn ipsec", "firewall address")
    assert collect_adc.fortios_missing_sections(CONFIG, required, platform) == ("firewall address", "vpn ipsec")


def test_missing_sections_ignore_indentation_and_find_nested_ones():
    assert collect_adc.fortios_missing_sections(CONFIG, ("system global", "  firewall   policy ")) == ()
    assert collect_adc.fortios_missing_sections(
        "config system interface\n    config ipv6\n    end\nend\n", ("ipv6", "system interface")) == ()
    assert collect_adc.fortios_missing_sections("", ("system global",)) == ("system global",)


def test_missing_sections_refusals_use_the_collector_texts():
    assert str(refusal(lambda: collect_adc.fortios_missing_sections(None, ("system global",)))) == "text must be a string, got None"
    assert str(refusal(lambda: collect_adc.fortios_missing_sections(CONFIG, (" ",)))) == (
        "required section must be a non-empty string, got str")
    assert str(refusal(lambda: collect_adc.fortios_missing_sections(CONFIG, ("config system global",)))) == (
        "required section includes the platform fortios header (config <section>);"
        " the check needs the section alone")
    assert "platform fortiadc header" in str(refusal(
        lambda: collect_adc.fortios_missing_sections(CONFIG, ("config x",), "fortiadc")))


@pytest.mark.parametrize("text, line", [
    (CONFIG, None), ("", None), ("end\nend\n", None), ("config system global\n    set a 1", 1), ("config system global\n", 1),
    ('config system global\n    set a "x\nend\n', 2), ("config system global\nset a 1\n", 1), (CONFIG + "config firewall add", 12),
])
def test_unterminated_line(text, line):
    assert collect_adc.fortios_unterminated_line(text) == line


def test_statements_stop_at_the_truncation_and_keep_the_indentation():
    assert collect_adc.fortios_statements("config system global\n    set a 1\nend\nconfig x") == [
        "config system global", "    set a 1", "end", "config x"]


def test_statements_keep_the_complete_ones_before_an_unfinished_quoted_string():
    text = ('config system global\n    set hostname "fw1"\nend\nconfig system interface\n    edit "port1"\n'
            '    next\nend\nconfig firewall policy\n    edit 1\n        set name "never closed\n    next\nend\n')
    assert collect_adc.fortios_statements(text) == [
        "config system global", '    set hostname "fw1"', "end", "config system interface", '    edit "port1"',
        "    next", "end", "config firewall policy", "    edit 1"]
    assert collect_adc.fortios_unterminated_line(text) == 10



# --- a refused input never reaches the message (the refusal can be raised for a whole device export) --

SECRET = "TEST_SECRET_9f31c2"


@pytest.mark.parametrize("value, shown", [
    (("set password %s\n" % SECRET).encode(), "bytes"),
    (bytearray(("set password %s\n" % SECRET).encode()), "bytearray"),
    ([("set password %s" % SECRET)], "list"),
    (7, "int"),
])
def test_a_text_of_the_wrong_type_is_refused_by_its_type_only(value, shown):
    error = refusal(lambda: collect_adc.fortios_missing_sections(value, ("system global",)))
    assert str(error) == "text must be a string, got %s" % shown
    assert SECRET not in str(error) and SECRET not in repr(error.args)
