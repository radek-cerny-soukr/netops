"""Parity with the Auditor of release 1.0.23 (pinned) on recorded FortiSwitch answers and an interrupted transport."""
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from netops_core import rules
from netops_core.api import CollectError
from netops_core.plugins.ft.audit import fortiswitch_audit as audit
from netops_core.plugins.ft.audit import fortiswitch_collect, l1_fortiswitch as l1
from netops_core.session import SessionError

from ft_parity import digest
from ft_parity_expected import FORTISWITCH

FIXTURES = Path(__file__).resolve().parents[2] / "netops-auditor/tests/fixtures/fortiswitch"
SERIAL = "S000SSSS00000002"


def captured(directory):
    """Match recorded command echoes as in Auditor's test_fortiswitch_contract."""
    answers = {}
    for path in directory.glob("[0-9][0-9][0-9]-*.txt"):
        data = path.read_bytes()
        echo = data.partition(b"\r\r\n")[0].replace(b" \x08", b"").decode().rstrip()
        answers[echo] = data
    return answers


@pytest.mark.parametrize("directory,serial", [
    ("fg60f-7.6.9/good/sa", SERIAL),
    ("fg80f-ha-8.0.3/good/ro", "S000SSSS00000003"),
])
def test_projection_matches_auditor(directory, serial):
    expected = FORTISWITCH["projection"][directory]
    data = captured(FIXTURES / directory)
    answers = {step.section: data[step.command] for step in audit.ssh_steps(serial) if step.command in data}
    snapshot = l1.project(answers, serial)
    assert snapshot.fact("controller.version")
    assert digest(snapshot.text()) == expected["text"]
    assert l1.parse(snapshot.text()) == snapshot
    assert sorted(answers) == sorted(expected["steps"])
    for section in answers:
        assert digest(l1.step_projection(snapshot, section).text()) == expected["steps"][section]


def test_duplicate_snapshot_key_is_refused():
    with pytest.raises(l1.ParseError):
        l1.parse('{"format":"%s","facts":{},"facts":{},"gaps":{}}' % l1.FORMAT)


class InterruptedSession:
    seen_bytes = 0

    def __init__(self, limit):
        self.limit = limit

    def run(self, command, **options):
        if not self.limit:
            raise SessionError("interrupted", code="timeout")
        self.limit -= 1
        data = captured(FIXTURES / "fg60f-7.6.9/good/sa")[command].partition(b"\r\r\n")[2]
        body, _, prompt = data.rpartition(b"\n")
        self.seen_bytes += len(data)
        return SimpleNamespace(stdout=body + b"\n", prompt=prompt)


@dataclass(frozen=True)
class Snapshot:
    """The record shape of the host's snapshot (Auditor collect.Snapshot)."""
    device: str
    platform: str
    channel: str
    source: str
    sha256: str
    size_bytes: int
    collected_at: str
    profile: str
    text: str
    metadata: object = None


@dataclass(frozen=True)
class ChannelEvent:
    """The record shape of the host's channel event (Auditor collect.ChannelEvent)."""
    device: str
    channel: str
    request: str
    response_sha256: str
    response_bytes: int
    started_at: str
    finished_at: str
    outcome: str


def ssh_failure(error):
    # The host's classification of a session error (Auditor collect._ssh_failure) for the codes used here.
    return {"timeout": "timeout", "idle_timeout": "timeout"}.get(getattr(error, "code", None), "transport-error")


# A stand-in for the host services (netops_core.host.AuditorCollect): only records and bookkeeping, the
# collection itself is the plugin's.
SERVICES = SimpleNamespace(
    ChannelEvent=ChannelEvent, Snapshot=Snapshot, CHANNEL_SSH="ssh", OUTCOME_OK="ok", OUTCOME_FAILED="failed",
    EMPTY_SHA256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", SSH_IDLE_TIMEOUT_SECONDS=15.0,
    ANSI=re.compile("\x1b\\[[0-9;]*[A-Za-z]"), PAGER=re.compile("--More--"),
    moment=lambda clock: clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    ssh_source=lambda login, address, port: "%s@%s" % (login, address) if port == 22 else
    "%s@%s:%s" % (login, address, port),
    ssh_failure=ssh_failure,
    finished=lambda device, request, started, clock, digest, size, outcome, channel="ssh": ChannelEvent(
        device, channel, request, digest, size, started, SERVICES.moment(clock), outcome),
)


def collect_until(limit):
    return fortiswitch_collect.collect_fortiswitch(
        "switch", SimpleNamespace(address="192.0.2.1", port=22), SimpleNamespace(login="reader"), SERIAL,
        host=SimpleNamespace(collect=SERVICES, platforms=rules), session=InterruptedSession(limit),
        timeout=10, budget=1000000, clock=lambda: datetime.now(timezone.utc),
    )


def test_timeout_after_identity_keeps_partial_snapshot():
    snapshot, events = collect_until(1)
    assert not snapshot.metadata.complete
    assert snapshot.metadata.visibility(audit.HA_STATUS).reason == "timeout"
    assert l1.parse(snapshot.text) == snapshot.metadata.tree
    assert [event.outcome for event in events] == ["ok", "failed"]
    assert l1.outcome("timeout") == "not-evaluated"


def test_timeout_before_identity_refuses_with_event():
    with pytest.raises(CollectError, match="identity is unverified") as error:
        collect_until(0)
    assert error.value.events == (error.value.event,)
    assert error.value.event.outcome == "failed"
