"""Fixed Unleashed login dialog over the pinned Core PTY."""
import hashlib
import re
import time

from netops_core import hostkey, ssh
from netops_core.api import CollectError
from netops_core.domain_schema import HIDDEN, INCOMPLETE, UNPROVEN, VISIBLE, SectionVisibility
from netops_core.rules import SnapshotMetadata
from netops_core.session import Session, SessionError
from netops_core.ssh_collection import (
    CHANNEL_SSH, EMPTY_SHA256, OUTCOME_FAILED, OUTCOME_OK, Snapshot,
    finished as _finished, moment as _moment, ssh_failure as _core_ssh_failure, ssh_source as _ssh_source,
)

from . import l1_ruckus

LOGIN = rb"(?:\A|\n)[ \t]*Please login:"
PASSWORD = rb"(?:\A|\n)[ \t]*[Pp]assword:"
USER = rb"(?:\A|\n)ruckus>[ \t]*\Z"
PROMPT = re.compile(rb"(?:\A|\n)ruckus#[ \t]*\Z")
PAGER = re.compile(rb"--\s*more\s*--|press (?:any key|space|<space>)|<--- more --->", re.I)


def _ssh_failure(error):
    if isinstance(error, SessionError) and error.code == "disconnected":
        if ssh.reason(error.final) in (ssh.AUTH_REFUSED, ssh.AUTH_UNSUPPORTED):
            return "authentication-failed"
    reason = _core_ssh_failure(error)
    return reason if reason in l1_ruckus.INCOMPLETE_REASONS else "transport-error"


def collect_unleashed(device, target, credential, timeout, budget, clock, authorize, inventory_platform, platform):
    profile = "enrolled-account"
    source = _ssh_source(profile, target.address, target.port)
    deadline = time.monotonic() + timeout
    events, sections, gaps = [], {}, {}
    phase = "login"
    started = _moment(clock)

    def event(command, began, projection, reason):
        # Channel evidence hashes and counts the public projection, never the secret-bearing wire response.
        data = projection.text().encode() if projection is not None else b""
        trace = _finished(device, f"{source} {command}", began, clock,
                          hashlib.sha256(data).hexdigest() if data else EMPTY_SHA256, len(data),
                          OUTCOME_FAILED if reason else OUTCOME_OK, CHANNEL_SSH)
        events.append(trace)
        return trace

    def expect(patterns, limit):
        nonlocal budget
        left = min(deadline - time.monotonic(), limit)
        if left <= 0 or budget <= 0:
            raise SessionError("Unleashed collection limit", code="timeout" if left <= 0 else "output_limit")
        index, answer = shell.expect(patterns, left, capture_max_bytes=budget, idle_timeout_seconds=min(left, 15))
        budget -= len(answer)
        return index, answer

    def advance(pattern, answer):
        _, seen = expect([pattern], 20)
        shell.discard(seen)
        shell.send(answer)

    def request(command):
        shell.send(command)
        index, data = expect([PROMPT, PAGER], timeout)
        if index == 1:
            return {}, "pager", False
        body = data[:PROMPT.search(data).start()]
        # An echoed vault password in a non-secret field invalidates the response as well.
        try:
            text = body.replace(b"\r\n", b"\n").decode("utf-8").lstrip("\n")
        except UnicodeDecodeError:
            return {}, "invalid-utf8", True
        echo, newline, text = text.partition("\n")
        if not newline or echo.strip() != command:
            return {}, "unrecognized-output", True
        if any(line.strip() == secret for line in text.split("\n")):
            return {}, "authentication-failed", True
        facts, reason = l1_ruckus.project(command, text)
        # Compare known values only against the public projection. Preserve short passwords
        # without performing global replacements that would corrupt ordinary CLI labels.
        if any(value == secret for row in facts.values() for value in row.values() if isinstance(value, str)):
            return {}, "authentication-failed", True
        return facts, reason, True

    if credential.kind != "password":
        raise CollectError("Unleashed CLI requires an enrolled SSH password credential")
    if target.legacy_ssh not in (None, "rsa-sha1"):
        raise CollectError("Unleashed supports only the pinned per-device rsa-sha1 exception")
    if authorize is not None:
        authorize()
    secret = credential.use()
    try:
        pin = hostkey.pinned_line(target.address, target.port, target.host_key_fingerprint, target.host_key)
        with Session(target.address, target.port, credential.login, credential, pin,
                     legacy_ssh=target.legacy_ssh, timeout_seconds=timeout, capture_max_bytes=budget) as shell:
            advance(re.compile(LOGIN), credential.login)
            advance(re.compile(PASSWORD), secret)
            index, seen = expect([re.compile(USER), re.compile(LOGIN), re.compile(PASSWORD)], 20)
            shell.discard(seen)
            if index:
                raise SessionError("Unleashed CLI authentication failed", code="auth")
            phase = "enable"
            shell.send("enable")
            _, seen = expect([PROMPT], 20)
            shell.discard(seen)
            event(phase, started, None, "")
            del seen

            interrupted = ""
            for command in l1_ruckus.COMMANDS:
                began = _moment(clock)
                reading = not interrupted
                facts, reason = {}, interrupted
                if reading:
                    try:
                        facts, reason, framed = request(command)
                        if not framed:
                            interrupted = reason
                    except SessionError as error:
                        reason = interrupted = _ssh_failure(error)
                if command == l1_ruckus.CONFIG and "management" in facts:
                    # The verified session supplies SSH evidence along with the configuration facts.
                    facts["management"]["ssh"] = True
                missing = {name: reason or "visibility-unproven" for name in l1_ruckus.SOURCES[command]
                           if name not in facts}
                sections.update(facts)
                gaps.update(missing)
                if reading:
                    event(command, began, l1_ruckus.Snapshot(facts, missing), reason)
                if command == l1_ruckus.SYSINFO and not facts:
                    raise CollectError(f"{source}: Unleashed identity unverified ({reason})", events[-1], events)
    except (SessionError, ssh.SshError, hostkey.HostKeyError) as error:
        reason = "host-key-pin" if isinstance(error, hostkey.HostKeyError) else _ssh_failure(error)
        failure = event(phase, started, None, reason)
        raise CollectError(f"{source} {phase}: {reason}", failure, events) from None

    tree = l1_ruckus.Snapshot(sections, gaps)
    text = tree.text()
    data = text.encode("utf-8")
    visibility = {
        name: SectionVisibility(VISIBLE, "content") for name in sections
    }
    for name, reason in gaps.items():
        state = (UNPROVEN if reason == "visibility-unproven" else
                 HIDDEN if reason == "permission-denied" else INCOMPLETE)
        visibility[name] = SectionVisibility(state, reason)
    metadata = SnapshotMetadata(inventory_platform, visibility, complete=not interrupted, tree=tree)
    return Snapshot(device, platform, CHANNEL_SSH, source, hashlib.sha256(data).hexdigest(),
                    len(data), _moment(clock), profile, text, metadata), tuple(events)
