"""Arista EOS in the device access of the Admin (access.DeviceAccess calls these functions with itself)."""

from __future__ import annotations

import re
import time

from netops_core import session
from netops_core.session_steps import LINE_TIMEOUT_SECONDS

SHARED_SSH_PLATFORMS = ("eos",)
MULTIPLEXED_SSH_PLATFORMS = ("eos",)
SNAPSHOT_PLATFORMS = ("eos",)
HELD_READ_PLATFORMS = ("eos",)
# Page length and width of the kept session (netops_admin.access._HeldSession); nothing is configured.
HELD_SETUP = {"eos": ("terminal length 0", "terminal width 32767")}
# The count of the other sessions (exec_eos.foreign_sessions). The guards of the management path read the same list
# without the last pipe and need the connection of the check account in it, so only this wording logs out the sessions of
# the operation first. show users takes 2 s on cEOS 4.36.1F, this answer 0.03 s.
QUERY_USERS = "show users detail | json | no-more"
SESSION_LISTINGS = (QUERY_USERS,)
# A grouped read opens a session of its own: eos_identity proves new logins by the sessions that were not there before.
OWN_READER_PLATFORMS = ("eos",)
# An exec channel repeats the command and names the line of a message ("> show vlan id 3999", "% VLAN 3999 not found in
# current VLAN database at line 1") and ends with status 1 for an error, also one in a JSON answer (cEOS 4.36.1F).
EOS_MESSAGE = re.compile(rb'(?m)^(?:[%!]|[ \t]*"(?:errors|warnings)"[ \t]*:)')
EOS_SNAPSHOT = "show running-config"


# The exec channel puts an empty line and the echo in front of the configuration and names the line in its header, the
# interactive session does not; the rest is the same.
EOS_HEADER = "! Command: " + EOS_SNAPSHOT
EXEC_HEADER = re.compile(r"\A\s*(?:> %s\n)?%s(?: at line [0-9]+)?\n" % (EOS_SNAPSHOT, EOS_HEADER))


def exec_only(_command) -> bool:
    """No show command of EOS needs an exec channel by its name."""
    return False


def exec_answer(_platform, command, body):
    """(status, answer) of an exec channel for the answer of the interactive session, None when only the exec channel
    can tell. The configuration begins with a message line, so its first and its last line decide."""
    text = body.replace(b"\r\n", b"\n")
    if re.search(rb"[\r\x08\x1b]", text) or text.startswith(b"%"):
        return None
    if command == EOS_SNAPSHOT:
        if not text.startswith(EOS_HEADER.encode("ascii") + b"\n") or not text.rstrip().endswith(b"\nend"):
            raise session.SessionError("the running configuration is not complete")
        return 0, text
    return None if EOS_MESSAGE.search(text) else (0, text)


def snapshot(access) -> str:
    # show running-config with privilege 15 at login (measured on cEOSLab 4.36.1F); the plan adapter refuses an answer
    # without its first line "! Command: show running-config" or its last line "end". Plans keep a digest of the text,
    # so it is the same for both ways of reading it.
    return EXEC_HEADER.sub(lambda _match: EOS_HEADER + "\n", access._query(access.credential, EOS_SNAPSHOT), count=1)


def eos_stage_restore(access, label, configuration, spec, *, error, transfer_seconds):
    """Load a private EOS configuration into a pending session and read it back in memory."""
    if access.device.platform != "eos" or not re.fullmatch(r"netops-restore-[0-9a-f]{12}", label):
        raise error("invalid EOS restore session")
    phase = "login"
    try:
        with access._session() as shell:
            access._login(shell, spec)

            def send_command(command, *, configuration_output=False, end_session=False):
                shell.send(command)
                _, data = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
                _, prompt_tail = shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
                if end_session and prompt_tail not in spec.ends:
                    raise error("EOS did not leave the restore candidate")
                text = data.decode("utf-8", "replace")
                # A candidate read and leaving the pending session can both print informational ! lines.
                refused = (re.search(r"(?m)^[ \t]*% ", text)
                           if configuration_output or end_session else spec.error(text))
                if refused is not None:
                    raise error("EOS refused the restore session step " + phase)
                return data.removesuffix(spec.anchor)

            phase = "terminal length"
            send_command("terminal length 0")
            phase = "open candidate"
            send_command("configure session " + label)
            phase = "clean candidate"
            send_command("rollback clean-config")
            phase = "copy terminal"
            shell.send("copy terminal: session-config")
            shell.expect([re.compile(rb"when done enter one or more control-d[^\n]*\n")], LINE_TIMEOUT_SECONDS)
            due = time.monotonic() + transfer_seconds
            for line in configuration.split("\n"):
                remaining = due - time.monotonic()
                if remaining <= 0:
                    raise error("EOS restore transfer timed out")
                shell.send(line)
                shell.expect([b"\n"], min(remaining, LINE_TIMEOUT_SECONDS))
            shell.end_input()
            _, answer = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
            shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
            if (b"Copy completed successfully." not in answer
                    or spec.error(answer.decode("utf-8", "replace")) is not None):
                raise error("EOS did not acknowledge the restore transfer")
            phase = "read candidate"
            candidate = send_command("show session-config", configuration_output=True).decode("utf-8", "strict")
            phase = "leave candidate"
            send_command("exit", end_session=True)
            return candidate
    except (session.SessionError, UnicodeError):
        raise error("the EOS restore transfer did not complete during " + phase) from None
