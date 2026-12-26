"""Compatibility with Admin dialogs that need more than Core's command result."""
from dataclasses import dataclass
import re
from time import monotonic

from netops_core.transport_session import SessionError

from .dialog import (
    FORTINET_COMMAND_MAX_BYTES, _FORTINET_CONTEXT, _FortinetOutput, _fortinet_prompt,
)


PASSWORD = re.compile(rb"(?i)[ \t]*(?:Please enter current administrator )?password:[ \t]*\r?\Z")
CONFIRMATION = re.compile(rb"(?i)[ \t]*Do you want to continue\?[ \t]*\(y/n\)[ \t]*\r?\Z")
INTERRUPTED = ("disconnected", "timeout", "idle_timeout")


@dataclass(frozen=True)
class Reply:
    rc: int
    stdout: bytes
    context: str | None
    continuation: bool
    password: bool
    confirmation: bool = False
    interrupted: str | None = None


class _DialogOutput(_FortinetOutput):
    # Core intentionally discards CLI error bodies. Admin needs exact absence
    # markers and the full answer for its restricted account and write checks.
    def __init__(self, *args, password=False, confirmation=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.ask_password = password
        self.ask_confirmation = confirmation
        self.probe_at_once = not (password or confirmation)

    def password(self):
        return self.ask_password and self.line_head and self.erase is None and PASSWORD.fullmatch(self.pending) is not None

    def continuation(self):
        return self.password() or self.confirmation() or super().continuation()

    def confirmation(self):
        return (self.ask_confirmation and self.line_head and self.erase is None
                and CONFIRMATION.fullmatch(self.pending) is not None)


def dialog(shell, command, seconds, *, typed=None, password=False, confirmation=False,
           capture_max_bytes=None, sent=None, prompt_for=None, role_change=False, capture_interrupted=False):
    """Use the open Core PTY and its frame reader for an Admin CLI dialog. `sent` is called once the line has been
    written to the session, before the device answers (a step of a profile batch starts only then).
    `prompt_for` names the CLI line whose prompt the dialog awaits when it differs from the sent text: the answer to
    the administrator password prompt ends with the prompt of the line that asked for it (after `next` the device is
    back in the table, measured on FortiOS 8.0.2 build0251), not with the prompt before the answer."""
    shell._alive()
    wire = command if typed is None else typed(command)
    if any(mark in wire for mark in ("\n", "\r", "\0")):
        raise SessionError("Fortinet SSH input must be a single line", code="invalid_command")
    data = wire.encode("utf-8")
    if len(data) > FORTINET_COMMAND_MAX_BYTES:
        raise SessionError("Fortinet SSH input exceeds the command byte limit", code="invalid_command")
    if not shell._command_lock.acquire(blocking=False):
        raise SessionError("Fortinet SSH already has a command in progress", code="busy")
    try:
        deadline = monotonic() + seconds
        budget = shell._limits[2] if capture_max_bytes is None else capture_max_bytes
        pattern = shell._prompt_pattern
        if role_change:
            if shell._platform != "fortiadc" or (original := _fortinet_prompt("fortiadc").fullmatch(shell._context_prompt)) is None:
                raise SessionError("the FortiADC role prompt was not identified", code="unexpected_prompt")
            pattern = _fortinet_prompt("fortiadc", original["host"])
        output = _DialogOutput(pattern, command=command.encode("utf-8"),
                               previous=shell._last_prompt, allow_continuation=shell._platform == "fortios",
                               exact_prompt=(None if role_change else shell._expected_prompt(prompt_for) if prompt_for is not None else
                                             shell._expected_prompt(command, navigate=False if password else None)),
                               keep_refusal=True, password=password, confirmation=confirmation)
        shell._write_input(data + b"\n", deadline)
        if sent is not None:
            sent()
        try:
            match = shell._read_output(output, deadline, seconds, budget, shell._limits[3])
        except SessionError as error:
            if not capture_interrupted or error.code not in INTERRUPTED:
                raise
            shell.close()
            # Only complete lines are evidence. The pending line may be a
            # second confirmation prompt or a truncated refusal or success.
            return Reply(int(output.refused), bytes(output.output), shell.context, False, False,
                         output.confirmation(), error.code)
        asked = output.password()
        confirm = output.confirmation()
        if match is not None:
            if role_change:
                if match["ending"] != original["ending"] or match["context"] != original["context"]:
                    raise SessionError("the FortiADC role prompt changed CLI context", code="unexpected_prompt")
                shell._prompt_pattern = re.compile(re.escape(match["identity"]) + _FORTINET_CONTEXT
                                                  + re.escape(match["ending"]))
            shell._accept_prompt(match)
        else:
            shell._last_prompt = output.pending
        incomplete = match is None and not (asked or confirm)
        return Reply(1 if output.refused else 2 if incomplete else 0, bytes(output.output),
                     shell.context, incomplete, asked, confirm)
    except BaseException:
        shell.close()
        raise
    finally:
        shell._command_lock.release()


def has_hostname(shell, hostname):
    return _fortinet_prompt(shell._platform, hostname).fullmatch(shell._last_prompt) is not None
