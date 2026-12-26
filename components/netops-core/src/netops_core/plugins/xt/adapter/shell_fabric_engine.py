"""The write channel of a Fabric Engine (VOSS) operation of the Admin: one pinned ACLI session with its mode changes.

A refusal is an error of netops_core.api; the Admin converts it. The modules of the writes are imported on first use.
"""

from __future__ import annotations

import re
import time

from netops_core import session, ssh
from netops_core.api import AccessError, Rejected
from netops_core.host import role_callback

from ..identity import fabric_engine_ssh

_FABRIC_STARTUP = re.compile(r"more /intflash/(?:shared/)?[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\.cfg")
_FABRIC_MODE_PROMPT = re.compile(rb"(?m)^" + fabric_engine_ssh._PROMPT.pattern + rb"\Z")
_FABRIC_RESET_QUESTION = re.compile(
    rb"(?m)^[\x07 \t]*Are you sure you want to perform a scheduled reset\? \(y/n\) \?[ \t]{0,8}\Z"
)


class FabricEngineAdminShell:
    """Keep the original pinned ACLI channel across mode changes and timing-sensitive writes."""

    def __init__(self, shell, *, startup_reader=None):
        self.shell = shell
        self.login = shell.login
        self._startup_reader = startup_reader

    def enable(self):
        return self.shell.enable()

    def run(self, command):
        if _FABRIC_STARTUP.fullmatch(command):
            return self.shell._run(command)
        return self.shell.run(command)

    def read_startup(self, path):
        from .fabric_engine_save import read

        if self._startup_reader is not None:
            try:
                return role_callback(self._startup_reader)(path)
            except (Rejected, AccessError, OSError, UnicodeDecodeError):
                # The ACLI channel is still usable if SFTP is disabled on this target.
                pass
        return read(self, "more " + path)

    def _send(self, command, mode, *, question=None, response="y", preamble=b"", host=None, hidden=()):
        shell, transport = self.shell, fabric_engine_ssh
        terminal = shell._terminal
        prior = shell._prompt_raw
        marker = _FABRIC_MODE_PROMPT
        deadline = time.monotonic() + terminal.timeout_seconds
        budget = terminal.max_transcript_bytes
        if not shell._operation.acquire(blocking=False):
            raise session.SessionError("Fabric Engine ACLI already has a command in progress", code="busy")

        def expect(*patterns, echo=False):
            nonlocal budget
            while True:
                kind, data = shell._expect_step(patterns, deadline, budget)
                budget -= len(data)
                # A prompt without the echo of this command belongs to an earlier reply.
                if not echo or kind != 0 or data[:marker.search(data).start()].strip():
                    return kind, data

        try:
            started = ssh._moment(shell._clock)
            echoed = command.encode("ascii")
            terminal.send(command)
            responses = ((question, response),) if question is not None else hidden
            answered = 0
            masked_echo = b""
            for expected, reply in responses:
                kind, data = expect(marker, expected, echo=not answered)
                if kind == 0:
                    break
                before = data[:expected.search(data).start()]
                if hidden and answered:
                    unexpected = before.strip() not in (b"", masked_echo)
                else:
                    unexpected = transport._body([before], echoed, prior).strip() not in (b"", preamble)
                if unexpected:
                    raise session.SessionError("Unexpected output before a Fabric Engine response",
                                               code="unexpected_prompt")
                terminal.send(reply)
                echoed = b"" if hidden else reply.encode("ascii")
                if hidden:
                    masked_echo = b"*" * len(reply)
                answered += 1
            else:
                _, data = expect(marker, echo=not answered)
            found = marker.search(data)
            observed = transport.parse_prompt(found[0])
            body = transport._body([data[:found.start()]], echoed, prior)
            refusal = "device_cli_error" if transport._REFUSAL.search(body) else None
            if observed.slot != shell.prompt.slot or observed.host != (shell.prompt.host if refusal else host or shell.prompt.host):
                raise session.SessionError("Fabric Engine ACLI prompt identity changed", code="unexpected_prompt")
            if hidden and answered:
                if any(reply.encode("ascii") in body for _, reply in hidden):
                    refusal = "device_cli_error"
                # The final frame can include an ACLI execution banner and masked echo.
                # The profile verifies the operational effect from a separate session.
                body = b""
            if refusal is None and (observed.mode != mode or answered != len(responses)):
                raise session.SessionError("Fabric Engine ACLI mode or confirmation did not verify", code="unexpected_prompt")
            shell._accept(found[0])
            finished = max(started, ssh._moment(shell._clock))
            return transport.Result(int(refusal is not None), body, "", started, finished,
                                    prompt=observed, refusal=refusal, complete=refusal is None)
        except session.SessionError:
            terminal.close()
            if hidden:
                raise session.SessionError("Fabric Engine credential exchange did not complete", code="unexpected_prompt") from None
            raise
        except BaseException:
            terminal.close()
            raise
        finally:
            shell._operation.release()

    def _enter_config(self):
        if self.shell.prompt.mode == "privileged_exec":
            result = self._send("configure terminal", "config")
            if result.rc or self.shell.prompt.context != "config":
                raise session.SessionError("Fabric Engine could not enter global configuration", code="unexpected_prompt")

    def run_config(self, command, *, confirmation):
        return self._run_profile_command(command, confirmation=confirmation)

    def _run_profile_command(self, command, *, confirmation=None, host=None, hidden=()):
        from .exec_fabric_engine import _require_config_commands
        from ..plan.fabric_engine_fabric import ISIS_CONFIRMATION, ISIS_DISABLE_WARNING

        _require_config_commands((command,), domain=True)
        self._enter_config()
        if command == "exit" and self.shell.prompt.context == "config":
            raise session.SessionError("Fabric Engine profile tried to leave global configuration", code="unexpected_prompt")
        question = (self._question(confirmation.question) if confirmation else None)
        preamble = ISIS_DISABLE_WARNING if confirmation == ISIS_CONFIRMATION and command == confirmation.command else b""
        result = self._send(command, "config", question=question,
                            response=confirmation.response if confirmation else "y", preamble=preamble,
                            host=host, hidden=hidden)
        if command == "exit" and not result.rc and self.shell.prompt.context != "config":
            raise session.SessionError("Fabric Engine profile did not return to global configuration", code="unexpected_prompt")
        return result

    @staticmethod
    def _question(text):
        return re.compile(rb"(?m)^[\x07 \t]*" + re.escape(text.encode("ascii")) + rb"[ \t]{0,8}\Z")

    def run_interactive_config(self, command, plan, *, undo, credentials, confirmation):
        from ..plan.fabric_engine_l2 import Plan

        if isinstance(plan, Plan):
            previous, following = plan.prompt_transition[::(-1 if undo else 1)]
            if self.shell.prompt.host != previous:
                raise session.SessionError("Fabric Engine original prompt does not match the plan", code="unexpected_prompt")
            return self._run_profile_command(command, host=following, confirmation=confirmation)
        hidden = ()
        if not undo:
            prompts = (tuple((plan.credential_slot, text) for text in plan.credential_prompts)
                       if hasattr(plan, "credential_slot") else plan.credential_prompts)
            hidden = tuple((self._question(text), credentials[slot]) for slot, text in prompts)
        return self._run_profile_command(command, confirmation=confirmation, hidden=hidden)

    def recover_config(self, command):
        from ..plan.fabric_engine_fabric import ISIS_ENABLE

        if command != ISIS_ENABLE:
            raise session.SessionError("Unsupported Fabric Engine recovery command", code="invalid_command")
        if self.shell.prompt.mode == "config":
            self.finish_config()
        return self.run_config(command, confirmation=None)

    def finish_config(self):
        if self.shell.prompt.mode == "config" and not self.shell._terminal._closed:
            if self._send("end", "privileged_exec").rc:
                raise session.SessionError("Fabric Engine did not leave configuration mode", code="unexpected_prompt")

    def arm_reset(self, minutes):
        if type(minutes) is not int or not 1 <= minutes <= 59:
            raise session.SessionError("Invalid Fabric Engine reset interval", code="invalid_command")
        return self._send(f"reset -in {minutes}", "privileged_exec", question=_FABRIC_RESET_QUESTION)

    def configure(self, commands):
        from .exec_fabric_engine import _require_config_commands

        _require_config_commands(commands)
        result = self._send("configure terminal", "config")
        if result.rc:
            return result
        for command in commands:
            result = self._send(command, "config")
            if result.rc:
                self._send("end", "privileged_exec")
                return result
        return self._send("end", "privileged_exec")

    def execute(self, command):
        from . import exec_fabric_engine, fabric_engine_save

        if command not in (exec_fabric_engine.CANCEL, fabric_engine_save.COMMAND):
            raise session.SessionError("Invalid Fabric Engine EXEC write", code="invalid_command")
        return self._send(command, "privileged_exec")

    def select_primary_startup(self, path):
        from .sftp_fabric_engine import FABRIC_ENGINE_CONFIG_PATH

        if not FABRIC_ENGINE_CONFIG_PATH.fullmatch(path):
            raise session.SessionError("Invalid Fabric Engine startup path", code="invalid_command")
        result = self._send("configure terminal", "config")
        if result.rc:
            return result
        selected = self._send("boot config choice primary config-file " + path, "config")
        finished = self._send("end", "privileged_exec")
        return selected if selected.rc else finished

    def boot_selected_startup(self):
        return self._send("boot -y", "privileged_exec")
