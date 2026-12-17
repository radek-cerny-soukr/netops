"""Fortinet write dialogs on a host-owned Admin session."""

from dataclasses import dataclass
import re
from typing import Callable

from netops_core.api import AccessError
from netops_core.transport_session import SessionError

from ..identity import fortinet_cli, fortios as identity_fortios
from ..plan import fortiadc, fortiadc_ha_action as ha, fortios, fortios_secrets, fortios_write_scope
from . import fortiadc_maintenance as maintenance

LINE_TIMEOUT_SECONDS = 30.0
QUERY_TIMEOUT_SECONDS = 60.0


@dataclass(frozen=True)
class LineTools:
    """Shared line handling supplied separately from the account and session."""

    step: Callable
    enter: Callable
    leave: Callable
    where: Callable
    without_secret: Callable
    answer: Callable
    line_seconds: Callable
    scope_transition: Callable



def verify_fortinet_hostname(shell, spec):
    if not fortinet_cli.has_hostname(shell, spec.anchor.lstrip(b"\n")):
        shell.close()
        raise AccessError("the Fortinet prompt does not match the device hostname")


def fortios_maintenance_command(session, command, *, question=None, required=False, sent=None, seconds=30):
    """Send a maintenance line, acknowledging only its expected FortiOS dialog."""
    with session() as shell:
        original = shell.context
        reply = fortinet_cli.dialog(shell, command, seconds, confirmation=True,
                                    sent=sent if question is None else None)
        if reply.rc or reply.continuation:
            shell.close()
            raise AccessError("FortiOS refused the maintenance line")
        if reply.confirmation:
            if question is None or re.search(question, reply.stdout.decode("utf-8", "replace"), re.MULTILINE) is None:
                shell.close()
                raise AccessError("FortiOS presented an unexpected maintenance question")
            reply = fortinet_cli.dialog(shell, "y", seconds, confirmation=True, prompt_for=command, sent=sent,
                                        capture_interrupted=True)
        elif required:
            shell.close()
            raise AccessError("FortiOS did not present the expected maintenance question")
        if reply.confirmation:
            # The only affirmative answer is the first, command-specific
            # question. An image authenticity warning must be denied.
            if not reply.interrupted:
                fortinet_cli.dialog(shell, "n", seconds, confirmation=True, prompt_for=command,
                                    capture_interrupted=True)
            return "unsigned", ""
        if reply.interrupted and not reply.rc:
            return "interrupted", reply.stdout.decode("utf-8", "replace")
        if reply.rc or reply.continuation or reply.context != original:
            shell.close()
            raise AccessError("FortiOS did not return to the expected maintenance context")
        return "accepted", reply.stdout.decode("utf-8", "replace")


def fortinet_password(shell, use_password, command, seconds, *, typed=None, required=False):
    # both dialogs await the prompt of the command (a `next` returns to the table), never the one of the password
    reply = fortinet_cli.dialog(shell, command, seconds, typed=typed, password=True, prompt_for=command)
    if reply.password and not reply.rc:
        try:
            answer = fortinet_cli.dialog(shell, use_password(), seconds, password=True, prompt_for=command)
            if answer.password:
                raise AccessError("the device did not accept the administrator password")
            return answer
        except BaseException:
            shell.close()
            raise
    if reply.password:
        shell.close()
    if required:
        raise AccessError("the device did not ask for the administrator password")
    return reply


def fortinet_apply(session, access, steps, spec, *, tools: LineTools, begin_answers, require_vdom):
    """Use the host's account and callbacks. Publish the answer list before resolving lines."""
    prepared = [tools.step(step) for step in steps]
    if any(kind not in ("line", "password") for kind, _, _ in prepared):
        raise AccessError("unsupported Fortinet session step")
    if any(kind == "password" for kind, _, _ in prepared) and access.credential.kind != "password":
        raise AccessError("the administrator password prompt needs a password write credential")
    accepted, frames, answers = 0, [], []
    begin_answers(answers)
    continuing, quotes = False, (False, False)
    password = access.credential.use() if any(kind == "password" for kind, _, _ in prepared) else ""
    tokens = {match[1].encode("ascii") for _, text, _ in prepared
              if (match := re.fullmatch(r'set value "Bearer ([0-9A-Za-z]+)"', text))}
    # A write with vault secrets resolves every line before the first one is
    # sent (nothing is sent when one cannot be resolved) and hides the values in every answer right after it is
    # decoded, before it is kept, passed to line_answered or named by an error
    bundle = getattr(spec, "secret_bundle", None)
    wire = [text for _, text, _ in prepared]
    if bundle is not None:
        try:
            wire = bundle.resolve_all(wire)
        except fortios_secrets.SecretUnusable as exc:
            raise AccessError("no line was sent: %s (%s)" % (exc, fortios_secrets.REF_UNUSABLE), 0) from None

    def redacted(data, secret):
        for token in tokens:
            data = data.replace(token, b"<token>")
        text = tools.without_secret(data, secret).decode("utf-8", "replace")
        return bundle.hide(text) if bundle is not None else text

    try:
        with session() as shell:
            verify_fortinet_hostname(shell, spec)
            domain = getattr(access.device, "vdom", None)
            if domain is not None:
                in_vdom = fortios_write_scope.is_scoped_block(wire, domain, fortios_write_scope.VDOM_TABLES)
                if not in_vdom and not fortios_write_scope.is_scoped_block(
                        wire, None, fortios_write_scope.AUTOMATION):
                    raise fortios_write_scope.refuse("the FortiOS write lacks its approved CLI scope")
                if in_vdom:
                    require_vdom(shell, domain)
            original = shell.context
            try:
                for number, (kind, text, _) in enumerate(prepared, 1):
                    if access.line_guard is not None and not access.line_guard():
                        raise AccessError("line %d was not sent: the safeguard of the device has too little time left"
                                          % number, accepted)
                    if not continuing:
                        tools.enter(frames, text)
                    seconds = tools.line_seconds(spec, text)
                    if kind == "password":
                        try:
                            reply = fortinet_password(shell, access.credential.use, text, seconds, typed=spec.typed)
                        except AccessError as exc:
                            raise AccessError(str(exc), accepted) from None
                    elif (access.device.platform == "fortios" and re.fullmatch(
                            re.escape(fortios.SWITCH_POE_RESET) + r"S[A-Z0-9]{11,15} port[1-9][0-9]{0,2}", text)):
                        command = wire[number - 1]
                        reply = fortinet_cli.dialog(shell, command, seconds, typed=spec.typed, confirmation=True,
                                                    sent=access.line_sent if number == 1 else None)
                        if reply.confirmation and reply.rc == 0:
                            reply = fortinet_cli.dialog(shell, "y", seconds, confirmation=True, prompt_for=command)
                    else:
                        reply = fortinet_cli.dialog(shell, wire[number - 1], seconds, typed=spec.typed,
                                                    **({"confirmation": True} if domain is not None and
                                                       number == 2 and text == f'edit "{domain}"' else {}),
                                                    sent=access.line_sent if number == 1 else None)
                    data = b"\n" + reply.stdout
                    answer = data.decode("utf-8", "replace")
                    secret = password if kind == "password" else ""
                    answers.append(redacted(data, secret))
                    marker = spec.error(answer)
                    if marker is not None or reply.rc == 1 or reply.password or reply.confirmation:
                        if reply.continuation or reply.password or reply.confirmation:
                            shell.close()
                        detail = tools.answer(spec, answer if bundle is None else answers[-1], marker or "CLI error")
                        raise AccessError("line %d%s was refused by the device: %s"
                                          % (number, tools.where(frames), redacted(detail.encode("utf-8"), secret)),
                                          accepted)
                    if access.device.platform == "fortios":
                        if continuing or text.startswith('set script "'):
                            quotes = identity_fortios._quote_state(("\n" if continuing else "") + text, *quotes)
                        if (domain is not None and number == 2 and text == f'edit "{domain}"'
                                and b"new entry" in reply.stdout.lower()):
                            shell.close()
                            raise AccessError("the approved FortiOS VDOM disappeared before the write", accepted)
                        if reply.continuation != quotes[0] or not tools.scope_transition(
                                frames, text, original, reply.context, continuing):
                            shell.close()
                            raise AccessError("line %d did not return the expected FortiOS CLI context" % number,
                                              accepted)
                    if not continuing:
                        tools.leave(frames, text)
                    continuing = reply.continuation
                    accepted += 1
                    if access.line_answered is not None:
                        access.line_answered(number, answers[-1])
                if continuing or frames or shell.context != original:
                    raise AccessError("Fortinet write did not return to its original CLI context", accepted)
            except BaseException as exc:
                if (not continuing and shell.context != original and access.device.platform == "fortios"
                        and isinstance(exc, AccessError) and "was refused by the device" in str(exc)
                        and abort_block(shell, original, spec, tools.line_seconds)):
                    frames.clear()
                if continuing or shell.context != original or (original is not None and frames):
                    shell.close()
                raise
    except SessionError as exc:
        reason = redacted(str(exc).encode("utf-8"), password)
        raise AccessError("interactive session failed after %d lines: %s" % (accepted, reason), accepted) from None
    return accepted


def fortiadc_confirm_action(session, access, command, spec):
    """Send the affirmative reply only for the fixed, approved FortiADC dialog."""
    if access.device.platform != "fortiadc" or command not in (maintenance.REBOOT_COMMAND, ha.SET, ha.UNSET):
        raise AccessError("unsupported FortiADC confirmation command")
    reboot = command == maintenance.REBOOT_COMMAND
    ready = {maintenance.REBOOT_COMMAND: "This operation will reboot the system !",
             ha.SET: "This operation will force this device to failover to standby!"}
    sent = False

    def answered():
        nonlocal sent
        sent = True

    with session() as shell:
        verify_fortinet_hostname(shell, spec)
        original = shell.context
        if access.line_guard is not None and not access.line_guard():
            raise AccessError("FortiADC action dispatch was refused before sending")
        reply = fortinet_cli.dialog(shell, command, LINE_TIMEOUT_SECONDS, confirmation=True, role_change=not reboot)
        if reply.confirmation and not reply.rc:
            lines = [line.strip() for line in reply.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
            if command not in ready or lines != [ready[command]]:
                shell.close()
                raise AccessError("the FortiADC confirmation did not name the requested action")
            try:
                reply = fortinet_cli.dialog(shell, "y", LINE_TIMEOUT_SECONDS, confirmation=True,
                                            prompt_for=command, sent=answered, role_change=not reboot)
            except SessionError:
                if reboot and sent:
                    # Reboot closes the terminal. The caller still has to verify a new boot on the same chassis.
                    return
                raise
        text = reply.stdout.decode("utf-8", "replace").strip()
        expected = "System is rebooting..." if reboot else (
            "HA failover-standby is set." if command == ha.SET else "HA failover-standby is unset.")
        if (reply.rc or reply.continuation or reply.password or reply.confirmation or text != expected
                or reply.context != original or (reboot and not sent)):
            raise AccessError("FortiADC action acknowledgement could not be verified")


def fortiadc_ha_query(session, platform, command):
    """Read across a potential HA role-prefix transition on the same pinned terminal."""
    if platform != "fortiadc" or command not in (fortiadc.HA_STATUS, ha.SYSTEM, ha.STATUS):
        raise AccessError("unsupported FortiADC HA status command")
    with session() as shell:
        original = shell.context
        reply = fortinet_cli.dialog(shell, command, QUERY_TIMEOUT_SECONDS, role_change=True)
        if reply.rc or reply.continuation or reply.context != original:
            raise AccessError("FortiADC HA query did not return to its original context")
        return reply.stdout.decode("utf-8", "replace")


def fortiadc_reboot_return(device, release_session, sleep, connect):
    """Allow the reboot to finish and at most one new pinned SSH login."""
    if device.platform != "fortiadc" or release_session is None:
        raise AccessError("FortiADC reboot requires a held operation")
    release_session()
    sleep(60)
    for attempt in range(16):
        try:
            with connect((device.address, device.port), timeout=3):
                break
        except OSError:
            if attempt == 15:
                raise AccessError("FortiADC SSH port did not return after reboot") from None
            sleep(15)
    # Allow the daemon to start accepting logins after the successful TCP probe.
    sleep(10)


def abort_block(shell, original, spec, line_seconds) -> bool:
    """firewall commit: a line the device refused inside a config or edit block leaves FortiOS in that block. `abort`
    discards the unfinished edit and returns the held session to its context, so the return of a profile batch
    runs on the same session (one held session per operation and account)."""
    try:
        reply = fortinet_cli.dialog(shell, "abort", line_seconds(spec, "abort"))
    except Exception:
        return False
    return reply.rc == 0 and not reply.continuation and not reply.password and shell.context == original


def generate_api_key(session, use_password, command: str, spec) -> str:
    """Fortinet branch after the caller validates credential kind and anchor."""
    try:
        with session() as shell:
            verify_fortinet_hostname(shell, spec)
            original = shell.context
            reply = fortinet_password(shell, use_password, command, LINE_TIMEOUT_SECONDS, required=True)
            if reply.continuation or reply.context != original:
                shell.close()
                raise AccessError("API key generation did not return to its original CLI context")
            answer = reply.stdout.decode("utf-8", "replace")
            if reply.rc or spec.error("\n" + answer) is not None:
                raise AccessError("the device refused API key generation")
            # Parse before redaction: a password fragment can occur in the fixed header or the key.
            return fortios.api_key(answer, response=True)
    except SessionError as exc:
        raise AccessError("interactive session failed while generating the API key: %s" % exc) from None
