"""FortiADC configuration read over SSH, and the FortiOS-dump part of the section completeness check.

One pinned Fortinet session, one time and byte budget for the identity step and the export. The
argument checks are :mod:`netops_core.transport_rest` and :mod:`netops_core.transport_ssh`, the
session is :func:`netops_core.session.fortinet_session`, the steps and the validated read are
:mod:`fortiadc_audit`. Snapshot, channel event, clock and SSH bookkeeping come from the host services
(``host.collect``). Every refusal is an :class:`netops_core.api.CollectError` carrying the channel
events recorded so far; the Auditor translates it into its own error with the same events.
"""
from __future__ import annotations

import hashlib
import types
from contextlib import ExitStack
from dataclasses import replace

from netops_core import completeness, firmware_warnings, hostkey, ssh, transport_rest as rest
from netops_core import legacy_ssh as legacy
from netops_core.api import CollectError
from netops_core.host import AuditorHost
from netops_core.platforms import device_identity
from netops_core.transport_session import SessionError

from ..identity import fortios as l1_fortios
from ..identity.dialog import fortinet_session
from . import checks_fortiadc, fortiadc_audit, fortiadc_certificates

PLATFORM_FORTIOS = "fortios"
PLATFORM_FORTIADC = "fortiadc"
# The header of a section in a FortiOS or FortiADC dump: "config <section>".
SECTION_HEADER = ("config ", "")

# FortiADC failure classes (docs/channels.md, "FortiADC"): the message is the fixed text of the class,
# never the text of the underlying error, which may quote device or client output.
FORTIADC_CLASSES = {
    "host-key-pin": "the inventory pin is missing or does not match the enrolled host key; nothing was sent",
    "host-key-mismatch": "the device presented a host key other than the pinned one; no password or command was sent",
    "authentication-failed": "the device refused the credential",
    "transport-error": "the connection closed before a prompt - check the network, the source address"
                       " and the account's trusted hosts",
    "timeout": "the device did not finish within the collection time budget",
    "pager": "the answer exceeded the pager continuation limit",
    "output-limit": "the collection exceeded its byte budget",
    "command-refused": "the device refused the command",
}
_FORTIADC_LOGIN = {"host_key": "host-key-mismatch", "auth": "authentication-failed", "output_limit": "output-limit"}
_FORTIADC_COMMAND = {"command_timeout": "timeout", "timeout": "timeout", "idle_timeout": "timeout",
                     "page_limit": "pager", "output_limit": "output-limit"}


def fortiadc_failure(error, login):
    """The class of a FortiADC collection failure in the login or the command phase."""
    if isinstance(error, hostkey.HostKeyError):
        return "host-key-pin"
    code = getattr(error, "code", None)
    table = _FORTIADC_LOGIN if login else _FORTIADC_COMMAND
    return table.get(code, "transport-error")


def fortiadc_error(source, command, failure, event, events):
    text = FORTIADC_CLASSES[failure]
    if failure == "transport-error" and command != "login":
        text = "the transport failed during the command"
    return CollectError("%s %s: %s: %s" % (source, command, failure, text), event, events)


def collect_fortiadc(host: AuditorHost, device, address, port, credential, host_key_fingerprint, host_key,
                     legacy_ssh, timeout, session, max_response_bytes, now, tls_fingerprint):
    """Identity, then the export, in one held session within one time and byte budget."""
    collect = host.collect
    implementation = fortiadc_audit
    identity_step, export_step = implementation.SSH_STEPS
    identity_command, export_command = identity_step.command, export_step.command
    budget_bytes = rest.checked_budget(max_response_bytes)
    seconds = min(rest.checked_timeout(timeout), implementation.TOTAL_SECONDS)
    rest.checked_credential(credential)
    try:
        profile = legacy.checked(legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    login = getattr(credential, "login", None)
    source = collect.ssh_source(login, address, port)
    clock = rest.clock(now)
    budget = implementation.Budget(seconds, budget_bytes)
    events = []

    def event(command, started, data, outcome):
        return collect.finished(device, "%s %s" % (source, command), started, clock, hashlib.sha256(data).hexdigest(),
                                len(data), outcome, collect.CHANNEL_SSH)

    with ExitStack() as stack:
        started = collect.moment(clock)
        try:
            if session is None:
                target = types.SimpleNamespace(
                    platform=PLATFORM_FORTIADC, address=address, port=port, legacy_ssh=profile,
                    host_key_fingerprint=host_key_fingerprint, host_key=host_key,
                )
                seconds_left = budget.seconds()
                session = stack.enter_context(fortinet_session(
                    target, credential, connect_timeout_seconds=budget.login_seconds(),
                    timeout_seconds=seconds_left, idle_timeout_seconds=min(implementation.IDLE_SECONDS, seconds_left),
                    capture_max_bytes=budget_bytes, max_pages=implementation.MAX_PAGES,
                ))
            else:
                budget.base = session.seen_bytes
        except (hostkey.HostKeyError, SessionError, ssh.SshError, OSError) as error:
            failed = event(identity_command, started, b"", collect.OUTCOME_FAILED)
            raise fortiadc_error(source, "login", fortiadc_failure(error, True), failed, (failed,)) from None

        def run(command):
            began = collect.moment(clock)
            try:
                result = implementation.run_step(session, budget, command)
            except implementation.BudgetSpent as error:
                failure = _FORTIADC_COMMAND[error.code]
            except (SessionError, ssh.SshError, OSError) as error:
                failure = fortiadc_failure(error, False)
            else:
                data = bytes(result.stdout)
                failure = ""
                if result.rc == 1:
                    failure = "command-refused"
                elif result.rc != 0 or result.continuation:
                    failure = "transport-error"
                elif budget.remaining_bytes(session) < 0:
                    failure = "output-limit"
                if not failure:
                    firmware_warnings.observe_cli(device, PLATFORM_FORTIADC, command, result.rc, data)
                    events.append(event(command, began, data, collect.OUTCOME_OK))
                    if command == identity_command and budget.remaining_bytes(session) <= 0:
                        # Nothing is left for the export: stop before sending it.
                        failed = event(export_command, collect.moment(clock), b"", collect.OUTCOME_FAILED)
                        events.append(failed)
                        raise fortiadc_error(source, export_command, "output-limit", failed, tuple(events))
                    return data
                failed = event(command, began, data, collect.OUTCOME_FAILED)
                events.append(failed)
                raise fortiadc_error(source, command, failure, failed, tuple(events))
            failed = event(command, began, b"", collect.OUTCOME_FAILED)
            events.append(failed)
            raise fortiadc_error(source, command, failure, failed, tuple(events))

        try:
            audited = implementation.read(run, login)
        except implementation.IdentityError as error:
            refused = replace(events[-1], outcome=collect.OUTCOME_FAILED)
            events[-1] = refused
            raise CollectError("%s %s: device identity not verified (%s)" % (source, identity_command, error.code),
                               refused, tuple(events)) from None
    if audited.integrity_reason:
        events[-1] = replace(events[-1], outcome=collect.OUTCOME_FAILED)
    snapshot = collect.Snapshot(device, PLATFORM_FORTIADC, collect.CHANNEL_SSH, source, audited.sha256,
                                audited.size_bytes, events[-1].finished_at, login, audited.text)
    metadata = implementation.snapshot_metadata(snapshot, {}, {}, audited=audited, host=host)
    model, version, build = audited.identity
    metadata = replace(metadata, identity=device_identity(PLATFORM_FORTIADC, version, model, build=build))
    if tls_fingerprint is not None and audited.context is not None:
        areas = frozenset(("system", "load-balance"))
        rows = None
        if not checks_fortiadc._blocked(audited.context, areas):
            rows = fortiadc_certificates.read(address, tls_fingerprint, credential, audited.identity)
        observation = None if rows is None else (clock(), rows)
        metadata = replace(metadata, auxiliary={checks_fortiadc.CERTIFICATE_AUXILIARY: observation})
    return replace(snapshot, metadata=metadata), tuple(events)


def fortios_statements(text) -> list:
    statements = []
    try:
        for _start, statement in l1_fortios.logical_lines(text):
            statements.append(statement)
    except l1_fortios.TruncatedError:
        pass
    return statements


def fortios_unterminated_line(text):
    """The FortiOS/FortiADC branch of the unterminated-line check (the first line cut off at the end)."""
    try:
        l1_fortios.parse(text)
    except l1_fortios.TruncatedError as error:
        return error.line
    except l1_fortios.ParseError:
        head, newline, _ = text.rpartition("\n")
        if not newline or text.endswith("\n"):
            return None
        return fortios_unterminated_line(head + newline)
    return None


def fortios_missing_sections(text, required_sections, platform=PLATFORM_FORTIOS) -> tuple:
    """The FortiOS/FortiADC branch of the missing-sections check; ``platform`` only names the family in the refusal."""
    if not isinstance(text, str):
        # Only the type: a refused input can be a whole device export with its secrets.
        raise CollectError("text must be a string, got %s" % ("None" if text is None else type(text).__name__))
    prefix, suffix = SECTION_HEADER
    return completeness.missing_by_header(fortios_statements(text), required_sections, platform, prefix, suffix)
