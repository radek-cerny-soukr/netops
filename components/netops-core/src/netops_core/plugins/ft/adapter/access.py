"""Fortinet read policy for Admin: session reads, exports and Admin reads on an already selected operation session.

The caller owns accounts, session lifetime and login history."""
from __future__ import annotations

import hashlib
import re
from contextlib import contextmanager

from netops_core import firmware_warnings, prompt, ssh, transport_ssh
from netops_core.api import AccessError, AuditSessionLost
from netops_core.host import AdminHost, HelperConfiguration
from netops_core.transport_session import SessionError

from ..audit import fortiadc_audit
from ..audit.collect_adc import fortiadc_failure
from ..disclosure import fortios_redact
from ..identity import firmware_fortinet, fortinet_cli
from ..plan import fortios, fortios_write_scope

QUERY_TIMEOUT_SECONDS = 60.0
SNAPSHOT_TIMEOUT_SECONDS = 180.0
LOGIN_TIMEOUT_SECONDS = 30.0


def public_fortios(host: AdminHost, access, answer, firmware=None):
    """The masked form of a FortiOS answer. An operation keeps it under the digest of the answer, so the audit does
    not mask the same configuration again. Only masked text is kept and it is dropped with the operation."""
    key, forbidden = getattr(access, "secret_tag_key", None), access.fortios_redaction_values
    kept = getattr(access, "_fortinet_public", None)
    name = None if kept is None else (hashlib.sha256(answer.encode("utf-8")).digest(), key, tuple(forbidden))
    public = None if kept is None else kept.get(name)
    if public is None or firmware not in (None, public.firmware):
        public = fortios_redact.public_text(answer, key, firmware, configuration=host.configuration, forbidden=forbidden)
        if kept is not None:
            kept[name] = public
    return public


def require_shell(shell, *, audited_writer):
    if audited_writer and (shell is None or shell._closed):
        raise AuditSessionLost()
    if shell is None:
        raise AccessError("Fortinet SSH login already failed in this operation")
    return shell


def require_rescue(login, rescue):
    if login != rescue["name"]:
        raise AccessError("the rescue credential does not match the rescue administrator")
    return rescue["address"]


def verify_fortios_path(host: AdminHost, access, shell):
    result = access._fortinet_read(shell, "get system status", QUERY_TIMEOUT_SECONDS)
    if result.rc or host.access.fortios_version_record(result.stdout.decode("utf-8")) is None:
        raise AccessError("the independent FortiOS session could not be verified")


def fortios_login_wait(now, login_times, deadline=None):
    starts = [began for began, _ in login_times.values()]
    wait = max(0, 20 - (now - max(starts, default=now - 20)))
    if deadline is not None and now + wait + LOGIN_TIMEOUT_SECONDS >= deadline:
        raise AccessError("no time left for a new FortiOS SSH session")
    return wait


def fresh_fortios_query(host: AdminHost, access, shell, command, *, allow_missing=False):
    result = access._fortinet_read(shell, command, QUERY_TIMEOUT_SECONDS, keep_refusal=allow_missing)
    answer = prompt.cleaned(fortios_redact.decode_config(result.stdout), "fortios")
    if result.rc and not (allow_missing and fortios._answers_not_found(answer)):
        raise AccessError("the new FortiOS session could not read the administrator configuration" if allow_missing
                          else "the new FortiOS session could not read the administrator slots")
    return public_fortios(host, access, answer)


def fortiadc_audit_read(host: AdminHost, access, shell, login):
    """Validate an export on the already selected write session."""
    require_shell(shell, audited_writer=True)
    budget = fortiadc_audit.Budget(SNAPSHOT_TIMEOUT_SECONDS, fortiadc_audit.MAX_BYTES)
    budget.base = shell.seen_bytes

    def run(command):
        original = shell.context
        try:
            result = fortiadc_audit.run_step(shell, budget, command)
        except fortiadc_audit.BudgetSpent as exc:
            # Only these two command failures can be raised by the read budget.
            failure = fortiadc_failure(exc, False) if exc.code in ("timeout", "output_limit") else "transport-error"
            raise host.access.fortiadc_audit_rejected(failure) from None
        except (SessionError, ssh.SshError, OSError) as exc:
            if shell._closed:
                # Core closes the shell when run() fails: the write session of the operation is lost
                raise AuditSessionLost(fortiadc_failure(exc, False)) from None
            raise host.access.fortiadc_audit_rejected(fortiadc_failure(exc, False)) from None
        if result.continuation or result.context != original:
            shell.close()
            raise AuditSessionLost("transport-error")
        if result.rc == 1:
            raise host.access.fortiadc_audit_rejected("command-refused")
        if result.rc != 0:
            raise host.access.fortiadc_audit_rejected("transport-error")
        if budget.remaining_bytes(shell) < 0:
            raise host.access.fortiadc_audit_rejected("output-limit")
        firmware_warnings.observe_cli(access.device.name, access.device.platform, command, result.rc, result.stdout)
        return bytes(result.stdout)

    try:
        audited = fortiadc_audit.read(run, login)
    except fortiadc_audit.IdentityError as exc:
        raise host.access.fortiadc_audit_rejected("identity-" + exc.code) from None
    if audited.integrity_reason or audited.context is None:
        raise host.access.fortiadc_audit_rejected(audited.integrity_reason or "context-missing")
    return audited


def fortios_snapshot(host: AdminHost, access, for_audit=False):
    """Use one write-account session for the console check and snapshot."""
    try:
        with access._fortinet(access.credential) as shell:
            if getattr(access.device, "vdom", None) is not None:
                text = vdom_snapshot(host, access, shell)
            else:
                console = access._fortinet_read(shell, "get system console", SNAPSHOT_TIMEOUT_SECONDS)
                answer = prompt.cleaned(console.stdout.decode("utf-8", "replace"), "fortios")
                field = transport_ssh.field(answer, "output")
                if console.rc or field is None:
                    raise AccessError("cannot read output from 'get system console'")
                if field != "standard":
                    raise AccessError("set console output to standard first")
                result = access._fortinet_read(shell, "show", SNAPSHOT_TIMEOUT_SECONDS)
                if result.rc or not result.stdout.strip():
                    raise AccessError("show did not return a complete snapshot")
                text = prompt.cleaned(fortios_redact.decode_config(result.stdout), "fortios")
                firmware_fortinet.observe_fortios_config(access.device.name, text)
            fortios.forget_parsed()
            public = public_fortios(host, access, text)
            return (public, text) if for_audit else public
    except (AccessError, SessionError) as exc:
        raise AccessError("snapshot collection failed: %s" % exc) from None


@contextmanager
def fortios_context(shell, domain):
    home = shell.context
    if home is not None:
        shell.close()
        raise fortios_write_scope.refuse("the FortiOS session did not start at the top-level prompt")

    def enter(command, expected):
        answer = fortinet_cli.dialog(shell, command, QUERY_TIMEOUT_SECONDS, confirmation=True)
        if (answer.rc or answer.continuation or answer.confirmation or answer.context != expected
                or (expected == domain and domain is not None and b"new entry" in answer.stdout.lower())):
            shell.close()
            raise fortios_write_scope.refuse("the requested FortiOS CLI context could not be verified")

    commands = fortios_write_scope.prefix(domain)
    enter(commands[0], "global" if domain is None else "vdom")
    try:
        if domain is not None:
            enter(commands[1], domain)
        yield
    finally:
        if not shell._closed:
            enter("end", home)


def scoped_show(access, shell, command):
    result = access._fortinet_read(shell, command, SNAPSHOT_TIMEOUT_SECONDS)
    if result.rc or not result.stdout.strip():
        raise fortios_write_scope.refuse("FortiOS refused a read required to verify the VDOM scope")
    return prompt.cleaned(fortios_redact.decode_config(result.stdout), "fortios")


def require_vdom(access, shell, domain):
    status = scoped_show(access, shell, fortios_write_scope.STATUS)
    firmware_warnings.observe_cli(access.device.name, "fortios", fortios_write_scope.STATUS, 0, status)
    fortios_write_scope.require_live_mode(status)
    with fortios_context(shell, None):
        fortios_write_scope.require_inventory(scoped_show(access, shell, fortios_write_scope.INVENTORY), domain)
    return status


def vdom_snapshot(host: AdminHost, access, shell):
    domain = access.device.vdom
    status = require_vdom(access, shell, domain)
    identity = host.access.fortios_version_record(status)
    if identity is None:
        raise fortios_write_scope.refuse("the FortiOS VDOM firmware identity is unreadable")
    model, version, build = identity
    hardware = model.removeprefix("FortiGate-").upper()
    model_code = ("FG" if hardware.startswith("VM") else "FGT") + hardware
    header = f"#config-version={model_code}-{version}-FW-build{build}-0:opmode=0:vdom=1"
    with fortios_context(shell, None):
        console = scoped_show(access, shell, "get system console")
        if transport_ssh.field(console, "output") != "standard":
            raise AccessError("set console output to standard first")
        config = scoped_show(access, shell, fortios_write_scope.GLOBAL_CONFIG)
        globals_ = [fortios_write_scope.live_global_config(config)]
        for table in sorted(fortios_write_scope.GLOBAL_TABLES - {"system global"}):
            globals_.append(scoped_show(access, shell, "show " + table))
    with fortios_context(shell, domain):
        scoped = scoped_show(access, shell, "show")
    return fortios_write_scope.compose(header, domain, scoped, "\n".join(globals_))


def profile_read(access, shell, command, limit, keep_refusal):
    domain = getattr(access.device, "vdom", None)
    if domain is None or command == "get system status":
        return access._fortinet_read(shell, command, limit, keep_refusal=keep_refusal)
    selected = fortios_write_scope.query_domain(command, domain)
    if selected is not None:
        with access._fortinet(access.credential) as writer:
            require_vdom(access, writer, selected)
    with fortios_context(shell, selected):
        return access._fortinet_read(shell, command, limit, keep_refusal=keep_refusal)


FORTIOS_GUARD_ENTRY = re.compile(
    r'show (?:full-configuration )?system (?:automation-(?:action|trigger|stitch)|api-user|accprofile) "?'
    + re.escape(fortios.SAFEGUARD_PREFIX) + r'[0-9a-f]{12}-[a-z]+"?'
)
FORTIOS_MAINTENANCE_FIELD = re.compile(
    r"show full-configuration (switch-controller managed-switch|wireless-controller wtp(?:-profile)?|wireless-controller global)"
    r"(?: [A-Za-z0-9][A-Za-z0-9._-]{0,95})? \| grep (firmware-provision(?:-latest)?|image-download|wtp-profile|vaps)"
)
FORTIOS_MAINTENANCE_FIELDS = {
    "switch-controller managed-switch": {"firmware-provision", "firmware-provision-latest"},
    "wireless-controller wtp": {"wtp-profile", "image-download"},
    "wireless-controller global": {"image-download"},
    "wireless-controller wtp-profile": {"vaps"},
}


def fortinet_read(platform, shell, command, seconds, *, keep_refusal=False, capture_max_bytes=None):
    original = shell.context
    typed = fortios.typed if platform == "fortios" and "?" in command else None
    if keep_refusal or typed:
        result = fortinet_cli.dialog(shell, command, seconds, typed=typed, capture_max_bytes=capture_max_bytes)
    else:
        result = shell.run(command, timeout_seconds=seconds, idle_timeout_seconds=seconds,
                           capture_max_bytes=capture_max_bytes)
    if result.continuation or result.context != original:
        shell.close()
        raise AccessError("Fortinet query did not return to its original CLI context")
    return result


def _guard_entry(platform, command):
    return platform == "fortios" and FORTIOS_GUARD_ENTRY.fullmatch(command)


def query_read(platform, shell, command, limit, *, profile_read, writer, any_status=False):
    """Keep refusal bodies for safeguard checks and classify a lost FortiADC writer."""
    try:
        return profile_read(shell, command, limit, keep_refusal=any_status or _guard_entry(platform, command))
    except (SessionError, ssh.SshError, OSError, AccessError) as exc:
        if platform == "fortiadc" and writer and shell._closed:
            raise AuditSessionLost(fortiadc_failure(exc, False)) from None
        raise


def query_answer(platform, name, command, result, *, is_show, configuration: HelperConfiguration,
                 key, forbidden, any_status=False, raw=False):
    """Return both channels before the role records stderr and selects the requested return shape."""
    guarded = _guard_entry(platform, command)
    config = platform == "fortios" and is_show(command)
    decode = fortios_redact.decode_config if config else lambda data: data.decode("utf-8", "replace")
    stdout = decode(result.stdout)
    absent_guard = guarded and fortios.guard_entry_not_found(stdout)
    if result.rc != 0 and not (any_status or absent_guard):
        raise AccessError("query ended with exit status %s" % result.rc)
    text = prompt.cleaned(stdout, platform)
    raw_stderr = getattr(result, "stderr", b"") or b""
    error_text = prompt.cleaned(decode(raw_stderr), platform)
    if result.rc != 255:
        identity_text = (text or error_text) if platform == "fortiadc" else text
        firmware_warnings.observe_cli(name, platform, command, result.rc, identity_text)
    if config and not raw:
        # Every FortiOS show passes the input boundary, including the error channel.
        scoped = FORTIOS_MAINTENANCE_FIELD.fullmatch(command)
        if result.rc == 0 and scoped and scoped[2] in FORTIOS_MAINTENANCE_FIELDS[scoped[1]]:
            # The device's grep omits config frames. Supply the section from
            # the allow-listed command so its selected lines can be redacted.
            text = f"config {scoped[1]}\n{text}\nend\n"
        text = fortios_redact.public_text(text, key, configuration=configuration, forbidden=forbidden)
        error_text = fortios_redact.public_text(error_text, configuration=configuration, forbidden=forbidden)
    return text, error_text


def interactive_read(platform, name, shell, command, spec, *, line_seconds, read_seconds, is_show,
                     configuration: HelperConfiguration, key, forbidden):
    """Read one command after the role has checked the hostname of the shared shell."""
    seconds = line_seconds(spec, command)
    if read_seconds is not None:
        seconds = min(seconds, read_seconds)
    result = fortinet_read(platform, shell, command, seconds)
    config = platform == "fortios" and is_show(command)
    text = (fortios_redact.decode_config(result.stdout) if config
            else result.stdout.decode("utf-8", "replace"))
    firmware_warnings.observe_cli(name, platform, command, result.rc, text)
    if result.rc or spec.error("\n" + text) is not None:
        raise AccessError("interactive query was refused")
    if config:
        return fortios_redact.public_text(text, key, configuration=configuration, forbidden=forbidden)
    return text
