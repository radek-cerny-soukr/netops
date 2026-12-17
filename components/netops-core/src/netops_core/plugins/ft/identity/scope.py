"""FortiOS/FortiADC identity, VDOM scope and command sequences of one verified read.

Pure functions carried over from the 1.0.23 helper engine. The role keeps the locks, the caches, the
context variables, the SSH operation lanes and the shell class, and hands everything it owns to a
function as a parameter: the open scope holder (a dict or None), a ``refused(text)`` predicate for the
device refusal grammar, ``shell_session()`` (a context manager that yields one Fortinet CLI shell with
``prompt``, ``command``, ``navigate`` and ``leave``), ``operation()`` (the per-target operation context)
and the other reads as callables with the target already bound. A refusal of the device identity is a
:class:`ProductIdentityRefused`; the role converts it into its own error with the same text, ``rc`` and
``reason``. Scope refusals are :class:`..read.fortios_vdom.VdomRefused`, argument refusals ``ValueError``.
"""
from __future__ import annotations

import json
import re

from netops_core import platforms as core_platforms
from netops_core import ssh as core_ssh
from netops_core.api import PluginError

from ..read import fortiadc_diagnostics, fortios_vdom

IDENTITY_COMMAND = "get system status"
IDENTITY_PLATFORMS = frozenset({"fortinet", "fortiadc"})
SEQUENCE_STEP_TIMEOUT_SECONDS = 30
OBSERVED_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,34}")
OBSERVED_TTL_SECONDS = 3600.0
OBSERVED_MAX_TARGETS = 64
OBSERVED_MAX_IDS = 256
_BANNER = re.compile(r"Version:\s+([A-Za-z0-9_.+-]+)\s+v\d+\.\d+\.\d+\s*")
_OUTPUT_STANDARD = "FortiOS output standard must be independently verified before enrollment"


class ProductIdentityRefused(PluginError):
    """The live device did not identify itself as the selected product; the read stays refused."""

    def __init__(self, platform: str, rc: int | None, reason: str = "identity_os_mismatch") -> None:
        if reason == "identity_refused" and platform == "fortinet":
            message = ("The live device refused the identity command `get system status` (fortios); the account "
                       "may lack the permission to run it (FortiOS admin profile `cli-get enable`). "
                       "No query output was returned")
        else:
            product = "fortios" if platform == "fortinet" else platform
            message = ("The live device did not identify itself as the selected product "
                       f"({product}); no query output was returned")
        super().__init__(message)
        self.platform = platform
        self.rc = rc
        self.reason = reason


def require_output_standard(verified: bool) -> None:
    if not verified:
        raise ValueError(_OUTPUT_STANDARD)


def uses_prompt_read(platform: str, stdout_consumer) -> bool:
    """A prompt read of a Fortinet platform (FortiOS or FortiADC) without a streaming consumer."""
    return platform in ("fortiadc", "fortinet") and stdout_consumer is None


def require_product(platform: str, rc: int | None, status: str, refused: bool, *,
                    allow_missing_build: bool = False) -> None:
    """Refuse a read unless the identity answer names the selected product.

    ``refused`` is the role's verdict on the status text. A FortiOS refusal of the identity command itself
    (for example `Unknown action 0` for an admin profile without `cli-get`) is reported as `identity_refused`;
    the read stays refused either way.
    """
    try:
        if rc not in (0, None) or refused:
            raise core_platforms.PlatformError("the identity command was refused")
        # Core requires a build even for the product check. Only scoped FortiOS
        # reads without a firmware prerequisite can use a release-only banner.
        if platform == "fortinet" and allow_missing_build:
            versions = [line for line in status.splitlines() if line.startswith("Version:")]
            if len(versions) == 1 and (banner := _BANNER.fullmatch(versions[0])):
                if banner[1].startswith(core_platforms.PRODUCT_HARDWARE["fortios"]):
                    return
        core_platforms.require_identity(platform, status)
    except core_platforms.PlatformError:
        reason = "identity_refused" if refused and platform == "fortinet" else "identity_os_mismatch"
        raise ProductIdentityRefused(platform, rc, reason) from None


def confirm_identity(platform: str, rc: int | None, status: str, holder: dict | None, refused: bool) -> None:
    """The check of one `get system status` answer; records the device identity in the open holder."""
    require_product(platform, rc, status, refused,
                    allow_missing_build=holder is not None and not holder.get("fortios_firmware"))
    if platform == "fortinet" and holder is not None:
        try:
            record = core_platforms.version_record(status)
        except core_platforms.VersionRecordError:
            if holder.get("fortios_firmware"):
                raise
            record = None
        holder["device_identity"] = (core_platforms.device_identity(platform, record[1], record[0], build=record[2])
                                     if record else None)
        if holder.get("fortios_form_identity"):
            holder["fortios_form_identity"] = record


def session_scope(holder: dict | None, inventory, status: str, identity: bool) -> dict | None:
    """The FortiOS VDOM scope a read may use, recorded in the open holder; refuses per-VDOM reads out of scope.

    The status read itself names the VDOM and is never refused for its scope (only a malformed scope refuses).
    """
    try:
        found = fortios_vdom.scope(status)
        if not identity:
            found = fortios_vdom.require(found, inventory, status)
    except fortios_vdom.VdomRefused as refused:
        if holder is not None:
            holder["scope"] = refused.scope
        if identity:
            return None  # the status itself is answered unlabelled; per-VDOM reads stay refused
        raise
    if holder is not None:
        holder["scope"] = found
    return found


def context_read(holder: dict | None, vdom_read, found: dict, commands: tuple[str, ...],
                 sequence: bool = False) -> tuple[int | None, str]:
    """One VDOM context read through ``vdom_read(vdom, commands, sequence=, extra=)``; fills the holder."""
    rc, output, index, extras = vdom_read(
        found["vdom"], commands, sequence=sequence,
        extra=holder.get("extra", ()) if holder is not None else ())
    if holder is not None:
        holder.update(index=index, extras=extras)
    return rc, output


def login_vdom_context(shell, vdom: str, refused) -> bool:
    """After a refused `config vdom` / `config global`: is this session a per-VDOM administrator's login of `vdom`?

    Positive device signals only, read in the same session (measured, verification; see fortios_vdom): the status
    names multi-VDOM mode and exactly `vdom`, and the per-VDOM probe `get system arp` answers its table where a
    global session answers `-61`. The prompt must not show a context (`<host> (<context>) `). The texts are never
    answered.
    """
    if b" (" in shell.prompt:
        return False
    status = shell.command(IDENTITY_COMMAND, SEQUENCE_STEP_TIMEOUT_SECONDS)
    if refused(status) or not fortios_vdom.login_status(status, vdom):
        return False  # another VDOM (or none verified): nothing more is sent
    probe = shell.command(fortios_vdom.LOGIN_CONTEXT_PROBE, SEQUENCE_STEP_TIMEOUT_SECONDS)
    return not refused(probe) and fortios_vdom.login_context(status, probe, vdom)


def vdom_context_read(shell_session, refused, platform: str, vdom: str, commands: tuple[str, ...], *,
                      standard_verified: bool, require_sequence, mark_attempt, admin_refused: frozenset,
                      sequence: bool = False,
                      extra: tuple[str, ...] = ()) -> tuple[int | None, str, int | None, tuple[str, ...]]:
    """Run reviewed FortiOS reads in one SSH session inside `config vdom` / `edit <vdom>` /... / `end`.

    Measured on the 60F 7.6.8 in multi-VDOM mode: a per-VDOM read outside a VDOM context is refused, and
    `edit <vdom>` prints `current vf=<vdom>:<index>`. Nothing is answered unless that marker names this VDOM
    and the prompt shows it. One command, or with `sequence` a reviewed `execute log` sequence (a filter
    command that prints anything ends it, as in sequence_read); `extra` commands (the VDOM membership join)
    run afterwards in the same context and are answered separately. Returns (rc, text, VDOM index, extras).

    A per-VDOM administrator cannot enter `config vdom` (`Unknown action 0`, measured, verification) and reads its
    VDOM in its login context. Only when `config vdom` was refused and login_vdom_context proves that context
    for this VDOM, the commands run directly; the index is then None (no marker). If any command of the read,
    `extra` included (the membership join `show system interface` lists every VDOM), has data not limited to the
    VDOM (``admin_refused``), the whole read raises VdomRefused("vdom_admin_global_scope_unavailable") before any
    of them is sent. ``require_sequence`` is the role's check of a reviewed sequence, ``mark_attempt`` marks
    the triage read attempt.
    """
    if platform != "fortinet":
        raise ValueError("VDOM context reads are supported only for FortiOS")
    require_output_standard(standard_verified)
    if not fortios_vdom.VDOM_NAME.fullmatch(vdom):
        raise fortios_vdom.VdomRefused("vdom_unverified")
    if sequence:
        commands = require_sequence(tuple(commands))
    elif len(commands) != 1:
        raise ValueError("a VDOM context read runs exactly one catalogue command")
    mark_attempt()
    with shell_session() as shell:
        initial = shell.prompt
        index: int | None
        entered = False
        try:
            try:
                shell.navigate("config vdom")
            except ValueError as failure:
                if "refused" not in str(failure) or not login_vdom_context(shell, vdom, refused):
                    raise fortios_vdom.VdomRefused("vdom_context_unverified") from None
                if any(command in admin_refused for command in (*commands, *extra)):
                    raise fortios_vdom.VdomRefused(
                        fortios_vdom.VDOM_ADMIN_GLOBAL, {"vdom_mode": "multiple", "vdom": vdom}) from None
                index = None
            else:
                entered = True
                try:
                    index = fortios_vdom.context_index(shell.navigate("edit " + vdom), vdom)
                except ValueError:
                    raise fortios_vdom.VdomRefused("vdom_context_unverified") from None
                if not shell.prompt.endswith((b" (" + vdom.encode("ascii") + b") # ",
                                              b" (" + vdom.encode("ascii") + b") $ ")):
                    raise fortios_vdom.VdomRefused("vdom_context_unverified")
            text = ""
            for position, command in enumerate(commands):
                text = shell.command(command, SEQUENCE_STEP_TIMEOUT_SECONDS)
                if sequence and position < len(commands) - 1 and text.strip():
                    break
            extras = tuple(shell.command(command, SEQUENCE_STEP_TIMEOUT_SECONDS) for command in extra)
        finally:
            if entered:
                shell.leave(initial)
    return None, text, index, extras


def global_context_read(shell_session, refused, platform: str, command: str, vdom: str | None, *,
                        standard_verified: bool, mark_attempt) -> tuple[int | None, str]:
    """Run one reviewed global FortiOS read in one SSH session inside `config global` / command / `end`.

    Multi-VDOM only (verification): the global system state commands are refused inside `config vdom` / `edit <vdom>`
    (`-61`, measured on the 60F 7.6.8). `config global` prints no marker (measured): nothing is answered unless
    the device accepted it with an empty answer (measured) and the prompt is `<host> (global) # ` or `$ `.
    A refusal raises VdomRefused("global_context_not_permitted"), any other prompt "global_context_unverified";
    a refusal in a session that login_vdom_context proves to be a per-VDOM administrator's login of `vdom`
    raises VdomRefused("vdom_admin_global_scope_unavailable") (verification).
    """
    if platform != "fortinet":
        raise ValueError("global context reads are supported only for FortiOS")
    require_output_standard(standard_verified)
    mark_attempt()
    with shell_session() as shell:
        initial = shell.prompt
        try:
            entered = shell.navigate("config " + fortios_vdom.GLOBAL_CONTEXT)
        except ValueError as failure:
            code = "global_context_not_permitted" if "refused" in str(failure) else "global_context_unverified"
            if code == "global_context_not_permitted" and vdom is not None and login_vdom_context(
                    shell, vdom, refused):
                code = fortios_vdom.VDOM_ADMIN_GLOBAL
            raise fortios_vdom.VdomRefused(code) from None
        try:
            if entered.strip() or not fortios_vdom.global_prompt(shell.prompt):
                raise fortios_vdom.VdomRefused("global_context_unverified")
            text = shell.command(command, SEQUENCE_STEP_TIMEOUT_SECONDS)
        finally:
            shell.leave(initial)
    return None, text


def sequence_read(shell_session, platform: str, commands: tuple[str, ...], require_sequence) -> tuple[int | None, str]:
    """Run a reviewed FortiOS `execute log` sequence in one SSH session and answer the last command's text.

    The log filter lives only in this session. A filter command that prints anything was refused by
    the device, so its text is answered at once for the CLI refusal check.
    """
    commands = require_sequence(tuple(commands))
    if platform != "fortinet":
        raise ValueError("command sequences are supported only for FortiOS")
    with shell_session() as shell:
        text = ""
        for index, command in enumerate(commands):
            text = shell.command(command, SEQUENCE_STEP_TIMEOUT_SECONDS)
            if index < len(commands) - 1 and text.strip():
                break
    return None, text


def verified_read(platform: str, command: str, prompt: bool, *, operation, check_identity, scope_of, vdom_read,
                  read, unverified_commands: frozenset) -> tuple[int | None, str]:
    """The Fortinet branch of a verified read: identity first, then the VDOM scope of a per-VDOM command.

    ``check_identity()`` answers (command, rc, status), ``scope_of(status, identity)`` is session_scope,
    ``vdom_read(found, (command,))`` the context read and ``read(prompt)`` the plain read.
    """
    with operation():
        # A requested status is itself the live identity check.
        identity_command, rc, status = check_identity()
        if platform == "fortinet":
            found = scope_of(status, command == identity_command)
            if command != identity_command and fortios_vdom.contextual(found):
                if command in unverified_commands:
                    raise fortios_vdom.VdomRefused("vdom_operational_scope_unverified", found)
                return vdom_read(found, (command,))
        if command == identity_command:
            return rc, status
        return read(prompt)


def verified_sequence(platform: str, commands: tuple[str, ...], *, operation, check_identity, scope_of,
                      vdom_read, plain_read) -> tuple[int | None, str]:
    if platform not in IDENTITY_PLATFORMS:
        raise ValueError("command sequences are supported only for FortiOS")
    with operation():
        _, _, status = check_identity()
        if platform == "fortinet":
            found = scope_of(status, False)
            if fortios_vdom.contextual(found):
                return vdom_read(found, tuple(commands))
        return plain_read(commands)


def verified_fortiadc_interface_summary(commands: tuple[str, str], *, operation, check_identity, read, refused,
                                        capture_max_bytes: int):
    """Use the reviewed exec reads and stop on the first unsuccessful source."""
    with operation():
        check_identity()
        sources = []
        for command in commands:
            rc, output = read(command)
            if rc not in (0, None) or refused(output, command):
                return rc, output, command
            if len(output.encode("utf-8")) > capture_max_bytes:
                raise core_ssh.OutputLimitError()
            sources.append(output)
        rows = fortiadc_diagnostics.interface_summary(*sources)
        return rc, "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows), None


def observed_key(alias, host, port, login, category: str = "wtp_ids") -> tuple:
    key = (alias, host, port, login)
    return key if category == "wtp_ids" else (*key, category)


def _expire_observed(seen: dict, now: float) -> None:
    """Drop the expired ids and the targets left without any (the caller holds the lock)."""
    for old_key, entries in list(seen.items()):
        seen[old_key] = {serial: expiry for serial, expiry in entries.items() if expiry > now}
        if not seen[old_key]:
            del seen[old_key]


def observed_ids(seen: dict, key: tuple, now: float) -> frozenset[str]:
    """The ids remembered for ``key``; expired entries are dropped from ``seen`` (the caller holds the lock)."""
    _expire_observed(seen, now)
    entry = seen.get(key)
    return frozenset(entry) if entry else frozenset()


def remember_ids(seen: dict, key: tuple, clean: frozenset[str], now: float) -> None:
    """Remember the already filtered ids of one target (the caller holds the lock).

    Expired entries are dropped, the number of targets is bounded (the one that was seen longest ago goes
    first) and so is the number of ids of a target (the oldest go first).
    """
    _expire_observed(seen, now)
    if key not in seen and len(seen) >= OBSERVED_MAX_TARGETS:
        seen.pop(min(seen, key=lambda item: max(seen[item].values())), None)
    entries = seen.setdefault(key, {})
    entries.update({serial: now + OBSERVED_TTL_SECONDS for serial in clean})
    for serial in sorted(entries, key=lambda item: (entries[item], item))[:max(0, len(entries) - OBSERVED_MAX_IDS)]:
        del entries[serial]
