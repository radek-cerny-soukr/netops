"""The SSH reads of Ruckus Unleashed and ZoneFlex: the login dialogue, identity, configuration, triage and capture.

The transport, page cache, limits and redaction stay in the role: a function takes them as `services`, whose names are
those of the Helper engine without the leading underscore. `services.host` is the Helper host and
`services.configuration` the role's configuration snapshots.
"""

from __future__ import annotations

from collections import namedtuple
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import re
from types import SimpleNamespace
from typing import Any

from netops_core import firmware_warnings, session, tested
from netops_core.formats import ContentBuilder, ContentLimitError, HiddenRecords
from netops_core.read.normalization import source_record
from netops_core.session import SessionError
from netops_core.transport_read import erase_backspaces

from ..disclosure.sanitize_ruckus import redact_zoneflex_security, ruckus_config_allowlist
from ..identity import ruckus_zoneflex, ruckus_zoneflex_ssh
from ..identity.tested_builds import RUCKUS_ZONEFLEX_CORE_BUILDS
from . import triage_wifi_ruckus as triage, wifi_parse_ruckus as wifi_parse, zoneflex_reads
from .query_catalog import catalog_ruckus_zoneflex as queries
from .ruckus_profile import IDENTITY_READ_AT, REDACTION_VERSION, RUCKUS_PROFILE

_RUCKUS_LOGIN_PROMPT = b"Please login:"
_RUCKUS_PASSWORD_PROMPT = b"assword"
_RUCKUS_USER_PROMPT = b"ruckus>"
_RUCKUS_ENABLE_PROMPT = b"ruckus#"
_RUCKUS_ENABLE_COMMAND = "enable"
_RUCKUS_ENABLE_BUSY = b"A privileged user is already logged in"
# An answer ends with the prompt on a line of its own; the same word inside a text does not end it.
_RUCKUS_ANSWER_END = re.compile(rb"(?:\A|\n)ruckus#[ \t]*\Z")
_RUCKUS_CLI_UNRECOGNIZED = re.compile(r"(?mi)^[ \t]*The command is either unrecognized or incomplete\.[^\r\n]*$")
_RUCKUS_WLAN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
# wireless network services: the Unleashed identity the reads were checked on (R610, wireless inventory-wireless network services live runs).
TESTED_RUCKUS = (("r610", "%s build %s" % (wifi_parse.RUCKUS_R610_RELEASE, wifi_parse.RUCKUS_R610_BUILD)),)


class PrivilegedUserActive(Exception):
    """Unleashed admits one privileged CLI user at a time and another session holds that place."""

    code = "privileged_user_active"

    def __init__(self):
        super().__init__("Another user is logged in to the privileged CLI of the access point, which admits one such "
                         "user at a time; end that session or repeat the read later")


class UnleashedLogin:
    """The login that the reads of one operation share, with the connection lane it holds in `stack`."""

    def __init__(self, auth):
        self.auth, self.stack = auth, ExitStack()
        self.endpoint = self.session = self.failure = None

    @contextmanager
    def guarded(self):
        """Close the login when a step fails: the rest of an answer would reach the next command."""
        try:
            yield self.stack
        except BaseException as exc:
            self.failure = exc
            self.stack.close()
            raise

    def check(self):
        if self.failure is not None:
            raise self.failure.with_traceback(None)


def require_echo(answered, command):
    """An answer begins with the echo of its own command; anything else belongs to another one."""
    text = erase_backspaces(answered.decode("utf-8", "replace").replace("\r", ""))
    if next((line.strip() for line in text.split("\n") if line.strip()), None) != command:
        raise session.SessionError("the answer does not begin with the echo of its command")


def _ruckus_wifi_payload(auth: Any, query: str, text: str, *, services: Any) -> dict[str, Any]:
    """Normalised records of a Ruckus Unleashed read; AP device names and WLAN names it lists become selectable.

    The parser always reads the whole captured snapshot (every page carries the same `wifi`), so `complete` says
    whether that snapshot was read completely: no counters missing (`incomplete`) and no unparsed line. It never
    depends on the text page and is never true together with `incomplete`.
    """
    parsed = wifi_parse.summarize_ruckus(query, text)
    parsed["complete"] = not parsed.get("incomplete", False) and parsed["unparsed_count"] == 0
    if query == "access_points":
        services.remember_wtp_ids(auth, [item["name"] for item in parsed["records"] if item["name"]])
    elif query == "wlans":
        services.remember_wtp_ids(auth, [item["name"] for item in parsed["records"] if item["name"]], "wlan_names")
    return {"wifi": parsed}


def _read_ruckus_identity(auth, *, read=None, services):
    try:
        platform = auth.require_ssh_query("ruckus_unleashed", "system_info")
    except services.PolicyScopeError:
        return None, None
    command = services.READ_QUERIES[platform]["system_info"].command
    try:
        rc, output = (read or services.verified_read)(auth, platform, command)
        if rc in (0, None) and not services.cli_refused(platform, output, command=command):
            return wifi_parse.ruckus_identity(output if read is not None else services.redact_output(output, auth))
    except Exception:
        if read is not None:
            raise
        # The optional identification read must not discard the main query response.
        pass
    return None, None


def firmware_identity(auth, *, services):
    """(model, version, read_at) for `firmware_support` of a read that does not depend on them.

    `read_at` is the time of `show sysinfo` when an earlier call sent it, None when this call did. A read that verifies
    or stores the identity takes `_read_ruckus_identity`."""
    if "system_info" in auth.enabled_queries and (known := services.remembered_identity(auth)) is not None:
        firmware_warnings.observe(auth.alias, "ruckus_unleashed", known.version, known.model)
        return known.model, known.version, known.read_at
    return *_read_ruckus_identity(auth, services=services), None


def _ruckus_firmware_fields(auth, model, version, read_at=None, *, services):
    support = tested.support("Ruckus Unleashed", version, TESTED_RUCKUS, model=model,
                             function="Ruckus Unleashed reads")
    if support["status"] == tested.UNKNOWN and "system_info" not in auth.enabled_queries:
        support["message"] = "Ruckus Unleashed identity was skipped because system_info is not enabled for this target."
    if read_at is not None:
        support["read_at"] = read_at
    return services.firmware_fields(support)


def _zoneflex_capture(auth, query, command, *, services):
    normalization = services.host.normalization
    profile = ruckus_zoneflex.PLATFORM
    sources, issues, chunks = [], [], []
    firmware, identity = None, None
    rows, attempted, capture_bytes = [], "login", 0
    stopped = False

    def evidence(cli, output, state, *, answer=None, snmp_projection=False):
        nonlocal capture_bytes, stopped
        # the service states carry no credential field, so they take the general rules like the other reads
        security_read = (queries.SECURITY_READ.fullmatch(cli) is not None
                         and cli not in (queries.TELNET, queries.HTTP))
        if security_read:
            safe = redact_zoneflex_security(output, services.redaction_secret_forms(auth), host=services.host)
        elif snmp_projection:
            safe = ruckus_config_allowlist(output, services.redaction_secret_forms(auth), host=services.host)
        else:
            safe = services.redact_output(output, auth)
        body = safe if security_read else safe.rstrip()
        chunk = f"{cli}\n{body}" + ("" if body.endswith("\n") else "\n")
        capture_bytes += len(chunk.encode("utf-8"))
        if capture_bytes > services.SSH_CAPTURE_MAX_BYTES:
            stopped = True
            safe, state = "", "truncated"
        else:
            chunks.append(chunk)
        source = source_record(query, safe, state)
        source.update(command=cli, transport="pty")
        if answer is not None:
            source.update(started_at=answer.started_at, finished_at=answer.finished_at)
        sources.append(source)
        return safe

    def read(cli):
        nonlocal attempted, stopped
        if stopped:
            return None
        attempted = cli
        try:
            timeout = services.read_timeout(services.SSH_READ_TIMEOUT_SECONDS)
            services.charge_command()
            answer = shell.run(cli, additional_read=queries.SECURITY_READ.fullmatch, timeout_seconds=timeout)
        except services.TRANSPORT_EXCEPTIONS as exc:
            state = services.transport_status(exc)
            evidence(cli, "", state)
            sources[-1].update(services.transport_failure(services.transport_error_code(exc), auth))
            stopped = True
            return None

        output = answer.stdout.decode("utf-8", "replace")
        if answer.refusal == "not_applicable":
            evidence(cli, output, "not_applicable", answer=answer)
            return None
        if answer.refusal:
            state = normalization.output_status(output, rc=answer.rc)
            evidence(cli, "", "permission_denied" if state == "permission_denied" else "unsupported", answer=answer)
            return None
        if not answer.complete or answer.rc or normalization.output_status(output) == "truncated":
            evidence(cli, "", "truncated", answer=answer)
            stopped = True
            return None
        if cli == queries.SNMP:
            fields, unknown = zoneflex_reads.project_snmp(output)
            evidence(cli, "".join(f"{key}: {value}\n" for key, value in fields.items()),
                     "unparsed" if unknown else "ok", answer=answer, snmp_projection=True)
            return fields if not stopped else None
        if not output.strip():
            state = "empty" if cli.startswith("get station ") else "unparsed"
        else:
            state = "ok"
        safe = evidence(cli, output, state, answer=answer)
        return safe if not stopped else None

    try:
        address = services.resolve_target_ipv4(auth)[0]
        device = SimpleNamespace(platform=profile, host_key_fingerprint=auth.host_key_fingerprint,
                                 host_key=auth.host_key)
        with services.paced_connection(address, auth.port, profile):
            timeout = services.read_timeout(services.SSH_READ_TIMEOUT_SECONDS)
            with ruckus_zoneflex_ssh.open_session(
                device, services.DeviceCredential(auth), address=address, port=auth.port, login=auth.login,
                connect_timeout_seconds=min(timeout, 20.0), timeout_seconds=timeout,
                idle_timeout_seconds=min(timeout, 15.0), capture_max_bytes=services.SSH_CAPTURE_MAX_BYTES,
            ) as shell:
                attempted = queries.VERSION
                services.charge_command()
                found = shell.inspect_identity()
                if found is None:
                    firmware_warnings.observe(auth.alias, profile)
                    evidence(queries.VERSION, "", "unparsed")
                    issues.append("identity_unverified")
                else:
                    firmware_warnings.observe(auth.alias, profile, found.version, found.model)
                    evidence(queries.VERSION, f"Ruckus {found.model}\nVersion: {found.version}\n", "ok")
                    firmware = tested.support(profile, found.version, RUCKUS_ZONEFLEX_CORE_BUILDS, model=found.model)
                    if query == "system_info":
                        identity = zoneflex_reads.system_info(found, read, issues)
                        if identity["serial_number"] is not None:
                            identity["serial_number"] = services.redact_output(identity["serial_number"], auth)
                if found is not None and query != "system_info":
                    rows = zoneflex_reads.PARSERS[query](command, read, issues, host=services.host)
                attempted = "logout"
    except services.TRANSPORT_EXCEPTIONS as exc:
        evidence(attempted, "", services.transport_status(exc))
        sources[-1].update(services.transport_failure(services.transport_error_code(exc), auth))

    # A parser may have usable rows even when one supporting source failed.
    for source in sources:
        if source["command"] in issues and source["status"] == "ok":
            source["status"] = "unparsed"
    failure = next((source for source in sources if source["status"] not in {"ok", "empty", "not_applicable"}), None)
    if failure is not None:
        status = "incomplete" if rows or identity else failure["status"]
    elif issues or (identity is not None and identity["serial_number"] is None):
        status = "incomplete"
    else:
        status = "empty" if query == "clients" and not rows else "ok"
    envelope = normalization.response_envelope(
        profile, status, sources, identity=identity, identity_coverage=query == "system_info",
        warnings=list(dict.fromkeys(issues)),
    )
    if query != "system_info":
        envelope.update(table=zoneflex_reads.TABLES[query], records=rows)
        envelope["coverage"]["complete"] = status in {"ok", "empty"}
    if firmware is not None:
        envelope["firmware_support"] = firmware
    errors = {key: failure[key] for key in ("error_code", "error") if failure is not None and key in failure}
    return "".join(chunks), envelope, errors


def _zoneflex_ssh_read(auth, query, parameters, offset, max_bytes, content_sha256, *, services):
    profile, command, key = services.ssh_read_state(auth, "ruckus_zoneflex", query, parameters)
    scoped_redaction = services.label_preserving_ssh_read(profile, query)
    offset, max_bytes = services.validate_pagination(offset, max_bytes)
    if offset:
        if not services.named_snapshot(content_sha256):
            raise services.pagination_refused(services.SSH_SNAPSHOT_UNNAMED)
        key = (*key, content_sha256)
        cached = services.load_continuation(key, auth, known_secrets_only=scoped_redaction)
        capture = services.cached_capture(key)
        if cached is None or capture is None:
            raise services.pagination_refused(services.SSH_SNAPSHOT_EXPIRED)
        _, text = cached
        envelope, errors = capture[4], capture[5] or {}
    else:
        text, envelope, errors = _zoneflex_capture(auth, query, command, services=services)

    page = services.page_text(text, offset, max_bytes, whole_lines=True)
    status = envelope["status"]
    ok = status in {"ok", "empty", "not_applicable"}
    rc = 0 if ok else 1
    if ok and page["next_offset"] is not None and not offset:
        services.store_cached_ssh_output((*key, page["content_sha256"]), rc, text, auth.redaction_secrets,
                                          normalized=envelope, labels=errors)
    page["complete"] = page["complete"] and envelope["coverage"]["complete"]
    return {"ok": ok, "target": auth.alias, "platform": profile, "query": query, "rc": rc,
            "transport": "pty", "device_output_trust": "untrusted", "status": status, "normalized": envelope,
            **({"redaction_version": REDACTION_VERSION} if scoped_redaction else {}),
            "pagination_source": "cached" if offset else "fresh", **page, **errors}


def _triage_wifi_ruckus(auth: Any, mac: str | None, ip: str | None, summary: bool, name: str | None,
                        history_limit: int, history_offset: int, *, services: Any) -> dict[str, Any]:
    """wireless path: Ruckus Unleashed client triage over catalogue reads of this target (inside the audited call)."""
    shared = services.host.triage_wifi
    shared.validate_history(history_limit, history_offset)
    if name is not None:
        raise ValueError("invalid_argument: a Ruckus Unleashed target selects the client by mac or ip, not by name")

    def read(query: str, parameters: dict[str, str] | None) -> dict[str, Any]:
        try:
            return services.triage_wifi_read(auth, "ruckus_unleashed", query, parameters)
        except services.PolicyScopeError:
            return {"ok": False, "reason": "permission_denied"}

    result = services.run_triage(auth, lambda checked: triage.run_ruckus(
        checked, lambda: datetime.now(timezone.utc), mac, ip, auth.alias, enabled_queries=auth.enabled_queries,
        host=services.host), read, "wifi_triage", identity_query="system_info")
    if not result.get("ok"):
        return {"ok": False, **result}
    return triage.ruckus_overview(result) if summary is True else shared.full_page(result, history_limit, history_offset)


def _ruckus_config_read(auth, snapshot_id, offset, limit, view, *, persist=False, services):
    configuration = services.configuration
    platform, section = 'ruckus_unleashed', 'all'
    profile = RUCKUS_PROFILE
    command = services.READ_QUERIES[platform]["config_settings"].command
    configuration.page_arguments(offset, limit)
    if offset and not snapshot_id:
        raise ValueError('configuration continuation requires snapshot_id')
    response = {'target': auth.alias, 'platform': platform, 'section': section, 'command': command}
    limits = auth.configuration_limits
    forbidden = services.redaction_secret_forms(auth)
    with configuration.capture(limits, target=configuration.scope(auth, platform)):
        fresh = not snapshot_id
        if snapshot_id:
            snapshot = configuration.get_full_snapshot(auth, snapshot_id, section, platform=platform,
                                                       include_defaults=False)
            if not configuration.snapshot_redaction_current(snapshot, forbidden):
                raise services.pagination_refused(services.CONFIG_REDACTION_CHANGED)
            model, version = snapshot.firmware
            read_at = dict(snapshot.metadata).get(IDENTITY_READ_AT)
            text = snapshot.text
        else:
            try:
                rc, output = services.verified_read(auth, platform, command)
            except PrivilegedUserActive as busy:
                return {**response, 'ok': False, 'complete': False, 'error_code': busy.code, 'error': str(busy)}
            except Exception as exc:
                return {**response, 'ok': False, 'complete': False, **services.read_failure(exc, auth)}
            if rc not in (0, None) or services.cli_refused(platform, output, command=command):
                return {**response, 'ok': False, 'complete': False, 'error_code': 'device_cli_error',
                        'error': 'The device CLI refused the configuration read'}
            byte_limit = min(services.SSH_CAPTURE_MAX_BYTES, limits.all_bytes)
            if len(output.encode('utf-8')) > byte_limit:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The configuration output exceeds its capture limit'}
            cleaned = ruckus_config_allowlist(output, forbidden, host=services.host)
            parsed = wifi_parse.parse_ruckus_config(cleaned)
            # A backup keeps the identity for good, so it is always measured.
            model, version, read_at = ((*_read_ruckus_identity(auth, services=services), None) if persist
                                       else firmware_identity(auth, services=services))
            if parsed["incomplete"] or parsed["unparsed_count"]:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The device did not return all recognized configuration sections',
                        'missing_sections': parsed["missing_sections"], 'unparsed_count': parsed["unparsed_count"],
                        **_ruckus_firmware_fields(auth, model, version, read_at, services=services)}
            if persist and (not model or not version):
                return {**response, 'ok': False, 'error_code': 'configuration_identity_unverifiable'}
            builder = ContentBuilder(byte_limit, forbidden, serialized_markers=False)
            try:
                builder.add(cleaned.encode('ascii', 'backslashreplace'))
                text = builder.finish()
            except ContentLimitError:
                return {**response, 'ok': False, 'complete': False, 'error_code': 'incomplete_output',
                        'error': 'The redacted configuration exceeds its capture limit'}
            finally:
                builder.close()
            metadata = {'config_scope': 'device-account-visible', 'configuration_complete': False,
                        'visibility_limitations': ['account-rights-not-verified'],
                        **({IDENTITY_READ_AT: read_at} if read_at is not None else {})}
            snapshot_id = configuration.store(
                auth, text, HiddenRecords(), 0, section, (model, version),
                platform=platform, profile=profile, metadata=metadata, response_secrets=forbidden)
            snapshot = configuration.get_snapshot(auth, snapshot_id, section, platform=platform, profile=profile)
        try:
            if persist:
                return configuration.retain_backup(auth, snapshot_id, section, platform=platform)
            page = services.filtered_view(configuration, snapshot_id, view, offset, limit, lambda: snapshot, forbidden,
                                          current=not fresh, profile=snapshot.profile)
            return {**response, 'ok': True, 'complete': True, 'capture_complete': True, 'view': 'running',
                    'snapshot_id': snapshot_id, 'snapshot_sha256': configuration.content_digest(text),
                    'redaction': 'full', 'redaction_profile': snapshot.profile,
                    'redaction_version': snapshot.redaction_version,
                    'include_defaults': False,
                    **{key: value for key, value in configuration.snapshot_metadata(snapshot).items()
                       if key != IDENTITY_READ_AT},
                    **_ruckus_firmware_fields(auth, model, version, read_at, services=services), **page}
        except BaseException:
            if fresh:
                configuration.discard_snapshot(snapshot_id)
            raise


_UNLEASHED_LOGIN = ContextVar("helper_unleashed_login", default=None)
_Identity = namedtuple("_Identity", "model version read_at expires")
_IDENTITY_SECONDS = 300.0


def identity_key(auth):
    return auth.alias, auth.host, auth.port, auth.login, auth.host_key_fingerprint


def same_target(key, auth):
    return key[0] == auth.alias or key[1:3] == (auth.host, auth.port)


def identity_record(model, version, now, clock):
    if model and version:
        read_at = now().isoformat(timespec="seconds")
        return _Identity(model, version, read_at.replace("+00:00", "Z"), clock() + _IDENTITY_SECONDS)
    return None


def remembered_identity(known, clock):
    return known if known is not None and clock() < known.expires else None


def read_terminal(auth, platform, command, *, read, remember, commands, redact):
    """Only a successful system info read refreshes the advisory firmware identity."""
    try:
        rc, output = read(auth, platform, command)
    except Exception:
        remember(auth, None, None)
        raise
    if command == commands[platform]["system_info"].command:
        remember(auth, *wifi_parse.ruckus_identity(redact(output, auth)))
    return rc, output


def audited(auth):
    """The operation of an audited call on Unleashed, None on another platform."""
    return operation(auth) if getattr(auth, "ssh_platform", None) == "ruckus_unleashed" else None


@contextmanager
def operation(auth):
    """Bind one Unleashed login for this caller, including its audited subcalls. The first read opens it."""
    current = _UNLEASHED_LOGIN.get()
    if current is not None and current.auth is auth:
        yield current
        return
    login = UnleashedLogin(auth)
    token = _UNLEASHED_LOGIN.set(login)
    try:
        with closing(login.stack):
            yield login
    finally:
        _UNLEASHED_LOGIN.reset(token)


def pty_read(auth, command, *, endpoint, connect, on_open, login_timeout, read_timeout, sending, forget, pty_body, discard):
    """Discard login bytes, then accept only an answer echoing this command in the same login."""
    with operation(auth) as login:
        login.check()
        if login.endpoint is None:
            login.endpoint = endpoint()
        address, known_hosts_line = login.endpoint
        try:
            if login.session is None:
                with login.guarded() as stack:
                    session = connect(stack, address, known_hosts_line)
                    opened = on_open()
                    for prompt, answer in (
                        (_RUCKUS_LOGIN_PROMPT, auth.login),
                        (_RUCKUS_PASSWORD_PROMPT, auth.secret),
                        (_RUCKUS_USER_PROMPT, _RUCKUS_ENABLE_COMMAND),
                    ):
                        _, seen = session.expect([prompt], login_timeout())
                        if opened is not None:
                            # The first prompt proves that the connection is open.
                            opened()
                            opened = None
                        discard(session, seen)
                        login_timeout()
                        session.send(answer)
                    refused, seen = session.expect([_RUCKUS_ENABLE_PROMPT, _RUCKUS_ENABLE_BUSY],
                                                   login_timeout())
                    discard(session, seen)
                    if refused:
                        raise PrivilegedUserActive()
                    login.session = session
            read_timeout()
            with sending(), login.guarded():
                login.session.send(command)
            with login.guarded():
                _, answered = login.session.expect([_RUCKUS_ANSWER_END],
                                                   read_timeout())
                require_echo(answered, command)
        except SessionError:
            forget(address)
            raise
    return None, pty_body(answered.rstrip(b" \t"), command, _RUCKUS_ENABLE_PROMPT)
