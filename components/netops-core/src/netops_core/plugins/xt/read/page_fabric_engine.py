"""Fabric Engine reads of the Helper over one ACLI session: the capture, its text page and its table.

`engine` is the Helper engine: its transport, limits, page cache and redaction are read from it at each use."""

from __future__ import annotations

from contextlib import ExitStack
from types import SimpleNamespace

from netops_core import session as core_session
from netops_core.pages import named_snapshot as _named_snapshot, page_text as _page_text

from . import fabric_engine_reads
from .query_catalog import catalog_fabric_engine as catalog
from ..identity import fabric_engine, fabric_engine_ssh, firmware_extreme


STANDALONE_PLATFORMS = frozenset({fabric_engine.PLATFORM})


def standalone_read(read):
    """Run the bound ACLI request outside the common page flow."""
    return read()


class _Capture:
    """The steps of one pinned ACLI session; every reply is classified, projected and kept as evidence in `envelope`."""

    def __init__(self, engine, auth, attempted):
        self.engine, self.auth, self.attempted = engine, auth, attempted
        self.envelope = engine.normalization.response_envelope(
            fabric_engine.PLATFORM, "incomplete", [], identity_coverage=False)
        self.software_read = False

    def open(self, stack):
        engine, auth = self.engine, self.auth
        profile = fabric_engine.PLATFORM
        address = engine._resolve_target_ipv4(auth)[0]
        device = SimpleNamespace(platform=profile, host_key_fingerprint=auth.host_key_fingerprint,
                                 host_key=auth.host_key, legacy_ssh=auth.legacy_ssh)
        stack.enter_context(engine._paced_connection(address, auth.port, profile))
        timeout = engine._read_timeout(engine._SSH_READ_TIMEOUT_SECONDS)
        shell = stack.enter_context(fabric_engine_ssh.open_session(
            device, engine.DeviceCredential(auth), address=address, port=auth.port, login=auth.login,
            connect_timeout_seconds=min(timeout, 20.0), timeout_seconds=timeout,
            idle_timeout_seconds=min(timeout, 10.0), capture_max_bytes=engine._SSH_CAPTURE_MAX_BYTES,
            charge_command=engine._charge_command,
        ))
        if (budget := engine._active_read_budget()) is not None:
            budget.sessions += 1
        return shell

    def send(self, shell, name, acl, *, redact=True, parameters=None):
        engine = self.engine
        self.attempted = name
        engine._read_timeout(engine._SSH_READ_TIMEOUT_SECONDS)
        answer = shell.run(acl)
        if acl == fabric_engine.SOFTWARE:
            self.software_read = True
        output = answer.stdout.decode("utf-8", errors="replace").replace("\x07", "")
        state = fabric_engine_reads.read_state(answer, name, output, parameters or {})
        if redact:
            safe, projection = fabric_engine_reads.project(name, output, state)
            evidence_state = "incomplete" if state == "ok" and projection.get("details_withheld") else state
            self.evidence(name, acl, answer, engine._redact_output(safe, self.auth), evidence_state)
        return answer, output, state

    def evidence(self, name, acl, answer, safe, state):
        source = self.engine.normalization.source_record(name, safe, state)
        source.update(command=self.engine._redact_output(acl, self.auth), transport="pty", pager_pages=answer.pages,
                      started_at=answer.started_at, finished_at=answer.finished_at)
        self.envelope["sources"].append(source)

    def authorize(self, shell, queries):
        """Enter privileged EXEC and verify the security mode and the role of the account for `queries`.

        Returns the capabilities, or None after a refusal, which the envelope then names."""
        engine, auth, envelope = self.engine, self.auth, self.envelope
        self.attempted = "enable"
        if shell.enable().mode != "privileged_exec":
            raise core_session.SessionError("Fabric Engine did not enter privileged EXEC", code="enable_refused")
        _, flags, flags_state = self.send(shell, "boot_flags", fabric_engine.BOOT_FLAGS)
        try:
            account_command = fabric_engine.account_query(auth.login)
        except ValueError:
            accounts, accounts_state = "", "unsupported"
        else:
            _, accounts, accounts_state = self.send(shell, "account", account_command)
        capabilities = fabric_engine.capabilities(None, flags if flags_state == "ok" else None, login=auth.login,
                                                  accounts=accounts if accounts_state == "ok" else None)
        envelope["capabilities"] = {"role": capabilities.role, "security_mode": capabilities.security_mode}
        if capabilities.security_mode not in {"classic", "unknown"} or capabilities.role in {
            "admin", "priv", "operator", "security", "auditor"
        }:
            envelope.update(status="unsupported")
            envelope["warnings"].append("enhanced_security_mode_unsupported")
        elif auth.account_role == "read-only" and capabilities.role not in {"ro", None}:
            envelope.update(status="permission_denied")
            envelope["warnings"].append("enrolled_read_only_role_mismatch")
        elif catalog.SNAPSHOT_QUERIES.intersection(queries) and (capabilities.security_mode != "classic"
                                                                or capabilities.role not in {"rw", "rwa"}):
            envelope["warnings"].append("snapshot_role_or_mode_unverified")
        elif capabilities.role is None:
            envelope["warnings"].append("account_role_unverified")
        else:
            return capabilities
        return None

    def read(self, shell, query, command, parameters):
        """One catalogue query: `read_state` of the reply, `status` after its table was analyzed, and the safe text."""
        engine, auth = self.engine, self.auth
        answer, output, state = self.send(shell, query, command, redact=False, parameters=parameters)
        safe, projection = fabric_engine_reads.project(query, output, state)
        text = (engine.redact_device_log(safe, engine._redaction_secret_forms(auth), platform=fabric_engine.PLATFORM)
                if engine.is_log_query(fabric_engine.PLATFORM, query) else engine._redact_output(safe, auth))
        if len(text.encode("utf-8")) > engine._SSH_CAPTURE_MAX_BYTES:
            text, state = "", "truncated"
        rows, unknown, coverage, status = fabric_engine_reads.analyze(
            query, text, state, parameters, projection, normalize_mac=engine.normalization.normalize_mac)
        self.evidence(query, command, answer, text, status)
        return SimpleNamespace(rc=answer.rc, output=output, text=text, read_state=state, status=status,
                               rows=rows, unknown=unknown, coverage=coverage)

    def lost(self, exc):
        """The state of the step during which the session failed, kept as its evidence, and the failure to report."""
        engine = self.engine
        code = getattr(exc, "code", None)
        mapped = engine._transport_error_code(exc)
        state = ("incomplete" if code == "incomplete_output" else
                 "permission_denied" if code in {"enable_auth_required", "enable_refused"} else
                 engine._transport_status(exc))
        self.envelope["sources"].append(engine.normalization.source_record(self.attempted, "", state))
        return state, code, mapped

    def publish_identity(self, identity):
        if self.software_read:
            firmware_extreme.observe_fabric_engine(self.auth.alias, identity)
        if identity is not None:
            redact = self.engine._redact_output
            self.envelope["identity"] = {
                "hostname": None, "model": redact(identity.model, self.auth), "serial_number": None,
                "os_version": identity.version, "uptime": None,
                "build": redact(identity.build, self.auth) if identity.build else None,
            }
            self.envelope["firmware_support"] = identity.firmware_support()


def _fabric_engine_capture(engine, auth, query, command, parameters):
    """Use one pinned ACLI session with device identity and same-account capability evidence."""
    capture = _Capture(engine, auth, query)
    envelope = capture.envelope
    identity = None
    text, rows, unknown = "", [], []
    rc = None
    failure = {}
    # The session reads the identity itself: a planned step must allow that read before the session opens, and the
    # read becomes evidence only after the switch answered it.
    engine._check_planned_source(fabric_engine.PLATFORM, "version", {}, used=False)
    try:
        with ExitStack() as stack:
            shell = capture.open(stack)
            version, description, version_status = capture.send(shell, "version", fabric_engine.SYS_INFO)
            engine._check_planned_source(fabric_engine.PLATFORM, "version", {})
            identity = fabric_engine.identity(description) if version_status == "ok" else None
            if identity is None:
                envelope.update(status="unparsed" if version_status == "ok" else version_status)
                envelope["warnings"].append("identity_unverified")
            elif query == "version":
                safe, projection = fabric_engine_reads.project("version", description, version_status)
                text, rc = engine._redact_output(safe, auth), version.rc
                _, _, coverage, state = fabric_engine_reads.analyze(query, text, version_status, {}, projection,
                                                                   normalize_mac=engine.normalization.normalize_mac)
                envelope.update(status=state, coverage=coverage)
            elif (capabilities := capture.authorize(shell, (query,))) is not None:
                found = capture.read(shell, query, command, parameters)
                rc, text, rows, unknown = found.rc, found.text, found.rows, found.unknown
                envelope.update(status=found.status, coverage=found.coverage)
                if capabilities.security_mode == "unknown":
                    envelope["warnings"].append("security_mode_unverified")
                    envelope["coverage"]["authorization_verified"] = False
                else:
                    envelope["coverage"]["authorization_verified"] = True
                if query == "software" and found.status == "ok":
                    identity = fabric_engine.identity(description, found.output)
            if identity is not None and query != "software":
                _, software, software_status = capture.send(shell, "software", fabric_engine.SOFTWARE)
                if software_status == "ok":
                    identity = fabric_engine.identity(description, software)
                else:
                    envelope["warnings"].append("software_source_" + software_status)
            capture.attempted = "logout"
    except (*engine._TRANSPORT_EXCEPTIONS, TimeoutError) as exc:
        state, code, mapped = capture.lost(exc)
        if capture.attempted in {"software", "logout"} and (text or envelope["status"] in {"empty", "not_applicable"}):
            envelope["warnings"].append(capture.attempted + "_source_" + state)
        else:
            envelope["status"] = state
            failure = {"error_code": code} if state in {"incomplete", "permission_denied"} else (
                engine._transport_failure(mapped, auth))
    capture.publish_identity(identity)
    if identity is not None and query == "version":
        if identity.build is None and envelope["status"] == "ok":
            envelope["status"] = "incomplete"
        envelope["coverage"].update(
            complete=envelope["status"] == "ok",
            parsed_fields=["model", "os_version"] + (["build"] if identity.build else []),
            missing_fields=[] if identity.build else ["build"],
        )
    return text, rc, rows, unknown, envelope, failure


def _vantage_without_security_mode(engine, auth, tool):
    vantage = engine._triage_vantage(auth, tool)
    return {**vantage, "does_not_see": "the security mode of the switch (the boot flags were not readable), "
                                       + vantage["does_not_see"]}


def fabric_engine_session(engine, auth, reads, *, done=lambda query: None):
    """Several catalogue queries over one ACLI session: `reads` holds (query, command, parameters) in their order.

    The identity, the account and the software are verified once, before the queries. Returns (answers, envelope);
    `answers` has an entry for "version", "software", "account" and every query:

    * a reply of the device: `ok` True, `text`, `read_state`, `status`, `rows`, `unknown` and `coverage` of the read,
      also when the reply is incomplete or not recognized; "version" and "software" have only `text` and `read_state`,
      "account" neither. When the switch does not show its security mode, "account" has the `warnings` of ssh_read and
      `vantage(tool)`, the vantage of that diagnostic which names the mode;
    * a refused or oversized reply: `ok` False and `reason`; the other queries are still read;
    * not read, because the session was lost or the identity or the account was not verified: `ok` False, `reason`
      and for a transport failure `error_code` and `error`.

    A session lost only at its end, after the last query, changes no answer; "account" then has the warning
    `logout_source_<state>` of ssh_read, also with `vantage(tool)`.

    The call has the time limit of one ssh_read; each command is charged and limited as there. `done(query)` is
    called after each answered query."""
    capture = _Capture(engine, auth, "version")
    envelope, answers = capture.envelope, {}
    identity = None
    # The answer of everything that the session does not reach.
    unread = {"ok": False, "reason": "unparsed"}
    release = engine._bind_read_context(engine._SSH_READ_DEADLINE,
                                        engine.time.monotonic() + engine._SSH_READ_CALL_SECONDS)

    def keep(query, state, text, **fields):
        if state in {"ok", "incomplete", "unparsed", "not_applicable", "empty"}:
            answers[query] = {"ok": True, "text": text, "read_state": state, **fields}
        else:
            answers[query] = {"ok": False, "reason": state}
        done(query)

    def verified(name, command):
        _, output, state = capture.send(shell, name, command)
        safe, _ = fabric_engine_reads.project(name, output, state)
        keep(name, state, engine._redact_output(safe, auth))
        return output if state == "ok" else None

    try:
        with ExitStack() as stack:
            shell = capture.open(stack)
            description = verified("version", fabric_engine.SYS_INFO)
            identity = fabric_engine.identity(description) if description is not None else None
            if identity is not None:
                capabilities = capture.authorize(shell, [query for query, _, _ in reads])
                if capabilities is None:
                    refused = envelope["status"] if envelope["status"] == "unsupported" else "permission_denied"
                    unread = {"ok": False, "reason": refused}
                else:
                    # A read-only account is always refused the boot flags, so this is no failed step of a diagnostic.
                    answers["account"] = {"ok": True} if capabilities.security_mode != "unknown" else {
                        "ok": True, "warnings": ["security_mode_unverified"],
                        "vantage": lambda tool: _vantage_without_security_mode(engine, auth, tool)}
                software = verified("software", fabric_engine.SOFTWARE)
                if software is not None:
                    identity = fabric_engine.identity(description, software)
                for query, command, parameters in reads if "account" in answers else ():
                    found = capture.read(shell, query, command, parameters)
                    keep(query, found.read_state, found.text, status=found.status, rows=found.rows,
                         unknown=found.unknown, coverage=found.coverage)
            capture.attempted = "logout"
    except (*engine._TRANSPORT_EXCEPTIONS, TimeoutError) as exc:
        state, _, mapped = capture.lost(exc)
        unread = {"ok": False, "reason": state} if state == "permission_denied" else {
            "ok": False, "reason": "timeout" if mapped == "timeout" else "transport_error",
            **engine._transport_failure(mapped, auth)}
        if capture.attempted == "logout" and "account" in answers:
            account = {"warnings": [], "vantage": lambda tool: engine._triage_vantage(auth, tool), **answers["account"]}
            answers["account"] = {**account, "warnings": [*account["warnings"], "logout_source_" + state]}
    finally:
        release()
    capture.publish_identity(identity)
    for query in ("version", "software", "account", *(query for query, _, _ in reads)):
        answers.setdefault(query, unread)
    return answers, envelope


def _fabric_engine_ssh_read(engine, auth, query, parameters, offset, max_bytes, content_sha256):
    profile, command, key = engine._ssh_read_state(auth, "fabric_engine", query, parameters)
    offset, max_bytes = engine._validate_pagination(offset, max_bytes)
    if offset:
        if not _named_snapshot(content_sha256):
            raise engine._pagination_refused(engine._SSH_SNAPSHOT_UNNAMED)
        key = (*key, content_sha256)
        with engine._SSH_CACHE_LOCK:
            capture = engine._SSH_PAGE_CACHE.get(key)
        cached = engine._load_continuation(key, auth, device_log=engine.is_log_query(profile, query))
        if cached is None or capture is None:
            raise engine._pagination_refused(engine._SSH_SNAPSHOT_EXPIRED)
        rc, text = cached
        envelope, failure = capture[4], capture[5] or {}
    else:
        text, rc, _, _, envelope, failure = _fabric_engine_capture(engine, auth, query, command, parameters or {})
    page = _page_text(text, offset, max_bytes, whole_lines=True)
    if page["next_offset"] is not None and not offset:
        engine._store_cached_ssh_output((*key, page["content_sha256"]), rc, text, auth.redaction_secrets,
                                 normalized=envelope, labels=failure)
    state = envelope["status"]
    page["complete"] = page["complete"] and envelope["coverage"]["complete"]
    return {"ok": state in {"ok", "empty", "not_applicable"}, "target": auth.alias, "platform": profile,
            "query": query, "transport": "pty", "device_output_trust": "untrusted", "status": state,
            "rc": rc, "normalized": envelope, "pagination_source": "cached" if offset else "fresh",
            **page, **failure}


def _fabric_engine_table(engine, auth, table, query, command, parameters):
    if query is None:
        envelope = engine.normalization.response_envelope("fabric_engine", "unsupported", [], identity_coverage=False)
        return {"ok": False, "table": table, "records": [], "unparsed": [], **envelope}
    _, _, rows, unknown, envelope, failure = _fabric_engine_capture(engine, auth, query, command, parameters)
    return {"ok": envelope["status"] in {"ok", "empty", "not_applicable"}, "table": table,
            "records": rows, "unparsed": unknown, **envelope, **failure}
