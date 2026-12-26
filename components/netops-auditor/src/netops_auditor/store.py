from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone

from netops_core.rules import RULE_STATES

MOMENT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
SCHEMA_VERSION = 2
DEFAULT_DISCLOSURE = "standard"
_DISCLOSURE_COLUMN = "disclosure_at_capture TEXT NOT NULL DEFAULT '%s'" % DEFAULT_DISCLOSURE
# Explicit busy timeout for every store connection (writer and read-only MCP reader).
# The store uses the write-ahead log (journal_mode=WAL, kept in the file; the writer
# switches an older rollback-journal store once when it opens it, see _write_ahead_log).
# In WAL a read-only MCP call keeps one read transaction for the whole call and reads
# one committed state without copying the store; the COMMIT of a concurrent run does
# not wait for that reader, and the reader does not wait for the COMMIT. Writers still
# take turns (BEGIN IMMEDIATE ... COMMIT of one run): a second writer waits up to this
# timeout instead of failing with "database is locked", and so does the one-time switch
# to WAL while another connection holds the store.
BUSY_TIMEOUT_SECONDS = 15.0
JOURNAL_MODE = "wal"
_RETRY_SECONDS = 0.05

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY,
        tenant TEXT NOT NULL,
        device TEXT NOT NULL,
        started_at TEXT NOT NULL,
        snapshot_sha256 TEXT NOT NULL,
        snapshot_source TEXT NOT NULL,
        rules_version TEXT NOT NULL,
        %s
    )""" % _DISCLOSURE_COLUMN,
    """CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY,
        run_id INTEGER NOT NULL REFERENCES runs(id),
        fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_version INTEGER NOT NULL,
        device TEXT NOT NULL,
        object_key TEXT NOT NULL,
        severity TEXT NOT NULL,
        "class" TEXT NOT NULL,
        section TEXT NOT NULL,
        line INTEGER NOT NULL,
        evidence TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS findings_run_id ON findings(run_id)",
    "CREATE INDEX IF NOT EXISTS findings_fingerprint ON findings(fingerprint)",
    """CREATE TABLE IF NOT EXISTS baseline (
        id INTEGER PRIMARY KEY,
        tenant TEXT NOT NULL,
        device TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        object_key TEXT NOT NULL,
        accepted_at TEXT NOT NULL,
        accepted_by TEXT NOT NULL,
        note TEXT NOT NULL,
        run_id INTEGER REFERENCES runs(id)
    )""",
    "CREATE UNIQUE INDEX IF NOT EXISTS baseline_tenant_device_fingerprint ON baseline(tenant, device, fingerprint)",
    "CREATE INDEX IF NOT EXISTS baseline_tenant_device ON baseline(tenant, device)",
    """CREATE TABLE IF NOT EXISTS channel_events (
        id INTEGER PRIMARY KEY,
        tenant TEXT NOT NULL,
        device TEXT NOT NULL,
        run_id INTEGER REFERENCES runs(id),
        channel TEXT NOT NULL,
        request TEXT NOT NULL,
        response_sha256 TEXT NOT NULL,
        response_bytes INTEGER NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        outcome TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS channel_events_tenant_device ON channel_events(tenant, device)",
    "CREATE INDEX IF NOT EXISTS channel_events_run_id ON channel_events(run_id)",
    """CREATE TABLE IF NOT EXISTS rule_status (
        run_id INTEGER NOT NULL REFERENCES runs(id),
        rule_id TEXT NOT NULL,
        status TEXT NOT NULL,
        reason TEXT NOT NULL,
        required INTEGER NOT NULL,
        PRIMARY KEY (run_id, rule_id)
    )""",
)

SCHEMA_TYPES = {
    match.group(2): match.group(1).lower()
    for statement in SCHEMA
    for match in (re.search(r"CREATE (?:UNIQUE )?(TABLE|INDEX|VIEW|TRIGGER) IF NOT EXISTS (\w+)", statement),)
}
SCHEMA_OBJECTS = tuple(SCHEMA_TYPES)

# Objects that SQLite itself keeps in a store. It stores no SQL text for an automatic index.
_SQLITE_TABLES = frozenset(("sqlite_sequence", "sqlite_stat1", "sqlite_stat2", "sqlite_stat3", "sqlite_stat4"))
_AUTOMATIC_INDEX = re.compile(
    r"sqlite_autoindex_(?:%s)_[0-9]+" % "|".join(name for name, kind in SCHEMA_TYPES.items() if kind == "table")
)

_SELECT_SCHEMA_OBJECTS = "SELECT name, type, rootpage, sql FROM sqlite_master"

RUN_COLUMNS = "id, tenant, device, started_at, snapshot_sha256, snapshot_source, rules_version"

FINDING_COLUMNS = (
    "findings.rule_id, findings.rule_version, findings.device, findings.object_key, findings.severity,"
    ' findings."class", findings.section, findings.line, findings.evidence, findings.fingerprint'
)

BASELINE_COLUMNS = "fingerprint, rule_id, object_key, accepted_at, accepted_by, note, run_id"

_INSERT_RUN = (
    "INSERT INTO runs (tenant, device, started_at, snapshot_sha256, snapshot_source, rules_version,"
    " disclosure_at_capture) VALUES (?, ?, ?, ?, ?, ?, ?)"
)

_INSERT_FINDING = (
    "INSERT INTO findings"
    ' (run_id, fingerprint, rule_id, rule_version, device, object_key, severity, "class", section, line, evidence)'
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_SELECT_FINDINGS = (
    "SELECT %s FROM findings JOIN runs ON runs.id = findings.run_id"
    " WHERE findings.run_id = ? AND runs.tenant = ?"
    " ORDER BY findings.rule_id, findings.object_key, findings.id"
) % FINDING_COLUMNS

_SELECT_RUN = "SELECT tenant, device FROM runs WHERE id = ?"

_SELECT_LAST_RULES_VERSION = (
    "SELECT rules_version FROM runs WHERE tenant = ? AND device = ? ORDER BY id DESC LIMIT 1"
)

_INSERT_RULE_STATUS = "INSERT INTO rule_status (run_id, rule_id, status, reason, required) VALUES (?, ?, ?, ?, ?)"

_SELECT_RULE_STATUS = (
    "SELECT rule_status.rule_id, rule_status.status, rule_status.reason, rule_status.required"
    " FROM rule_status JOIN runs ON runs.id = rule_status.run_id"
    " WHERE rule_status.run_id = ? AND runs.tenant = ? ORDER BY rule_status.rule_id"
)

_HAS_RULE_STATUS = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rule_status'"

_SELECT_RUN_IDENTITIES = (
    "SELECT fingerprint, rule_id, object_key FROM findings WHERE run_id = ?"
    " ORDER BY rule_id, object_key, id"
)

_INSERT_BASELINE = (
    "INSERT OR IGNORE INTO baseline"
    " (tenant, device, fingerprint, rule_id, object_key, accepted_at, accepted_by, note, run_id)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_SELECT_BASELINE = (
    "SELECT %s FROM baseline WHERE tenant = ? AND device = ? ORDER BY rule_id, object_key, id"
) % BASELINE_COLUMNS

_SELECT_BASELINE_FINGERPRINTS = "SELECT fingerprint FROM baseline WHERE tenant = ? AND device = ?"

_DELETE_BASELINE = "DELETE FROM baseline WHERE tenant = ? AND device = ? AND fingerprint = ?"

OUTCOME_OK = "ok"
OUTCOME_FAILED = "failed"
OUTCOMES = (OUTCOME_OK, OUTCOME_FAILED)

CHANNEL_EVENT_FIELDS = (
    "device",
    "channel",
    "request",
    "response_sha256",
    "response_bytes",
    "started_at",
    "finished_at",
    "outcome",
)

CHANNEL_EVENT_COLUMNS = (
    "id, tenant, device, run_id, channel, request, response_sha256, response_bytes,"
    " started_at, finished_at, outcome"
)

_INSERT_CHANNEL_EVENT = (
    "INSERT INTO channel_events"
    " (tenant, device, run_id, channel, request, response_sha256, response_bytes,"
    " started_at, finished_at, outcome)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)

_SELECT_CHANNEL_EVENTS = (
    "SELECT %s FROM channel_events WHERE tenant = ? AND device = ?"
    " ORDER BY id DESC"
) % CHANNEL_EVENT_COLUMNS

_SELECT_CHANNEL_EVENTS_FOR_RUN = (
    "SELECT %s FROM channel_events WHERE tenant = ? AND run_id = ? ORDER BY id"
) % CHANNEL_EVENT_COLUMNS


class StoreError(Exception):
    pass


class _SchemaObjectError(StoreError, sqlite3.DatabaseError):
    """Also understood by the read-only server's SQLite error handler."""


def schema_version(connection, *, require_complete=True) -> int:
    objects = {}
    for name, kind, rootpage, sql in connection.execute(_SELECT_SCHEMA_OBJECTS):
        name = name.lower()
        # A virtual table is stored as a table without a b-tree of its own. A schema edited by hand
        # can claim one, but SQLite starts the text of every ordinary table with CREATE TABLE.
        if kind == "table" and not (rootpage and str(sql).startswith("CREATE TABLE ")):
            kind = "virtual table"
        if kind == "table" and name in _SQLITE_TABLES:
            continue
        if kind == "index" and sql is None and _AUTOMATIC_INDEX.fullmatch(name):
            continue
        objects.setdefault(name, set()).add(kind)
    for name, expected in SCHEMA_TYPES.items():
        actual = objects.get(name.lower(), set())
        if actual and expected not in actual:
            raise _SchemaObjectError(
                "store schema object %s: expected %s, found %s"
                % (name, expected, ", ".join(sorted(actual)))
            )
    known = {name.lower(): {kind} for name, kind in SCHEMA_TYPES.items()}
    for name, actual in objects.items():
        unknown = actual - known.get(name, set())
        if unknown:
            raise _SchemaObjectError(
                "store schema object %s: unexpected %s; this store format is not supported"
                % (name, ", ".join(sorted(unknown)))
            )
    if "runs" not in objects:
        if require_complete and any(name.lower() in objects for name in SCHEMA_TYPES):
            raise _SchemaObjectError("store schema object runs: expected table, missing; open writable (auditor run or auditor status)")
        return 0
    if require_complete:
        for name, expected in SCHEMA_TYPES.items():
            if name.lower() not in objects:
                raise _SchemaObjectError("store schema object %s: expected %s, missing; open writable (auditor run or auditor status)" % (name, expected))
    version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if version == 0:
        raise _SchemaObjectError(
            "store holds audit tables without a schema version, expected %d; this store format is not supported"
            % SCHEMA_VERSION
        )
    return version


def checked_schema(connection) -> int:
    version = schema_version(connection, require_complete=False)
    if version in (0, SCHEMA_VERSION):
        return version
    raise StoreError(
        "store schema version %d, expected %d; this store format is not supported" % (version, SCHEMA_VERSION)
    )


def _rollback(connection) -> None:
    if connection.in_transaction:
        connection.execute("ROLLBACK")


def _has_disclosure_column(connection) -> bool:
    return any(row[1] == "disclosure_at_capture" for row in connection.execute("PRAGMA table_info(runs)"))


def _schema_current(connection) -> bool:
    if checked_schema(connection) != SCHEMA_VERSION:
        return False
    present = {row[0].lower() for row in connection.execute(_SELECT_SCHEMA_OBJECTS).fetchall()}
    return present.issuperset(SCHEMA_OBJECTS) and _has_disclosure_column(connection)


def _initialize(connection) -> None:
    if _schema_current(connection):
        return
    connection.execute("BEGIN IMMEDIATE")
    try:
        checked_schema(connection)
        for statement in SCHEMA:
            connection.execute(statement)
        if not _has_disclosure_column(connection):
            connection.execute("ALTER TABLE runs ADD COLUMN " + _DISCLOSURE_COLUMN)
        connection.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
        connection.execute("COMMIT")
    except BaseException:
        _rollback(connection)
        raise


def _write_ahead_log(connection) -> None:
    """Keep the store in WAL; an older rollback-journal store is switched once, data unchanged.

    The switch needs the store for itself for a moment. SQLite answers "database is locked"
    at once (without its busy handler) when another connection holds a write lock, so the
    switch is retried until the busy timeout. The WAL files beside the store (-wal, -shm)
    get the owner and mode of the store and belong to it (copy them with it). SQLite folds
    the -wal into the store and removes both when the last connection closes cleanly; a
    read-only reader that closes last leaves them for the next writer.
    """
    deadline = time.monotonic() + BUSY_TIMEOUT_SECONDS
    while True:
        try:
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            break
        except sqlite3.OperationalError as error:
            if "locked" not in str(error) or time.monotonic() >= deadline:
                raise
            time.sleep(_RETRY_SECONDS)
    if str(mode).lower() != JOURNAL_MODE:
        raise StoreError(
            "store journal mode stays %s instead of %s; keep the store on a local file system" % (mode, JOURNAL_MODE)
        )


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime(MOMENT_FORMAT)


def _checked_moment(value, name: str = "started_at") -> str:
    try:
        parsed = datetime.strptime(value, MOMENT_FORMAT)
    except (TypeError, ValueError):
        raise StoreError("%s is not ISO 8601 UTC (%s): %r" % (name, MOMENT_FORMAT, value))
    if parsed.strftime(MOMENT_FORMAT) != value:
        raise StoreError("%s is not ISO 8601 UTC (%s): %r" % (name, MOMENT_FORMAT, value))
    return value


def _checked_text(name: str, value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StoreError("%s must be a non-empty string, got %s" % (name, type(value).__name__))
    return value


def _checked_count(name: str, value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise StoreError("%s must be a non-negative whole number, got %r" % (name, value))
    return value


def _checked_outcome(value) -> str:
    if not isinstance(value, str) or value not in OUTCOMES:
        raise StoreError("outcome must be one of %r, got %r" % (OUTCOMES, value))
    return value


def _checked_event(event, device: str) -> dict:
    values = dict((name, getattr(event, name, None)) for name in CHANNEL_EVENT_FIELDS)
    _checked_text("device", values["device"])
    _checked_text("channel", values["channel"])
    _checked_text("request", values["request"])
    _checked_text("response_sha256", values["response_sha256"])
    _checked_count("response_bytes", values["response_bytes"])
    _checked_moment(values["started_at"], "started_at")
    _checked_moment(values["finished_at"], "finished_at")
    _checked_outcome(values["outcome"])
    if values["device"] != device:
        raise StoreError(
            "channel event belongs to device %r, call covers device %r" % (values["device"], device)
        )
    return values


def _checked_rule_status(rule_status) -> tuple:
    if rule_status is None:
        return ()
    if not isinstance(rule_status, dict):
        raise StoreError("rule status must map rule IDs to their status")
    rows = []
    for rule_id, item in sorted(rule_status.items()):
        _checked_text("rule status rule_id", rule_id)
        if not isinstance(item, dict) or set(item) != {"status", "reason", "required"}:
            raise StoreError("rule status of %s must carry status, reason and required" % rule_id)
        if item["status"] not in RULE_STATES or not isinstance(item["reason"], str) \
                or not isinstance(item["required"], bool):
            raise StoreError("rule status of %s is malformed" % rule_id)
        rows.append((rule_id, item["status"], item["reason"], 1 if item["required"] else 0))
    return tuple(rows)


def _insert_events(connection, tenant, device, events, run_id) -> int:
    written = 0
    for event in events:
        values = _checked_event(event, device)
        connection.execute(
            _INSERT_CHANNEL_EVENT,
            (
                tenant,
                values["device"],
                run_id,
                values["channel"],
                values["request"],
                values["response_sha256"],
                values["response_bytes"],
                values["started_at"],
                values["finished_at"],
                values["outcome"],
            ),
        )
        written += 1
    return written


def _row_to_finding(row) -> dict:
    item = dict(row)
    item["evidence"] = json.loads(item["evidence"])
    return item


class Store:
    def __init__(self, path):
        try:
            if str(path) not in ("", ":memory:"):
                try:
                    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    pass
                else:
                    os.close(descriptor)
            self._connection = sqlite3.connect(str(path), isolation_level=None, timeout=BUSY_TIMEOUT_SECONDS)
        except (OSError, sqlite3.Error) as error:
            raise StoreError("cannot open store %s: %s" % (path, error)) from None
        try:
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys = ON")
            _initialize(self._connection)
            self._select_run_columns()
            if str(path) not in ("", ":memory:"):
                _write_ahead_log(self._connection)
        except StoreError:
            self._connection.close()
            raise
        except sqlite3.Error as error:
            self._connection.close()
            raise StoreError("store %s is not a readable audit database: %s" % (path, error)) from None

    def close(self):
        self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def _select_run_columns(self) -> None:
        # A read-only connection can open a version 2 store before the first writable open.
        disclosure = "disclosure_at_capture" if _has_disclosure_column(self._connection) else (
            "'%s' AS disclosure_at_capture" % DEFAULT_DISCLOSURE
        )
        self._run_columns = RUN_COLUMNS + ", " + disclosure

    def record_run(
        self,
        tenant,
        device,
        snapshot_sha256,
        snapshot_source,
        rules_version,
        findings,
        started_at=None,
        rule_status=None,
        admit=None,
        observe=None,
        events=(),
        *,
        before_commit=None,
        disclosure_at_capture=DEFAULT_DISCLOSURE,
    ) -> int:
        return self._record_run(
            tenant, device, snapshot_sha256, snapshot_source, rules_version, findings,
            started_at, rule_status, admit, observe, events, None, before_commit, disclosure_at_capture,
        )[0]

    def record_accepted_run(
        self,
        tenant,
        device,
        snapshot_sha256,
        snapshot_source,
        rules_version,
        findings,
        accepted_by,
        note,
        started_at=None,
        rule_status=None,
        admit=None,
        observe=None,
        events=(),
        *,
        disclosure_at_capture=DEFAULT_DISCLOSURE,
    ) -> tuple:
        _checked_text("accepted_by", accepted_by)
        _checked_text("note", note)
        return self._record_run(
            tenant, device, snapshot_sha256, snapshot_source, rules_version, findings,
            started_at, rule_status, admit, observe, events, (accepted_by, note), None, disclosure_at_capture,
        )

    def _record_run(
        self, tenant, device, snapshot_sha256, snapshot_source, rules_version, findings,
        started_at, rule_status, admit, observe, events, acceptance, before_commit, disclosure_at_capture,
    ) -> tuple:
        _checked_text("tenant", tenant)
        _checked_text("device", device)
        _checked_text("snapshot_sha256", snapshot_sha256)
        _checked_text("snapshot_source", snapshot_source)
        _checked_text("rules_version", rules_version)
        if disclosure_at_capture not in (DEFAULT_DISCLOSURE, "strict"):
            raise StoreError("disclosure_at_capture must be standard or strict")
        statuses = _checked_rule_status(rule_status)
        moment = _now_utc() if started_at is None else _checked_moment(started_at)
        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            if admit is not None:
                previous = connection.execute(_SELECT_LAST_RULES_VERSION, (tenant, device)).fetchone()
                admit(None if previous is None else previous[0])
            if observe is not None:
                observe()
            run_id = connection.execute(
                _INSERT_RUN,
                (tenant, device, moment, snapshot_sha256, snapshot_source, rules_version, disclosure_at_capture),
            ).lastrowid
            for finding in findings:
                item = finding.as_dict()
                if item["device"] != device:
                    raise StoreError(
                        "finding belongs to device %r, run covers device %r" % (item["device"], device)
                    )
                if item["tenant"] != tenant:
                    raise StoreError(
                        "finding belongs to tenant %r, run covers tenant %r" % (item["tenant"], tenant)
                    )
                connection.execute(
                    _INSERT_FINDING,
                    (
                        run_id,
                        item["fingerprint"],
                        item["rule_id"],
                        item["rule_version"],
                        item["device"],
                        item["object_key"],
                        item["severity"],
                        item["class"],
                        item["section"],
                        item["line"],
                        json.dumps(item["evidence"], ensure_ascii=False, sort_keys=True),
                    ),
                )
            for row in statuses:
                connection.execute(_INSERT_RULE_STATUS, (run_id,) + row)
            _insert_events(connection, tenant, device, events, run_id)
            accepted = None
            if acceptance is not None:
                accepted = self._accepted(tenant, device, run_id, acceptance[0], acceptance[1], moment)
            if before_commit is not None:
                before_commit()
            connection.execute("COMMIT")
        except BaseException:
            _rollback(connection)
            raise
        return run_id, accepted

    def findings_for_run(self, tenant, run_id) -> tuple:
        rows = self._connection.execute(_SELECT_FINDINGS, (run_id, tenant)).fetchall()
        return tuple(_row_to_finding(row) for row in rows)

    def rule_status_for_run(self, tenant, run_id) -> dict:
        if self._connection.execute(_HAS_RULE_STATUS).fetchone() is None:
            return {}
        rows = self._connection.execute(_SELECT_RULE_STATUS, (run_id, tenant)).fetchall()
        return {
            row["rule_id"]: {"status": row["status"], "reason": row["reason"], "required": bool(row["required"])}
            for row in rows
        }

    def last_run(self, tenant, device):
        row = self._connection.execute(
            "SELECT %s FROM runs WHERE tenant = ? AND device = ? ORDER BY id DESC LIMIT 1" % self._run_columns,
            (tenant, device),
        ).fetchone()
        return None if row is None else dict(row)

    def run_for_device(self, tenant, device, run_id):
        if not isinstance(run_id, (int, float)):
            return None
        try:
            row = self._connection.execute(
                "SELECT %s FROM runs WHERE id = ? AND tenant = ? AND device = ?" % self._run_columns,
                (run_id, tenant, device),
            ).fetchone()
        except OverflowError:
            return None
        return None if row is None else dict(row)

    def runs_for_device(self, tenant, device) -> tuple:
        rows = self._connection.execute(
            "SELECT %s FROM runs WHERE tenant = ? AND device = ? ORDER BY id DESC" % self._run_columns,
            (tenant, device),
        ).fetchall()
        return tuple(dict(row) for row in rows)

    def accept_baseline(self, tenant, device, run_id, accepted_by, note, accepted_at=None) -> int:
        _checked_text("tenant", tenant)
        _checked_text("device", device)
        _checked_text("accepted_by", accepted_by)
        _checked_text("note", note)
        moment = _now_utc() if accepted_at is None else _checked_moment(accepted_at, "accepted_at")
        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            accepted = self._accepted(tenant, device, run_id, accepted_by, note, moment)
            connection.execute("COMMIT")
        except BaseException:
            _rollback(connection)
            raise
        return accepted

    def _accepted(self, tenant, device, run_id, accepted_by, note, moment) -> int:
        connection = self._connection
        run = connection.execute(_SELECT_RUN, (run_id,)).fetchone()
        if run is None:
            raise StoreError("run %r does not exist" % (run_id,))
        if run["tenant"] != tenant:
            raise StoreError("run %r belongs to another tenant than %r" % (run_id, tenant))
        if run["device"] != device:
            raise StoreError("run %r covers device %r, not %r" % (run_id, run["device"], device))
        identities = connection.execute(_SELECT_RUN_IDENTITIES, (run_id,)).fetchall()
        from .state import evaluation_complete

        if not evaluation_complete(identities, self.rule_status_for_run(tenant, run_id)):
            raise StoreError("cannot accept a baseline from an unevaluated audit")
        before = connection.total_changes
        for item in identities:
            connection.execute(
                _INSERT_BASELINE,
                (
                    tenant,
                    device,
                    item["fingerprint"],
                    item["rule_id"],
                    item["object_key"],
                    moment,
                    accepted_by,
                    note,
                    run_id,
                ),
            )
        return connection.total_changes - before

    def import_baseline(self, row) -> None:
        """Only for a fresh store. An imported acceptance has no local originating run."""
        cursor = self._connection.execute(_INSERT_BASELINE, (
            row["tenant"], row["device"], row["fingerprint"], row["rule_id"], row["object_key"],
            row["accepted_at"], row["accepted_by"], row["note"], None,
        ))
        if not cursor.rowcount:
            raise StoreError("Duplicate imported baseline entry")

    def baseline_fingerprints(self, tenant, device) -> frozenset:
        rows = self._connection.execute(_SELECT_BASELINE_FINGERPRINTS, (tenant, device)).fetchall()
        return frozenset(row["fingerprint"] for row in rows)

    def baseline_entries(self, tenant, device) -> tuple:
        rows = self._connection.execute(_SELECT_BASELINE, (tenant, device)).fetchall()
        return tuple(dict(row) for row in rows)

    def forget_baseline(self, tenant, device, fingerprint) -> bool:
        _checked_text("tenant", tenant)
        _checked_text("device", device)
        _checked_text("fingerprint", fingerprint)
        connection = self._connection
        before = connection.total_changes
        connection.execute(_DELETE_BASELINE, (tenant, device, fingerprint))
        return connection.total_changes > before

    def record_channel_events(self, tenant, device, events, run_id=None, *, before_commit=None) -> int:
        _checked_text("tenant", tenant)
        _checked_text("device", device)
        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            if run_id is not None:
                run = connection.execute(_SELECT_RUN, (run_id,)).fetchone()
                if run is None:
                    raise StoreError("run %r does not exist" % (run_id,))
                if run["tenant"] != tenant:
                    raise StoreError("run %r belongs to another tenant than %r" % (run_id, tenant))
                if run["device"] != device:
                    raise StoreError("run %r covers device %r, not %r" % (run_id, run["device"], device))
            written = _insert_events(connection, tenant, device, events, run_id)
            if before_commit is not None:
                before_commit()
            connection.execute("COMMIT")
        except BaseException:
            _rollback(connection)
            raise
        return written

    def channel_events(self, tenant, device, limit=None) -> tuple:
        statement = _SELECT_CHANNEL_EVENTS
        parameters = (tenant, device)
        if limit is not None:
            statement = statement + " LIMIT ?"
            parameters = (tenant, device, _checked_count("limit", limit))
        rows = self._connection.execute(statement, parameters).fetchall()
        return tuple(dict(row) for row in rows)

    def channel_events_for_run(self, tenant, run_id) -> tuple:
        rows = self._connection.execute(_SELECT_CHANNEL_EVENTS_FOR_RUN, (tenant, run_id)).fetchall()
        return tuple(dict(row) for row in rows)
