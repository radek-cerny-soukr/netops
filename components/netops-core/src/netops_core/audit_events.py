"""Audit event contracts and wire formats. Callers validate and redact fields before encoding."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

ADMIN_MAX_EVENT_BYTES = 8192


class AuditPersistenceError(RuntimeError):
    """Base class for typed failures of the mandatory audit boundary."""

    error_code = "audit_persistence"


class AuditPreflightError(AuditPersistenceError):
    """The audit attempt could not be persisted, so the operation did not start."""

    error_code = "audit_preflight_failed"
    operation_started = False


class AuditPostOperationError(AuditPersistenceError):
    """The operation ran, but its completion record could not be persisted."""

    error_code = "audit_post_operation_failed"
    operation_started = True


@dataclass(frozen=True)
class ChannelEvent:
    device: str
    channel: str
    request: str
    response_sha256: str = field(repr=False)
    response_bytes: int
    started_at: str
    finished_at: str
    outcome: str


def encode_record(payload: dict) -> bytes:
    """Recorder and Admin use sorted, ASCII-escaped JSON lines."""
    return (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")


def encode_admin_event(kind: str, at: str, checked: dict) -> tuple[dict, bytes]:
    """Admin supplies its checked fields and stamps the final record under its lock."""
    document = {"event": kind, "at": at, **checked}
    line = encode_record(document)
    if len(line) > ADMIN_MAX_EVENT_BYTES:
        raise ValueError("audit event is larger than %d bytes" % ADMIN_MAX_EVENT_BYTES)
    return document, line


def encode_gateway_event(event: dict) -> bytes:
    """Gateway keeps insertion order and checks its message budget before locking."""
    return json.dumps(event, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode() + b"\n"
