"""Published result types of ``history_capture`` and ``config_backup``.

The server annotates both tools with these types and FastMCP derives the ``outputSchema`` of ``tools/list`` from
them; there is no other copy of the schema. Rules that keep every reply valid and unchanged:

* FastMCP also serializes the reply through the type, and a closed ``TypedDict`` silently drops an undeclared key.
  Every type therefore allows extra keys (``_OPEN``). The gateway also adds ``security_modes`` and
  ``disclosure_summary`` to the replies of every tool; ``tools/list`` does not name them.
* Status, kind and reason codes are described, not enumerated: redaction of a known secret can replace a part of
  any text value, and a client would refuse a masked value outside an enumeration.
"""
from __future__ import annotations

from typing import Annotated, NotRequired, TypedDict

from pydantic import ConfigDict, Field

from .history import capture, kinds, store

_OPEN = ConfigDict(extra="allow")


def _codes(names) -> str:
    return ", ".join(names)


UtcTime = Annotated[str, Field(description="RFC 3339 UTC time.")]
Count = Annotated[int, Field(ge=0)]
SnapshotKind = Annotated[str, Field(description=f"Snapshot kind: {_codes(kinds.KINDS)}.")]
ManagedSwitch = Annotated[str, Field(description="Serial of the managed FortiSwitch; absent for the target itself.")]
RetryAfter = Annotated[int, Field(ge=0, description="Seconds to wait before the call can succeed.")]


class FirmwareWarning(TypedDict):
    """Firmware of one target that is untested or could not be read."""
    __pydantic_config__ = _OPEN

    code: str
    target: str
    platform: str
    model: str | None
    device_version: str | None
    verified_versions: list[str]
    message: str
    docs: str


class _Reply(TypedDict):
    """Fields added around the result of the tool."""
    __pydantic_config__ = _OPEN

    device_output_trust: NotRequired[Annotated[str, Field(description="Always untrusted.")]]
    warnings: NotRequired[Annotated[list[FirmwareWarning], Field(
        description="Present when the firmware of a target is untested or unknown.")]]
    strict_layer: NotRequired[Annotated[str | None, Field(
        description="Identifier of the strict disclosure layer; null when the standard disclosure applies.")]]
    strict_coverage: NotRequired[Annotated[str, Field(
        description="Coverage of the strict disclosure layer; none when there is none.")]]


class CaptureSelection(TypedDict):
    """The page of the selected targets."""
    __pydantic_config__ = _OPEN

    matched: Annotated[Count, Field(description="Selected targets after the cursor-independent filters.")]
    returned: Annotated[Count, Field(description="Targets in devices.")]
    remaining: Annotated[Count, Field(description="Selected targets after this page.")]
    next_after: Annotated[str | None, Field(description="Cursor for the argument after; null on the last page.")]
    unverified: Annotated[Count, Field(description="Targets whose device type could not be verified for groups.")]
    unknown_inventory_groups: NotRequired[Annotated[list[str], Field(
        description="Requested inventory groups without a member; present only with the argument inventory_groups.")]]


class CaptureRead(TypedDict):
    """One planned read of a unit."""
    __pydantic_config__ = _OPEN

    id: Annotated[str, Field(description="The kind, or <kind>@<serial> for a managed switch.")]
    status: Annotated[str, Field(description="Status of the unit, or its reason code when the read is not complete.")]
    duration_ms: Count
    sessions: Count
    commands: Annotated[Count, Field(description="Commands sent to the device.")]


class CaptureUnit(TypedDict):
    """One attempted unit: a kind of a target, or of one managed switch."""
    __pydantic_config__ = _OPEN

    kind: SnapshotKind
    managed_switch: NotRequired[ManagedSwitch]
    status: Annotated[str, Field(description=(
        f"One of {_codes(store.STATUSES)}. partial stored incomplete rows; failed stored no rows."))]
    row_count: Count
    truncated: Annotated[bool, Field(description="The stored rows were cut to the size limit.")]
    snapshot_id: Annotated[str | None, Field(
        description="Stored snapshot; null when the attempt could not be stored.")]
    captured_at: NotRequired[Annotated[UtcTime, Field(description="Present when the attempt was stored.")]]
    reads: Annotated[list[CaptureRead], Field(description="Empty when the unit was not read.")]
    reason: NotRequired[Annotated[str, Field(description="Reason code; present for partial and failed.")]]


class MissingUnit(TypedDict):
    """A unit that was not attempted."""
    __pydantic_config__ = _OPEN

    kind: SnapshotKind
    managed_switch: NotRequired[ManagedSwitch]
    reason: Annotated[str, Field(
        description="Reason code, for example unsupported_platform, policy_scope or source_limit.")]
    required: NotRequired[Annotated[bool, Field(
        description="true when the missing unit makes the target incomplete; otherwise absent.")]]


class CaptureDevice(TypedDict):
    """The outcome of one target."""
    __pydantic_config__ = _OPEN

    target: str
    platform: Annotated[str | None, Field(description="null when the target has no usable enrollment.")]
    status: Annotated[str, Field(description="complete, partial or failed.")]
    reason: NotRequired[Annotated[str, Field(description="Reason code when the whole target failed.")]]
    units: list[CaptureUnit]
    missing: list[MissingUnit]


class PendingUnit(TypedDict):
    """A planned unit that did not finish; a later call can capture it."""
    __pydantic_config__ = _OPEN

    target: str
    kind: SnapshotKind
    managed_switch: NotRequired[ManagedSwitch]
    reason: Annotated[str, Field(description=f"One of {_codes(sorted(capture.PENDING_REASONS))}.")]
    retry_after_seconds: NotRequired[RetryAfter]


class CaptureRetention(TypedDict):
    """Cleanup totals for this call and store usage measured after all writes."""
    __pydantic_config__ = _OPEN

    expired: Count
    pruned: Count
    deleted: Count
    ok: NotRequired[Annotated[bool, Field(description=(
        "False if any cleanup or the final usage measurement failed. Absent when this call stored nothing."))]]
    used_bytes: Annotated[Count | None, Field(description=(
        "Bytes in use after the writes. Null when nothing was stored or measurement failed."))]
    budget_bytes: Annotated[Count | None, Field(description=(
        "Storage budget in bytes. Null when nothing was stored or measurement failed."))]


class HistoryCaptureResult(_Reply):
    """Receipt of one page of captures; it never contains the captured rows."""
    __pydantic_config__ = _OPEN

    status: Annotated[str, Field(description=(
        "complete, or partial when a target is not complete, a unit is pending or targets remain."))]
    started_at: UtcTime
    finished_at: UtcTime
    selection: CaptureSelection
    devices: list[CaptureDevice]
    pending: list[PendingUnit]
    retention: CaptureRetention


class BackupRetention(TypedDict):
    """Limits of the configuration archive and what this backup removed."""
    __pydantic_config__ = _OPEN

    daily_days: Count
    minimum_backups: Count
    max_backups: Count
    max_reads: Count
    max_bytes: Count
    pruned: Count
    ok: Annotated[bool, Field(description="false when an expired file could not be removed.")]


class ConfigBackupResult(_Reply):
    """Receipt of one backup; it never contains the configuration text. The strict disclosure returns only ok,
    target, platform, status, snapshot_id, reason, error_code and retry_after_seconds of the backup fields."""
    __pydantic_config__ = _OPEN

    ok: Annotated[bool, Field(description="true when a backup was stored, also an incomplete one.")]
    target: str
    platform: str
    status: Annotated[str, Field(description=(
        "complete, incomplete (stored, but full visibility of the configuration is not proven) or failed."))]
    origin: NotRequired[Annotated[str, Field(description="Always backup.")]]
    history_retained: NotRequired[Annotated[bool, Field(description="Whether the backup was stored.")]]
    snapshot_id: NotRequired[Annotated[str, Field(description="Stored backup; absent when status is failed.")]]
    captured_at: NotRequired[UtcTime]
    bytes: NotRequired[Annotated[Count, Field(description="Size of the stored archive file.")]]
    retention: NotRequired[BackupRetention]
    identical_to: NotRequired[Annotated[str, Field(
        description="Previous complete backup with the same content; only with status complete.")]]
    reason: NotRequired[Annotated[str, Field(description="Reason code; present when status is incomplete.")]]
    error_code: NotRequired[Annotated[str, Field(description=(
        "Present when status is failed, for example capture_busy, history_not_retained, incomplete_output, "
        "redaction_unverifiable, device_cli_error or a transport failure."))]]
    retry_after_seconds: NotRequired[Annotated[int, Field(
        strict=True, ge=0, le=120, description="Seconds to wait before retrying a busy backup. Defaults to 30.")]]
