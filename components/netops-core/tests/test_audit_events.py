import os
import resource
import signal

import pytest

from netops_core.audit import (
    AuditPersistenceError,
    append_gateway_record,
    append_record,
    separated_record,
)
from netops_core.audit_events import (
    AuditPostOperationError,
    AuditPreflightError,
    ChannelEvent,
    encode_admin_event,
    encode_gateway_event,
    encode_record,
)


def test_formats_keep_distinct_order_escaping_and_number_rules():
    event = {"z": "č", "a": True}
    assert encode_record(event) == b'{"a":true,"z":"\\u010d"}\n'
    assert encode_gateway_event(event) == '{"z":"č","a":true}\n'.encode()
    with pytest.raises(ValueError):
        encode_gateway_event({"value": float("nan")})
    document, line = encode_admin_event("step", "2026-01-01T00:00:00Z", {"detail": "ok"})
    assert document == {"event": "step", "at": "2026-01-01T00:00:00Z", "detail": "ok"}
    assert line == b'{"at":"2026-01-01T00:00:00Z","detail":"ok","event":"step"}\n'


def test_admin_limit_includes_newline():
    at = "2026-01-01T00:00:00Z"
    parts = ["x" * 150] * 53
    _, line = encode_admin_event("step", at, {"detail": parts + [""]})
    remaining = 8192 - len(line)
    _, line = encode_admin_event("step", at, {"detail": parts + ["x" * remaining]})
    assert len(line) == 8192
    with pytest.raises(ValueError, match="8192 bytes"):
        encode_admin_event("step", at, {"detail": parts + ["x" * (remaining + 1)]})


def test_phase_errors_and_channel_event():
    assert issubclass(AuditPreflightError, AuditPersistenceError)
    assert issubclass(AuditPostOperationError, AuditPersistenceError)
    assert AuditPreflightError.operation_started is False
    assert AuditPostOperationError.operation_started is True
    assert AuditPreflightError.error_code == "audit_preflight_failed"
    assert AuditPostOperationError.error_code == "audit_post_operation_failed"
    event = ChannelEvent("device", "channel", "query", "a" * 64, 10, "start", "end", "ok")
    assert event.response_sha256 not in repr(event)


@pytest.mark.parametrize("gateway", [False, True])
def test_real_partial_write_preserves_each_recovery_policy(tmp_path, gateway):
    path = tmp_path / "events"
    prefix = b'{"first":true}\n'
    path.write_bytes(prefix)
    line = b'{"second":true}\n'
    limits = resource.getrlimit(resource.RLIMIT_FSIZE)
    with path.open("a+b") as stream:
        fd = stream.fileno()
        previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (len(prefix) + 4, limits[1]))
            with pytest.raises(OSError):
                if gateway:
                    append_gateway_record(fd, line)
                else:
                    append_record(fd, len(prefix), line)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, limits)
            signal.signal(signal.SIGXFSZ, previous)
    assert path.read_bytes() == prefix + (line[:4] if gateway else b"")


def test_admin_append_separates_old_fragment(tmp_path):
    path = tmp_path / "events"
    fragment = b'{"event":'
    path.write_bytes(fragment)
    _, line = encode_admin_event("step", "2026-01-01T00:00:00Z", {})
    with path.open("a+b") as stream:
        fd = stream.fileno()
        start = os.fstat(fd).st_size
        append_record(fd, start, separated_record(fd, start, line))
    assert path.read_bytes() == fragment + b"\n" + line
