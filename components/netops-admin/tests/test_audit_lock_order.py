"""An audit event is stamped only after the writer holds the exclusive log lock."""
from __future__ import annotations

import fcntl
import json
import os
import threading
import time

from netops_admin import audit


def test_event_time_is_taken_after_the_exclusive_lock(tmp_path, monkeypatch):
    path = tmp_path / "operations.jsonl"
    log = audit.AuditLog(path)
    log.event("administrative", device="lab", change_id=None, action="first")
    clock = {"now": "2026-11-25T10:00:00Z"}
    monkeypatch.setattr(audit, "now_utc", lambda: clock["now"])

    # A projection reader holds the log lock while the writer waits behind it.
    reader = os.open(path, os.O_RDONLY)
    fcntl.flock(reader, fcntl.LOCK_SH)
    written = {}
    writer = threading.Thread(target=lambda: written.update(
        log.event("administrative", device="lab", change_id=None, action="second")))
    writer.start()
    time.sleep(0.3)
    assert writer.is_alive() and not written
    # The projection published cutoff_at at this time; the waiting writer must not predate it.
    clock["now"] = "2026-11-25T10:00:30Z"
    fcntl.flock(reader, fcntl.LOCK_UN)
    os.close(reader)
    writer.join(10)

    assert written["at"] == "2026-11-25T10:00:30Z"
    last = json.loads(path.read_bytes().splitlines()[-1])
    assert last["at"] == "2026-11-25T10:00:30Z" and last["action"] == "second"


def test_oversized_event_is_refused_before_the_log_is_opened(tmp_path):
    path = tmp_path / "operations.jsonl"
    try:
        audit.AuditLog(path).event("administrative", device="lab", change_id=None, action="x" * audit.MAX_EVENT_BYTES)
    except ValueError:
        pass
    else:
        raise AssertionError("oversized event accepted")
    assert not path.exists()
