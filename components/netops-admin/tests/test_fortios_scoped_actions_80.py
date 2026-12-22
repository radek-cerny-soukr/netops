"""FortiOS runtime actions on 8.0.1 and later (webhook safeguard firmware).

A runtime action installs no safeguard (safeguard_id None, return by its own undo), so the configuration preflight
of the webhook safeguard does not apply to it; its firmware and scope come from the live identity, session and
checksum reads of both accounts. Up to 1.0.17 the preview of every runtime action on 8.0.x was refused with
"snapshot does not identify its firmware" (the webhook preflight read an empty snapshot; measured on the FortiGate
80F 8.0.3 build0253, 2026-12-05). The ban list, session list and HA checksum answers are the real 8.0.3 ones
(fixtures/fortios_scoped_actions/*-803.txt, anonymized); the rest of the replaying transport is the one of
test_fortios_scoped_actions.
"""
from __future__ import annotations

from datetime import datetime

import pytest

from netops_core.plugins.ft.plan import fortios, fortios_scoped_actions as actions
from test_execute import make_runtime
from test_fortios_scoped_actions import CLIENT, ScopedFortiOS, call, fixture, mcp_server, request, undo


class ScopedFortiOS803(ScopedFortiOS):
    firmware = ("8.0.3", "0253")

    def __init__(self):
        super().__init__()
        self.sessions = fixture("sessions-803")
        self.queries = []

    def query(self, command):
        self.queries.append(command)
        if command == fortios.SESSION_CHECKSUM:
            self._connect()
            return fixture("checksum-ha-803")
        answer = super().query(command)
        if command == actions.BANS:
            header = fixture("bans-empty-803").splitlines()[0]
            answer = "\n".join([header, *answer.splitlines()[1:]]) + "\n"
        return answer


@pytest.fixture
def served(tmp_path, monkeypatch):
    device = ScopedFortiOS803()
    runtime = make_runtime(tmp_path, device)
    runtime.monotonic = lambda: (device.clock - datetime(2026, 12, 2)).total_seconds()
    object.__setattr__(runtime.config, "mcp_undo", True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)
    return device, runtime


def test_banned_ip_preview_apply_and_undo_on_803(served):
    device, _ = served
    body = request(actions.QUARANTINE, CLIENT, op="create", changes={"expiry-seconds": 600}, impact=False)
    preview = call("admin_preview", body)
    assert preview["result"] == "ready", preview
    assert preview["firmware"] == "8.0.3 build0253" and preview["firmware_support"]["status"] == "untested"
    added = call("admin_apply", dict(body, expected_plan_sha256=preview["plan_sha256"]))
    assert added["result"] == "confirmed", added
    assert undo(added)["result"] == "confirmed" and device.ban is None
    assert device.applied_blocks == [[f"diagnose user banned-ip add src4 {CLIENT} 600 admin"],
                                     [f"diagnose user banned-ip delete src4 {CLIENT}"]]
    # no webhook preflight: neither the HTTPS port nor the runtime addresses were read, nothing was installed
    assert fortios.QUERY_GLOBAL not in device.queries and fortios.QUERY_ADDRESSES not in device.queries
    assert not any("netops-sg-" in line for block in device.applied_blocks for line in block)


def test_a_clear_runtime_action_previews_ready_on_803(served):
    preview = call("admin_preview", request(actions.UPDATE, "fortiguard"))
    assert preview["result"] == "ready", preview
    assert preview["firmware"] == "8.0.3 build0253"

