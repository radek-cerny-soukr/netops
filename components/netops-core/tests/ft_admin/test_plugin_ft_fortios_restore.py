"""Restore using Admin's FortiOS transcripts, simulated HTTPS wire and persistent journal."""
from datetime import datetime, timezone
import re
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin
from ft_parity import digest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.plugins.ft.adapter import backup, fortios_restore as adapter
from test_fortios_restore import BOUND, CONFIG_A, CONFIG_B, CONFIG_C, DEVICE, PIN, SERIAL, bench, wire  # noqa: F401


@pytest.fixture
def resources(bench, monkeypatch):
    monkeypatch.setattr(backup, "HTTPSConnection", wire(bench.device, bench.events))
    from ft_admin_host import admin_host
    operation = Operation(Role.ADMIN, "fortios", "fortios-restore")
    host = admin_host(operation)
    host.aesgcm, host.invalid_tag, host.ssh_identity = AESGCM, InvalidTag, None
    assert adapter.CAPABILITY.role == operation.role
    assert adapter.CAPABILITY.operation == operation.name
    assert adapter.CAPABILITY.kind == api.CapabilityKind.STEP_ADAPTER
    return api.PluginResources(DEVICE, services=api.OperationContext(operation, host))


def body(bench, *, undo=None):
    return {
        "archive": None if undo else str(bench.seal("source.netops-backup", CONFIG_A, BOUND)),
        "undo": undo, "expected_serial": None,
        "https": {"host": bench.target().address, "port": 443, "tls_sha256": PIN, "login": None},
        "directory": str(bench.preimages), "endpoint_impact": DEVICE,
        "console_verified_at": datetime.fromtimestamp(bench.now() - 5, timezone.utc).isoformat(),
        "request_id": "undo-restore-001" if undo else "restore-archive-001",
        "reason": "restore configuration", "user_request": "return to the saved state",
    }


def invoke(resources, bench, request=None, digest=None, verify=None):
    call = adapter.RestoreRequest(bench.runtime, request, digest, verify)
    return adapter.CAPABILITY.handler(resources, call)


def test_preview_identity_and_rejections_match_admin(resources, bench):
    pin(adapter.source_identity(resources, bench.runtime))
    request = body(bench)
    preview = invoke(resources, bench, request)
    # The approval digest binds both paths. Verify it before translating the engine's
    # numbered pytest directory to the one used to record the 1.0.23 preview.
    plan = dict(preview["plan"])
    approval = {key: request[key] for key in ("reason", "user_request", "request_id")}
    actual = plan.pop("plan_sha256")
    assert actual == preview["plan_sha256"] == digest({**plan, "request": approval})
    assert plan["directory"] == request["directory"] and plan["archive"]["path"] == request["archive"]
    plan["directory"] = re.sub(r"^/pytmp/pytest-\d+/", "/pytmp/pytest/", plan["directory"])
    path = re.sub(r"^/pytmp/pytest-\d+/", "/pytmp/pytest/", plan["archive"]["path"])
    plan["archive"] = dict(plan["archive"], path=path)
    reference = digest({**plan, "request": approval})
    pin(dict(preview, plan_sha256=reference, plan=dict(plan, plan_sha256=reference)))
    for change in ({"endpoint_impact": "other"}, {"request_id": ""}, {"expected_serial": SERIAL[::-1]}):
        changed = dict(request, **change)
        with pytest.raises(api.Rejected) as new:
            invoke(resources, bench, changed)
        pin(new.value.reasons)
        pin(new.value.reason_codes)
    assert not bench.device.uploads


@pytest.mark.parametrize("mode, expected", [("dropped", "restarting"), ("refused", "unknown")])
def test_lost_or_refused_answer_never_repeats_upload(resources, bench, mode, expected):
    bench.device.config = CONFIG_B
    bench.device.upload_mode = mode
    request = body(bench)
    digest = invoke(resources, bench, request)["plan_sha256"]
    with pytest.raises(api.Rejected, match="20 seconds"):
        invoke(resources, bench, request, digest)
    assert not bench.device.uploads
    bench.advance(adapter.RECONNECT_SECONDS)
    sent = invoke(resources, bench, request, digest)
    assert sent["result"] == expected and sent["upload_sent"]
    assert invoke(resources, bench, request, digest) == sent
    if mode == "dropped":
        with pytest.raises(api.Rejected) as pending:
            adapter.check_pending(bench.runtime, bench.target())
        assert pending.value.reason_codes == ["operation_unfinished"]
        bench.restart()
        verified = invoke(resources, bench, digest=digest, verify=sent["change_id"])
        assert verified["result"] == "confirmed" and verified["readback"]["check_account"]
        adapter.check_pending(bench.runtime, bench.target())
    else:
        assert sent["upload_answer"] == {"http_status": 403, "status": "error"}
        assert bench.runtime.store.blocked(DEVICE)
    assert len(bench.device.uploads) == 1


def test_approved_undo_verifies_the_sealed_preimage(resources, bench):
    bench.device.config = CONFIG_B
    previous = None
    for expected in (CONFIG_A, CONFIG_B):
        request = body(bench, undo=previous)
        preview = invoke(resources, bench, request)
        assert preview["plan"]["undo_of"] == previous
        digest = preview["plan_sha256"]
        bench.advance(adapter.RECONNECT_SECONDS)
        sent = invoke(resources, bench, request, digest)
        assert sent["result"] == "restarting"
        previous = sent["change_id"]
        bench.restart()
        result = invoke(resources, bench, digest=digest, verify=previous)
        assert result["result"] == "confirmed"
        pin(result["readback"]["canonical_sha256"])
    assert result["readback"]["archive_checksum_match"]
    assert len(bench.device.uploads) == 2


def test_interrupted_upload_recovery_blocks_repetition(resources, bench, monkeypatch):
    request = body(bench)
    digest = invoke(resources, bench, request)["plan_sha256"]
    bench.advance(adapter.RECONNECT_SECONDS)
    save = bench.runtime.store.save

    def interrupt(record, *args, **kwargs):
        if record.get("upload_answer"):
            raise RuntimeError("interrupted journal")
        return save(record, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(bench.runtime.store, "save", interrupt)
        with pytest.raises(RuntimeError, match="interrupted journal"):
            invoke(resources, bench, request, digest)
    record = bench.runtime.store.operation_for_request(request["request_id"])
    assert record["status"] == "running" and record["sent_at"]
    assert adapter.recover(resources, bench.runtime, record)["result"] == "unknown"
    assert invoke(resources, bench, request, digest)["result"] == "unknown"
    assert len(bench.device.uploads) == 1


@pytest.mark.parametrize("restart", [True, False])
def test_verify_mismatch(resources, bench, restart):
    bench.device.config = CONFIG_B
    request = body(bench)
    digest = invoke(resources, bench, request)["plan_sha256"]
    bench.advance(adapter.RECONNECT_SECONDS)
    sent = invoke(resources, bench, request, digest)
    if restart:
        bench.device.pending = CONFIG_C
        bench.restart()
    else:
        bench.advance(adapter.VERIFY_SECONDS + 1)
    result = invoke(resources, bench, digest=digest, verify=sent["change_id"])
    assert result["result"] == "unknown"
    assert result["reason_codes"] == ["fortios_restore_readback_mismatch"]
    if restart:
        pin(result["readback"]["canonical_sha256"])
    assert bench.runtime.store.blocked(DEVICE)["change_id"] == sent["change_id"]
    assert len(bench.device.uploads) == 1


@pytest.mark.parametrize("change,sent,uptime", [("c1", 1000, 60), ("c2", 1000, 60),
                                                ("c1", 1001, 60), ("c1", 1000, 120)])
def test_restart_proof(change, sent, uptime):
    record = dict(change_id=change, upload_baseline=dict(uptime=3000, resolution=60, read_at=990.0),
                  restart_proof=dict(change_id="c1", sent_at=1000.0, read_at=1066.0, earliest_start=1006.0))
    reading = dict(uptime=uptime, resolution=60, read_at=1111.0, answered_at=1111.0)
    pin(adapter._proof_holds(record, sent, reading))


@pytest.fixture(autouse=True)
def stable_clock(monkeypatch):
    import test_fortios_restore as simulator

    monkeypatch.setattr(simulator, "time", SimpleNamespace(time=lambda: 1797000000.0))
