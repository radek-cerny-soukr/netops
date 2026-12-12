"""Only accepted identities belong to an export, including in a delegated store."""
from netops_auditor.export_state import baseline
from netops_auditor.store import Store
from test_store import DEVICE, TENANT, make_finding, record


def test_suppressions_survive_new_collection_and_have_no_run_data(tmp_path):
    path = tmp_path / "store.sqlite"
    finding = make_finding()
    with Store(path) as store:
        first = record(store, [finding])
        store.accept_baseline(TENANT, DEVICE, first, "operator", "exception", "2026-01-02T03:04:05Z")
        latest = record(store, [make_finding(evidence=(("different", True),)), make_finding("L1-002")])
        assert store.findings_for_run(TENANT, latest)[0]["fingerprint"] == finding.fingerprint()
        expected = [dict(tenant=TENANT, device=DEVICE, fingerprint=finding.fingerprint(),
                         rule_id=finding.rule_id, object_key=finding.object_key,
                         accepted_at="2026-01-02T03:04:05Z", accepted_by="operator", note="exception")]
        # Committed pages can still be in the WAL after an interrupted shutdown.
        before = {p: p.read_bytes() for p in tmp_path.iterdir()}
        assert baseline(path) == expected
        assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    assert baseline(path) == expected
    assert before == {p: p.read_bytes() for p in tmp_path.iterdir()}


def test_delegated_store_is_independent(tmp_path):
    path = tmp_path / "delegated" / "example" / "store.sqlite"
    path.parent.mkdir(parents=True)
    with Store(path) as store:
        run = record(store, [make_finding()])
        store.accept_baseline(TENANT, DEVICE, run, "operator", "delegated")
    with Store(tmp_path / "store.sqlite"):
        pass
    assert baseline(tmp_path / "store.sqlite") == []
    assert [row["note"] for row in baseline(path)] == ["delegated"]
