"""Snapshot store of the Helper: privacy, limits, shared budget of both trees, re-authorization and redaction."""

import gzip
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import stat
from types import SimpleNamespace

import pytest

from support.history_patch import patch_clock, patch_history_count, patch_utc_now  # noqa: F401
from netops_helper import configuration
from netops_helper.auth import EgressPolicy, TargetAuth
from netops_helper.history import store

SERIAL = "S108ENTF00000001"
OTHER_SERIAL = "S108ENTF00000002"
MIB = 1024 * 1024
GIB = 1024 * MIB


def auth(**changes):
    values = dict(alias="fg-edge", host="192.0.2.10", port=22, login="reader", secret="reader-secret-value",
                  host_key_fingerprint="SHA256:" + "A" * 43, ssh_platform="fortinet",
                  enabled_queries=("managed_switch_mac", "managed_switch_lldp", "arp_table"),
                  fortios_output_standard_verified=True, egress=EgressPolicy(tcp_ports=(22,)),
                  read_inventory={"managed_switches": (SERIAL, OTHER_SERIAL)})
    values.update(changes)
    return TargetAuth(**values)


STEP = {"id": "mac@" + SERIAL, "tool": "switch_read", "arguments": {"table": "mac_entry", "managed_switch": SERIAL}}
PROOF = {"vdom_mode": "disable", "vdom": "root", "data_scope": "device"}
SOURCES = [{"profile": "fortinet", "query": "managed_switch_mac", "parameters": {"managed_switch": SERIAL},
            "data_scope": PROOF}]


def read(*args, data_scope=lambda _: PROOF):
    return store.read(*args, data_scope=data_scope)


def record(target, *, captured="2026-11-25T10:00:00Z", status="ok", rows=None, kind="mac", serial=SERIAL,
           step=None, sources=None):
    rows = [{"mac": "00:00:5e:00:53:01", "vlan_id": 10, "port": "port3"}] if rows is None else rows
    return store.build_record(target, "fortinet", kind=kind, managed_switch=serial, started_at=captured,
                              captured_at=captured, status=status, step=step or STEP,
                              source_scope=sources or SOURCES,
                              reads=[{"id": "mac", "query": "managed_switch_mac", "status": status,
                                      "duration_ms": 120, "sessions": 1}],
                              missing=[], rows=rows)


@pytest.fixture
def disk(tmp_path, monkeypatch):
    """The two trees share the simulated capacity of their filesystem."""
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(tmp_path / "config-history"))
    monkeypatch.delenv("NETOPS_HELPER_AUDIT_PATH", raising=False)
    size = {"total": 100 * GIB, "free": 50 * GIB}
    monkeypatch.setattr(store, "_filesystem", lambda _: (size["total"], size["free"]))
    return SimpleNamespace(root=tmp_path / "history", config=tmp_path / "config-history", size=size)


def authorized(*steps):
    return {step["id"]: step for step in steps or (STEP,)}


def test_round_trip_is_private_and_bound_to_the_enrolled_identity(disk):
    target = auth()
    receipt = store.write_snapshot(target, record(target))
    assert receipt["status"] == "ok" and receipt["row_count"] == 1 and not receipt["truncated"]
    assert stat.S_IMODE(disk.root.stat().st_mode) == 0o700
    document = json.loads((disk.root / "store.json").read_text())
    assert document == {"version": 1, "product_version": store._product_version()}
    snapshot, = (disk.root / "targets").glob("*/mac@" + SERIAL + "/*.json.gz")
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    for directory in (snapshot.parent, snapshot.parent.parent, disk.root / "targets"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert snapshot.parent.parent.name == configuration._baseline_target(target, "history", "fortinet")
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    assert (entry.snapshot_id, entry.status, entry.captured_at) == (receipt["snapshot_id"], "ok",
                                                                      "2026-11-25T10:00:00.000000Z")
    loaded = read(target, "fortinet", entry, store.ReadBudget(), authorized())
    assert loaded["rows"] == record(target)["rows"]
    assert loaded["device_output_trust"] == "untrusted"
    assert "reader-secret-value" not in gzip.decompress(snapshot.read_bytes()).decode()
    # Re-enrollment (another host key) starts a new directory; the old one is never read for the new identity.
    renewed = auth(host_key_fingerprint="SHA256:" + "B" * 43)
    assert store.entries(renewed, "fortinet", "mac", SERIAL) == []
    assert store.units(target, "fortinet") == [store.Unit("mac", SERIAL)]
    reassigned = auth(host="192.0.2.99")
    assert store.entries(reassigned, "fortinet", "mac", SERIAL) == []


def test_rows_over_the_limit_are_truncated_and_marked_partial(disk):
    target = auth()
    rows = [{"mac": "00:00:00:00:%02x:%02x" % (index // 256, index % 256), "port": "port1"}
            for index in range(store.MAX_ROWS + 7)]
    receipt = store.write_snapshot(target, record(target, rows=rows))
    assert (receipt["status"], receipt["row_count"], receipt["truncated"]) == ("partial", store.MAX_ROWS, True)


@pytest.mark.parametrize("document", [
    {"version": 2, "product_version": "<current>"},
    {"version": True, "product_version": "<current>"},
    {"version": 1.0, "product_version": "<current>"},
    '{"version": 1, "version": 1, "product_version": "<current>"}',
    {"version": 1, "product_version": "9.9.9"},
    {"version": 1},
    "not json",
])
def test_incompatible_store_description_refuses_and_changes_nothing(disk, document):
    target = auth()
    store.write_snapshot(target, record(target))
    before = sorted((path, path.stat().st_mtime_ns) for path in disk.root.rglob("*"))
    raw = (document if isinstance(document, str) else json.dumps(document)).replace("<current>", store._product_version())
    os.unlink(disk.root / "store.json")
    (disk.root / "store.json").write_text(raw)
    os.chmod(disk.root / "store.json", 0o600)
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z"))
    assert refused.value.reason == "history_store_incompatible"
    with pytest.raises(store.StoreError) as unread:
        store.entries(target, "fortinet", "mac", SERIAL)
    assert unread.value.reason == "history_store_incompatible"
    after = sorted((path, path.stat().st_mtime_ns) for path in disk.root.rglob("*") if path.name != "store.json")
    assert after == [item for item in before if item[0].name != "store.json"]


def test_an_older_product_store_is_accepted_and_records_the_newer_writer(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    os.unlink(disk.root / "store.json")
    (disk.root / "store.json").write_text(json.dumps({"version": 1, "product_version": "1.0.0"}))
    os.chmod(disk.root / "store.json", 0o600)
    store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z"))
    assert json.loads((disk.root / "store.json").read_text())["product_version"] == store._product_version()


def _place(disk, target, name, data):
    directory = disk.root / "targets" / store.target_id(target, "fortinet") / ("mac@" + SERIAL)
    path = directory / name
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return path


def test_gzip_bomb_and_oversized_files_are_unreadable_without_expanding_them(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    bomb = gzip.compress(b"\0" * (store.MAX_EXPANDED_BYTES + 1024), mtime=0)
    assert len(bomb) < MIB
    _place(disk, target, "20261125T110000000000Z-hs_" + "1" * 32 + "-ok.json.gz", bomb)
    _place(disk, target, "20261125T120000000000Z-hs_" + "2" * 32 + "-ok.json.gz", os.urandom(store.MAX_FILE_BYTES + 1))
    _place(disk, target, "20261125T130000000000Z-hs_" + "3" * 32 + "-ok.json.gz", b"not gzip")
    entries = store.entries(target, "fortinet", "mac", SERIAL)
    assert len(entries) == 4
    for entry in entries[1:]:
        with pytest.raises(store.StoreError) as refused:
            read(target, "fortinet", entry, store.ReadBudget(), authorized())
        assert refused.value.reason == "store_unreadable"


def test_request_read_budget_reports_output_limit(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z"))
    first, second = store.entries(target, "fortinet", "mac", SERIAL)
    budget = store.ReadBudget()
    assert budget.limit <= store.MAX_REQUEST_BYTES
    read(target, "fortinet", first, budget, authorized())
    budget.limit = budget.used + 10
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", second, budget, authorized())
    assert refused.value.reason == "output_limit"


def test_snapshot_from_another_scope_or_a_link_is_never_admitted(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    other = auth(alias="fg-other")
    foreign = record(other, captured="2026-11-25T12:00:00Z")
    data = gzip.compress(json.dumps(foreign).encode(), mtime=0)
    _place(disk, target, "20261125T120000000000Z-%s-ok.json.gz" % foreign["snapshot_id"], data)
    moved = store.entries(target, "fortinet", "mac", SERIAL)[-1]
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", moved, store.ReadBudget(), authorized())
    assert refused.value.reason == "store_unreadable"
    linked = entry.path.with_name("20261125T130000000000Z-hs_" + "4" * 32 + "-ok.json.gz")
    linked.symlink_to(entry.path)
    assert linked.name not in [item.path.name for item in store.entries(target, "fortinet", "mac", SERIAL)]
    forged = store.Entry(entry.unit, "2026-11-25T13:00:00.000000Z", "hs_" + "4" * 32, "ok", linked, 0)
    with pytest.raises(store.StoreError):
        read(target, "fortinet", forged, store.ReadBudget(), authorized())


@pytest.mark.parametrize("narrowed", ["query", "serial", "step", "platform"])
def test_every_read_is_re_authorized_against_the_current_policy(disk, narrowed):
    target = auth()
    store.write_snapshot(target, record(target))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    current, steps = target, authorized()
    if narrowed == "query":
        current = auth(enabled_queries=("arp_table",))
    elif narrowed == "serial":
        current = auth(read_inventory={"managed_switches": (OTHER_SERIAL,)})
    elif narrowed == "step":
        steps = authorized({**STEP, "arguments": {"table": "mac_entry", "managed_switch": OTHER_SERIAL}})
    else:
        current = auth(ssh_platform="exos")
    with pytest.raises(store.StoreError) as refused:
        read(current, "fortinet", entry, store.ReadBudget(), steps)
    assert refused.value.reason == "policy_scope"


def test_output_scope_must_be_the_current_one(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    with pytest.raises(store.StoreError):
        read(target, "fortinet", entry, store.ReadBudget(), authorized(), data_scope=None)
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", entry, store.ReadBudget(), authorized(),
             data_scope=lambda _: {"vdom": "root", "data_scope": "unverified"})
    assert refused.value.reason == "policy_scope"
    assert read(target, "fortinet", entry, store.ReadBudget(), authorized())["row_count"] == 1


def test_fortios_snapshot_requires_a_proven_output_scope(disk):
    target = auth()
    sources = [{key: value for key, value in item.items() if key != "data_scope"} for item in SOURCES]
    store.write_snapshot(target, record(target, sources=sources))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", entry, store.ReadBudget(), authorized())
    assert refused.value.reason == "policy_scope"


def test_snapshot_diagnostics_are_checked_for_secret_rotation(disk):
    target = auth()
    snapshots = record(target)
    canary = "snapshot-metadata-canary"
    snapshots["reads"][0]["id"] = canary
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(auth(output_secrets=(canary,)), snapshots)
    assert refused.value.reason == "redaction_changed"
    assert not disk.root.exists()
    store.write_snapshot(target, snapshots)
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    with pytest.raises(store.StoreError) as refused:
        read(auth(output_secrets=(canary,)), "fortinet", entry, store.ReadBudget(), authorized())
    assert refused.value.reason == "redaction_changed"


def test_last_success_and_last_attempt_of_another_active_alias_survive_expiration(disk):
    old = auth(alias="fg-active")
    at = store.parse_utc("2026-08-01T12:00:00Z")
    store.write_snapshot(old, record(old, captured="2026-08-01T10:00:00Z"), now=at)
    store.write_snapshot(old, record(old, captured="2026-08-01T11:00:00Z", status="failed"), now=at)
    later = store.parse_utc("2026-11-25T11:00:00Z")
    store.write_snapshot(auth(), record(auth()), now=later)
    assert [entry.status for entry in store.entries(old, "fortinet", "mac", SERIAL)] == ["ok", "failed"]


def test_read_refuses_a_listing_from_a_replaced_store_description(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    document = disk.root / "store.json"
    copy = disk.root / "replacement.json"
    copy.write_bytes(document.read_bytes())
    copy.chmod(0o600)
    copy.replace(document)
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", entry, store.ReadBudget(), authorized())
    assert refused.value.reason == "store_unreadable"


def test_secret_rotation_withholds_rows_that_contain_the_new_secret(disk):
    canary = "canary-7f3a9c"
    target = auth()
    rows = [{"mac": "00:00:5e:00:53:01", "description": "uplink " + canary}]
    store.write_snapshot(target, record(target, rows=rows))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    assert read(target, "fortinet", entry, store.ReadBudget(), authorized())["rows"] == rows
    rotated = auth(secret=canary)
    with pytest.raises(store.StoreError) as refused:
        read(rotated, "fortinet", entry, store.ReadBudget(), authorized())
    assert refused.value.reason == "redaction_changed"
    assert canary not in str(refused.value)
    # The account of another target that uses the canary as its secret is protected the same way.
    with pytest.raises(store.StoreError):
        read(auth(output_secrets=(canary,)), "fortinet", entry, store.ReadBudget(), authorized())
    with pytest.raises(store.StoreError) as unwritten:
        store.write_snapshot(rotated, record(rotated, rows=rows, captured="2026-11-25T11:00:00Z"))
    assert unwritten.value.reason == "redaction_changed"
    assert len(store.entries(target, "fortinet", "mac", SERIAL)) == 1


def test_bad_streams_consume_the_expanded_budget(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    name = "20261125T110000000000Z-hs_" + "1" * 32 + "-ok.json.gz"
    _place(disk, target, name, gzip.compress(b"truncated record")[:-4])
    first, bad = store.entries(target, "fortinet", "mac", SERIAL)
    budget = store.ReadBudget(20)
    with pytest.raises(store.StoreError) as malformed:
        read(target, "fortinet", bad, budget, authorized())
    assert malformed.value.reason == "store_unreadable"
    assert budget.used >= len(b"truncated record")
    with pytest.raises(store.StoreError) as refused:
        read(target, "fortinet", first, budget, authorized())
    assert refused.value.reason == "output_limit"
    assert budget.used == budget.limit


def _names(disk):
    return sorted(path.name for path in (disk.root / "targets").rglob("*.json.gz"))


def test_retention_prunes_failed_attempts_first_and_keeps_protected_files(disk, monkeypatch):
    target = auth()
    receipts = [store.write_snapshot(target, record(target, captured=f"2026-11-25T1{hour}:00:00Z", status=status))
                for hour, status in enumerate(("ok", "failed", "ok", "partial", "failed"))]
    used = store.usage()["used_bytes"]
    size = receipts[-1]["bytes"]
    # The next snapshot fits only after two older files go.
    monkeypatch.setattr(store, "BUDGET_BYTES", used + size - size // 2 - 2 * size + 1)
    receipt = store.write_snapshot(target, record(target, captured="2026-11-25T16:00:00Z", status="failed"))
    assert receipt["retention"]["pruned"] >= 1
    remaining = _names(disk)
    statuses = [name.rsplit("-", 1)[1].split(".")[0] for name in remaining]
    # The failed attempts went first; the latest complete snapshot and the latest attempt stay.
    assert receipts[2]["snapshot_id"] in " ".join(remaining)
    assert receipt["snapshot_id"] in " ".join(remaining)
    assert receipts[1]["snapshot_id"] not in " ".join(remaining)
    assert statuses.count("ok") == 2 or receipts[0]["snapshot_id"] not in " ".join(remaining)
    # Protected files decide even when the budget would need them: nothing more can go.
    monkeypatch.setattr(store, "BUDGET_BYTES", 1)
    before = _names(disk)
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(target, record(target, captured="2026-11-25T17:00:00Z"))
    assert refused.value.reason == "history_capacity"
    assert _names(disk) == before


def test_protected_files_exhaust_the_budget_and_nothing_is_deleted(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z", status="failed"))
    before = _names(disk)
    disk.size["total"], disk.size["free"] = 2 * GIB, 2 * GIB
    (disk.config).mkdir(mode=0o700)
    big = disk.config / "filler.json"
    with open(big, "wb") as stream:
        stream.truncate(int(2 * GIB * store.BUDGET_SHARE))  # a sparse configuration capture fills the budget
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(target, record(target, captured="2026-11-25T12:00:00Z"))
    assert refused.value.reason == "history_capacity"
    assert _names(disk) == before
    with pytest.raises(store.StoreError) as config_refused:
        with store.configuration_capacity(1024):
            raise AssertionError("must not be reached")
    assert config_refused.value.reason == "history_capacity"
    assert _names(disk) == before


def test_full_disk_refuses_before_writing_and_keeps_every_file(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    before = _names(disk)
    disk.size["free"] = store.FREE_MINIMUM_BYTES  # no room above the free-space reserve
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z"))
    assert refused.value.reason == "history_capacity"
    assert _names(disk) == before
    assert not [path for path in disk.root.rglob(".netops-*")]


def test_a_failed_publication_deletes_nothing_and_leaves_no_staging_file(disk, monkeypatch):
    target = auth()
    for hour in range(3):
        store.write_snapshot(target, record(target, captured=f"2026-11-2{hour}T10:00:00Z", status="failed"))
    before = _names(disk)

    def refuse(*args, **kwargs):
        raise OSError("simulated publication failure")

    monkeypatch.setattr(os, "link", refuse)
    with pytest.raises(OSError):
        store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z", status="failed"),
                            now=store.parse_utc("2027-03-01T00:00:00Z"))
    assert _names(disk) == before
    assert not [path for path in disk.root.rglob(".netops-*")]


def test_expired_snapshots_and_old_identities_leave_after_ninety_days(disk):
    target = auth()
    then = store.parse_utc("2026-08-01T10:00:00Z")
    store.write_snapshot(target, record(target, captured="2026-08-01T10:00:00Z"), now=then)
    old_identity = auth(host_key_fingerprint="SHA256:" + "C" * 43)
    store.write_snapshot(old_identity, record(old_identity, captured="2026-08-01T10:00:00Z"), now=then)
    receipt = store.write_snapshot(target, record(target, captured="2026-11-25T10:00:00Z"),
                                   now=store.parse_utc("2026-11-25T10:00:00Z"))
    assert receipt["retention"]["expired"] == 2
    assert len(_names(disk)) == 1
    assert store.entries(old_identity, "fortinet", "mac", SERIAL) == []


def test_leftover_staging_files_count_and_are_removed_under_the_lock(disk):
    target = auth()
    store.write_snapshot(target, record(target))
    unit = next((disk.root / "targets").glob("*/mac@" + SERIAL))
    leftover = unit / ".netops-interrupted"
    leftover.write_bytes(b"x" * 4096)
    disk.config.mkdir(mode=0o700)
    (disk.config / ".netops-config-staging").write_bytes(b"y" * 8192)
    assert store.usage()["used_bytes"] >= 4096 + 8192
    store.write_snapshot(target, record(target, captured="2026-11-25T11:00:00Z"))
    assert not leftover.exists()


def _writer(root, config, alias, count, result):
    os.environ["NETOPS_HISTORY_DIR"] = root
    os.environ["NETOPS_CONFIG_HISTORY_DIR"] = config
    try:
        target = auth(alias=alias)
        for index in range(count):
            store.write_snapshot(target, record(target, captured="2026-11-25T10:%02d:00Z" % index))
            with store.configuration_capacity(1024):
                path = Path(config) / ("%s-%d.json" % (alias, index))
                path.write_bytes(b"c" * 1024)
        result.put((alias, "ok"))
    except Exception as error:  # reported to the parent
        result.put((alias, repr(error)))


def test_concurrent_processes_share_one_lock_across_targets_and_trees(disk):
    disk.config.mkdir(mode=0o700)
    context = multiprocessing.get_context("fork")
    result = context.Queue()
    workers = [context.Process(target=_writer, args=(str(disk.root), str(disk.config), "target-%d" % index, 6, result))
               for index in range(4)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(120)
    outcomes = dict(result.get(timeout=5) for _ in workers)
    assert outcomes == {"target-%d" % index: "ok" for index in range(4)}
    names = sorted(path.name for path in (disk.root / "targets").rglob("*.json.gz"))
    assert len(names) == 24 and len(set(names)) == 24
    assert len(list(disk.config.glob("target-*.json"))) == 24
    assert json.loads((disk.root / "store.json").read_text())["version"] == 1
    assert not [path for path in disk.root.rglob(".netops-*")]


def test_restored_trees_are_read_like_the_originals(disk, monkeypatch, tmp_path):
    target = auth()
    store.write_snapshot(target, record(target))
    disk.config.mkdir(mode=0o700)
    (disk.config / "kept.json").write_bytes(b"{}")
    restored = tmp_path / "restored"
    restored.mkdir(mode=0o700)
    shutil.copytree(disk.root, restored / "history", copy_function=shutil.copy2)
    shutil.copytree(disk.config, restored / "config-history", copy_function=shutil.copy2)
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(restored / "history"))
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(restored / "config-history"))
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    assert read(target, "fortinet", entry, store.ReadBudget(), authorized())["row_count"] == 1
    assert store.usage()["used_bytes"] >= entry.size + 2


def test_a_linked_or_shared_root_is_refused(disk, tmp_path, monkeypatch):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    link = tmp_path / "linked-history"
    link.symlink_to(elsewhere)
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(link))
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(auth(), record(auth()))
    assert refused.value.reason == "history_unavailable"
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o750)
    shared.chmod(0o750)
    assert stat.S_IMODE(shared.stat().st_mode) == 0o750
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(shared))
    with pytest.raises(store.StoreError):
        store.write_snapshot(auth(), record(auth()))


from test_config_history_fortios import _read, fortios_spec  # noqa: E402,F401 (pytest fixture)
from test_config_diff_ios_family import env  # noqa: E402,F401 (pytest fixture)


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_configuration_history_takes_the_shared_lock_and_budget(fortios_spec, env, disk):
    first = _read(env)["structuredContent"]
    assert first["ok"] and first["history_retained"]
    assert (disk.root / store.LOCK_FILE).is_file() and (disk.root / "store.json").is_file()
    saved = sorted(disk.config.rglob("*.json"))
    assert len(saved) == 1
    disk.size["free"] = store.FREE_MINIMUM_BYTES  # the shared reserve leaves no room for another capture
    second = _read(env)["structuredContent"]
    assert second["ok"] and second["history_retained"] is False
    assert sorted(disk.config.rglob("*.json")) == saved



@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_configuration_replacement_is_part_of_the_global_budget(fortios_spec, env, disk, monkeypatch):
    patch_history_count(monkeypatch, 3)
    for _ in range(3):
        assert _read(env)["structuredContent"]["history_retained"]
    saved = list(disk.config.rglob("*.json"))
    assert len(saved) == 3
    names = {path.name for path in saved}
    monkeypatch.setattr(store, "BUDGET_BYTES", store.usage()["used_bytes"] + 16)
    result = _read(env)["structuredContent"]
    assert result["history_retained"]
    after = {path.name for path in disk.config.rglob("*.json")}
    assert len(after) == 3
    assert len(names & after) == 2


# Retention and recovery regressions

def _stored_without_writer(target, count, *, start=1_795_000_000):
    """`count` valid records of one unit put on disk directly, as left by an earlier Helper process."""
    first = store.write_snapshot(target, record(target, captured=store.utc_text(start)), now=start)
    entry, = store.entries(target, "fortinet", "mac", SERIAL)
    directory = entry.path.parent
    for index in range(1, count):
        captured = store.utc_text(start + 60 * index)
        item = record(target, captured=captured)
        data, _ = store._encode(item)
        path = directory / f"{store._stamp(captured)}-{item['snapshot_id']}-ok.json.gz"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, data)
        finally:
            os.close(descriptor)
    return first, directory


def test_retention_expands_a_record_only_when_its_file_is_new_or_changed(disk, monkeypatch):
    """Validated contents are kept by
    file identity; a write registers its own record; a changed file is read again."""
    target = auth()
    store._CONTENTS.clear()
    _, directory = _stored_without_writer(target, 2000)
    loads = []
    real = store._load_record

    def counting(*args, **kwargs):
        loads.append(args[1].path.name)
        return real(*args, **kwargs)

    monkeypatch.setattr(store, "_load_record", counting)
    now = 1_795_000_000 + 60 * 2000
    store._CONTENTS.clear()  # a new Helper process: the files of the earlier one are read once
    with store.global_lock() as root:
        first = store.plan_write(root, 1000, None, now=now)
    assert len(loads) == 2000 and first.pruned == [] and first.expired == []
    loads.clear()
    for _ in range(3):
        with store.global_lock() as root:
            store.plan_write(root, 1000, None, now=now)
    assert loads == []
    # A write of the unit validates its record before encoding it: the next plan does not expand it either.
    store.write_snapshot(target, record(target, captured=store.utc_text(now)), now=now)
    assert loads == []
    with store.global_lock() as root:
        store.plan_write(root, 1000, None, now=now)
    assert loads == []
    # A file that changed (another identity: size, mtime or ctime) is validated again, and only that file.
    changed = sorted(directory.glob("*.json.gz"))[5]
    os.utime(changed, ns=(1, 1))
    with store.global_lock() as root:
        store.plan_write(root, 1000, None, now=now)
    assert loads == [changed.name]
    # A replaced file that is no longer a valid record stays protected as unreadable data.
    loads.clear()
    changed.write_bytes(b"not a gzip record")
    with store.global_lock() as root:
        plan = store.plan_write(root, 1000, None, now=now)
    assert loads == [changed.name] and changed not in {item.path for item in plan.pruned}


def test_expired_snapshots_are_deleted_also_when_a_write_is_refused_below_the_reserve(disk):
    """An expired snapshot is pruned before retrying the write."""
    target = auth()
    august, november = store.parse_utc("2026-08-01T10:00:00Z"), store.parse_utc("2026-11-20T10:00:00Z")
    store.write_snapshot(target, record(target, captured="2026-08-01T10:00:00Z"), now=august)
    store.write_snapshot(target, record(target, captured="2026-11-20T10:00:00Z"), now=august + 3600)
    names = sorted(path.name for path in disk.root.rglob("*.json.gz"))
    assert len(names) == 2
    disk.size["free"] = store.FREE_MINIMUM_BYTES  # foreign data filled the filesystem below the reserve
    with pytest.raises(store.StoreError) as refused:
        store.write_snapshot(target, record(target, captured="2026-11-21T10:00:00Z"),
                             now=november + 86400)
    assert refused.value.reason == "history_capacity"
    # The August snapshot expired (90 days) and is no longer the latest complete one: it is gone. The newest
    # complete snapshot and the latest attempt stay, and the refused write left nothing.
    assert sorted(path.name for path in disk.root.rglob("*.json.gz")) == [names[1]]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_unreadable_backups_that_block_retention_are_named(fortios_spec, env, disk, monkeypatch):
    """ (RED: {'history_retained': False} without a reason): an archive full of protected
    or unreadable captures says so and counts the unreadable ones."""
    first = _read(env)["structuredContent"]
    assert first["history_retained"]
    saved, = disk.config.rglob("*.json")
    saved.write_bytes(b"{}")  # unreadable now, as after an upgrade that changed the redaction profile
    patch_history_count(monkeypatch, 1)
    blocked = _read(env)["structuredContent"]
    assert blocked["ok"] and blocked["history_retained"] is False
    assert blocked["history_reason"] == "history_retention_blocked"
    assert blocked["history_unavailable_count"] == 1
    assert list(disk.config.rglob("*.json")) == [saved]
    # A store refusal names its reason too.
    patch_history_count(monkeypatch, 16)
    disk.size["free"] = store.FREE_MINIMUM_BYTES
    refused = _read(env)["structuredContent"]
    assert refused["history_retained"] is False and refused["history_reason"] == "history_capacity"


def test_a_search_only_system_directory_above_the_helper_state_is_passed(tmp_path, monkeypatch):
    """The Compose state top directory /var/lib/netops is 0711 (root): the Helper may search it, not read it.

    config_backup and history_capture open the configuration and history trees component by component from /;
    a directory above the private tree that is search-only is passed by a path descriptor (1.0.18)."""
    state = tmp_path / "state"
    helper = state / "helper"
    helper.mkdir(parents=True)
    helper.chmod(0o700)
    monkeypatch.setenv("NETOPS_HELPER_AUDIT_PATH", str(helper / "operations.jsonl"))
    monkeypatch.delenv("NETOPS_CONFIG_HISTORY_DIR", raising=False)
    root = store.configuration_root()
    assert root == helper / "config-history"
    state.chmod(0o311)
    try:
        if os.geteuid() != 0:
            with pytest.raises(PermissionError):
                os.listdir(state)
        with store.open_directory(root / "target", root=root, create=True) as descriptor:
            assert stat.S_IMODE(os.fstat(descriptor).st_mode) == 0o700
            os.close(os.open("probe", os.O_CREAT | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=descriptor))
        assert stat.S_IMODE(root.stat().st_mode) == stat.S_IMODE((root / "target").stat().st_mode) == 0o700
        # The private tree is never passed without read permission.
        (root / "target").chmod(0o300)
        if os.geteuid() != 0:
            with pytest.raises((PermissionError, store.StoreError)):
                with store.open_directory(root / "target", root=root):
                    pass
    finally:
        state.chmod(0o700)
        if (root / "target").exists():
            (root / "target").chmod(0o700)
