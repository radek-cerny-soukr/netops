"""H3 through the real bridge, proxy, server, adapters and private stores."""
from netops_helper import configuration as config_host
import json
import multiprocessing
import os
from pathlib import Path
import signal
import stat

import pytest

from support.history_patch import patch_clock, patch_history_count, patch_utc_now  # noqa: F401
from netops_helper import configuration
from netops_core.plugins.ft.disclosure import config_fortios
from netops_helper.history import store
import test_config_diff_ios_family as family
from test_config_diff_ios_family import env  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_fortiadc_adc_health import adc_spec, fixture as adc_capture  # noqa: F401
import test_config_junos_junos_config as junos
from test_ruckus_sessions import BUSY, unit  # noqa: F401
from test_wireless_network_services_ruckus import fixture as ruckus_fixture, public_ruckus, SYSINFO, unleashed  # noqa: F401

REAL = Path(__file__).parent / "fixtures" / "real"
CAPTURES = {
    "exos": "exos/switch-config-20261118/vm-running.out",
    "cisco_ios": "cisco_ios/router-config/iosv-running.out",
    "cisco_xe": "cisco_xe/xe-config/iol-xe-router-running.out",
    "cisco_nxos": "cisco_nxos/nxos_config_9.3.12/nexus9300v-running.out",
    "arista_eos": "arista_eos/eos_config_ceos_4.36.1F/running.out",
}
CANARY = "fixture-h3-cross-account-canary"


@pytest.fixture(autouse=True)
def capture_specs(fortios_spec, adc_spec, monkeypatch):
    for platform, path in CAPTURES.items():
        monkeypatch.setitem(family.SPECS, platform, {**family.SPECS[platform], "config": (REAL / path).read_text()})
    family.SPECS["fortios"]["command"] = "show"
    monkeypatch.setitem(family.SPECS, "juniper_junos_els", {
        "enrolled": "juniper_junos_els", "queries": ["version"], "command": junos.adapter.COMMAND,
        "identity": {"show version": junos.VERSION, "show version | no-more": junos.VERSION,
                     junos.adapter.VISIBILITY_COMMAND: "Count: 0 lines\n"},
        "config": junos.CONFIG, "b_secret": junos.B_SECRET,
    })


@pytest.fixture(autouse=True)
def small_store(monkeypatch):
    """the shared store sees a small fixed filesystem, not the test tmpfs."""
    monkeypatch.setattr(store, "BUDGET_BYTES", 64 * 1024 * 1024)
    monkeypatch.setattr(store, "FREE_MINIMUM_BYTES", 4 * 1024 * 1024)
    monkeypatch.setattr(store, "_filesystem", lambda _: (512 * 1024 * 1024, 256 * 1024 * 1024))


@pytest.fixture(autouse=True)
def archive_paths(tmp_path, monkeypatch):
    from netops_core.audit import Recorder
    from netops_helper import audit

    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    monkeypatch.setattr(audit, "_RECORDER", Recorder(tmp_path / "operations.jsonl", "helper"))
    root = tmp_path / "config-history"
    monkeypatch.setenv("NETOPS_CONFIG_HISTORY_DIR", str(root))
    monkeypatch.setenv("NETOPS_HISTORY_DIR", str(tmp_path / "history"))
    key = tmp_path / "adc-key"
    key.write_bytes(b"1" * 32)
    key.chmod(0o600)
    monkeypatch.setenv("NETOPS_FORTIADC_BACKUP_KEY_FILE", str(key))
    yield root, key
    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()


def call(env, name, **arguments):
    return family._call(env, name, {"target": "router-b", "platform": env["platform"], **arguments})


def backup(env):
    result = call(env, "config_backup")
    assert not result["isError"], result
    return result["structuredContent"]


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_exos_admin_bounded_enrollment_only_allows_configuration_tools(env):
    path = env["helper"] / "inventory.json"
    inventory = json.loads(path.read_text())
    entry = next(entry for entry in inventory["devices"] if entry["name"] == "router-b")
    section = entry["helper"]
    section.update(account_role="admin-bounded", role_boundary="catalogue", enabled_queries=[], sftp_roots=[],
                   read_inventory={"config_access": ["read", "compare"]})
    path.write_text(json.dumps(inventory))

    assert backup(env)["history_retained"] is True
    sent = len(env["wire"].calls)
    denied = call(env, "ssh_read", query="version")
    assert denied["isError"] and len(env["wire"].calls) == sent

    section["enabled_queries"] = ["version"]
    path.write_text(json.dumps(inventory))
    denied = call(env, "config_backup")
    assert denied["isError"] and len(env["wire"].calls) == sent


def drift(env, **arguments):
    result = call(env, "config_drift", **arguments)
    assert not result["isError"], result
    return result["structuredContent"]


def read(env, **arguments):
    platform = env["platform"]
    return call(env, "config_read", section="all", include_all=True,
                include_defaults=platform == "fortiadc", redaction="full", **arguments)


def restart(monkeypatch):
    from netops import worker

    configuration._SNAPSHOTS.clear()
    configuration._DIFFS.clear()
    monkeypatch.setattr(configuration, "_KEY", b"9" * 32)
    return worker.HelperBridge()


@pytest.mark.parametrize("env", [*CAPTURES, "fortios", "fortiadc", "juniper_junos_els"], indirect=True)
def test_real_adapter_backup_is_durable_and_readable_after_restart(env, archive_paths, monkeypatch):
    captured = backup(env)
    # These replays prove a complete stream but provide no proof of full visibility.
    assert captured["status"] == "incomplete", captured
    assert captured["reason"] == "configuration_visibility_incomplete"
    assert captured["history_retained"] and captured["origin"] == "backup" and captured["bytes"] > 0
    assert "untrusted_device_output" not in captured and "content_sha256" not in captured
    path, = archive_paths[0].glob("*/*.aesgcm" if env["platform"] == "fortiadc" else "*/*.json")
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.stat().st_size == captured["bytes"]
    if env["platform"] != "fortiadc":
        document = json.loads(path.read_bytes())
        assert document["version"] == 2 and document["origin"] == "backup"
        assert env["spec"]["b_secret"] not in document["text"]
    else:
        assert env["wire"].last_page_limit == 512
    calls = list(env["wire"].calls)
    env["bridge"] = restart(monkeypatch)
    reply = read(env, snapshot_id=captured["snapshot_id"], limit=128)
    assert not reply["isError"], reply
    first = reply["structuredContent"]
    assert first["capture_complete"] and first["next_offset"] and first["untrusted_device_output"]
    reply = read(env, snapshot_id=captured["snapshot_id"], offset=first["next_offset"],
                 content_sha256=first["content_sha256"], limit=128)
    assert not reply["isError"] and reply["structuredContent"]["offset"] == first["next_offset"]
    assert env["wire"].calls == calls
    if env["platform"] == "fortiadc":
        archive_paths[1].write_bytes(b"2" * 32)
        assert read(env, snapshot_id=captured["snapshot_id"])["isError"]


@pytest.mark.parametrize("env", ["fortiadc"], indirect=True)
@pytest.mark.parametrize("damage", [None, "version", "tag"], ids=["original", "unknown-version", "bad-tag"])
def test_fortiadc_read_1022(env, archive_paths, monkeypatch, damage):
    """Reopen the fixed config_backup record using the synthetic key in archive_paths."""
    root, _ = archive_paths
    fixture, = (REAL.parent / "backup-1.0.22").glob("*/*.aesgcm")
    target = root / fixture.parent.name
    root.mkdir(mode=0o700)
    target.mkdir(mode=0o700)
    data = bytearray(fixture.read_bytes())
    if damage == "version":
        data[data.index(0) + 1] = 0xff
    elif damage == "tag":
        data[-1] ^= 1
    path = target / fixture.name
    path.write_bytes(data)
    path.chmod(0o600)
    identity = path.name.split("-", 1)[0]
    env["bridge"] = restart(monkeypatch)
    response = read(env, snapshot_id=identity)
    assert not env["wire"].calls
    if damage is None:
        assert not response["isError"]
        record = response["structuredContent"]
        assert record["snapshot_id"] == identity and record["configuration_complete"]
        assert "set ip 192.0.2.10/24" in record["untrusted_device_output"]
    else:
        assert response["isError"]
        assert "untrusted_device_output" not in response.get("structuredContent", {})


@pytest.mark.parametrize("env,capture", [
    ("cisco_ios", "cisco_ios/router-config/iosvl2"),
    ("cisco_xe", "cisco_xe/xe-config/iol-xe-switch"),
], indirect=["env"])
def test_cisco_switch_backup_retains_redacted_archive(env, capture, monkeypatch):
    wire = env["wire"]
    wire.config = (REAL / f"{capture}-running.out").read_text()
    monkeypatch.setitem(wire.spec, "identity", {"show version": (REAL / f"{capture}-version.out").read_text()})
    captured = backup(env)
    assert captured["status"] == "incomplete" and captured["reason"] == "configuration_visibility_incomplete"
    assert captured["history_retained"] and captured["bytes"] > 0
    assert "untrusted_device_output" not in captured


@pytest.mark.parametrize("env", ["fortiadc"], indirect=True)
def test_fortiadc_backup_reports_complete_with_proven_visibility(env):
    # A full export with one VDOM and a profile granting read access to every area.
    prompt = adc_capture("full-projection").splitlines()[-1]
    areas = ("system", "networking", "load-balance", "log", "link-load-balance",
             "global-load-balance", "security", "share-resource", "user")
    rights = "".join(f"        set {area} read\n" for area in areas)
    env["wire"].config = (
        f"{prompt} config system global\n    set hostname fixture\nend\n"
        f'config system accprofile\n    edit "profile"\n{rights}    next\nend\n'
        'config system admin\n    edit "user01"\n        set access-profile "profile"\n    next\nend\n'
        'config system vdom\n    edit "root"\n    next\nend\n'
        'config system interface\nend\n'
        'config security web-vulnerability-scanner task\nend\n'
        f'config security web-vulnerability-scanner integration\nend\n{prompt}\n'
    )
    captured = backup(env)
    assert captured["status"] == "complete" and captured["history_retained"], captured


def test_ruckus_second_page_and_diff_after_restart(monkeypatch, public_ruckus, wire):
    capture = public_ruckus("system_info")
    original = ruckus_fixture("show_config.out")
    changed = original.replace("Address= tik.cesnet.cz", "Address= ntp.example.net")
    sent = []
    unleashed(monkeypatch, [original, SYSINFO.read_text(), changed, SYSINFO.read_text()], sent)
    first, second = (capture("config_backup") for _ in range(2))
    assert first["history_retained"], first.get("error_code")
    assert second["history_retained"], second.get("error_code")
    restart(monkeypatch)
    new_client = public_ruckus("system_info")
    snapshot = dict(section="all", include_all=True, redaction="full", snapshot_id=second["snapshot_id"], limit=300)
    page1 = new_client("config_read", **snapshot)
    page2 = new_client("config_read", **snapshot, offset=page1["next_offset"], content_sha256=page1["content_sha256"])
    diff = new_client("config_drift", base_snapshot=first["snapshot_id"], other_snapshot=second["snapshot_id"])
    assert page2["offset"] == page1["next_offset"]
    assert diff["status"] == "incomplete" and diff["identical"] is False
    assert diff["redaction_version"] == 2
    assert "ntp.example.net" in diff["untrusted_device_output"]
    assert [line for line in sent if line.startswith("show ")] == ["show config", "show sysinfo"] * 2
    assert sent.count("enable") == 2  # one login for each backup


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_v1_read_compatibility_and_explicit_drift_refuses_read_or_foreign_id(env, archive_paths, monkeypatch):
    ordinary = read(env)["structuredContent"]
    path, = archive_paths[0].glob("*/*.json")
    old = json.loads(path.read_bytes())
    assert old.pop("origin") == "read"
    old["version"] = 1
    path.write_text(json.dumps(old))
    captured = backup(env)
    env["bridge"] = restart(monkeypatch)
    assert read(env, snapshot_id=ordinary["snapshot_id"])["structuredContent"]["capture_complete"]
    assert drift(env)["error_code"] == "no_comparable_pair"
    assert drift(env, base_snapshot=ordinary["snapshot_id"], other_snapshot=captured["snapshot_id"])["error_code"] == "backup_required"
    assert drift(env, base_snapshot="cfg_" + "0" * 32, other_snapshot=captured["snapshot_id"])["error_code"] == "backup_unavailable"
    foreign = family._call(env, "config_read", {"target": "router-a", "platform": "fortios",
                           "section": "all", "include_all": True, "redaction": "full", "snapshot_id": captured["snapshot_id"]})
    assert foreign["isError"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_backup_publishes_labels_and_respects_global_capacity(env, archive_paths, monkeypatch):
    # Aliases, contact and location are labels, not secrets (docs/security/secret-classes.md): a backup keeps them
    # as the ordinary read does. A label that equals a known secret is masked (next test).
    original = env["wire"].config
    env["wire"].config = (
        original.replace("set mode dhcp", f'set alias "{CANARY}"\n        set mode dhcp', 1)
        + f'config system snmp sysinfo\n    set contact-info "{CANARY}"\n    set location "{CANARY}"\nend\n'
    )
    first = backup(env)
    assert first["history_retained"], first
    path, = archive_paths[0].glob("*/*.json")
    before = path.read_bytes()
    record = json.loads(before)
    assert record["text"].count(CANARY) == 3 and record["redaction_version"] == 2
    second = backup(env)
    assert second["history_retained"], second
    fresh, = (item for item in archive_paths[0].glob("*/*.json") if item != path)
    assert json.loads(fresh.read_bytes())["text"] == record["text"]
    compared = drift(env, base_snapshot=first["snapshot_id"], other_snapshot=second["snapshot_id"])
    assert compared["ok"] and compared["redaction_version"] == 2 and compared["untrusted_device_output"] == ""
    assert not read(env, snapshot_id=first["snapshot_id"])["isError"]
    with monkeypatch.context() as patch:
        patch.setattr(store, "BUDGET_BYTES", 1)
        failed = backup(env)
    assert failed["error_code"] == "history_capacity" and failed["history_retained"] is False
    assert path.read_bytes() == before and fresh.exists() and len(list(archive_paths[0].glob("*/*.json"))) == 2
    env["wire"].config = original.removesuffix("end\n")
    assert backup(env)["status"] == "failed"
    assert len(list(archive_paths[0].glob("*/*.json"))) == 2


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_backup_is_withheld_when_a_visible_value_becomes_secret(env, archive_paths, monkeypatch):
    env["wire"].config += f'config system global\n    set hostname "{CANARY}"\nend\n'
    old = backup(env)
    path, = archive_paths[0].glob("*/*.json")
    before = path.read_bytes()
    assert CANARY.encode() in before

    env["bridge"] = restart(monkeypatch)
    env["bridge"].proxy._remember_session_secrets((CANARY,))
    assert read(env, snapshot_id=old["snapshot_id"])["isError"]
    result = drift(env)
    assert result["unreadable"] == [{"snapshot_id": old["snapshot_id"], "reason": "redaction_changed"}]
    fresh = backup(env)
    assert fresh["history_retained"]
    new_path, = (file for file in archive_paths[0].glob("*/*.json") if file != path)
    assert CANARY.encode() not in new_path.read_bytes()
    assert path.read_bytes() == before


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_old_fortios_backup_using_the_read_profile_is_withheld(env, archive_paths, monkeypatch):
    # 1.0.17 (redaction version 1) wrote backups with their own profile; a version 1 backup record that names the
    # profile of an ordinary read is not read. From version 2 on, backups and reads share one field policy.
    captured = backup(env)
    path, = archive_paths[0].glob("*/*.json")
    old = json.loads(path.read_bytes())
    firmware = tuple(old["firmware"])
    assert old["profile"] == config_fortios.policy_for(firmware, configuration=config_host).identifier == config_fortios.policy_for(
        firmware, backup=True, configuration=config_host).identifier
    from test_config_fortios_policy_upgrade import RECORDED, assert_history_refused
    old["profile"] = RECORDED["7.6.8"]["read"]
    del old["redaction_version"]
    path.write_text(json.dumps(old))
    env["bridge"] = restart(monkeypatch)

    saved = path.read_bytes()
    assert_history_refused(read(env, snapshot_id=captured["snapshot_id"]))
    assert drift(env)["unreadable"] == [{"snapshot_id": captured["snapshot_id"], "reason": "redaction_changed"}]
    assert path.read_bytes() == saved


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_parallel_capture_busy_and_old_backups_remain_readable(env, archive_paths, monkeypatch):
    import fcntl

    initial = backup(env)
    path, = archive_paths[0].glob("*/*.json")
    before = len(env["wire"].calls)
    with (path.parent / ".capture.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        refused = backup(env)
    assert refused["error_code"] == "capture_busy" and refused["retry_after_seconds"] == 30
    assert len(env["wire"].calls) == before
    assert read(env, snapshot_id=initial["snapshot_id"])["structuredContent"]["capture_complete"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_failed_publication_keeps_previous_archives(env, archive_paths, monkeypatch):
    import netops.files as files

    first = backup(env)
    path, = archive_paths[0].glob("*/*.json")
    real_write = files.write_private

    def fail_archive(name, *args, **kwargs):
        if str(name).startswith("cfg_"):
            raise OSError("injected disk failure")
        return real_write(name, *args, **kwargs)

    from netops_core.disclosure import config_history

    monkeypatch.setattr(files, "write_private", fail_archive)
    monkeypatch.setattr(config_history, "write_private", fail_archive)   # the history writes through this name
    failed = backup(env)
    assert failed["error_code"] == "history_not_retained"
    assert list(archive_paths[0].glob("*/*.json")) == [path]
    assert read(env, snapshot_id=first["snapshot_id"])["structuredContent"]["capture_complete"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_admin_correlation_appears_only_on_the_first_page(env):
    from netops_helper.backup import ledger

    base = backup(env)
    original = env["wire"].config
    added = "".join(f'    edit "fixture-{i}"\n        set description "managed test port {i}"\n    next\n'
                    for i in range(45))
    env["wire"].config = original.removesuffix("end\n") + added + "end\n"
    other = backup(env)
    assert other["history_retained"], other.get("error_code")
    assert ledger.publish(b'{"admin":"disabled"}', ledger.read_cursor(), {})["status"] == "disabled"
    calls = list(env["wire"].calls)
    first = drift(env, limit=1000)
    assert first["next_offset"] and first["base_snapshot"] == base["snapshot_id"]
    assert first["other_snapshot"] == other["snapshot_id"]
    assert "admin_correlation" in first
    assert ledger.publish(b'{"admin":"unavailable"}', ledger.read_cursor(), {})["status"] == "unavailable"
    page = drift(env, base_snapshot=first["base_snapshot"], other_snapshot=first["other_snapshot"],
                 offset=first["next_offset"], limit=1000)
    assert page["offset"] == first["next_offset"]
    assert "admin_correlation" not in page and "findings" not in page
    assert env["wire"].calls == calls


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_same_day_retention_protects_latest_three_and_equal_partial_drift(env, archive_paths):
    backups = [backup(env) for _ in range(5)]
    assert all(item["history_retained"] for item in backups)
    assert "identical_to" not in backups[-1]
    paths = list(archive_paths[0].glob("*/*.json"))
    assert len(paths) == 3
    kept = {json.loads(path.read_bytes())["snapshot_id"] for path in paths}
    assert kept == {item["snapshot_id"] for item in backups[-3:]}
    result = drift(env)
    assert result["status"] == "incomplete" and "identical" not in result
    assert result["reason"] == "configuration_visibility_incomplete"
    assert result["base_snapshot"] == backups[-2]["snapshot_id"]
    assert result["other_snapshot"] == backups[-1]["snapshot_id"]


@pytest.mark.parametrize("env", ["fortiadc"], indirect=True)
def test_fortiadc_missing_key_refuses_before_connection(env, monkeypatch):
    monkeypatch.delenv("NETOPS_FORTIADC_BACKUP_KEY_FILE")
    refused = backup(env)
    assert refused["error_code"] == "fortiadc_backup_key_missing"
    assert env["wire"].calls == []


def test_ruckus_without_firmware_keeps_normal_read_and_refuses_backup(monkeypatch, public_ruckus, wire):
    capture = public_ruckus()
    output = ruckus_fixture("show_config.out")
    sent = []
    unleashed(monkeypatch, [output, output], sent)
    refused = capture("config_backup")
    assert refused["error_code"] == "configuration_identity_unverifiable"
    assert refused["history_retained"] is False
    ordinary = capture("config_read", section="all", include_all=True, redaction="full")
    assert ordinary["capture_complete"]
    assert sent[3::4] == ["show config"] * 2


class _Clock:
    """Wall clock of the configuration module; monotonic time and the rest stay real."""

    def __init__(self, now):
        import time

        self.now, self._time = now, time

    def __getattr__(self, name):
        return getattr(self._time, name)

    def time(self):
        return self.now

    def gmtime(self, seconds=None):
        return self._time.gmtime(self.now if seconds is None else seconds)


def _admin_ledger(tmp_path, alias, identity):
    import fcntl
    import os
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from netops_admin import audit_projection
    from netops_helper.backup import ledger

    directory = tmp_path / "admin"
    directory.mkdir(mode=0o700)
    log = directory / "operations.jsonl"
    log.touch(mode=0o640)
    config_file = directory / "config.json"
    config_file.touch(mode=0o600)
    address, port, pin = identity
    config_file.write_text(json.dumps({"version": 1, "audit_file": str(log), "devices": {
        alias: {"address": address, "port": port, "host_key_fingerprint": pin}}}))

    def event(kind, at, **fields):
        line = {"at": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "event": kind, "device": alias, "change_id": "2" * 32, **fields}
        with log.open("ab") as out:
            fcntl.flock(out, fcntl.LOCK_EX)
            out.write(json.dumps(line).encode() + b"\n")

    def publish(when):
        cursor = ledger.read_cursor()
        raw = audit_projection.read_projection(directory, cursor.size, clock=lambda: when, owner=os.geteuid())
        return ledger.publish(raw, cursor, {alias: identity})

    return SimpleNamespace(event=event, publish=publish)


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_admin_change_during_the_base_read_is_inside_the_correlation_window(env, archive_paths, tmp_path, monkeypatch):
    """the window starts when the base backup starts reading, not when it is stored."""
    from conftest import HOST_KEY_PIN

    t0 = 1_790_000_000
    clock = _Clock(t0)
    patch_clock(monkeypatch, clock)
    admin = _admin_ledger(tmp_path, "router-b", [family.ADDRESS["router-b"], 22, HOST_KEY_PIN])
    assert admin.publish(t0 - 100)["status"] == "enabled"
    device_call = family.Wire.__call__
    slow = {"pending": True}

    def slow_base_read(self, *args, stdout_consumer=None, **kwargs):
        if stdout_consumer is not None and slow["pending"]:
            # The device is being read for 60 s; Admin changes the target meanwhile.
            slow["pending"] = False
            admin.event("start", t0 + 20, op="apply")
            admin.event("result", t0 + 25, status="finished", result="applied")
            clock.now = t0 + 60
        return device_call(self, *args, stdout_consumer=stdout_consumer, **kwargs)

    monkeypatch.setattr(family.Wire, "__call__", slow_base_read)
    base = backup(env)
    assert base["status"] == "incomplete" and base["captured_at"] == "2026-09-21T14:14:20Z"
    clock.now = t0 + 200
    env["wire"].config = env["wire"].config.replace("set mode dhcp", "set mode static", 1)
    other = backup(env)
    assert other["status"] == "incomplete"
    assert admin.publish(t0 + 300)["status"] == "enabled"
    result = drift(env)
    assert (result["base_snapshot"], result["other_snapshot"]) == (base["snapshot_id"], other["snapshot_id"])
    assert result["identical"] is False
    assert "findings" not in result, "false config_changed_outside_admin"
    assert result["admin_correlation"] == {"status": "admin_operation_in_window",
                                           "admin_operation_in_window": ["2" * 32]}
    record = json.loads(next(archive_paths[0].glob(f"*/{base['snapshot_id']}-*.json")).read_bytes())
    assert record["started_at"] == "2026-09-21T14:13:20Z" and record["approved_at"] == base["captured_at"]


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_backup_without_start_time_cannot_claim_a_change_outside_admin(env, archive_paths, tmp_path, monkeypatch):
    """A version 2 backup written before started_at existed stays readable but has no bounded window."""
    from conftest import HOST_KEY_PIN

    t0 = 1_790_000_000
    clock = _Clock(t0)
    patch_clock(monkeypatch, clock)
    admin = _admin_ledger(tmp_path, "router-b", [family.ADDRESS["router-b"], 22, HOST_KEY_PIN])
    assert admin.publish(t0 - 100)["status"] == "enabled"
    base = backup(env)
    path = next(archive_paths[0].glob(f"*/{base['snapshot_id']}-*.json"))
    legacy = json.loads(path.read_bytes())
    assert legacy.pop("started_at") == "2026-09-21T14:13:20Z"
    path.write_text(json.dumps(legacy))
    clock.now = t0 + 200
    env["wire"].config = env["wire"].config.replace("set mode dhcp", "set mode static", 1)
    backup(env)
    assert admin.publish(t0 + 300)["status"] == "enabled"
    result = drift(env)
    assert result["identical"] is False and "findings" not in result
    assert result["admin_correlation"] == {"status": "admin_correlation_unavailable", "reason": "time_ambiguous"}
    # Without an Admin operation the same pair, with the start time kept, is a change outside Admin.
    legacy["started_at"] = legacy["approved_at"]
    path.write_text(json.dumps(legacy))
    assert drift(env)["findings"] == ["config_changed_outside_admin"]
    other = drift(env)["other_snapshot"]
    legacy["started_at"] = "2026-09-21T14:13:21Z"
    path.write_text(json.dumps(legacy))
    explicit = drift(env, base_snapshot=base["snapshot_id"], other_snapshot=other)
    assert explicit["error_code"] == "backup_unavailable"


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_unreadable_archive_is_reported_and_skipped_by_drift(env, archive_paths, monkeypatch):
    """one unreadable archive does not block drift and is never compared."""
    first, second, third = (backup(env) for _ in range(3))
    damaged = next(archive_paths[0].glob(f"*/{third['snapshot_id']}-*.json"))
    damaged.write_bytes(damaged.read_bytes().replace(b'"version":2', b'"version":3'))
    stray = damaged.parent / "cfg_not-a-snapshot.json"
    stray.write_bytes(b"{}")
    stray.chmod(0o600)
    calls = list(env["wire"].calls)
    result = drift(env)
    # The fixture account sees part of the device, so equal text omits identical instead of claiming it.
    assert result["ok"] is True and result["status"] == "incomplete" and "identical" not in result
    assert result["reason"] == "unreadable_backup_in_selection"
    assert result["hidden_lines_compared"] is False and result["secrets_changed"] == []
    assert (result["base_snapshot"], result["other_snapshot"]) == (first["snapshot_id"], second["snapshot_id"])
    assert result["unreadable"] == [{"snapshot_id": third["snapshot_id"], "reason": "store_unreadable"},
                                    {"snapshot_id": None, "reason": "store_unreadable"}]
    assert result["unreadable_count"] == 2
    # The unreadable archive stays on disk, is refused explicitly and was never read from the device.
    assert damaged.exists() and stray.exists()
    explicit = drift(env, base_snapshot=second["snapshot_id"], other_snapshot=third["snapshot_id"])
    assert explicit["error_code"] == "backup_unavailable" and "unreadable" not in explicit
    assert env["wire"].calls == calls
    # With only one readable backup left there is no pair; the unreadable files are still named.
    next(archive_paths[0].glob(f"*/{first['snapshot_id']}-*.json")).write_bytes(b"{}")
    alone = drift(env)
    assert alone["error_code"] == "no_comparable_pair" and alone["unreadable_count"] == 3


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_retention_decodes_each_new_capture_once_and_rechecks_damage(env, archive_paths, monkeypatch):
    decoded = []
    decode = configuration._decode_saved_snapshot

    def counting(path, *args, **kwargs):
        if kwargs.get("history"):
            decoded.append(path.name.split("-")[0])
        return decode(path, *args, **kwargs)

    monkeypatch.setattr(configuration, "_decode_saved_snapshot", counting)
    identities = [backup(env)["snapshot_id"] for _ in range(3)]
    assert decoded == identities

    first, second, third = identities
    directory, = archive_paths[0].iterdir()
    damaged, = directory.glob(first + "-*.json")
    before = damaged.stat()
    damaged.write_bytes(damaged.read_bytes().replace(b'"version":2', b'"version":3'))
    os.utime(damaged, ns=(before.st_atime_ns, before.st_mtime_ns))
    sidecar = directory / (second + ".disclosure")
    sidecar.write_bytes(b"{}")
    sidecar.chmod(0o600)
    decoded.clear()
    current = read(env)["structuredContent"]
    assert current["history_retained"] and current["history_unavailable_count"] == 2
    assert first in decoded and third not in decoded
    assert damaged.exists() and sidecar.exists()
    assert read(env, snapshot_id=first)["isError"]
    assert read(env, snapshot_id=second)["isError"]


@pytest.mark.parametrize("env", ["fortios", "fortiadc"], indirect=True)
def test_retention_rechecks_archives_after_security_context_changes(env, archive_paths):
    if env["platform"] == "fortios":
        env["wire"].config += f'config system global\n    set hostname "{CANARY}"\nend\n'
    previous = backup(env)["snapshot_id"]
    archive, = archive_paths[0].glob(f"*/{previous}-*")
    # Stay in the same process, with the same target, file and login.
    if env["platform"] == "fortios":
        env["bridge"].proxy._remember_session_secrets((CANARY,))
    else:
        archive_paths[1].write_bytes(os.urandom(32))
    current = read(env)["structuredContent"]
    assert current["history_retained"] and current["history_unavailable_count"] == 1
    assert previous not in {item["snapshot_id"] for item in current["recent_snapshots"]}
    assert archive.exists()


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_daily_backups_have_their_own_limit_beside_ordinary_reads(env, archive_paths, monkeypatch):
    """20 daily backups stay; ordinary reads cannot push them out."""
    t0 = 1_790_000_000
    clock = _Clock(t0)
    patch_clock(monkeypatch, clock)
    daily = []
    for day in range(20):
        clock.now = t0 + day * 86400
        daily.append(backup(env))
    assert all(item["history_retained"] and item["status"] == "incomplete" for item in daily)

    def kept(origin):
        return {document["snapshot_id"] for document in
                (json.loads(path.read_bytes()) for path in archive_paths[0].glob("*/*.json"))
                if document["origin"] == origin}

    # With the former shared limit of 16 records only the newest 16 daily backups stayed.
    assert len(kept("backup")) == 20
    assert kept("backup") == {item["snapshot_id"] for item in daily}
    assert daily[-1]["retention"] == {"daily_days": 30, "minimum_backups": 3, "max_backups": 33, "max_reads": 16,
                                      "max_bytes": configuration._HISTORY_BYTES, "pruned": 0, "ok": True}
    # A small read limit shows that ordinary reads are pruned among themselves.
    patch_history_count(monkeypatch, 2)
    reads = [read(env)["structuredContent"] for _ in range(3)]
    assert all(item["history_retained"] for item in reads)
    assert kept("read") == {item["snapshot_id"] for item in reads[-2:]}
    assert kept("backup") == {item["snapshot_id"] for item in daily}
    # Eighty days later every older backup is outside the 30-day window; the latest three stay.
    clock.now = t0 + 80 * 86400
    latest = backup(env)
    assert latest["retention"]["pruned"] == 18 and latest["retention"]["ok"]
    assert kept("backup") == {latest["snapshot_id"], *(item["snapshot_id"] for item in daily[-2:])}
    assert kept("read") == {item["snapshot_id"] for item in reads[-2:]}


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_backup_recovers_retention_after_process_interruption(env, archive_paths, monkeypatch):
    start = 1_790_000_000
    day = 86400
    clock = _Clock(start)
    patch_clock(monkeypatch, clock)
    root = archive_paths[0]
    previous = set()
    for offset in (0, 27, 28):
        clock.now = start + offset * day
        captured = backup(env)
        assert captured["history_retained"]
        path, = root.glob(f"*/{captured['snapshot_id']}-*.json")
        if offset == 0:
            expired = path
        previous.add(path)
    preserved = {path: path.read_bytes() for path in previous - {expired}}

    clock.now = start + 31 * day
    original = env["wire"].config
    env["wire"].config = original.replace("set mode dhcp", "set mode static", 1)

    def capture_until_prune():
        def interrupt(files, *_):
            assert [file.path for file in files] == [expired]
            assert expired.exists()
            os.kill(os.getpid(), signal.SIGKILL)

        monkeypatch.setattr(store, "_delete", interrupt)
        backup(env)

    process = multiprocessing.get_context("fork").Process(target=capture_until_prune)
    process.start()
    try:
        process.join(30)
        assert process.exitcode == -signal.SIGKILL
    finally:
        if process.is_alive():
            process.kill()
            process.join()
        process.close()

    paths = set(root.glob("*/*.json"))
    assert previous <= paths
    published, = paths - previous
    published_data = published.read_bytes()
    snapshot_id = json.loads(published_data)["snapshot_id"]
    env["bridge"] = restart(monkeypatch)
    calls = list(env["wire"].calls)
    page = read(env, snapshot_id=snapshot_id, limit=48000)
    assert page["isError"] is False
    assert "set mode static" in page["structuredContent"]["untrusted_device_output"]
    assert env["wire"].calls == calls

    # Retention runs on the next publication. Use the next day to keep both new backups.
    clock.now += day
    env["wire"].config = original
    next_capture = backup(env)
    assert next_capture["history_retained"]
    assert next_capture["retention"]["ok"] and next_capture["retention"]["pruned"] == 1
    next_path, = root.glob(f"*/{next_capture['snapshot_id']}-*.json")
    assert next_path not in paths
    assert set(root.glob("*/*.json")) == {*preserved, published, next_path}
    assert {path: path.read_bytes() for path in preserved} == preserved
    assert published.read_bytes() == published_data


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
def test_drift_of_a_changed_secret_says_hidden_lines_were_not_compared(env, archive_paths):
    """equal redacted text does not mean an unchanged secret."""
    original = env["wire"].config
    env["wire"].config = original.replace("set mode dhcp", "set password ENC fixture-h3-secret-one\n        set mode dhcp", 1)
    first = backup(env)
    env["wire"].config = original.replace("set mode dhcp", "set password ENC fixture-h3-secret-two\n        set mode dhcp", 1)
    second = backup(env)
    for path in archive_paths[0].glob("*/*.json"):
        assert b"fixture-h3-secret" not in path.read_bytes()
    result = drift(env)
    assert (result["base_snapshot"], result["other_snapshot"]) == (first["snapshot_id"], second["snapshot_id"])
    # Only the hidden value changed: the redacted texts are equal, which proves nothing about the secret.
    assert result["ok"] is True and result.get("identical", True) is True and not result["untrusted_device_output"]
    assert result["hidden_lines_compared"] is False
    assert result["secrets_changed"] == [] and result["secrets_changed_count"] == 0
    assert "fixture-h3-secret" not in json.dumps(result)


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_backup_partial_visibility_does_not_claim_complete_or_identical(env):
    first, second = (backup(env) for _ in range(2))
    assert first["history_retained"] and second["history_retained"]
    assert first["status"] == second["status"] == "incomplete"
    assert "identical_to" not in second


@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_complete_backup_does_not_match_an_earlier_partial_capture(env, monkeypatch):
    from dataclasses import replace

    first = backup(env)
    assert first["status"] == "incomplete" and first["history_retained"]
    actual = configuration._scoped_snapshot

    def complete_visibility(*args, **kwargs):
        snapshot = actual(*args, **kwargs)
        metadata = {**dict(snapshot.metadata), "configuration_complete": True, "visibility_limitations": ()}
        return replace(snapshot, metadata=tuple(sorted(metadata.items())))

    monkeypatch.setattr(configuration, "_scoped_snapshot", complete_visibility)
    second = backup(env)
    assert second["status"] == "complete" and second["history_retained"]
    assert "identical_to" not in second


SWITCH_ENGINE = REAL / "exos" / "switch-engine_33.7.1.6-patch1-32"
SWITCH_ENGINE_CONFIG = Path(__file__).resolve().parents[2] / "netops-auditor" / "tests" / "fixtures" / "exos-switch-engine"


@pytest.mark.parametrize("switch, configuration_file", [("5320", "5320-48T-8XE__show-configuration.conf"),
                                                         ("4220", "4220-12P-4X__show-configuration.conf")])
@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_switch_engine_backup_is_retained(env, monkeypatch, switch, configuration_file):
    """config_backup of 5320/4220 (33.7.1.6-patch1-32, untested build) with the real captures of the switch."""
    monkeypatch.setitem(env["spec"], "identity", {
        "show version": (SWITCH_ENGINE / f"{switch}-version.out").read_text(),
        "show switch": (SWITCH_ENGINE / f"{switch}-switch.out").read_text()})
    env["wire"].config = (SWITCH_ENGINE_CONFIG / configuration_file).read_text()
    result = call(env, "config_backup")
    assert not result["isError"], result
    retained = result["structuredContent"]
    assert retained["history_retained"] is True and retained["ok"] is True, retained
    assert retained["status"] == "incomplete"


SWITCH_ENGINE_MODELS = {"5320": "5320-48T-8XE-SwitchEngine", "4220": "4220-12P-4X-SwitchEngine"}


@pytest.mark.parametrize("switch, configuration_file", [("5320", "5320-48T-8XE__show-configuration.conf"),
                                                         ("4220", "4220-12P-4X__show-configuration.conf")])
@pytest.mark.parametrize("env", ["exos"], indirect=True)
def test_switch_engine_backup_stays_untested(env, monkeypatch, switch, configuration_file):
    """config_read and config_diff ran live on 5320/4220 with 33.7.1.6-patch1-32 (2026-12-06), config_backup did not:
    the pages of a stored backup report firmware_support untested with the model, a fresh read of the same switch
    is tested (no firmware_support).  The config_backup reply itself names the archive only (backup.capture): it
    carries neither firmware nor firmware_support, tested or not, for a new backup and for a repeated one."""
    from netops_core.plugins.xt.disclosure import config_exos_adapter as adapter

    model = SWITCH_ENGINE_MODELS[switch]
    monkeypatch.setitem(env["spec"], "identity", {
        "show version": (SWITCH_ENGINE / f"{switch}-version.out").read_text(),
        "show switch": (SWITCH_ENGINE / f"{switch}-switch.out").read_text()})
    env["wire"].config = (SWITCH_ENGINE_CONFIG / configuration_file).read_text()
    firmware = (model, "33.7.1.6", "patch1-32")
    expected = {"status": "untested", "platform": "Switch Engine", "device_version": "33.7.1.6 patch1-32", "model": model,
                "tested_versions": ["X440G2-12p-10G4 33.7.1.6 patch1-11", "EXOS-VM 33.6.1.14"], "message": None}
    assert adapter.firmware_support(firmware, backup=True) == expected
    assert adapter.firmware_support(firmware)["status"] == "tested"

    retained = backup(env)
    assert retained["history_retained"] is True and retained["origin"] == "backup", retained
    assert not [key for key in retained if key.startswith("firmware")], retained
    again = backup(env)
    assert again["history_retained"] is True and again["snapshot_id"] != retained["snapshot_id"], again
    assert not [key for key in again if key.startswith("firmware")], again
    reply = read(env, snapshot_id=retained["snapshot_id"], limit=4096)
    assert not reply["isError"], reply
    first = reply["structuredContent"]
    assert first["firmware"] == dict(zip(("model", "version", "build"), firmware))
    assert first["firmware_support"] == expected
    assert first["next_offset"]
    reply = read(env, snapshot_id=retained["snapshot_id"], offset=first["next_offset"],
                 content_sha256=first["content_sha256"], limit=4096)
    assert not reply["isError"], reply
    assert reply["structuredContent"]["firmware_support"] == expected
    reply = read(env, snapshot_id=again["snapshot_id"], limit=4096)
    assert not reply["isError"], reply
    assert reply["structuredContent"]["firmware_support"] == expected

    reply = read(env, limit=4096)
    assert not reply["isError"], reply
    fresh = reply["structuredContent"]
    assert fresh["firmware"] == first["firmware"] and "firmware_support" not in fresh


def test_ruckus_backup_names_a_second_privileged_user(unit, public_ruckus):  # noqa: F811
    prepare, seen = unit
    prepare({}, busy=BUSY)
    refused = public_ruckus()("config_backup")
    assert (refused["error_code"], refused["history_retained"]) == ("privileged_user_active", False)
    assert seen() == ["login", "closed"]
