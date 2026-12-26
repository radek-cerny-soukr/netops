"""How often the Helper reads `show sysinfo` (5 seconds on an R610) only to fill `firmware_support` on Unleashed.

The commands are counted at the device: the product code runs whole, down to `ssh` on a real terminal."""

from dataclasses import replace
from datetime import datetime, timezone
import json

import pytest

from history_support import exos, history, structured  # noqa: F401
from netops_core import security_modes
from netops_core.firmware_warnings import firmware_result
from netops_helper import disclosure, engine, read_visibility
from netops_helper.auth import EgressPolicy
from test_network_overview_linux import h5  # noqa: F401
from test_network_overview_ruckus import device as overview_target
from test_ruckus_sessions import (
    BUSY, HEALTH, HEALTH_QUERIES, OVERVIEW_COMMANDS, WIFI_COMMANDS, health_answers, overview_answers, unit,  # noqa: F401
)
from test_wireless_network_services_ruckus import fixture
from test_wireless_path_ruckus import (
    CLIENT_MAC, TRIAGE_QUERIES, _clean_state, ruckus_target, triage_answers,  # noqa: F401
)

SYSINFO, ETHINFO, CONFIG = "show sysinfo", "show ethinfo", "show config"
OTHER = "200.15.6.212 build 99"


@pytest.fixture
def clock(monkeypatch):
    """The monotonic clock of the engine; add seconds to `clock[0]`."""
    real, shift = engine._now, [0.0]
    monkeypatch.setattr(engine, "_now", lambda: real() + shift[0])
    return shift


def answers(version=None):
    found = {**health_answers(), CONFIG: fixture("show_config.out")}
    if version:
        found[SYSINFO] = found[SYSINFO].replace("200.15.6.212 build 27", version)
        assert version in found[SYSINFO]
    return found


def target(**changes):
    found = ruckus_target(*HEALTH_QUERIES, "config_settings", inventory={"config_access": ("read", "compare")})
    return replace(found, egress=EgressPolicy(addresses=(found.host,), tcp_ports=(found.port,)), **changes)


def read(auth, query="ethernet_info"):
    return engine.ssh_read(auth, "ruckus_unleashed", query, {}, 0, 16_000)


def config(auth, **options):
    return engine.config_read(auth, "ruckus_unleashed", "all", True, **options)


def commands(seen):
    return [line for line in seen() if line.startswith("show ")]


def support(result):
    assert result["ok"], result
    return result["firmware_support"]


def assert_measured(result, version="200.15.6.212 build 27"):
    found = support(result)
    assert found["device_version"] == version and "read_at" not in found


def assert_remembered(result, version="200.15.6.212 build 27"):
    found = support(result)
    assert (found["model"], found["device_version"]) == ("r610", version)
    age = datetime.now(timezone.utc) - datetime.fromisoformat(found["read_at"])
    assert 0 <= age.total_seconds() < 60


def test_the_second_read_sends_only_its_own_command(unit):
    prepare, seen = unit
    prepare(answers())
    first = read(target())
    assert commands(seen) == [ETHINFO, SYSINFO]
    assert_measured(first)
    second = read(target())
    assert commands(seen) == [ETHINFO, SYSINFO, ETHINFO]
    assert_remembered(second)
    third = read(target(), "access_points")
    assert commands(seen)[3:] == ["show ap all"]
    assert third["firmware_support"] == second["firmware_support"]


def test_the_identity_is_read_again_after_five_minutes(unit, clock):
    prepare, seen = unit
    prepare(answers())
    read(target())
    clock[0] = 240
    # A read from the memory does not prolong it.
    assert_remembered(read(target()))
    clock[0] = 301
    assert_measured(read(target()))
    assert commands(seen) == [ETHINFO, SYSINFO, ETHINFO, ETHINFO, SYSINFO]


def test_a_read_of_the_system_information_is_always_measured(unit):
    prepare, seen = unit
    prepare(answers())
    for _ in range(2):
        assert_measured(read(target(), "system_info"))
    assert commands(seen) == [SYSINFO] * 2
    assert_remembered(read(target()))


@pytest.mark.parametrize("changes", [
    {"host_key_fingerprint": "SHA256:" + "B" * 43}, {"login": "another"}, {"alias": "another"}, {"host": "127.0.0.2"},
], ids=lambda changes: next(iter(changes)))
def test_another_key_account_or_target_does_not_take_the_identity(unit, changes):
    prepare, _ = unit
    prepare(answers())
    read(target())
    services = engine._RUCKUS
    assert services.remembered_identity(target()) is not None
    assert services.remembered_identity(target(**changes)) is None


def test_a_changed_host_key_forgets_the_identity(unit, monkeypatch):
    prepare, seen = unit
    prepare(answers())
    read(target())
    engine._HOST_KEY_LINE_CACHE.clear()
    changed = target(host_key_fingerprint="SHA256:" + "B" * 43)
    assert read(changed)["ok"] is False
    assert commands(seen) == [ETHINFO, SYSINFO]
    assert_measured(read(target()))


@pytest.mark.parametrize("broken", [{"busy": BUSY}, {"faults": {ETHINFO: "drop"}}], ids=["login", "session"])
def test_a_failed_login_or_session_forgets_the_identity(unit, broken):
    prepare, seen = unit
    prepare(answers())
    read(target())
    prepare(answers(), **broken)
    assert read(target())["ok"] is False
    prepare(answers(OTHER))
    before = len(commands(seen))
    assert_measured(read(target()), OTHER)
    assert commands(seen)[before:] == [ETHINFO, SYSINFO]


def test_another_version_replaces_the_identity_and_an_unreadable_one_forgets_it(unit):
    prepare, seen = unit
    prepare(answers())
    read(target())
    prepare(answers(OTHER))
    assert_measured(read(target(), "system_info"), OTHER)
    assert_remembered(read(target()), OTHER)
    prepare({**answers(), SYSINFO: "System Overview:\n  Name= x\n"})
    assert support(read(target(), "system_info"))["status"] == "unknown"
    before = len(commands(seen))
    assert support(read(target()))["status"] == "unknown"
    assert commands(seen)[before:] == [ETHINFO, SYSINFO]


def test_a_target_without_system_info_does_not_report_the_identity(unit):
    prepare, _ = unit
    prepare(answers())
    read(target())
    found = support(read(target(enabled_queries=("ethernet_info",))))
    assert found["status"] == "unknown" and "system_info is not enabled" in found["message"]


def test_the_firmware_warning_stays_with_a_remembered_version(unit):
    prepare, _ = unit
    prepare(answers(OTHER))
    results = []
    for _ in range(2):
        with firmware_result() as finish:
            results.append(finish(read(target())))
    assert [[item["code"] for item in result["warnings"]] for result in results] == [["firmware_untested"]] * 2
    assert_remembered(results[1], OTHER)


def test_the_strict_answer_keeps_the_time_of_the_identity(unit, monkeypatch):
    prepare, _ = unit
    prepare(answers())
    monkeypatch.setattr(disclosure, "DEFAULT", disclosure.Input({"schema": security_modes.SCHEMA}))
    read(target())
    result = read_visibility.ssh_read(target(), "wire-test", "ruckus_unleashed", "ethernet_info", None, 0, 16_000, None)
    assert "strict_coverage" in result
    assert_remembered(result)


# --- The tools that verify or publish the identity read it themselves -------------------------------------

def test_triage_reads_the_identity_itself_and_fills_the_memory(unit):
    prepare, seen = unit
    prepare(answers())
    read(target())
    before = len(commands(seen))
    engine.triage_health(target())
    assert commands(seen)[before:] == [HEALTH[query] for query in HEALTH_QUERIES]


def test_a_triage_fills_the_memory(unit):
    prepare, seen = unit
    prepare(answers())
    engine.triage_health(target())
    before = len(commands(seen))
    assert_remembered(read(target()))
    assert commands(seen)[before:] == [ETHINFO]


def test_wifi_triage_reads_the_identity_itself(unit):
    prepare, seen = unit
    prepare({**answers(), **triage_answers()})
    auth = ruckus_target(*TRIAGE_QUERIES)
    for _ in range(2):
        before = len(commands(seen))
        engine.triage_wifi(auth, mac=CLIENT_MAC)
        assert commands(seen)[before:][0] == SYSINFO and set(commands(seen)[before:]) <= set(WIFI_COMMANDS)


def test_the_overview_reads_the_identity_itself(unit, h5):
    prepare, seen = unit
    prepare(overview_answers())
    for _ in range(2):
        before = len(commands(seen))
        row, = h5(overview_target())
        assert row["model"] == "r610"
        assert commands(seen)[before:] == OVERVIEW_COMMANDS


def test_a_history_capture_verifies_the_identity_itself(unit, history):
    prepare, seen = unit
    clients = "show current-active-clients all"
    prepare({**answers(), clients: triage_answers()[clients]})
    device = exos("controller", 10)
    device["platform"] = device["helper"]["ssh_platform"] = "ruckus_unleashed"
    device["helper"].update(account_role="admin-bounded", role_boundary="catalogue", device_types=[],
                            enabled_queries=["system_info", "clients"])
    device["legacy_ssh"] = "rsa-sha1"
    history.configure(device)
    for _ in range(2):
        before = len(commands(seen))
        result = structured(history.call("history_capture", {"targets": ["controller"], "kinds": ["wifi_clients"]}))
        assert result["pending"] == [], json.dumps(result)
        assert commands(seen)[before:] == [SYSINFO, clients]


# --- config_read ------------------------------------------------------------------------------------------

def test_a_configuration_read_names_the_time_of_a_remembered_identity(unit):
    prepare, seen = unit
    prepare(answers())
    first = config(target(), limit=300)
    assert_measured(first)
    second = config(target(), limit=300)
    assert commands(seen) == [CONFIG, SYSINFO, CONFIG]
    assert_remembered(second)
    page = config(target(), limit=300, snapshot_id=second["snapshot_id"], offset=second["next_offset"])
    assert page["firmware_support"] == second["firmware_support"]
    assert_measured(config(target(), limit=300, snapshot_id=first["snapshot_id"], offset=first["next_offset"]))
    assert "firmware_read_at" not in {**first, **second, **page}


def test_captures_with_a_measured_and_a_remembered_identity_are_compared(unit):
    prepare, _ = unit
    prepare(answers())
    measured, remembered = config(target()), config(target())
    pair = [measured["snapshot_id"], remembered["snapshot_id"]]
    diff = engine.config_diff(target(), "ruckus_unleashed", *pair)
    assert diff["identical"]
    assert_measured(diff)
    read_at = remembered["firmware_support"]["read_at"]
    assert "firmware_read_at" not in diff["base_capture"]
    assert diff["other_capture"]["firmware_read_at"] == read_at
    assert engine.config_diff(target(), "ruckus_unleashed", *pair[::-1])["firmware_support"]["read_at"] == read_at


def test_a_backup_stores_a_measured_identity(unit, monkeypatch):
    from netops_helper import configuration
    prepare, seen = unit
    prepare(answers())
    read(target())
    monkeypatch.setattr(configuration, "retain_backup", lambda auth, identity, section, *, platform: {
        "ok": True, "metadata": dict(configuration._SNAPSHOTS[identity].metadata)})
    before = len(commands(seen))
    stored = engine._config_read(target(), "ruckus_unleashed", "all", True, persist=True)
    assert commands(seen)[before:] == [CONFIG, SYSINFO]
    assert "firmware_read_at" not in stored["metadata"]
