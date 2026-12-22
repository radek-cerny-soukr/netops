"""The Helper engine's lanes, host-key cache and target resolution answer as the 1.0.23 engine did.

`fixtures/k_parity/transport_lanes.json` holds results recorded from the 1.0.23 engine (the original code of the role,
before it called `netops_core.transport_lanes`). This test replays the cases through the real engine functions with a
fake clock and real lane files, so the order of the pure rules inside the role is covered, not just the rules.
"""
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core import transport_lanes as lanes
from netops_helper import engine, plugin_host
from support.k_parity import current_profile, load

# Keep the production resolver before the autouse fixture substitutes a temporary lane.
LANE_DIRECTORY = engine._lane_directory
REFERENCE = load("transport_lanes")
BUDGETS = {"identity": lambda s: s, "half": lambda s: s / 2, "cap075": lambda s: min(s, 0.75), "cap2": lambda s: min(s, 2.0)}


# SHA-256 of the reference recorded from the 1.0.23 engine (`486e505bd`); the replay below is meaningless if it moves.
PIN_SHA256 = "737b2c63ff86c0854c7fdbc8998edbceba0d27a566c8a235358dd9dade1ff7fa"


def test_the_replayed_reference_is_the_recorded_one():
    path = Path(__file__).parent / "fixtures" / "k_parity" / "transport_lanes.json"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == PIN_SHA256


@pytest.fixture
def clock(monkeypatch):
    state = SimpleNamespace(now=0.0, slept=[], budget=BUDGETS["identity"])
    monkeypatch.setattr(engine, "_now", lambda: state.now)
    monkeypatch.setattr(engine, "time", SimpleNamespace(monotonic=lambda: state.now, sleep=lambda s: None,
                                                          time=engine.time.time, strftime=engine.time.strftime,
                                                          gmtime=engine.time.gmtime))

    def sleep(seconds):
        state.slept.append(seconds)
        state.now += seconds

    monkeypatch.setattr(engine, "_sleep", sleep)
    monkeypatch.setattr(engine, "_read_timeout", lambda seconds: state.budget(seconds))
    return state


@pytest.mark.parametrize("index", range(len(REFERENCE["pacing"])))
def test_paced_connection_matches_the_reference(index, clock, monkeypatch, tmp_path):
    case = REFERENCE["pacing"][index]
    directory = tmp_path / "lanes"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    monkeypatch.setattr(engine, "_lane_directory", lambda: directory)
    monkeypatch.setattr(engine, "_CONNECTION_LANES", {})
    lane = directory / lanes.lane_file_name("192.0.2.9", 22)
    saved = bytes.fromhex(case["saved"])
    fd = os.open(lane, os.O_CREAT | os.O_WRONLY, 0o600)
    os.write(fd, saved)
    os.close(fd)
    clock.now = case["now"]
    clock.budget = BUDGETS[case["budget"]]
    try:
        with engine._paced_connection("192.0.2.9", 22, case["platform"]):
            pass
        out = ["ok", clock.slept, lane.read_bytes().hex()]
    except (ValueError, TimeoutError) as error:
        assert clock.slept == [] and lane.read_bytes() == saved
        out = [type(error).__name__, str(error)]
    assert out == case["out"], case


def test_shared_lane_path_and_pacing_order(tmp_path, monkeypatch, clock):
    # Literal file name calculated by the 1.0.23 engine for this address and port.
    monkeypatch.setattr(engine.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(engine, "_CONNECTION_LANES", {})
    monkeypatch.setattr(engine, "_lane_directory", LANE_DIRECTORY)
    engine._lane_directory.cache_clear()
    try:
        directory = tmp_path / f"netops-helper-ssh-lanes-{os.geteuid()}"
        assert engine._lane_directory() == directory
        with engine._paced_connection("192.0.2.9", 22, "fortinet"):
            pass
        lane = directory / "5aa0a79334ebc8f95e950e3d5495d807f05e65743a66925e7a4620c90fc680f0.lane"
        assert lane.is_file()
        calls = []

        def observe(module, name):
            original = getattr(module, name)

            def traced(*args):
                calls.append(name)
                return original(*args)
            monkeypatch.setattr(module, name, traced)

        for name in ("wait_step", "stored_start", "spacing_wait", "check_spacing_fits", "encoded_start"):
            observe(lanes, name)
        observe(engine, "_sleep")
        clock.now = 1.0
        with engine._paced_connection("192.0.2.9", 22, "fortinet"):
            assert calls == ["wait_step", "wait_step", "stored_start", "spacing_wait", "wait_step",
                             "check_spacing_fits", "_sleep", "wait_step", "encoded_start"]
        assert clock.slept == [4.0]
    finally:
        engine._lane_directory.cache_clear()


def test_the_host_key_cache_of_the_engine_matches_the_reference(clock, monkeypatch):
    monkeypatch.setattr(engine, "_HOST_KEY_LINE_CACHE", {})
    gets = []
    for kind, key, line, now in REFERENCE["cache_ops"]:
        clock.now = now
        if kind == "put":
            engine._cache_host_key_line(tuple(key), line)
        elif kind == "forget":
            engine._forget_host_key_line(key, line)
            dump = sorted(list(k) + [expires, text] for k, (expires, text) in engine._HOST_KEY_LINE_CACHE.items())
            assert dump == REFERENCE["cache_entries_after_puts"]
        else:
            gets.append(engine._cached_host_key_line(tuple(key)))
    assert gets == REFERENCE["cache_gets"]
    assert engine._HOST_KEY_LINE_CACHE == {}


def test_target_resolution_of_the_engine_matches_the_reference(monkeypatch):
    for case in REFERENCE["resolution"]:
        rows = [tuple(row[:4]) + (tuple(row[4]),) for row in case["rows"] or []]
        auth = SimpleNamespace(host=case["host"], require_dns=lambda: None,
                               egress=SimpleNamespace(allows_address=lambda address, case=case: case["allowed"]))
        monkeypatch.setattr(engine, "_lookup_host", lambda name, rows=rows: rows)
        try:
            out = ["ok", list(engine._resolve_target_ipv4(auth))]
        except engine.EgressScopeError as error:
            out = ["refused", str(error)]
        assert out == case["out"], case["host"]


@pytest.mark.parametrize("key", sorted(REFERENCE["legacy"]))
def test_the_legacy_ssh_refusal_of_the_engine_matches_the_reference(key):
    profile = None if key == "none" else key
    reference = REFERENCE["legacy"][key]
    auth = SimpleNamespace(alias="sw1", legacy_ssh=profile)
    assert engine._refused_host_key_algorithms(auth) == reference["refused"]
    assert str(engine._legacy_ssh_required(auth)) == reference["message"]
    assert isinstance(engine._legacy_ssh_required(auth), engine.LegacySshProfileRequired)


def test_the_role_tables_equal_the_recorded_mapping_and_the_plugin_spacing():
    assert engine._CONNECTION_SPACING_SECONDS == REFERENCE["spacing"]
    assert engine._SSH_TRANSPORTS == {current_profile(k): v for k, v in REFERENCE["transports"].items()}
    assert {current_profile(k): tuple(v) for k, v in REFERENCE["preamble"].items()} == engine._PLATFORM_PREAMBLE
    assert set(engine.READ_QUERIES) == {current_profile(k) for k in REFERENCE["read_queries"]}
    for name, value in REFERENCE["constants"].items():
        engine_name = {"TRANSPORT_EXEC": "_TRANSPORT_EXEC", "TRANSPORT_PTY": "_TRANSPORT_PTY"}.get(name, "_" + name)
        assert getattr(engine, engine_name) == value, name
    # B8: the connection spacing is provided by the plugin as well; the role table must say the same.
    assert plugin_host.capability("connection_spacing", "fortinet") == engine._CONNECTION_SPACING_SECONDS["fortinet"]
    assert plugin_host.capability("connection_spacing", "fortiadc") == engine._CONNECTION_SPACING_SECONDS["fortiadc"]
