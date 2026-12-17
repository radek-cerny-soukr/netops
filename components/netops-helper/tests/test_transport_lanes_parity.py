"""The pure rules of `netops_core.transport_lanes` answer as the Helper engine did (1.0.23).

The reference results were recorded once from the engine (`fixtures/k_parity/transport_lanes.json`); this test does not
import the engine. The small drivers below do what the role does around the pure rules: they hold the clock, the lane
file bytes and the cache, and call the rules in the role's order.
"""
import json
from types import SimpleNamespace

import pytest

from netops_core import legacy_ssh, transport_lanes as lanes
from netops_core.plugins.ft.read.connection_spacing import CONNECTION_SPACING_SECONDS as SPACING
from support.k_parity import load

REFERENCE = load("transport_lanes")
BUDGETS = {"identity": lambda s: s, "half": lambda s: s / 2, "cap075": lambda s: min(s, 0.75), "cap2": lambda s: min(s, 2.0)}


class Refused(Exception):
    pass


def test_constants_spacing_and_mapping_match_the_reference():
    for name, value in REFERENCE["constants"].items():
        assert getattr(lanes, name) == value, name
    assert SPACING == REFERENCE["spacing"]
    assert set(BUDGETS) >= set(REFERENCE["budgets"])
    preamble = {key: tuple(value) for key, value in REFERENCE["preamble"].items()}
    lanes.check_transport_mapping(set(REFERENCE["read_queries"]), REFERENCE["transports"], preamble, SPACING)


@pytest.mark.parametrize("key", sorted(REFERENCE["legacy"]))
def test_legacy_options_refusal_and_text_match_the_reference(key):
    profile = None if key == "none" else key
    reference = REFERENCE["legacy"][key]
    assert list(legacy_ssh.openssh_options(profile)) == reference["options"]
    assert lanes.legacy_ssh_required_message("sw1", profile) == reference["message"]
    assert lanes.refused_host_key_algorithms(profile) == reference["refused"]


def test_resolution_matches_the_reference():
    for case in REFERENCE["resolution"]:
        rows = [tuple(row[:4]) + (tuple(row[4]),) for row in case["rows"] or []]
        try:
            out = ["ok", list(lanes.resolve_target_ipv4(
                case["host"], refuse=Refused, allows_address=lambda address, case=case: case["allowed"],
                require_dns=lambda: None, lookup=lambda name, rows=rows: rows))]
        except Refused as error:
            out = ["refused", str(error)]
        assert out == case["out"], case["host"]


def test_wait_step_matches_the_reference():
    for case in REFERENCE["wait_step"]:
        try:
            out = ["ok", lanes.wait_step(case["deadline"], case["seconds"], case["now"], BUDGETS[case["budget"]])]
        except TimeoutError as error:
            out = ["TimeoutError", str(error)]
        assert out == case["out"], case


def role_paced(saved, platform, now, read_timeout):
    """What the role's `_paced_connection` does with a lane file that holds `saved`, in the role's order."""
    clock = [now]
    spacing = SPACING.get(platform, 0.0)
    slept = []
    deadline = clock[0] + lanes.LANE_WAIT_SECONDS
    previous = lanes.stored_start(saved)
    wait = lanes.spacing_wait(previous, spacing, clock[0])
    if wait > 0:
        allowed = lanes.wait_step(deadline, wait, clock[0], read_timeout)
        lanes.check_spacing_fits(wait, allowed)
        slept.append(allowed)
        clock[0] += allowed
    lanes.wait_step(deadline, 1, clock[0], read_timeout)
    return ["ok", slept, lanes.encoded_start(clock[0]).hex()]


def test_pacing_decisions_match_the_reference():
    kinds = set()
    for case in REFERENCE["pacing"]:
        try:
            out = role_paced(bytes.fromhex(case["saved"]), case["platform"], case["now"], BUDGETS[case["budget"]])
        except (ValueError, TimeoutError) as error:
            out = [type(error).__name__, str(error)]
        assert out == case["out"], case
        kinds.add(out[0])
    assert kinds == {"ok", "ValueError", "TimeoutError"}      # waits, damaged times and a wait beyond the budget


class RoleCache:
    """The role's host-key line cache around the pure decisions (a dict, and the role's lock in the real one)."""

    def __init__(self):
        self.entries = {}

    def put(self, key, line, now):
        victim = lanes.host_key_eviction(self.entries, key)
        if victim is not None:
            self.entries.pop(victim)
        self.entries[key] = (lanes.host_key_expiry(now), line)

    def get(self, key, now):
        entry = self.entries.get(key)
        if entry is None:
            return None
        expires, line = entry
        if lanes.host_key_entry_expired(expires, now):
            self.entries.pop(key, None)
            return None
        return line

    def forget(self, address, port):
        for key in [key for key in self.entries if key[0] == address and key[1] == port]:
            self.entries.pop(key, None)

    def dump(self):
        return sorted(list(key) + [expires, line] for key, (expires, line) in self.entries.items())


def test_host_key_cache_decisions_match_the_reference():
    cache, gets = RoleCache(), []
    for kind, key, line, now in REFERENCE["cache_ops"]:
        if kind == "put":
            cache.put(tuple(key), line, now)
        elif kind == "forget":
            assert key and line == 22
            cache.forget(key, line)
            assert cache.dump() == REFERENCE["cache_entries_after_puts"]
        else:
            gets.append(cache.get(tuple(key), now))
    assert gets == REFERENCE["cache_gets"]
    assert cache.dump() == REFERENCE["cache_final"]
    assert len(REFERENCE["cache_entries_after_puts"]) == lanes.HOST_KEY_CACHE_MAX_ENTRIES - 1
    assert any(line is None for line in gets) and any(line is not None for line in gets)
