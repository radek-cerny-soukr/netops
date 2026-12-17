"""Offline parity with 1.0.23. Select e.g. -k 'platform_arista_eos and query_interfaces_trunk'."""
from collections import Counter

import pytest

from netops_helper import read_visibility, tables
from support import query_replay

RECORDS = query_replay.load("zaznamy.json", "zaznamy")
CAPTURES = {case["id"]: case for case in RECORDS}
BOUNDARIES = query_replay.load("hranice.json", "pripady")


def _cases(cases):
    for index, case in enumerate(cases):
        binding = case["binding"]
        variant = case["input"].get("transformation", "capture")
        name = f"platform_{binding['platform']}-query_{binding['query']}-{variant}-{index}"
        yield pytest.param(case, id=name)


def test_reference_inventory():
    assert len(RECORDS) == len(CAPTURES) == 295
    assert Counter(c["status"] for c in RECORDS) == {
        "ok": 196, "empty": 38, "not_applicable": 41, "unsupported": 13, "permission_denied": 7,
    }
    assert sum(c["query_path"]["available"] for c in RECORDS) == 266
    assert len(BOUNDARIES) == len({c["id"] for c in BOUNDARIES}) == 67
    assert {c["input"]["transformation"] for c in BOUNDARIES} == {
        "zkraceny", "prazdny", "vadny", "zamitnuty_zarizenim", "zamitnuty_pozadavek", "tajemstvi",
    }


@pytest.mark.parametrize("case", list(_cases(RECORDS)))
def test_query_replay(case):
    query_replay.replay(case, CAPTURES)


@pytest.mark.parametrize("case", list(_cases(BOUNDARIES)))
def test_boundary_replay(case):
    query_replay.replay(case, CAPTURES)


def test_swapped_parser_is_detected(monkeypatch):
    case = next(c for c in RECORDS if c["binding"]["platform"] == "arista_eos"
                and c["binding"]["query"] == "interfaces" and c["query_path"]["available"])
    assert case["parse"][0]["record_count"] > 0
    monkeypatch.setitem(tables.QUERY_PARSERS, ("arista_eos", "interface", "interfaces"),
                        lambda table, text: ([], []))
    with pytest.raises(AssertionError, match=r"\bparse\b"):
        query_replay.replay(case, CAPTURES)


def test_changed_entry_point_fails_before_replay(monkeypatch):
    monkeypatch.setattr(read_visibility, "ssh_read", lambda target: None)
    with pytest.raises(query_replay.InterfaceError, match="read_visibility.ssh_read"):
        query_replay.replay(RECORDS[0], CAPTURES)


def test_refusal_reason_is_compared_even_with_unchanged_digest():
    case = next(c for c in RECORDS if c["refusal"]["reason"])
    altered = {**case, "refusal": {**case["refusal"], "reason": None}}
    with pytest.raises(AssertionError, match="in refusal"):
        query_replay.replay(altered, CAPTURES)


def test_incomplete_coverage_is_compared_even_with_unchanged_digest():
    case = next(c for c in RECORDS if c["parse"] and c["parse"][0]["coverage"]["complete"] is False)
    first, *rest = case["parse"]
    altered = {**case, "parse": [{**first, "coverage": {**first["coverage"], "complete": True}}, *rest]}
    with pytest.raises(AssertionError, match="in parse"):
        query_replay.replay(altered, CAPTURES)
