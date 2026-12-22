"""Join of counter rows: complementary tables join, a counter stated twice with different values is a conflict."""

import pytest

from netops_core.read import counter_join

COUNTERS = ("rx_errors", "crc", "tx_errors", "discards_in", "discards_out")


def row(port, **values):
    return dict.fromkeys(("port", *COUNTERS)) | {"port": port} | values


def source(query, records, *, status="ok", complete=True, warnings=()):
    return {"status": status, "ok": status in ("ok", "empty"), "records": records, "warnings": list(warnings),
            "sources": [{"query": query, "status": status}], "unparsed": [],
            "coverage": {"complete": complete, "parsed_records": len(records), "unparsed_lines": 0,
                         "missing_fields": []}}


@pytest.mark.parametrize("first,second", [(0, 7), (7, 0), (None, 0), (0, None)])
def test_conflict_in_either_order_is_unknown_and_incomplete(first, second):
    rx = source("rx", [row("1", crc=3), row("2", crc=first), row("2", crc=second)])
    tx = source("tx", [row("1", tx_errors=0), row("2", tx_errors=0)])
    merged = counter_join.merge([rx, tx], COUNTERS)
    rows = {item["port"]: item for item in merged["records"]}
    assert rows["2"]["crc"] is None and rows["2"]["tx_errors"] == 0
    assert rows["1"]["crc"] == 3
    assert merged["status"] == "ok" and merged["coverage"]["complete"] is False
    assert merged["warnings"] == ["conflicting_counter_values: port 2 counter crc"]
    assert merged["coverage"]["parsed_records"] == 2


def test_increasing_counter_across_successive_sources_uses_latest():
    samples = [source("sample", [row("Et1", crc=value)]) for value in (100, 101, 102)]
    result = counter_join.merge(samples, COUNTERS)
    assert result["records"] == [row("Et1", crc=102)]
    assert result["coverage"]["complete"] and not result["warnings"]


def test_conflict_across_sources_of_one_counter():
    errors = source("errors", [row("Et1", crc=4, rx_errors=0)])
    other = source("other", [row("Et1", crc=0)])
    merged = counter_join.merge([errors, other], COUNTERS)
    assert merged["records"][0]["crc"] is None and merged["records"][0]["rx_errors"] == 0
    assert merged["warnings"] == ["conflicting_counter_values: port Et1 counter crc"]
    assert not merged["coverage"]["complete"]


def test_equal_duplicates_and_complementary_tables_keep_the_previous_join():
    rx = source("rx", [row("1", crc=5), row("1", crc=5), row("2", crc=0)])
    tx = source("tx", [row("1", tx_errors=2), row("2", tx_errors=0)])
    merged = counter_join.merge([rx, tx], COUNTERS)
    assert merged["records"] == [row("1", crc=5, tx_errors=2), row("2", crc=0, tx_errors=0)]
    assert merged["coverage"]["complete"] is True and merged["warnings"] == [] and merged["status"] == "ok"


def test_a_table_without_the_column_states_nothing_about_it():
    # The discard table has no CRC column: its None is not an unknown CRC value.
    errors = source("errors", [row("Et1", crc=0)])
    discards = source("discards", [row("Et1", discards_in=1, discards_out=2)])
    merged = counter_join.merge([errors, discards], COUNTERS)
    assert merged["records"] == [row("Et1", crc=0, discards_in=1, discards_out=2)]
    assert merged["coverage"]["complete"] is True and merged["warnings"] == []


def test_failed_source_status_and_cause_are_kept():
    first = source("first", [], status="unsupported", complete=False) | {"error_code": "x", "error": "first"}
    second = source("second", [], status="timeout", complete=False) | {"error_code": "y"}
    merged = counter_join.merge([first, second], COUNTERS)
    assert (merged["status"], merged["error_code"], merged["error"], merged["ok"]) == ("unsupported", "x", "first", False)
    assert [item["query"] for item in merged["sources"]] == ["first", "second"]


def test_join_rows_conflict_once_and_third_equal_value_does_not_restore():
    join = counter_join.Join()
    join.add({"port": "Gi1", "crc": 1}, [("crc", 1)])
    join.add({"port": "Gi1", "crc": 0}, [("crc", 0)])
    join.add({"port": "Gi1", "crc": 1}, [("crc", 1)])
    # Two columns of one row mapped to the same counter are two statements as well.
    join.add({"port": "Gi2"}, [("crc", 4), ("crc", 4), ("tx_errors", 0)])
    assert join.rows["Gi1"]["crc"] is None and join.rows["Gi2"]["crc"] == 4
    assert join.conflicts == [("Gi1", "crc")]
    join.add({"port": "Gi2"}, [("tx_errors", None)])
    assert join.rows["Gi2"]["tx_errors"] is None and join.conflicts == [("Gi1", "crc"), ("Gi2", "tx_errors")]


@pytest.mark.parametrize("first,second", [(None, 0), (0, None), (101, 100)])
def test_later_sample_cannot_restore_an_unknown_or_decreasing_counter(first, second):
    # The other port establishes that each table actually contains a CRC column.
    samples = [source("sample", [row("1", crc=0), row("2", crc=value)]) for value in (first, second, 102)]
    result = counter_join.merge(samples, COUNTERS)
    assert result["records"][1]["crc"] is None
    assert result["warnings"] == ["conflicting_counter_values: port 2 counter crc"]
    assert not result["coverage"]["complete"]
