"""Fabric Engine aggregation history over stored legacy and current member lists."""

import asyncio
import subprocess
import sys
import time

import pytest

from netops_helper import plugin_host, server
from netops_helper.history import changes, kinds, store
from test_fabric_engine_public import HOST_KEY, PIN, PLATFORM
from test_history_store import disk  # noqa: F401
from test_network_overview import setup  # noqa: F401
from test_network_overview_eos import enrolled
from test_topology import archive, disk_plan, topology


def switch(name, number):
    target = enrolled(name, number, PLATFORM, ("version", "port_state", "lldp_neighbors", "lag"))
    target.update(host_key=HOST_KEY, host_key_fingerprint=PIN)
    return target


def lag(members, name="MLT-1"):
    return {"name": name, "protocol": None, "members": members}


def current_members(text):
    tables = plugin_host.xt_layer("read.fabric_engine_tables")
    reply = f"Mlt Info\n1  6145  MLT-1  trunk  norm  norm  {text}  CONFIG\n"
    records, _, coverage = tables.parse("lag", reply, {}, normalize_mac=None)
    assert coverage["complete"]
    row, = kinds.project(kinds.KINDS["lag"], records)
    return row["members"]


def report(setup, start, **page):
    arguments = {"targets": ["left"], "kinds": ["lag"], "since": store.utc_text(start), **page}
    result = asyncio.run(setup.bridge.call(server.mcp, "history_changes", arguments))
    assert not result["isError"]
    return result["structuredContent"]


@pytest.mark.parametrize("before,after", [
    (["1/1-1/4"], ["1/1", "1/2", "1/3", "1/4"]),
    (["1/1", "1/2", "1/3", "1/4"], ["1/1-4"]),
    (["1/1-4", "2/5/1-2/5/4"], ["2/5/1-4", "1/2-4", "1/1-2"]),
    (["1/1-4", "1/2/1"], ["1/1", "1/2", "1/3", "1/4", "1/2/1"]),
    (["1/4", "1/2", "1/4"], ["1/2", "1/4"]),
    (["1/9-3/2"], ["1/9-2/8", "2/7-3/2", "2/10"]),
    (["1/5/3-2/2/2"], ["1/5/3-2/2/1", "2/2/2"]),
    (["1/5/3-2/2/2"], ["1/5/3-2/2", "2/2/1-2", "1/6"]),
    (["1/9-2/2/3"], ["1/9", "1/9/1-2/2/3", "2/1"]),
    (["1/1-9999"], ["1/1-300", "1/301-1/9999"]),
    (["1/1-257"], [f"1/{port}" for port in range(1, 258)]),
])
def test_mlt_equivalent_sets(setup, disk, before, after):
    setup.configure(switch("left", 10))
    auth, specs = disk_plan(setup)
    start = time.time() - 120
    archive(auth, specs["lag"], [lag(before)], captured=start)
    archive(auth, specs["lag"], [lag(after)], captured=start + 60)
    result = report(setup, start)
    assert result["status"] == "complete" and result["changes"] == []
    assert result["coverage"][0]["state"] == "unchanged"


def test_mlt_breakout_is_a_distinct_member(setup, disk):
    setup.configure(switch("left", 10))
    auth, specs = disk_plan(setup)
    start = time.time() - 120
    archive(auth, specs["lag"], [lag(["1/1-4"])], captured=start)
    archive(auth, specs["lag"], [lag(["1/1-4", "1/2/1"])], captured=start + 60)
    change, = report(setup, start)["changes"]
    assert change["change"] == "changed"


@pytest.mark.parametrize("bad,index", [(["1/4-1/1"], 0), (["1/2", "?"], 1), (None, 2), (["1/5-"], 2)])
def test_mlt_unrecognized_is_unknown(setup, disk, bad, index):
    setup.configure(switch("left", 10))
    auth, specs = disk_plan(setup)
    start = time.time() - 180
    for i in range(3):
        archive(auth, specs["lag"], [lag(bad if i == index else ["1/1"])], captured=start + i * 60)
    result = report(setup, start)
    assert result["status"] == "partial" and result["changes"] == [] and result["coverage"] == []
    assert [item["kind"] for item in result["unknown"]] == ["lag"]


def test_mlt_history_pages_and_graph_keep_original_evidence(setup, disk):
    left, right = switch("left", 10), switch("right", 11)
    start = time.time() - 180

    def endpoint(target, peer):
        setup.configure(target)
        auth, specs = disk_plan(setup)
        archive(auth, specs["interface"], [{"name": "1/3"}])
        archive(auth, specs["lldp"], [{"local_port": "1/3", "neighbor": peer, "neighbor_port": "1/3"}])
        return auth, specs["lag"]

    archive(*endpoint(right, "left"), [lag(["1/1-1/4"])])
    auth, spec = endpoint(left, "right")
    baseline = [lag(["1/1-1/4"]), lag(["2/1-2/3"], "MLT-2"), lag(["3/1-5/2"], "MLT-3")]
    middle = [baseline[0], lag(["2/1-4"], "MLT-2"), baseline[2]]
    final = [lag(current_members("1/1-1/4")), lag(current_members("2/1-4"), "MLT-2"),
             lag(["3/1-4/1", "4/3-5/2"], "MLT-3")]
    for index, rows in enumerate((baseline, middle, final)):
        archive(auth, spec, rows, captured=start + index * 60)
    entries = store.entries(auth, PLATFORM, "lag")
    files = {entry.path: entry.path.read_bytes() for entry in entries}
    setup.configure(left, right)
    edge, = topology(setup, source="snapshot")["edges"]
    assert edge["status"] == "confirmed"
    assert {"check": "lacp", "status": "not_compared", "reason": "source_limit"} in edge["comparisons"]
    first = report(setup, start, limit=1)
    assert first["total"] == 2 and first["next_offset"] == 1
    second = report(setup, start, limit=1, until=first["as_of"], offset=1, selection_sha256=first["selection_sha256"])
    assert second["selection_sha256"] == first["selection_sha256"] and second["next_offset"] is None
    for index, page in enumerate((first, second), 1):
        change, = page["changes"]
        assert change["key"] == {"name": final[index]["name"]}
        assert change["before"]["members"] == baseline[index]["members"]
        assert change["after"]["members"] == final[index]["members"]
        assert change["first_observed"]["at_or_before"] == entries[index].captured_at
        assert change["base_snapshot_id"] == entries[0].snapshot_id
        assert change["end_snapshot_id"] == entries[-1].snapshot_id
    assert {path: path.read_bytes() for path in files} == files
    assert not setup.calls


@pytest.mark.parametrize("kind,platform", [
    ("lag", "exos"), ("lag", "arista_eos"), ("lag", "fortinet"), ("lag", "cisco_ios"), ("mac", PLATFORM)])
def test_other_rows_are_compared_as_stored(kind, platform):
    record = {"platform": platform, "rows": [lag(["1/1-1/4"])]}
    assert changes._comparison_rows(kinds.KINDS[kind], record) is record["rows"]


@pytest.mark.parametrize("code", [
    "from netops_helper.history import changes, kinds\n"
    "row, = changes._comparison_rows(kinds.KINDS['lag'], record)\n"
    "assert row['members'] == [((1, 1), (1, 4))], row",
    "from netops_helper.clients import report\n"
    "ports = report._links('lag', record)\n"
    "assert (ports.role('1/3'), ports.role('1/5')) == ('uplink', 'edge')",
])
def test_first_use_in_a_new_process(code):
    record = {"platform": PLATFORM, "rows": [lag(["1/1-1/4"])]}
    done = subprocess.run([sys.executable, "-B", "-c", f"record = {record!r}\n{code}"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
