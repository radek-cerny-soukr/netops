"""Switch Engine port errors through the Helper and the registered Extreme read layer."""

import ast
import inspect

import pytest

from netops_core.read import counter_join
from netops_helper import plugin_host
from test_port_errors_conflicts import CASES, by_port, read


@pytest.mark.parametrize("before", [True, False], ids=["conflict-first", "conflict-last"])
def test_exos_conflict_keeps_tx_but_invalidates_crc_and_baseline(monkeypatch, before):
    # The real X435 RX capture with a second port 3 row, plus the unchanged TX capture.
    bodies, line, port, counter = CASES["exos"]
    result = read(monkeypatch, "exos", bodies(line % 9, before), interface=port)
    assert result["status"] == "ok" and result["coverage"]["complete"] is False
    assert result["counter_baseline"] is None
    rows = by_port(result)
    assert list(rows) == [port]
    assert rows[port][counter] is None and rows[port]["tx_errors"] == 0
    assert result["warnings"].count(f"conflicting_counter_values: port {port} counter {counter}") == 1


def test_exos_read_layer_delegates_the_join_to_core():
    ports = plugin_host.xt_layer("read.exos_ports")
    tree = ast.parse(inspect.getsource(ports))
    definitions = {node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    assert definitions.isdisjoint({"_merge", "merge", "Join"})
    assert "read_errors" in definitions
    assert ports.counter_join is counter_join
    reader = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "read_errors")
    assert any(isinstance(node, ast.Return) and isinstance(node.value, ast.Call)
               and ast.unparse(node.value.func) == "counter_join.merge" for node in ast.walk(reader))
