"""A pinned FortiOS session clear must match the journal record before dispatch."""

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_admin import plugin_host
from netops_core import api, host
from netops_core.domain import Operation, Role


OPERATION = Operation(Role.ADMIN, "fortios", "clear.execute_fortios_clear")


@pytest.fixture
def step(monkeypatch):
    fortios = plugin_host.exports("fortios")
    devices = {name: SimpleNamespace(platform="fortios") for name in ("edge", "peer")}
    runtime = SimpleNamespace(config=SimpleNamespace(devices=devices), store=Mock())
    plan = dict(platform="fortios", table=fortios.SESSION_TABLE, op="clear")
    arguments = dict(runtime=runtime, record=dict(device="edge", plan=plan))
    handler = Mock()
    registry = plugin_host.registry()
    select = type(registry).select

    def select_step(self, operation, **selectors):
        selected = select(self, operation, **selectors)
        return replace(selected, handler=handler) if operation == OPERATION else selected

    monkeypatch.setattr(type(registry), "select", select_step)
    context = host.operation_context(OPERATION, plugin_host.host())
    resources = api.PluginResources("edge", services=context)
    with registry.pin(OPERATION, nullcontext(resources)) as invoke:
        yield invoke, handler, arguments
    assert not runtime.store.mock_calls


@pytest.mark.parametrize("native", [True, False], ids=["session-target", "session-table"])
def test_session_target(step, native):
    invoke, handler, arguments = step
    fortios = plugin_host.exports("fortios")
    if native:
        target = fortios.clear_target("src:192.0.2.1", {"proto": 6, "dport": 443})
    else:
        target = SimpleNamespace(table=fortios.SESSION_TABLE)
    invoke(dict(arguments, target=target))
    handler.assert_called_once()


def assert_refused(invoke, handler, arguments):
    with pytest.raises(api.MissingOperation) as error:
        invoke(arguments)
    assert error.value.operation == OPERATION
    handler.assert_not_called()


@pytest.mark.parametrize("target_args", [
    pytest.param(dict(target=SimpleNamespace(table="ipsec-tunnel")), id="other-table"),
    pytest.param(dict(target=SimpleNamespace(key="src:192.0.2.1", operands={})), id="no-table"),
    pytest.param(dict(target=None), id="none"),
    pytest.param({}, id="missing"),
])
def test_invalid_target(step, target_args):
    invoke, handler, arguments = step
    assert_refused(invoke, handler, {**arguments, **target_args})


@pytest.mark.parametrize("field,value", [("device", "peer"), ("table", "ipsec-tunnel"), ("op", "update")])
def test_mismatched_record(step, field, value):
    invoke, handler, arguments = step
    arguments["target"] = plugin_host.exports("fortios").clear_target("src:192.0.2.1", {})
    record = arguments["record"]
    owner = record if field == "device" else record["plan"]
    owner[field] = value
    assert_refused(invoke, handler, arguments)
