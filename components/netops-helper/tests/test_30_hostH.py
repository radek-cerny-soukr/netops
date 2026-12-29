"""Helper startup and query services with the real role bindings."""

from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import replace
from importlib.util import find_spec
import inspect
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Lock
from unittest.mock import Mock, PropertyMock, patch

import pytest

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.host import HostUnavailable
from netops_core.registry import Registry, native_families
from netops_helper import plugin_host as host
from netops_helper.query_catalog import READ_QUERIES, slot_contract


HERE = Path(__file__).resolve()
PROFILES = ("cisco_ios", "cisco_xe", "cisco_nxos")
FORTIOS_VALUES = ("HTTP_SCHEME_HEADERS", "PRIVATE_PEM", "SNMP_COMMUNITY_PATHS")


@pytest.mark.parametrize("case", ["startup", "projection", "parser", "empty", "unbound", "concurrent"])
def test_cold_start(case):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    done = subprocess.run([sys.executable, "-B", str(HERE), case], env=env, timeout=90,
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def _startup():
    view = host.registry()
    assert view is host.registry()
    for profile in PROFILES:
        test_registry_order_slots_and_disclosure(profile)
    with pytest.MonkeyPatch.context() as patcher:
        test_each_query_service_uses_one_pin(patcher)
    test_shared_role_services_are_bound_together()
    test_fortios_values_are_the_objects_of_the_plugin()


def _projection():
    from netops_helper import read_visibility

    with patch.object(read_visibility, "project", None):
        with pytest.raises(ValueError, match="^missing disclosure implementation for cisco_ios$"):
            host.registry()
    host.registry()


def _empty():
    catalogue = host.cs_layer("read.query_catalog.cisco")
    for profile, name in host.cs_page().query_catalog__READ_QUERIES.items():
        with patch.object(catalogue, name, {}):
            with pytest.raises(ValueError, match=f"^missing or invalid helper catalogue for {profile}$"):
                host.registry()
    for profile in PROFILES:
        test_registry_order_slots_and_disclosure(profile)


def _parser():
    from netops_helper import tables

    for profile in PROFILES:
        with patch.dict(tables.PARSERS):
            del tables.PARSERS[profile]
            with pytest.raises(ValueError, match=f"^missing query implementation for {profile}/{next(iter(READ_QUERIES[profile]))}$"):
                host.registry()
    host.registry()


class _Reached(Exception):
    """The visibility service got past its binding and read the capture."""


def _refusing():
    """The Cisco services that refuse because the Helper has not bound them."""
    capture = Mock()
    type(capture).total = PropertyMock(side_effect=_Reached)
    layer = host.cs_layer
    rules = layer("read.hcfg")
    services = {
        "budget": lambda: layer("read.config_cisco_projection")._budget(0),
        "decoder": rules._stream_services,
        "log masking": rules._log_services,
        "management masking": lambda: layer("read.sanitize_cisco_mgmt")._mask_log_values("sample"),
        "visibility": lambda: rules.config_visibility__capture_section(
            Mock(alias="sample"), "", "cisco_ios", "interface", capture, None, None),
    }
    refusing = set()
    for name, service in services.items():
        try:
            service()
        except HostUnavailable:
            refusing.add(name)
        except _Reached:
            pass
    return refusing


def _unbound():
    assert "netops_helper.configuration" not in sys.modules
    assert _refusing() == {"budget", "decoder", "log masking", "management masking", "visibility"}
    host.host()
    assert _refusing() == set()


def _concurrent():
    """The first caller stops in the middle of the binding; no other caller may see a partly bound host."""
    ios = host.cs_layer("read.config_cisco_ios")
    bind, turn, entered, others_done = ios.bind, Lock(), Event(), Event()

    def slow(*args, **keywords):
        if turn.acquire(blocking=False):
            entered.set()
            others_done.wait(60)
        return bind(*args, **keywords)

    def call():
        shown = host.plugin_call("version", "cisco_ios", host.Render(None, {}))
        return shown, _refusing()

    with patch.object(ios, "bind", slow), ThreadPoolExecutor(4) as pool:
        first = pool.submit(call)
        assert entered.wait(60)
        others = [pool.submit(call) for _ in range(3)]
        wait(others, timeout=3)  # they either finish with a host of their own or wait for the first caller
        others_done.set()
        for future in (first, *others):
            assert future.result(60) == (("cisco_ios", "show version"), set())


def _cold_start(case):
    assert api.Family.CISCO in native_families()
    assert "legacy" not in inspect.getsource(host.registry)
    {"startup": _startup, "projection": _projection, "parser": _parser, "empty": _empty,
     "unbound": _unbound, "concurrent": _concurrent}[case]()
    assert find_spec("netops_helper.legacy") is None
    assert "netops_helper.legacy" not in sys.modules


# --- the start that is active in this process -----------------------------------------------------------------------


def test_first_request_binds_ios_before_the_first_stream():
    subprocess.run([sys.executable, "-B", "-c", """
from unittest.mock import patch
from netops_helper import plugin_host

ios = plugin_host.cs_layer("read.config_cisco_ios")
with patch.object(ios, "bind", wraps=ios.bind) as bind:
    assert plugin_host.plugin_call("version", "cisco_ios", plugin_host.Render(None, {})) == (
        "cisco_ios", "show version")
    from netops_helper import configuration
    bind.assert_called_once_with(plugin_host.host(), _budget=configuration._budget)
    projection = plugin_host.cs_layer("read.config_cisco_projection")
    assert projection._snapshot_budget is configuration._budget
    with patch.object(projection, "_snapshot_budget", wraps=configuration._budget) as charge:
        stream = ios.StreamRedactor((), "all")
        try:
            stream.feed(b"version 15.0\\nhostname sample\\nend\\n")
            stream.finish()
            assert charge.called
        finally:
            stream.close()
"""], check=True, timeout=60)


@pytest.mark.parametrize("profile", PROFILES)
def test_registry_order_slots_and_disclosure(profile):
    from netops_helper import read_visibility

    view = host.registry()
    entries = READ_QUERIES[profile]
    ops = [op for op in view.operations if op.os == profile]
    assert [op.name for op in ops] == ["disclosure", *entries]
    for op in ops[1:]:
        entry = entries[op.name]
        assert view.select(op).kind is api.CapabilityKind.QUERY
        assert view.select(op).slots == tuple(entry.slots)
        assert host.capability(op.name, profile) is entry
        assert host.plugin_call(op.name, profile, host.Slots()) == slot_contract(entry)
    request = api.ReadDisclosure("unknown", "withheld")
    result = host.plugin_call("disclosure", profile, request)
    assert result == read_visibility.project(profile, request.query, request.text)
    assert request.text not in result.text
    with pytest.raises(TypeError, match="invalid Helper disclosure request"):
        host.plugin_call("disclosure", profile, object())


def test_each_query_service_uses_one_pin(monkeypatch):
    from netops_helper import read_policy, tables
    from netops_helper.proxy import Proxy

    view = host.registry()
    host.host()
    profile, name = "cisco_ios", "version"
    price = Mock(return_value=4)
    parse = Mock()
    monkeypatch.setattr(Proxy, "_rate_cost", price)
    monkeypatch.setattr(tables, "parse", parse)
    args = {"platform": profile, "query": name}
    for request, expected in (
        (host.Render(None, {}), (profile, "show version")),
        (host.OverviewCost({}, {}), read_policy.overview_read_cost(profile, name, {}, {})),
        (host.RateCost(args, None), 4),
        (host.ParseTable("version", "text"), parse.return_value),
    ):
        with patch.object(Registry, "pin", wraps=view.pin) as pin:
            assert host.plugin_call(name, profile, request) == expected
            pin.assert_called_once()
            assert pin.call_args.args[0] == Operation(Role.HELPER, profile, name)
    price.assert_called_once_with("ssh_read", None, None, args)
    parse.assert_called_once_with(profile, "version", name, "text", rc=0, status=None, filters=None,
                                  command=None, refused=False, identity=None)


def test_refuse_substituted_definition_and_foreign_arguments(monkeypatch):
    from netops_helper import engine
    from netops_helper.proxy import Proxy

    read = Mock(side_effect=AssertionError("unexpected device read"))
    price = Mock(side_effect=AssertionError("unexpected rate reservation"))
    monkeypatch.setattr(engine, "read_from_device", read)
    monkeypatch.setattr(Proxy, "_rate_cost", price)
    profile, name = "cisco_ios", "version"
    for entry in (None, replace(READ_QUERIES[profile][name])):
        with pytest.raises(TypeError, match="invalid Helper query request"):
            host.serve_query(profile, name, entry, host.Render(None, {}))
    with pytest.raises(TypeError, match="invalid Helper query request"):
        host.plugin_call("disclosure", profile, host.Render(None, {}))
    for other, query in (("cisco_xe", name), (profile, "cpu")):
        with pytest.raises(ValueError, match="rate cost arguments do not match the bound query"):
            host.plugin_call(name, profile, host.RateCost({"platform": other, "query": query}, None))
    with pytest.raises(ValueError, match="unsupported platform: unknown"):
        host.plugin_call(name, "unknown", host.Render(None, {}))
    with pytest.raises(ValueError, match="address is not enrolled in target inventory"):
        host.plugin_call("route_lookup", profile, host.Render({"address": "192.0.2.1"}, {"addresses": ("192.0.2.2",)}))
    read.assert_not_called()
    price.assert_not_called()


def test_fortios_values_are_the_objects_of_the_plugin():
    from netops_core.plugins.ft.disclosure import config_profile
    from netops_helper import configuration

    for name in FORTIOS_VALUES:
        value = getattr(config_profile, name)
        assert getattr(host.host().configuration, name) is value, name
        assert getattr(configuration, name) is value, name


def test_shared_role_services_are_bound_together():
    from netops_helper import configuration, engine, normalization, overview, port_errors, tables, triage_health

    bound = host.host()
    layer = host.cs_layer
    assert configuration.configuration_rules().services._budget is configuration._budget
    assert layer("read.hcfg")._visibility.configuration is configuration
    assert layer("read.hdiag")._host() is bound
    assert layer("read.hdiag")._engine is engine
    assert host.ar_diagnostics().EOS_SEVERITIES is triage_health.EOS_SEVERITIES
    assert host.ar_diagnostics()._HELPER_NOTE is triage_health._HELPER_NOTE
    assert layer("read.hwifi")._normalization is bound.normalization
    assert layer("read.hport").record is port_errors.record
    assert layer("read.cdp")._tables() is tables
    assert layer("read.route_ipv6")._tables() is tables
    assert layer("read.hfam").engine_tables___family("cisco_ios") is layer("read.family_cisco_tables")
    assert tables.services().IOS_FORWARDING_TABLES is layer("read.tables").tables__IOS_FORWARDING_TABLES
    adapter = overview.adapter("cisco_ios")
    assert adapter._normalization is normalization and adapter._port_errors is port_errors
    validate = layer("read.proxy").read_policy___validate_slot
    assert validate("128", "etherchannel_group_id", host=bound) == "128"
    with pytest.raises(ValueError, match="invalid typed etherchannel_group_id value"):
        validate("129", "etherchannel_group_id", host=bound)


if __name__ == "__main__":
    _cold_start(*sys.argv[1:])
