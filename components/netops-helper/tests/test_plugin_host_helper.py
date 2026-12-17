"""The Helper's production host reaches the Fortinet plugin through the Core registry and answers as 1.0.23.

`netops_helper.plugin_host` assembles HelperHost from the Helper modules and calls plugin capabilities through the
Helper's process registry. The table dispatcher `netops_core.read.tables` gets the Fortinet family and the services
of its hooks from the capabilities `tables.family` and `tables.services`, and the request and parse results must
equal the pins recorded from 1.0.23 (`fixtures/k_parity/tables_request.json`, `tables_parse.json`): the pinned
checks of `test_tables_k_parity.py` run again through the Helper entry points. The sequence
rendering `policy.render_read_sequence` is checked against `fixtures/k_parity/read_policy.json` with the reviewed
FortiOS shape check of the plugin bound by the registry.
"""
from __future__ import annotations

import threading

import pytest

import test_read_policy_k as policy_pins
import test_tables_k_parity as table_pins
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.host import HelperHost, missing_members, operation_context
from netops_core.plugins.ft.read import commands as ft_commands, fortigate_tables as ftk
from netops_helper import (auth, configuration, engine, plugin_host, read_policy, tables, triage_health)
from netops_helper.overview import model as overview_model
from netops_helper import tables_families
from support.k_parity import dec, digest, load, outcome

# ---- host -----------------------------------------------------------------------------------------

def test_host_is_complete_bound_to_the_helper_modules_and_assembled_once():
    # The host reads its members once; one assembled under another test's patch of the engine is not this one.
    plugin_host.host.cache_clear()
    host = plugin_host.host()
    assert missing_members(HelperHost, host) == []
    assert operation_context(Operation(Role.HELPER, "fortios", "table.gate.request"), host).host is host
    assert host.tables.request is tables.request and host.tables.FIELDS is tables.FIELDS
    assert host.read_policy.validate_slot is read_policy._validate_slot
    assert host.configuration.read_from_device is engine.read_from_device
    assert host.configuration.cli_refused is engine._cli_refused
    assert host.configuration.store is configuration.store
    # The production adapter: the role's parser behind the errors the plugin catches.
    assert host.triage_health.identity.__wrapped__ is triage_health.identity
    assert host.triage_health.lines.__wrapped__ is triage_health._lines
    assert host.triage_health.REASONS is triage_health.REASONS
    assert host.overview.MAX_DETAILS == overview_model.MAX_DETAILS
    assert plugin_host.host() is host and plugin_host.registry() is plugin_host.registry()


def test_selection_errors_are_the_helper_platform_refusal():
    for name, platform in (("tables.family", "no-such-os"), ("no-such-operation", "fortinet"), ("tables.family", None)):
        with pytest.raises(ValueError) as refused:
            plugin_host.plugin_call(name, platform)
        assert type(refused.value) is ValueError
        assert str(refused.value) == f"unsupported platform: {platform}"


def test_plugin_errors_become_helper_errors_with_the_same_text():
    scope = plugin_host._role_error(api.PolicyScopeError("outside target policy"))
    assert type(scope) is auth.PolicyScopeError and str(scope) == "outside target policy"
    firmware = plugin_host._role_error(api.UnsupportedConfigurationFirmware(
        "no profile", detected=("7.6.9", "3744"), supported=(("7.6.8", "3744"),)))
    assert type(firmware) is configuration.UnsupportedConfigurationFirmware
    assert (str(firmware), firmware.detected, firmware.supported) == ("no profile", ("7.6.9", "3744"), (("7.6.8", "3744"),))
    assert plugin_host._role_error(api.Unparsed("x")) is None   # already a ValueError, passes unchanged


def test_read_specific_services_of_one_call_replace_the_context():
    class Reached(Exception):
        pass

    class Services:
        @property
        def auth(self):
            raise Reached(self)

    services = Services()
    with pytest.raises(Reached) as reached:
        plugin_host.plugin_call("wifi_rest", "fortinet", {"path": "/api/v2/monitor/wifi/managed_ap"}, services=services)
    assert reached.value.args[0] is services


def test_two_overlapping_calls_keep_the_services_of_each_call():
    """Two calls through the real registry run at the same time (a barrier inside each call, entered only when both
    are inside) with different services; each call reaches exactly its own services, nothing is shared."""
    barrier = threading.Barrier(2, timeout=30)

    class Reached(Exception):
        pass

    class Services:
        def __init__(self, label):
            self.label = label

        @property
        def auth(self):
            barrier.wait()          # both calls are inside the plugin step now, each with its own services
            raise Reached(self)

    outcomes = {}

    def call(label):
        services = Services(label)
        try:
            plugin_host.plugin_call("wifi_rest", "fortinet", {"path": "/api/v2/monitor/wifi/managed_ap"},
                                    target="device-" + label, services=services)
        except Reached as reached:
            outcomes[label] = (reached.args[0], services)
        except BaseException as error:           # a broken barrier or any other failure fails the test below
            outcomes[label] = error

    threads = [threading.Thread(target=call, args=(label,)) for label in ("one", "two")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert sorted(outcomes) == ["one", "two"] and not any(thread.is_alive() for thread in threads)
    for label, outcome_ in outcomes.items():
        assert isinstance(outcome_, tuple), outcome_
        reached, own = outcome_
        assert reached is own and reached.label == label


# ---- K read.tables through the registry -------------------------------------------------------------

def test_the_family_and_services_come_from_the_registry():
    fortinet = plugin_host.table_services()
    assert fortinet.family is ftk
    assert fortinet.fortigate_tables.QUERIES == ftk.QUERIES
    assert fortinet.fortigate_tables.request.keywords["validate_slot"] is read_policy._validate_slot
    assert fortinet.parse_leases.keywords["decode_lease"].__module__ == "netops_helper.switch_dhcp"
    assert plugin_host.capability("tables.family", "fortiadc") is ftk


def test_dispatcher_keeps_the_role_registries_and_asks_the_plugin_first():
    s = tables.services()
    assert s is tables.S
    assert s.families[0] is plugin_host.capability("tables.family", "fortinet")
    assert isinstance(s.families[1], tables_families.OtherFamilies)
    for name in (*table_pins.REGISTRIES, "BINDINGS", "PARSERS", "TABLE_PARSERS",
                 "ROUTER_BINDINGS", "MANAGED_READERS", "MANAGED_STEP_QUERIES"):
        assert getattr(s, name) is getattr(tables, name)


def test_managed_lag_converts_plugin_scope_errors(monkeypatch, tmp_path):
    from netops_helper import audit
    from test_ft_read_tables import SERIAL

    monkeypatch.setattr(audit, "_RECORDER", audit.Recorder(tmp_path / "audit.jsonl", "helper"))
    target = auth.TargetAuth("gate", "", 22, "", "", "", ssh_platform="fortinet",
                             read_inventory={"managed_switches": (SERIAL,)})

    def refused(target, profile, query, table, parameters):
        assert (profile, table, parameters) == ("fortinet", "lag", {"managed_switch": SERIAL})
        raise api.PolicyScopeError("outside target policy")

    monkeypatch.setattr(engine, "normalized_query", refused)
    with pytest.raises(auth.PolicyScopeError, match="outside target policy"):
        engine.switch_read(target, "lag", managed_switch=SERIAL)


def test_tables_request_through_the_production_host_equals_the_1_0_23_pins():
    table_pins.check_requests(tables.request)
    table_pins.check_positional(tables.request)


def test_managed_tables_through_the_production_host_equal_the_1_0_23_pins():
    for table in sorted(table_pins.REQUEST["managed"]):
        table_pins.check_managed(table, tables.managed_sources, tables.managed_request, tables.managed_served)


def test_tables_parse_through_the_production_host_equals_the_1_0_23_pins():
    table_pins.check_parse(tables.parse)


# ---- P read.policy through the registry --------------------------------------------------------------

def render(platform, query, parameters, catalog=None):
    return plugin_host.plugin_call("policy.render_read_sequence", "fortinet", dict(
        catalog=policy_pins.CATALOG if catalog is None else catalog, platform=platform, query_name=query,
        parameters=parameters, inventory={}, render_slots=policy_pins._stand_in_slots))


def test_the_reviewed_fortiadc_shape_is_the_pinned_one():
    assert list(ft_commands.FORTIADC_INTERFACE_SUMMARY) == policy_pins.REF["fortiadc_summary"]


@pytest.mark.parametrize("item", policy_pins.REF["render_sequence"], ids=lambda value: str(value)[:25])
def test_read_policy_render_sequence_through_the_production_host_equals_the_1_0_23_pins(item):
    platform, query, parameters, expected = item[0], item[1], item[2], item[3]
    assert outcome(lambda: render(dec(platform), dec(query), dec(parameters))) == expected


def test_read_policy_refuses_a_deviating_fortiadc_sequence_as_pinned():
    bad = dict(policy_pins.CATALOG)
    bad["fortiadc"] = {"interface_summary": policy_pins.SequenceQuery(
        "get system status; get system interface", {}, "Bad.", commands=("get system status", "get system interface"))}
    assert outcome(render, "fortiadc", "interface_summary", {}, bad) == policy_pins.REF["render_sequence_bad"]


def test_require_fortinet_sequence_through_the_production_host_equals_release():
    from test_ft_read_tables import sequences
    pins = load("ft_read_tables")
    for n, commands in enumerate(sequences()):
        got = outcome(plugin_host.plugin_call, "read.commands.require_fortinet_sequence", "fortinet", {"commands": commands})
        assert digest(got) == pins[f"sequence-{n}"]


def test_slot_dispatch_including_the_kinds_handled_by_the_role():
    for kind, value, expected in policy_pins.REF["slot"]:
        assert outcome(read_policy._validate_slot, value, kind) == expected, (kind, value)
    for kind, expected in policy_pins.REF["slot_nonstring"]:
        assert outcome(read_policy._validate_slot, None, kind) == expected


def test_inventory_and_reviewed_command_dispatch():
    for platform, inventory, expected in policy_pins.REF["inventory"]:
        assert outcome(read_policy.validate_query_inventory, platform, (), inventory) == expected
    for platform, command, expected in policy_pins.REF["command"]:
        assert outcome(read_policy._validate_query_command, platform, command) == expected


def test_inventory_reports_the_first_refusal():
    inventory = dict(diagnostic_recipes=("invalid",), diagnostic_names=("example.org",),
                     diagnostic_http_endpoints=("example",), vrfs=("GlobalRouter",))
    for key, reason in (("diagnostic_recipes", "diagnostic recipe"), ("diagnostic_names", "diagnostic DNS"),
                        ("diagnostic_http_endpoints", "HTTP endpoints"), ("vrfs", "GlobalRouter")):
        with pytest.raises(ValueError, match=reason):
            read_policy.validate_query_inventory("fabric_engine", (), inventory)
        del inventory[key]


def test_bgp_prefix_including_unenrolled_prefix_and_wrong_address_family():
    inventory = policy_pins.REF["bgp_inventory"]
    for query, prefix, expected in policy_pins.REF["bgp"]:
        assert outcome(read_policy.render_read_query, "fortinet", query, {"prefix": prefix}, inventory) == expected
    for query, prefix in (("bgp_prefix_paths", "2001:db8::/32"), ("ipv6_bgp_prefix_paths", "198.51.100.0/24")):
        with pytest.raises(ValueError, match="invalid typed lookup prefix"):
            read_policy.render_read_query("fortinet", query, {"prefix": prefix}, inventory)


def test_optional_fields_see_registrations_after_startup(monkeypatch):
    s = tables.services()
    monkeypatch.setitem(tables.OPTIONAL_FIELDS, "new", {"a"})
    monkeypatch.setitem(tables.PROFILE_OPTIONAL_FIELDS, "profile", {"new": {"b"}})
    assert s.optional_fields("profile", "new") == {"a", "b"}


@pytest.mark.parametrize("plugin_error,role_error", [
    (api.Unparsed, ValueError),
    (api.UnsupportedPlatform, triage_health.UnsupportedPlatform),
])
def test_engine_page_translates_registry_errors(monkeypatch, plugin_error, role_error):
    from contextlib import contextmanager
    from types import SimpleNamespace

    @contextmanager
    def pin(self, operation, *args, **kwargs):
        def refused(request):
            raise plugin_error("fixture refusal")
        yield refused

    monkeypatch.setattr(type(plugin_host.registry()), "pin", pin)
    with pytest.raises(role_error, match="^fixture refusal$") as caught:
        engine._ft_call("ssh_page.page", SimpleNamespace(alias="example"), "fortinet")
    assert type(caught.value) is role_error and type(caught.value.__cause__) is plugin_error
