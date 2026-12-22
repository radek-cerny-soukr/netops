"""Compare explicit and production plugin bindings using the family's recorded fixtures and transports."""

from netops_core.plugins.ft.read.bindings import _diagnostics
from netops_helper import plugin_host
from inspect import signature

import pytest

from netops_core import platforms, tested
from netops_core.plugins.ft.identity import fortios
from netops_core.plugins.ft.read import fortios_diagnostics as plugin
from netops_core.plugins.ft.disclosure import config_fortiadc
from netops_core.plugins.ft.read import fortiadc_diagnostics, schema_read
from netops_helper import read_policy, triage_routing
from netops_core.plugins.ft.read import fortios_vdom
from test_fortios_diagnostics import ADC_NAME, INTERFACE, IP, AdcAuth, AdcShell, Auth, Shell


@pytest.fixture
def diagnostics():
    return plugin.Diagnostics(
        context_index=fortios_vdom.context_index, VdomRefused=fortios_vdom.VdomRefused,
        sessions_in_vdom=fortios_vdom.sessions_in_vdom, version_record=platforms.version_record,
        VersionRecordError=platforms.VersionRecordError, fortios_products=platforms.PRODUCT_HARDWARE["fortios"],
        CURRENT_VDOM=schema_read.CURRENT_VDOM, tested_support=tested.support, parse_interfaces=fortios.parse,
        canonical_interface=read_policy._canonical_fortios_interface, canonical_prefix=read_policy.canonical_prefix,
        validate_inventory_item=read_policy.validate_inventory_item, validate_slot=read_policy._validate_slot,
        enrolled_lookup=read_policy.enrolled_lookup, route_lookup=triage_routing.route_lookup,
        Unparsed=triage_routing.Unparsed, verify_identity=config_fortiadc.verify_identity,
        CLI_REFUSAL=fortiadc_diagnostics.CLI_REFUSAL,
        interface_ipv4_addresses=fortiadc_diagnostics.interface_ipv4_addresses,
        diagnose_refused=fortiadc_diagnostics.diagnose_refused,
    )


def test_recipe_slots(diagnostics):
    assert "ping" in plugin.RECIPES
    assert "ping" in plugin.ADC_RECIPES
    bound = _diagnostics(plugin_host.host())
    for name in ("validate", "authorize", "run", "adc_validate", "adc_run"):
        assert signature(getattr(diagnostics, name)) == signature(getattr(bound, name))
    assert tuple(signature(plugin.adc_authorize).parameters)[:3] == ("auth", "recipe", "address")


@pytest.mark.parametrize("recipe", ["ping", "traceroute", "sessions", "sniffer", "flow"])
def test_fortios_round_trip(diagnostics, recipe):
    def execute(api):
        shell = Shell(recipe)
        # The family shell has ping options only. IPv6 traceroute takes inline arguments.
        address = "2001:db8::1" if recipe == "traceroute" else IP
        support = []
        api.validate(recipe, address, INTERFACE, 2, 1, 16000)
        result = api.run(shell, recipe, address, INTERFACE, 2, 1, support=support)
        return result, support, shell.commands, shell.options, shell.filter, shell.enabled

    assert execute(diagnostics) == execute(_diagnostics(plugin_host.host()))


@pytest.mark.parametrize("recipe,address", [("ping", IP), ("nslookup", ADC_NAME)])
def test_adc_round_trip(diagnostics, recipe, address):
    def execute(api, authorize):
        shell, auth = AdcShell(), AdcAuth()
        api.adc_validate(recipe, address, "", 3, 1, 16000)
        authorize(auth, recipe, address)
        return api.adc_run(shell, recipe, address, 1), shell.commands, auth.checked

    assert execute(diagnostics, plugin.adc_authorize) == execute(_diagnostics(plugin_host.host()), plugin.adc_authorize)


@pytest.mark.parametrize("operation,args", [
    ("validate", ("ping", IP, INTERFACE, True, 1, 16000)),
    ("validate", ("ping", IP, "port2\nend", 3, 1, 16000)),
    ("adc_validate", ("nslookup", IP, "", 3, 1, 16000)),
    ("adc_validate", ("ping", IP, "port1;end", 3, 1, 16000)),
    ("authorize", (Auth(), "ping", IP, "port3")),
])
def test_refusal(diagnostics, operation, args):
    def reject(api):
        with pytest.raises(ValueError) as error:
            getattr(api, operation)(*args)
        return error.type.__name__, str(error.value)

    assert reject(diagnostics) == reject(_diagnostics(plugin_host.host()))


def test_wrong_owner_stops_before_probe(diagnostics):
    def reject(api):
        shell = Shell("ping")
        shell.interface_vdom = "other"
        with pytest.raises(ValueError) as error:
            api.run(shell, "ping", IP, INTERFACE, 2, 1)
        assert "execute ping " + IP not in shell.commands
        return error.type.__name__, str(error.value), shell.commands

    assert reject(diagnostics) == reject(_diagnostics(plugin_host.host()))


def test_identity_and_probe_parity(diagnostics):
    from test_fortiextender_firmware import STATUS

    identity = platforms.version_record(STATUS)
    assert plugin.well_formed(identity) is True
    for tested_set in ({identity}, {("FortiGate-60F", "7.6.8", "3744")}):
        assert diagnostics.fortios_support(identity, tested_set, "test") == _diagnostics(plugin_host.host()).fortios_support(
            identity, tested_set, "test")
    for value in (IP, "2001:db8::1", ADC_NAME):
        assert diagnostics.probe_target(value) == _diagnostics(plugin_host.host()).probe_target(value)
