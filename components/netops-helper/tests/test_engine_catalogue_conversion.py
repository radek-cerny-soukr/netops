"""The FortiADC rules the Helper takes from the plugin catalogue (`read.catalogue`) convert plugin errors.

Since the three FortiADC rules stopped being registry operations, the engine calls them through
`plugin_host.read_catalogue()`. Like every other internal plugin call (`plugin_call`, `converting()`), a plugin
error raised there must reach the Helper as the Helper's own error class. The catalogue rule is replaced by one that
raises the plugin error; the engine path (identity read of triage_slb, the read-only exec refusal of a triage read)
is real.
"""
from __future__ import annotations

from dataclasses import replace

import pytest

from netops_core import api
from netops_helper import auth as helper_auth
from netops_helper import configuration, engine, plugin_host

from test_adc_objects_adc import STATUS, _terminal_body, raw
from test_triage_slb import Device, run
from conftest import _fortinet_wire, _target
from netops_helper.query_catalog import READ_QUERIES


class _Catalogue:
    """The real catalogue with one rule replaced."""

    def __init__(self, real, **replaced):
        self._real, self._replaced = real, replaced

    def __getattr__(self, name):
        return self._replaced[name] if name in self._replaced else getattr(self._real, name)


def _raising(error):
    def rule(*_args, **_kwargs):
        raise error
    return rule


def _catalogue_with(monkeypatch, **replaced):
    real = plugin_host.read_catalogue
    monkeypatch.setattr(plugin_host, "read_catalogue", lambda: _Catalogue(real(), **replaced))


def test_firmware_support_refusal_of_the_plugin_is_the_helper_refusal_in_triage_slb(monkeypatch):
    refusal = api.UnsupportedConfigurationFirmware("config_platform_not_supported: synthetic plugin refusal")
    _catalogue_with(monkeypatch, adc_firmware_support=_raising(refusal))
    device = Device()
    result = run(device)
    # Converted to configuration.UnsupportedConfigurationFirmware: the structured refusal of the product kind,
    # not the generic "identity could not be verified" of an unconverted plugin error.
    assert device.calls == [("identity", "get system status")]
    assert (result["ok"], result["error_code"], result["failed_step"]) == (
        False, "config_platform_not_supported", "system_status"), result
    assert result["missing"] == [{"step": "system_status", "reason": "unsupported",
                                  "error_code": "config_platform_not_supported"}]


def test_firmware_support_unchanged_without_a_plugin_error(monkeypatch):
    calls = []
    real = plugin_host.read_catalogue().adc_firmware_support

    def counted(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    _catalogue_with(monkeypatch, adc_firmware_support=counted)
    result = run(Device())
    assert len(calls) == 1 and calls[0][1] == "triage_slb"
    assert result.get("error_code") != "product_identity"


def test_interface_exec_refusal_plugin_error_is_the_helper_error(monkeypatch, wire):
    scope = api.PolicyScopeError("synthetic plugin scope error")
    _catalogue_with(monkeypatch, adc_interface_exec_refusal=_raising(scope))
    query = "interface_list"
    command = READ_QUERIES["fortiadc"][query].command
    body = _terminal_body(raw("exec-ro-refused.out")) + "Parsing error at 'interface'. err=1\n"
    _fortinet_wire(wire, {"get system status": STATUS, command: body})
    target = replace(_target("fortiadc", query), enabled_queries=("system_status", query))
    # The triage read path (`_triage_read`, used by every triage) checks the read-only exec refusal itself.
    with pytest.raises(Exception) as caught:
        engine.triage_health_read(target, "fortiadc", query, {})
    assert type(caught.value) is helper_auth.PolicyScopeError, repr(caught.value)
    assert isinstance(caught.value.__cause__, api.PolicyScopeError)


def test_helper_refusal_class_is_not_the_plugin_class():
    # The assertions above distinguish the classes only because the Helper classes are not plugin classes.
    assert not issubclass(configuration.UnsupportedConfigurationFirmware, api.PluginError)
    assert not issubclass(helper_auth.PolicyScopeError, api.PluginError)
