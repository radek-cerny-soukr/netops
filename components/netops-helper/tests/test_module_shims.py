"""Fortinet capabilities used directly by the Helper and the generic shim contract."""
import subprocess
import sys

import pytest

from netops_helper import plugin_host
from netops_helper.history import kinds  # noqa: F401  (the registry import chain must be complete first)

CAPABILITIES = {
    "fortios_vdom": ("fortinet", ["VdomRefused", "MEMBERSHIP_QUERY", "MEMBERSHIP_READS", "GLOBAL_CONTEXT", "scope",
                                  "require", "contextual", "label", "context_index", "VDOM_ADMIN_GLOBAL", "DATA_SCOPES"]),
    "fortios_bgp_paths": ("fortinet", ["QUERIES", "summarize"]),
    "switch_mclag": ("fortinet", ["MCLAG_QUERIES", "summarize", "not_supported"]),
    "triage_slb": ("fortiadc", ["TriageParseError", "MISSING_REASONS", "REQUIRED_STEPS", "parse_vs_overview"]),
}


@pytest.mark.parametrize("module", CAPABILITIES)
def test_registered_names_match_plugin(module):
    from importlib import import_module

    implementation = import_module(f"netops_core.plugins.ft.read.{module}")
    platform, names = CAPABILITIES[module]
    for name in names:
        assert plugin_host.capability(f"{module}.{name}", platform) is getattr(implementation, name)


def test_a_name_that_never_existed_is_an_attribute_error():
    lookup = plugin_host.shim({}, "sample", "fortinet")
    with pytest.raises(AttributeError):
        lookup("never_existed")
    with pytest.raises(AttributeError):
        lookup("__wrapped__")


def test_the_exception_of_the_plugin_is_the_one_the_role_catches():
    from netops_core.plugins.ft.read import fortios_vdom
    with pytest.raises(fortios_vdom.VdomRefused) as refused:
        plugin_host.plugin_call("vdom.scope", "fortinet", dict(status="Version: nothing about the VDOM"))
    assert refused.value.code == "vdom_unverified"
    assert plugin_host.capability("fortios_vdom.VdomRefused", "fortinet") is fortios_vdom.VdomRefused


def test_capability_selects_in_the_converting_block_and_returns_the_bare_plugin_function(monkeypatch):
    """plugin_host.capability selects the operation inside converting(); what it returns is the plugin function
    itself, which runs outside the block (its caller converts with converting() where it needs to)."""
    from netops_core.plugins.ft.read import fortios_vdom

    seen = []
    original = plugin_host.converting

    def converting():
        seen.append(True)
        return original()

    monkeypatch.setattr(plugin_host, "converting", converting)
    label = plugin_host.capability("fortios_vdom.label", "fortinet")
    assert seen == [True]
    assert label is fortios_vdom.label
    assert label(None) == {}
    assert seen == [True]


@pytest.mark.parametrize("module", ["engine", "proxy", "server", "overview.fortinet", "tables"])
def test_the_modules_import_in_a_fresh_process(module):
    done = subprocess.run([sys.executable, "-B", "-c", f"import netops_helper.{module}"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr[-2000:]


def test_shim_converts_error_raised_inside_the_returned_function(monkeypatch):
    from netops_core import api
    from netops_helper.auth import PolicyScopeError

    def reject():
        raise api.PolicyScopeError("read outside scope")

    monkeypatch.setattr(plugin_host, "capability", lambda *args, **kwargs: reject)
    invoke = plugin_host.shim({}, "sample", "fortinet")("read")
    with pytest.raises(PolicyScopeError, match="^read outside scope$"):
        invoke()
