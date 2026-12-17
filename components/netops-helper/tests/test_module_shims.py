"""The modules of the role whose code moved to the Fortinet plugin are shims (`plugin_host.shim`)."""
import subprocess
import sys

import pytest

from netops_helper import plugin_host
from netops_helper.history import kinds  # noqa: F401  (the registry import chain must be complete first)

SHIMS = {
    "fortios_vdom": ("fortinet", ["VdomRefused", "MEMBERSHIP_QUERY", "MEMBERSHIP_READS", "GLOBAL_CONTEXT", "scope",
                                  "require", "contextual", "label", "context_index", "VDOM_ADMIN_GLOBAL", "DATA_SCOPES"]),
    "fortios_bgp_paths": ("fortinet", ["QUERIES", "summarize"]),
    "switch_mclag": ("fortinet", ["MCLAG_QUERIES", "summarize", "not_supported"]),
    "triage_slb": ("fortiadc", ["TriageParseError", "MISSING_REASONS", "REQUIRED_STEPS", "parse_vs_overview"]),
}


@pytest.mark.parametrize("module", SHIMS)
def test_a_shim_has_no_code_of_its_own(module):
    import importlib
    shim = importlib.import_module(f"netops_helper.{module}")
    source = open(shim.__file__, encoding="utf-8").read()
    assert len(source.splitlines()) < 15 and "__getattr__ = plugin_host.shim(" in source


@pytest.mark.parametrize("module", SHIMS)
def test_a_shim_gives_every_name_the_module_had(module):
    import importlib
    shim = importlib.import_module(f"netops_helper.{module}")
    for name in SHIMS[module][1]:
        assert getattr(shim, name) is not None, name
        assert name in vars(shim)  # kept in the namespace: the plugin is asked once per name


def test_a_name_that_never_existed_is_an_attribute_error():
    from netops_helper import fortios_vdom
    with pytest.raises(AttributeError):
        fortios_vdom.never_existed
    assert not hasattr(fortios_vdom, "__wrapped__")


def test_the_exception_of_the_plugin_is_the_one_the_role_catches():
    from netops_helper import fortios_vdom
    with pytest.raises(fortios_vdom.VdomRefused) as refused:
        fortios_vdom.scope("Version: nothing about the VDOM")
    assert refused.value.code == "vdom_unverified"
    # The same class is raised inside the plugin and caught by the role's modules that import the shim.
    from netops_helper import engine
    assert engine.fortios_vdom.VdomRefused is fortios_vdom.VdomRefused


def test_a_function_runs_in_the_converting_block(monkeypatch):
    from netops_helper import fortios_vdom
    seen = []
    original = plugin_host.converting

    def converting():
        seen.append(True)
        return original()

    monkeypatch.setattr(plugin_host, "converting", converting)
    assert fortios_vdom.label(None) == {}
    assert seen


@pytest.mark.parametrize("module", ["fortios_vdom", "fortios_bgp_paths", "switch_mclag", "triage_slb", "engine", "proxy", "server",
                                    "overview.fortinet", "fortilink_tables"])
def test_the_modules_import_in_a_fresh_process(module):
    # A shim is read when a name is used, never while a module of the role is still being imported.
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
