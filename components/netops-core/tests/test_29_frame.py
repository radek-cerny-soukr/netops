"""Arista and Juniper package boundaries and shared handler requests."""

import importlib
import subprocess
import sys
from dataclasses import fields, FrozenInstanceError, replace

import pytest

from netops_core import api, plugins, registry
from netops_core.api import Family
from netops_core.domain import Role

LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")


@pytest.mark.parametrize(("name", "family"), [("ar", Family.ARISTA), ("ju", Family.JUNIPER)])
def test_package_and_layers_import_in_isolation(name, family):
    assert family.value == name
    script = f"""
import importlib
import sys
from netops_core import plugins
from netops_core.api import Family

root = "netops_core.plugins.{name}"
package = importlib.import_module(root)
assert package.FAMILY is Family.{family.name}
assert package.LAYERS == {LAYERS!r}
for layer in package.LAYERS:
    importlib.import_module(root + "." + layer)
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {{"netops_helper", "netops_auditor", "netops_admin"}}.intersection(sys.modules)
assert {{m for m in sys.modules if m.startswith("netops_core.plugins.")}} == {{
    root, *(root + "." + layer for layer in package.LAYERS)
}}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("family", [Family.ARISTA, Family.JUNIPER])
def test_unlisted_modules_are_rejected(family):
    package = importlib.import_module(f"netops_core.plugins.{family.value}")
    for name in ("", "read.missing", "read..identity", "netops_core.plugins.xt.read.edp"):
        with pytest.raises(KeyError) as error:
            package.module(name)
        assert error.value.args == ((family, name),)


@pytest.mark.parametrize(("family", "helper", "auditor", "admin"), [
    (Family.ARISTA, "arista_eos", "arista-eos", "eos"),
    (Family.JUNIPER, "juniper_junos", "juniper-junos", "junos"),
    (Family.JUNIPER, "juniper_junos_els", "juniper-junos", None),
])
def test_an_imported_package_outside_the_fixed_list_stays_adapted(monkeypatch, family, helper, auditor, admin):
    importlib.import_module(f"netops_core.plugins.{family.value}")
    monkeypatch.setitem(vars(plugins), "PACKAGES", ())
    assert family not in registry.native_families()
    assert registry.role_family(helper, Role.HELPER) is None
    assert registry.role_family(auditor, Role.AUDITOR) is None
    if admin is not None:
        assert registry.role_family(admin, Role.ADMIN) is None
    with pytest.raises(KeyError):
        registry.role_family("unknown", Role.HELPER)
    with pytest.raises(KeyError):
        registry.layer(family, "read.missing")


@pytest.mark.parametrize("request_data", [
    api.Slots(), api.ReadDisclosure("query", "output"), api.RuleRequest("tree"),
    api.AuditDisclosure({}, "field", "value"), api.AdminDisclosure("document"),
    api.Plan(b"snapshot", object()), api.Preview(object()), api.Apply(object()), api.Undo("change", "reason"),
])
def test_request_data_is_frozen_slotted_and_private(request_data):
    assert not hasattr(request_data, "__dict__")
    assert repr(request_data) == object.__repr__(request_data)
    for member in fields(request_data):
        with pytest.raises(FrozenInstanceError):
            setattr(request_data, member.name, None)


def test_request_defaults_and_runtime_binding():
    assert api.RuleRequest(object()).argument is None
    request = object()
    plan = api.Plan(b"", request)
    assert plan.options == {} and plan.options is not api.Plan(b"", request).options
    undo = api.Undo("change", "reason")
    assert not undo.apply and not undo.issue and undo.endpoint_impact is None
    assert undo.expected_plan_sha256 is api.Apply(request).expected_plan_sha256 is None
    runtime = object()
    for call in (api.Preview(request), api.Apply(request), undo):
        assert call.runtime is None and not call.allow_lab
        bound = replace(call, runtime=runtime)
        assert bound == call and bound.runtime is runtime
        assert next(f for f in fields(call) if f.name == "runtime").kw_only
