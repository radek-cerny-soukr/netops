"""Admin command and changeset decisions for Arista and Juniper."""

import subprocess
import sys
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.plugins import ar, ju
from netops_core.plugins.ar.adapter import acli as eos
from netops_core.plugins.ju.adapter import acli as junos
from netops_core.profile_request import ProfileBatch, Request


@pytest.fixture
def profiles_loaded_once():
    """No role profiles are needed by the direct adapter calls."""


@pytest.fixture
def approval_off_unless_set():
    """No role approvals are used."""


@pytest.fixture
def admin_gate_warn_unless_set():
    """No role configuration is used."""


@pytest.mark.parametrize("family,platform", [("ar", "eos"), ("ju", "junos")])
def test_layer_in_isolation(family, platform):
    script = f"""
import sys
from netops_core import plugins
from netops_core.plugins import {family} as package
layer = package.module("adapter.acli")
assert layer.TRUNK_PLATFORM == "{platform}"
root = package.__name__
assert not any(name.endswith(("_cycle", ".backup_eos", ".backup_junos")) for name in sys.modules)
if "{platform}" == "eos":
    cycle = layer.cli__operate()
else:
    assert layer.cli__operate("ios") is None
    cycle = layer.cli__operate("junos")
family = package.module("adapter.family_{platform}_cli")
assert family.cycle_modules()["{platform}"] is cycle
assert cycle is package.module("adapter.{platform}_cycle")
assert tuple(cycle.TABLES) == ("port-bounce", "poe-cycle")
assert not {{"netops_admin", "netops_helper", "netops_auditor"}}.intersection(sys.modules)
assert not plugins._ROLES and not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert all(name == root or name.startswith(root + ".") for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_inactive_families_in_clean_process():
    """The formerly inactive families must now be native. Keep the original regression ID."""
    script = """
from netops_core import plugins
from netops_core.api import Family
assert tuple(package.FAMILY.value for package in plugins.PACKAGES) == ("ft", "xt", "lx", "ru", "ar", "ju", "cs")
from netops_core import registry
assert registry.native_families() == set(Family)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.mark.parametrize("op,table", [("reboot", "system"), ("update", "system-reboot")])
def test_reboot_refusal(op, table):
    with pytest.raises(api.Rejected) as caught:
        junos.changeset_model__step_input({"op": op, "table": table}, 3)
    assert caught.value.reasons == ["Junos reboot requires a standalone operation"]
    assert caught.value.reason_codes == ["changeset_step_unsupported"]
    assert caught.value.reason_details == [{"code": "changeset_step_unsupported", "index": 3}]
    assert junos.changeset_model__step_input({"op": "update", "table": "interface"}, 3) is None


@pytest.mark.parametrize("allowed,explicit", [("20", True), ("all", False), ("none", False)])
def test_eos_trunk_uses_numeric_members(allowed, explicit):
    numbers = Mock(side_effect=[{20, 40}, {20}])
    result = eos.changeset_model__check_trunk_addition(
        {"40"}, {"allowed-vlans": "20,40"}, {"allowed-vlans": allowed},
        vlan_numbers=numbers, unrelated=set.isdisjoint)
    assert result == ({40}, {20, 40}, {20}, explicit)
    assert [call.args for call in numbers.call_args_list] == [("20,40",), (allowed,)]


@pytest.mark.parametrize("kind,unsupported,explicit", [
    ("interface", False, True), ("group", False, False), ("interface", True, False),
])
def test_junos_trunk_requires_explicit_owners(monkeypatch, kind, unsupported, explicit):
    load = Mock()
    load.return_value.owners.return_value = None, {"members": SimpleNamespace(kind=kind)}, unsupported
    monkeypatch.setattr(ju.module("plan.junos"), "load", load)
    vlans = [{"predicted": {"after": {"name": "blue"}}}]
    port = {"table": "vlan-membership", "key": "port"}
    args = ({"trunk-vlans": "red"}, {"firmware": "release"}, port, "snapshot")
    check = junos.changeset_model__check_trunk_addition
    assert check(vlans, {"trunk-vlans": "red"}, *args, unrelated=set.isdisjoint) is None
    load.assert_not_called()
    result = check(vlans, {"trunk-vlans": "red blue"}, *args, unrelated=set.isdisjoint)
    assert result == ({"blue"}, {"blue", "red"}, {"red"}, explicit)
    load.assert_called_once_with("snapshot", "release")
    load.return_value.owners.assert_called_once_with("vlan-membership", "port")


def test_eos_backup_and_unseal(monkeypatch):
    module = ar.module("adapter.backup_eos")
    run, unseal = Mock(), Mock()
    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "unseal", unseal)
    args = SimpleNamespace(command="backup-eos", host="target", port=22, login="user", ssh_host_key="pin",
                           directory="destination", keep=7, confirm=None)
    assert eos.cli__main(args) is run.return_value
    run.assert_called_once_with("target", 22, "user", "pin", "destination", 7, None)
    args = SimpleNamespace(command="backup-unseal", platform="ios", input="source", output="output")
    assert eos.cli__main(args) is None
    args.platform = "eos"
    assert eos.cli__main(args) is unseal.return_value
    unseal.assert_called_once_with("source", "output")


def test_junos_rescue_unseal_and_restore(monkeypatch):
    module = ju.module("adapter.backup_junos")
    run, unseal, restore = Mock(), Mock(), Mock()
    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "unseal", unseal)
    monkeypatch.setattr(module, "restore", restore)
    services = dict(scan=Mock(), run_command=Mock(), open_session=Mock(), monotonic=Mock())
    args = SimpleNamespace(command="backup-junos", host="target", port=22, login="user", ssh_sha256="pin",
                           directory="destination", keep=7, confirm=None, rescue=True, input="source",
                           output="output", minutes=5)
    assert junos.cli__main(args, **services) is run.return_value
    run.assert_called_once_with("target", 22, "user", "pin", "destination", 7, None, rescue=True,
                                scan=services["scan"], run_command=services["run_command"])
    args.command = "backup-junos-unseal"
    assert junos.cli__main(args, **services) is unseal.return_value
    unseal.assert_called_once_with("source", "output")
    args.command = "restore-junos"
    assert junos.cli__main(args, **services) is restore.return_value
    restore.assert_called_once_with("target", 22, "user", "pin", "source", 5, None, **services)
    args.command = "backup-ios"
    assert junos.cli__main(args, **services) is None


@pytest.mark.parametrize("package,os", [(ar, "arista_eos"), (ju, "juniper_junos")])
def test_only_batch_update_accepts_a_profile_batch(package, os):
    caps = list(package.module("adapter.bindings").admin(os))
    assert [c.operation for c in caps if "batch" in c.operation] == ["batch:update"]
    item = Request(None, "vlan", "update", "20", {}, "reason", "request", "request1")
    batch = ProfileBatch(None, "batch", "update", "batch", (item,), "reason", "request", "request2")
    for name, valid, wrong in (("batch:update", batch, item), ("vlan:update", item, batch)):
        handler = next(c.handler for c in caps if c.operation == name)
        host = Mock()
        context = api.OperationContext(Operation(Role.ADMIN, os, name), host)
        resources = api.PluginResources("target", services=context)
        for request in (replace(wrong, table=valid.table), replace(valid, table="other"), replace(valid, op="delete")):
            with pytest.raises(api.MissingOperation):
                handler(resources, api.Preview(request))
        assert not host.mock_calls
        assert handler(resources, api.Preview(valid)) is host.execute.preview.return_value
        host.execute.preview.assert_called_once_with(None, "target", valid, allow_lab=False)
