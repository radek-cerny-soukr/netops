"""Undo decisions and the native EOS and Junos registrations."""

import subprocess
import sys
from unittest.mock import Mock

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ar.adapter import aback as eos
from netops_core.plugins.ju.adapter import aback as junos, family_junos_undo


@pytest.fixture
def profiles_loaded_once():
    """The isolated adapter needs no profile loader."""


@pytest.fixture
def approval_off_unless_set():
    """The isolated adapter needs no approval store."""


@pytest.fixture
def admin_gate_warn_unless_set():
    """The isolated adapter needs no Admin configuration."""


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_layer_in_isolation(family):
    script = f"""
import sys
from netops_core import plugins
from netops_core.plugins.{family}.adapter import aback
if "{family}" == "ar":
    assert aback.execute_undo__undo_request({{}}, save_kinds=lambda: ()) is None
    plan = {{"table": "account-ssh-key", "slot": True, "op": "update"}}
    assert aback.execute_undo__undo_request(plan, account_password=lambda plan: False, account_field="slot")
else:
    assert aback.execute_values__JUNOS_FAILOVER_KIND == "junos-cluster-failover"
assert not {{"netops_admin", "netops_helper", "netops_auditor"}}.intersection(sys.modules)
assert not plugins._ROLES and not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert all(name.split(".")[2] == "{family}" for name in sys.modules if name.startswith("netops_core.plugins."))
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


@pytest.mark.parametrize("kind", ["eos-save", "nxos-save", "ios-save"])
def test_save_refusal(kind):
    kinds = Mock(return_value=("nxos-save", "ios-save"))
    with pytest.raises(Rejected) as caught:
        eos.execute_undo__undo_request({"kind": kind}, save_kinds=kinds)
    kinds.assert_called_once_with()
    assert caught.value.reasons == ["Saving overwrites startup-config. Admin has no undo for this operation."]
    assert caught.value.reason_codes == ["undo_not_applicable"]


def test_missing_record_and_unrelated_kind():
    kinds = Mock(return_value=())
    assert eos.execute_undo__undo_request(None, save_kinds=kinds) is None
    kinds.assert_not_called()
    assert eos.execute_undo__undo_request({"kind": "exos-save"}, save_kinds=kinds) is None
    kinds.assert_called_once_with()


@pytest.mark.parametrize(("plan", "refused"), [
    ({"table": "account-ssh-key", "slot": True, "op": "update"}, True),
    ({"table": "account-ssh-key", "slot": True, "op": "create"}, False),
    ({"table": "account-ssh-key"}, False),
    ({"table": "interface", "slot": True}, False),
])
def test_account_field_and_creation(plan, refused):
    password = Mock(return_value=False)
    assert eos.execute_undo__undo_request(plan, account_password=password, account_field="slot") is refused
    password.assert_called_once_with(plan)


@pytest.mark.parametrize("op", ["create", "update"])
def test_cisco_account_short_circuits_the_eos_check(op):
    plan = {"op": op}
    assert eos.execute_undo__undo_request(plan, account_password=lambda value: value is plan) is (op != "create")


def test_junos_journal_kind_and_failover_refusal():
    kind = junos.execute_values__JUNOS_FAILOVER_KIND
    assert kind == "junos-cluster-failover"
    assert family_junos_undo.refuse_failover({"kind": "other"}, failover_kind=kind) is None
    with pytest.raises(Rejected) as caught:
        family_junos_undo.refuse_failover({"kind": kind}, failover_kind=kind)
    assert caught.value.reason_codes == ["undo_not_applicable"]
    assert caught.value.reasons == [
        "Review the redundancy group and reset its manual override through dedicated management."]
