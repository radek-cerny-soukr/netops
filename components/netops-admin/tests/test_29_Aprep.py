"""Preparation decisions independent of Admin startup and plugin registration."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api
from netops_core.domain import Role
from netops_core.host import ConvertingObject
from netops_core.plugins.ar import adapter as ar_adapter, plan as ar_plan
from netops_core.plugins.ar.adapter import aprep as ar
from netops_core.plugins.ju import adapter as ju_adapter, plan as ju_plan
from netops_core.plugins.ju.adapter import aprep as ju


# Direct layer tests need neither the role's approval overrides nor its profile cache.
@pytest.fixture
def approval_off_unless_set():
    """Leave approval settings untouched."""


@pytest.fixture
def profiles_loaded_once():
    """Do not initialize the role registry for an isolated plugin."""


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_layer_isolated(family):
    script = f"""
import importlib
import sys
from netops_core import plugins
layer = importlib.import_module("netops_core.plugins.{family}.adapter.aprep")
assert callable(layer.execute_prepare__prepared)
assert not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert not plugins._ROLES
assert not any(name.startswith("netops.") for name in sys.modules)
assert not {{"netops_helper", "netops_admin", "netops_auditor"}}.intersection(sys.modules)
assert all(name.split(".")[2] == "{family}" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


def steps(preparation, platform, adapter):
    execution = SimpleNamespace(adapters=lambda: {platform: adapter}, as_api=lambda access: access)
    return ConvertingObject(preparation, lambda exc: exc, role=Role.ADMIN,
                            host=lambda: SimpleNamespace(execute=execution))


@pytest.mark.parametrize("platform, transaction, individual", [
    ("eos", False, True), ("eos", True, False), ("ios", False, False),
])
def test_changeset_refusal_precedes_access(monkeypatch, platform, transaction, individual):
    events = Mock()
    monkeypatch.setattr(ar.family_eos_prepare.family_eos_dispatch, "_eos_individual_kinds", lambda: {"boot": "boot"})
    args = api.Preview(SimpleNamespace(table="boot"), runtime=None)
    assert args.runtime is None and args.allow_lab is False
    with pytest.raises(TypeError):
        api.Preview(args.request, False, None)
    prepared = ar.execute_prepare__prepared(events, SimpleNamespace(platform=platform), args.request, transaction)
    assert prepared.individual is individual
    if individual:
        with pytest.raises(api.Rejected) as refused:
            ar.family_eos_prepare.refuse_changeset(prepared.individual, True)
        assert refused.value.reason_codes == ["changeset_step_not_returnable"]
        assert refused.value.reasons == ["EOS maintenance requires an individual operation"]
    else:
        ar.family_eos_prepare.refuse_changeset(prepared.individual, True)
    assert not events.mock_calls


@pytest.mark.parametrize("table", ["boot", "restore"])
def test_individual_plan_reads_only_the_required_baseline(monkeypatch, table):
    events = Mock()
    events.prepare_restore.return_value = ({"table": table}, "predicted")
    events.prepare_boot.return_value = {"table": table}
    events.baseline.return_value = {}
    events.inventory.return_value = ["operator"]
    maintenance = SimpleNamespace(BOOT_TABLE="boot", RESTORE_TABLE="restore", KINDS={"boot": 1, "restore": 2},
                                  prepare_restore=events.prepare_restore, prepare_boot=events.prepare_boot)
    monkeypatch.setattr(ar_adapter, "eos_maintenance", maintenance, raising=False)
    monkeypatch.setattr(ar_plan, "eos_snmp_user", SimpleNamespace(TABLE="user", KIND="user"), raising=False)
    monkeypatch.setattr(ar.family_eos_prepare.family_eos_dispatch, "_eos_individual_kinds", lambda: maintenance.KINDS)
    device, asked = SimpleNamespace(platform="eos", name="switch"), SimpleNamespace(table=table)
    adapter = object()
    prepared = steps(ar.execute_prepare__prepared(adapter, device, asked, False), "eos", adapter)
    assert prepared.individual and prepared.owns() and prepared.clears_runtime()
    assert prepared.leftover_codes() == ["eos_config_session_pending"]
    plan, predicted = prepared.individual_plan(None, None, device, asked, "before",
                                               baseline_document=events.baseline, inventory=events.inventory)
    assert plan == {"table": table}
    if table == "restore":
        assert predicted == "predicted"
        assert events.mock_calls == [call.baseline("switch"), call.inventory(device, {}),
                                     call.prepare_restore(None, device, asked, "before", ["operator"])]
    else:
        assert predicted is None
        assert events.mock_calls == [call.prepare_boot(None, device, asked, "before")]


def test_clear_selection_is_lazy_and_batch_uses_only_the_own_snapshot():
    clear = Mock()
    targets = ju.execute_prepare__clear_target(clear)
    assert targets == {"junos": clear}
    clear.assert_not_called()
    adapter = object()
    for current, owned in ((adapter, True), (object(), False)):
        prepared = steps(ju.execute_prepare__prepared(current, object()), "junos", adapter)
        assert prepared.checks_clear() is owned
        assert prepared.batch_options("before") == ({"baseline_text": "before"} if owned else {})


def test_restart_refusal_does_not_dispatch(monkeypatch):
    events = Mock()
    target = SimpleNamespace()
    events.observe.return_value = ("observed", None)
    events.build.return_value = {"prechecks": []}
    events.prechecks.side_effect = api.Rejected(["pending"], reason_codes=["junos_reboot_scope"])
    maintenance = SimpleNamespace(Target=type(target), observe=events.observe, prechecks=events.prechecks)
    monkeypatch.setattr(ju_adapter, "junos_maintenance", maintenance, raising=False)
    prepared = steps(ju.execute_prepare__prepared(None, target), "junos", None)
    assert prepared.restarts()
    with pytest.raises(api.Rejected) as refused:
        prepared.restart_plan(events.access, "device", "request", "before", "spec", build_clear_plan=events.build)
    assert refused.value.reason_codes == ["junos_reboot_scope"]
    assert events.mock_calls == [call.observe(events.access), call.build("device", "before", "request", target, "observed"),
                                 call.prechecks(events.access, "before", "spec")]


@pytest.mark.parametrize("applying", [False, True])
def test_bind_before_digest_only_for_authorized_table(monkeypatch, applying):
    events = Mock()
    events.key.return_value = object()
    events.digest.return_value = "bound"
    monkeypatch.setattr(ju_plan, "junos_aaa", SimpleNamespace(TARGETS={"aaa"}, bind=events.bind), raising=False)
    prepared = ju.execute_prepare__prepared(None, None)
    device = SimpleNamespace(platform="junos")
    plan = {"plan_sha256": "initial"}
    for table in ("interface", "aaa"):
        asked = SimpleNamespace(table=table)
        prepared.bind_authorization(device, events.access, plan, asked, "before", None, applying=applying,
                                    secret_tag_key=events.key, plan_digest=events.digest)
        if table == "interface":
            assert not events.mock_calls and plan == {"plan_sha256": "initial"}
    assert events.mock_calls == [call.key(), call.bind(events.access, events.key.return_value, plan, asked, "before",
                                                      None, applying=applying), call.digest(plan)]
    assert plan["plan_sha256"] == "bound"


def test_save_reads_the_diff_without_writing(monkeypatch):
    events = Mock()
    monkeypatch.setattr(ar_adapter, "eos_save", SimpleNamespace(read_diff=events.read_diff), raising=False)
    monkeypatch.setattr(ar.family_eos_prepare.family_eos_dispatch, "_eos_individual_kinds", lambda: {})
    device = SimpleNamespace(platform="eos")
    prepared = ar.execute_prepare__prepared(object(), device, SimpleNamespace(table="save"), False)
    assert not prepared.individual
    assert prepared.read_save_diff(events.access, device, "before") is events.read_diff.return_value
    assert events.mock_calls == [call.read_diff(events.access)]
