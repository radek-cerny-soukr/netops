"""The dispatch of the Admin execution asks the family for its adapter, prompt, snapshot, kinds and limits."""

import ast
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import execute, family_ruckus, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import BudgetExhausted, Rejected
from netops_admin.fortinet_execution import certificates, exec_fortiadc, exec_fortios, exec_schema_fortios

PACKAGE = Path(execute.__file__).parent


def extreme():
    return plugin_host.xt_layer("adapter.dispatch_extreme")


def fortinet():
    return plugin_host.family_layer("fortios", "adapter.dispatch_fortinet")


def ruckus():
    return plugin_host.ru_layer("adapter.dispatch_ruckus")


def linux():
    return plugin_host.lx_layer("adapter.dispatch_linux")


def role(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_dispatch")
    return plugin_host.cisco_layer(f"adapter.family_{name}_dispatch")


# The moved definitions -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("part,owner,names", [
    ("execute_values", lambda: role("cisco"), (
        "IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS", "IOS_ENROLLMENT_RESERVE_BY_FIRMWARE",
        "IOS_ENROLLMENT_FINAL_READ_SECONDS", "IOS_ENROLLMENT_TIMER_WAITS", "IOS_ENROLLMENT_FORCED",
        "BGP_REFRESH_SENT")),
    ("execute_values", fortinet, ("FORTIOS_SYSLOG", "AUDIT_CLEAR")),
])
def test_a_constant_is_only_in_its_family(part, owner, names):
    tree = ast.parse((PACKAGE / (part + ".py")).read_text(encoding="utf-8"))
    values = {node.targets[0].id: node.value for node in tree.body
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    for name in names:
        assert hasattr(owner(), name), name
        assert name not in values and not hasattr(execute, name), name


@pytest.mark.parametrize("part,names", [
    ("execute_adapters", {"exec_exos_acl", "exec_ios_vlan", "exos_acl", "exos_save", "RUNNING_ONLY", "ruckus_users",
                          "with_table", "with_certificates", "with_profiles", "cisco_restore", "eos_maintenance"}),
    ("execute_journal", {"exos_secrets", "carries_secret", "masked", "cisco_accounts", "junos_maintenance",
                         "ZONEFLEX_KIND", "QUARANTINE_KIND", "certificates", "token_revocation"}),
])
def test_the_part_no_longer_names_what_the_family_decides(part, names):
    tree = ast.parse((PACKAGE / (part + ".py")).read_text(encoding="utf-8"))
    used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    used |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    used |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
    assert not used & names


# Adapters and kinds ----------------------------------------------------------------------------------------------------

def test_the_registered_adapters_keep_their_order_and_identity():
    from netops_core.plugins.cs.adapter import exec_ios, exec_nxos
    exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
    exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")

    assert (role("eos").adapters() == {"eos": exec_eos._target}
            and role("junos").adapters() == {"junos": exec_junos._target})
    assert dict(execute._adapters()) == {
        "eos": exec_eos, "ios": exec_ios, "iosxe": exec_ios, "nxos": exec_nxos, "junos": exec_junos,
        "ruckus": family_ruckus.execution(), "fortios": exec_fortios, "fortiadc": exec_fortiadc,
        "exos": plugin_host.xt_layer("adapter.exec_exos")}
    assert list(execute._adapters()) == [
        "eos", "ios", "iosxe", "nxos", "junos", "ruckus", "fortios", "fortiadc", "exos"]


def test_the_adapter_of_an_operation():
    from netops_core.plugins.cs.adapter import exec_ios, exec_ios_vlan

    policy = plugin_host.xt_layer("plan.exos_acl").POLICY
    assert extreme().is_policy_file("exos", policy)
    assert not extreme().is_policy_file("exos", "ports") and not extreme().is_policy_file("eos", policy)
    assert execute._adapter("exos", table=policy) is plugin_host.xt_layer("adapter.exec_exos_acl")
    assert execute._adapter("exos", table="ports") is plugin_host.xt_layer("adapter.exec_exos")
    assert [execute._adapter_key(*pair) for pair in (("exos", policy), ("exos", "ports"), ("eos", policy))] == [
        "exec_exos_acl", "exec_exos", "eos"]
    for platform in ("ios", "iosxe"):
        assert role("cisco").vlan_adapter(platform, "vlan") is execute._adapter(platform, table="vlan") is exec_ios_vlan
        assert execute._adapter(platform, table="interface") is exec_ios
    assert role("cisco").vlan_adapter("nxos", "vlan") is None
    assert execute._adapter("fortios", True) is exec_schema_fortios
    assert execute._adapter("fortios") is exec_fortios and execute._adapter("fortiadc", True) is exec_fortiadc
    assert fortinet().adapter("junos", False, {}) is None
    with pytest.raises(Rejected, match="has no plan and apply adapter"):
        execute._adapter("no-such-system")


def test_the_kinds_keep_their_order():
    assert list(execute._other_clear_kinds().items()) == [
        ("exos", "exos-clear"), ("junos", role("junos").clear_kinds()["junos"]),
        ("nxos", role("cisco").nxos_clear_kinds()["nxos"]), ("eos", "eos-clear"),
        *role("cisco").ios_clear_kinds().items()]
    assert set(role("cisco").ios_clear_kinds().values()) == {"ios-clear"}
    assert list(execute._save_kinds()) == ["eos", "exos", "nxos", *role("cisco").ios_clear_kinds()]
    assert execute._save_kinds()["exos"] == extreme().save_kinds()["exos"] == "exos-save"
    assert execute._irreversible_kinds()[-2:] == (
        *role("cisco").irreversible_kinds(), *role("junos").irreversible_kinds())
    assert role("eos")._eos_individual_kinds() is role("eos")._eos_individual_kinds()
    assert not hasattr(execute, "_eos_individual_kinds")
    assert list(execute.SAVE_PREVIEW_REQUIRED.items()) == [
        ("eos", "eos_save_preview_required"), ("nxos", "nxos_save_preview_required"),
        ("ios", "ios_save_preview_required"), ("iosxe", "ios_save_preview_required"),
        ("exos", "exos_save_preview_required")]
    assert execute.EXPIRY_ONLY_REASONS[:2] == ("enrollment self-test", "interrupted")
    assert execute.EXPIRY_ONLY_REASONS[2:] == role("cisco").EXPIRY_ONLY_REASONS


# Snapshot, prompt and save mode ----------------------------------------------------------------------------------------

class Completing:
    def __getattr__(self, name):
        if not name.startswith("with_"):
            raise AttributeError(name)
        return lambda access, text, table: (name, access, text, table)


@pytest.mark.parametrize("adapter,table,method", [
    ("fortiadc", "certificate", "with_certificates"), ("fortiadc", "pool", "with_profiles"),
    ("ruckus", "any", "with_table"), ("other", "certificate", None)])
def test_the_family_completes_the_snapshot(monkeypatch, adapter, table, method):
    from netops_admin import fortinet_execution

    adapters = {"fortiadc": Completing(), "ruckus": Completing(), "other": Completing()}
    monkeypatch.setattr(fortinet_execution, "exec_fortiadc", adapters["fortiadc"])
    monkeypatch.setattr(family_ruckus, "execution", lambda: adapters["ruckus"])
    if table == "certificate":
        table = plugin_host.exports("meta").CERTIFICATE_TABLES[0]
    access = SimpleNamespace(snapshot=lambda: "text")
    expected = "text" if method is None else (method, access, "text", table)
    assert execute._snapshot(access, adapters[adapter], table) == expected
    found = (ruckus().snapshot_method(adapters[adapter], adapters["ruckus"])
             or fortinet().snapshot_method(adapters[adapter], adapters["fortiadc"], table))
    assert found == method


def test_a_policy_file_snapshot_raises_the_role_error():
    from netops_core import api

    kind = plugin_host.xt_layer("adapter.exec_exos_acl").FileAccess

    class Refusing(kind):
        def __init__(self):
            pass

        def snapshot(self):
            raise api.AccessError("no answer", 0)

    assert extreme().is_file_access(Refusing()) and not extreme().is_file_access(object())
    with pytest.raises(AccessError, match="no answer"):
        execute._snapshot(Refusing(), object(), "policy")


@pytest.mark.parametrize("table,op,compensation,expected", [
    ("user", "create", False, dict(user_context="created", user_key="k", user_tag="tag")),
    ("user", "create", True, dict(user_context="loaded", user_key=None, user_tag="tag")),
    ("user", "delete", True, dict(user_context="created", user_key="k", user_tag="tag")),
    ("user", "update", False, dict(user_context="loaded", user_key=None, user_tag="tag")),
    ("trap", "create", False, dict(trap_tag="community")), ("other", "create", False, {})])
def test_the_unleashed_prompt(monkeypatch, table, op, compensation, expected):
    planning = family_ruckus.planning()
    table = {"user": planning.ruckus_users.TABLE, "trap": planning.management.TRAP_TABLE}.get(table, table)
    adapter = SimpleNamespace(prompt_spec=lambda hostname, **fields: (hostname, fields))
    monkeypatch.setattr(execute, "_adapter", lambda *arguments: adapter)
    monkeypatch.setattr(family_ruckus, "execution", lambda: adapter)
    plan = dict(platform="ruckus", table=table, op=op, key="k", ruckus_user_password_tag="tag",
                ruckus_community_tag="community")
    assert execute._spec(dict(hostname="lab", plan=plan), compensation=compensation) == ("lab", expected)
    assert (ruckus().prompt_fields(adapter, adapter, plan, compensation) or {}) == expected
    assert ruckus().prompt_fields(object(), adapter, plan, compensation) is None


def test_the_switch_engine_prompt_and_save_mode():
    seen = {}
    made = extreme()._exos_prompt_spec(PromptSpec=lambda **fields: seen.update(fields) or "spec",
                                       planning=SimpleNamespace(cli_error="reader"), hostname="h")
    assert made == "spec" and seen == {"error": "reader", "hostname": "h"}
    running = sorted(execute._adapters()["exos"].RUNNING_ONLY)[0]
    assert execute._exos_save_mode({"table": running}) == execute.EXOS_RUNNING_ONLY
    assert execute._exos_save_mode({"table": "no-such-table"}) == execute.EXOS_SAVED
    assert execute._exos_save_mode({"table": running, execute.EXOS_SAVE_MODE: execute.EXOS_SAVED}) == execute.EXOS_SAVED
    with pytest.raises(ValueError, match="unknown Switch Engine save mode"):
        execute._exos_save_mode({"table": running, execute.EXOS_SAVE_MODE: "other"})


# The journal -----------------------------------------------------------------------------------------------------------

def test_the_answer_of_the_device_in_the_failure():
    error = AccessError("line 1 was refused by the device: bad value", 0)
    for platform in ("exos", "ruckus"):
        assert execute._change_failure({"platform": platform, "commands": ["name x"]}, error) == (
            "AccessError after 0 lines: line 1 refused: bad value")
    for platform in ("eos", "fortios", None):
        assert execute._change_failure({"platform": platform, "commands": ["name x"]}, error) == (
            "AccessError after 0 lines")
    secret = next(line for line in ("passphrase Example-1 none", 'passphrase "Example-1"', "ro-community example")
                  if family_ruckus.execution().carries_secret(line))
    assert execute._change_failure({"platform": "ruckus", "commands": [secret]}, error).endswith(
        "line 1 carries a secret; its answer is not shown")
    assert ruckus().withholds_answer("exos", [secret]) is False
    assert extreme().redacted_answer("eos", "x") == ruckus().redacted_answer("eos", "x") == "x"


def test_the_token_evidence_is_for_the_fortios_adapter_only():
    asked = []
    ask = fortinet()._token_revocation
    ask(None, object(), {}, {}, True, exec_fortios=exec_fortios, host=lambda: asked.append("host"))
    assert asked == []
    ask(None, exec_fortios, {}, {}, True, exec_fortios=exec_fortios, host=lambda: asked.append("host"))
    assert asked == ["host"]


def test_a_running_junos_reboot_ends_under_both_locks(monkeypatch):
    kind = role("junos").irreversible_kinds()[0]
    record = {"change_id": "c", "device": "lab", "kind": kind, "status": "running"}
    dispatch = role("junos")
    assert dispatch.running_check(dict(record, kind="other"), verify_reboot=dispatch.verify_reboot) is None
    assert dispatch.running_check(dict(record, status="finished"), verify_reboot=dispatch.verify_reboot) is None
    order = []

    class Lock(nullcontext):
        def __init__(self, name):
            super().__init__()
            self.name = name

        def __enter__(self):
            order.append(self.name)

    store = SimpleNamespace(lock=lambda device: Lock("device"), operation=lambda change: record)
    device = SimpleNamespace(name="lab")
    runtime = SimpleNamespace(store=store, access_factory=object(), config=SimpleNamespace(devices={"lab": device}))
    monkeypatch.setattr(execute, "_target_lock", lambda found: Lock("target"))
    monkeypatch.setattr("netops_core.plugins.ju.adapter.family_junos_clear._verify_junos_reboot",
                        lambda *arguments, **callbacks: order.append(arguments) or "ended")
    assert execute.status_record(runtime, record) == "ended"
    assert order == ["device", "target", (runtime, device, record)]


def test_the_accounts_of_a_confirmed_cisco_change(monkeypatch):
    from netops_core.plugins.cs.plan import cisco_accounts

    calls = []
    monkeypatch.setattr(plugin_host.host().admin_accounts, "finalize", lambda *arguments: calls.append(arguments))
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"lab": "device"}))
    record = {"device": "lab", "plan": {cisco_accounts.FIELD: {}}, "cisco_after": "after"}
    finalize = role("cisco").finalize_accounts
    finalize(runtime, record, "reverted")
    finalize(runtime, {"device": "lab"}, "confirmed")
    assert calls == []
    finalize(runtime, record, "confirmed")
    assert calls == [(runtime, "device", "after")]


def budget_records():
    step = [{"step": "change_start"}]
    kinds = plugin_host.exports("fortios_scoped_actions").QUARANTINE_KIND, certificates.KIND
    assert fortinet().counted_kinds() == kinds
    assert linux().counted_kinds() == ("linux-guarded",)
    assert ruckus().counted_kinds() == (family_ruckus.ZONEFLEX_KIND,)
    counted = [{"kind": "linux-guarded"}, {"kind": family_ruckus.ZONEFLEX_KIND},
               {"fabric_engine_transaction": {"mode": "account"}}]
    counted += [{"kind": kind, "steps": step} for kind in (
        *kinds, *role("eos")._eos_individual_kinds().values(), *execute._irreversible_kinds())]
    return counted, [{"kind": kind, "steps": []} for kind in (*kinds, "other")] + [
        {"fabric_engine_transaction": {"mode": "other"}, "steps": step}]


def test_every_family_counts_its_changes():
    counted, free = budget_records()
    limits = dict(rejections_per_hour=9, journal_records=10 ** 6, changes_per_device_per_hour=1, changes_per_day=10 ** 6)
    store = SimpleNamespace(budget_now=lambda: 100.0, rejections_since=lambda moment: 0)
    runtime = SimpleNamespace(config=SimpleNamespace(limits=limits), store=store)
    device = SimpleNamespace(name="lab")
    for fields in free:
        execute._budgets(runtime, device, records=[{"device": "lab", "created_at_epoch": 99.0, **fields}])
    for fields in counted:
        with pytest.raises(BudgetExhausted, match="on this device for this hour"):
            execute._budgets(runtime, device, records=[{"device": "lab", "created_at_epoch": 99.0, **fields}])


@pytest.mark.parametrize("platform,kept", [("exos", True), ("fabric_engine", False), ("eos", False)])
def test_the_model_is_kept_for_switch_engine(monkeypatch, platform, kept):
    from netops_admin import access

    assert extreme().MODEL_PLATFORMS == ("exos",)
    monkeypatch.setattr(access, "observed_model", lambda name: "5320-16P")
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"lab": SimpleNamespace(name="lab", platform=platform)}))
    record = {"device": "lab"}
    execute._keep_model(runtime, record)
    assert (record.get("device_model") == "5320-16P") is kept
