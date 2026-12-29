"""The Cisco, EOS and Junos branches of execute_prepare live in the family_*_prepare modules of the Admin; the shared
steps ask them at the place of each former branch."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import engine, errors, execute, execute_prepare, plugin_host
from netops_admin.access import AccessError
from netops_core.host import role_callback
from netops_core.plugins.ar.adapter import eos_maintenance, eos_save
from netops_core.plugins.cs.adapter import aprep, cisco_maintenance, cisco_restore, exec_ios, exec_nxos
from netops_core.plugins.cs.adapter import family_cisco_operations, ios_save, nxos_clear
from netops_core.plugins.cs.plan import cisco_accounts, cisco_bgp_profiles, cisco_capture_profiles, cisco_routing
from netops_core.plugins.cs.plan import cisco_snmp_vacm, ios, nxos
from netops_core.plugins.ju.plan import junos_aaa

cisco = plugin_host.cisco_layer("adapter.family_cisco_prepare")

eos_clear = plugin_host.family_layer("eos", "adapter.eos_clear")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
eos = plugin_host.family_layer("eos", "adapter.family_eos_prepare")
junos = plugin_host.family_layer("junos", "adapter.family_junos_prepare")
junos_clear = plugin_host.family_layer("junos", "adapter.junos_clear")
junos_maintenance = plugin_host.family_layer("junos", "adapter.junos_maintenance")

SOURCE = Path(execute_prepare.__file__)


def request(table="interface", op="update", key="x", changes=None, **more):
    return SimpleNamespace(table=table, op=op, key=key, changes=changes or {}, **more)


def device(platform, **more):
    return SimpleNamespace(platform=platform, name="lab", firmware=None, protected={}, **more)


def facts(adapter, platform, asked, *, transaction=False, batch=False):
    return cisco.facts(adapter, device(platform), asked, transaction=transaction, batch=batch,
                       saving=asked.op == "save")


def code(refused):
    return refused.value.reason_codes[0]


def test_the_shared_steps_name_no_adapter_or_module_of_these_families():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names
                if (node.module, alias.name, alias.asname) != ("netops_admin.plugin_host", "cisco_steps", "_steps")}
    # Follow the wireless table lookup through the preparation layer.
    assignment, = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                   and ast.unparse(node.targets[0]) == "cs"]
    assert ast.unparse(assignment.value.func) == "_steps"
    assert ast.unparse(assignment.value.args[0].func) == (
        "plugin_host.cisco_layer('adapter.aprep').execute_prepare___prepared")
    assert any(isinstance(node, ast.Call) and ast.unparse(node) == "cs.channel_access(access)"
               for node in ast.walk(tree))
    layer = ast.parse(Path(aprep.__file__).read_text(encoding="utf-8"))
    hook = next(node for node in layer.body if getattr(node, "name", None) == "execute_prepare___prepared")
    owner = hook.body[-1].value.func.id
    steps = next(node for node in layer.body if getattr(node, "name", None) == owner)
    channel = next(node for node in steps.body if getattr(node, "name", None) == "channel_access")
    assert ast.unparse(channel.body[-1].value.func) == "iosxe_wlc_profiles.channel_access"
    imported.update(alias.name for node in ast.walk(channel) if isinstance(node, ast.ImportFrom) for alias in node.names)
    assert {name for name in imported if name.startswith(("cisco", "eos", "exec_", "ios", "junos", "nxos"))} == {
        "exec_fortios", "exec_fortiadc", "iosxe_wlc_profiles"}
    literals = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)}
    assert not literals & {"ios", "iosxe", "nxos", "eos"}


@pytest.mark.parametrize("name", ["_refuse_stale_ios_enrollment", "_cisco_bgp_prechecks"])
def test_the_former_names_are_only_in_the_family(name):
    assert callable(getattr(cisco, name))
    assert not hasattr(execute, name) and not hasattr(execute_prepare, name)


# The preflight --------------------------------------------------------------------------

class Timer:
    """The access of a device whose revert timer answers as given."""

    def __init__(self):
        self.opened = 0

    def __call__(self, _device):
        self.opened += 1
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        return False


def probe(**more):
    return {"kind": "enrollment", "safeguard": {"verified": True}, "plan": {"platform": "ios"}, **more}


def test_an_earlier_enrollment_is_looked_up_only_for_a_verified_probe_of_the_platform(monkeypatch):
    access = Timer()
    runtime = SimpleNamespace(access_factory=access)
    answers = iter((AccessError("unreadable"), None, "timer"))

    def pending(_access, _record):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(exec_ios, "enrollment_pending_timer", pending)
    others = (None, probe(kind="change"), probe(safeguard=None), probe(plan={"platform": "eos"}))
    cisco._refuse_stale_ios_enrollment(runtime, device("ios"), others)
    assert access.opened == 0
    cisco._refuse_stale_ios_enrollment(runtime, device("ios"), (probe(), probe()))
    assert access.opened == 1
    with pytest.raises(errors.Rejected) as refused:
        cisco.refuse_running_enrollment(True, runtime, device("ios"), [probe()])
    assert code(refused) == "enrollment_stale_own_timer"
    cisco.refuse_running_enrollment(False, runtime, device("ios"), [probe()])


def test_only_an_ios_enrollment_looks_for_the_blocking_operation():
    assert cisco.blocking_change(True, {"change_id": "a"}) == "a"
    assert not cisco.blocking_change(True, {}) and not cisco.blocking_change(False, {"change_id": "a"})
    assert cisco.enrolls_ios(exec_ios, True)
    assert not cisco.enrolls_ios(exec_ios, False) and not cisco.enrolls_ios(exec_nxos, True)


# The clear target and the request -------------------------------------------------------

@pytest.mark.parametrize("platform,asked,kind", [
    ("ios", request("port-counters", "clear", "GigabitEthernet0/1"), ios.ClearTarget),
    ("iosxe", request("port-counters", "clear", "GigabitEthernet0/1"), ios.ClearTarget),
    ("nxos", request("port-counters", "clear", "Ethernet1/1"), nxos_clear.Target),
    ("eos", request(eos_clear.COUNTERS, "clear", "Ethernet1"), eos_clear.Target),
    ("ios", request(cisco_bgp_profiles.REFRESH, "clear", "192.0.2.1", {"mode": "soft-in"}),
     cisco_bgp_profiles.RefreshTarget),
    ("junos", request(junos_maintenance.TABLE, "reboot", junos_maintenance.TABLE,
                      endpoint_impact=junos_maintenance.TABLE), junos_maintenance.Target),
    ("junos", request("chassis-cluster", "failover", "1", {"node": 0}), junos_clear.ClearTarget),
])
def test_every_family_gives_its_clear_target(platform, asked, kind):
    assert type(execute._clear_target(platform, asked)) is kind


def test_a_capture_and_a_restart_are_refused_on_another_platform():
    with pytest.raises(errors.Rejected) as refused:
        execute._clear_target("eos", request(cisco_capture_profiles.EPC, "clear"))
    assert code(refused) == "capture_scope"
    with pytest.raises(errors.Rejected) as refused:
        execute._clear_target("ios", request(junos_maintenance.TABLE, "reboot"))
    assert code(refused) == "action_unsupported"


def test_the_facts_of_a_cisco_request():
    service = sorted(ios.ios_services.TABLES)[0]
    none = cisco.Facts(False, False, False, False, False)
    assert facts(exec_eos, "eos", request()) == none and facts(exec_ios, "ios", request()) == none
    assert facts(exec_ios, "ios", request(op="checkpoint")).action
    assert facts(exec_ios, "ios", request(op="save")) == cisco.Facts(False, True, False, False, False)
    assert facts(exec_ios, "iosxe", request(op="save")) == cisco.Facts(False, True, False, False, False)
    assert facts(exec_ios, "ios", request(service)) == cisco.Facts(False, True, False, False, False)
    assert facts(exec_ios, "iosxe", request(service)) == cisco.Facts(False, True, True, False, False)
    batch = request("batch", "batch", changes=[request(), request(service)])
    assert facts(exec_ios, "iosxe", batch, batch=True).xe_service
    assert not facts(exec_ios, "ios", batch, batch=True).xe_service
    assert facts(exec_ios, "iosxe", request(engine.cisco_snmp_profile.USER)).snmp_user
    assert facts(exec_nxos, "nxos", request(cisco_accounts.USER)).identity_change
    assert facts(exec_eos, "eos", request("interface", "checkpoint"), transaction=True) == none


def test_an_individual_operation_is_refused_in_a_changeset():
    boot = request(eos_maintenance.BOOT_TABLE)
    assert eos.is_individual(device("eos"), boot, False)
    assert not eos.is_individual(device("eos"), boot, True) and not eos.is_individual(device("ios"), boot, False)
    assert not eos.is_individual(device("eos"), request(), False)
    user = facts(exec_ios, "ios", request(engine.cisco_snmp_profile.USER))
    account = facts(exec_nxos, "nxos", request(cisco_accounts.USER))
    authentication = request(sorted(junos_aaa.TABLES)[0])
    for refuse in (lambda shared: eos.refuse_changeset(True, shared),
                   lambda shared: cisco.refuse_changeset(user, shared),
                   lambda shared: cisco.refuse_changeset(account, shared),
                   lambda shared: junos.refuse_changeset(device("junos"), authentication, False, shared)):
        refuse(False)
        with pytest.raises(errors.Rejected) as refused:
            refuse(True)
        assert code(refused) == "changeset_step_not_returnable"
    eos.refuse_changeset(False, True)
    cisco.refuse_changeset(facts(exec_ios, "ios", request()), True)
    junos.refuse_changeset(device("junos"), authentication, True, True)
    junos.refuse_changeset(device("junos"), request(), False, True)
    junos.refuse_changeset(device("eos"), authentication, False, True)


# The reads before the plan --------------------------------------------------------------

def test_the_codes_of_an_earlier_safeguard():
    codes = {adapter: cisco.leftover_codes(adapter) or eos.leftover_codes(adapter)
             for adapter in (exec_ios, exec_nxos, exec_eos, exec_junos)}
    assert codes == {exec_ios: ["rollback_timer_pending"], exec_nxos: None,
                     exec_eos: ["eos_config_session_pending"], exec_junos: None}


def test_the_options_of_the_prechecks(monkeypatch):
    service = request(sorted(ios.ios_services.TABLES)[0])
    options = cisco.precheck_options
    assert options(facts(exec_ios, "iosxe", service), exec_ios, device("iosxe"), service, None) == {
        "allow_unsaved": True}
    assert options(facts(exec_ios, "ios", service), exec_ios, device("ios"), service, None) is None
    user = request(engine.cisco_snmp_profile.USER)
    for adapter, platform in ((exec_ios, "ios"), (exec_ios, "iosxe"), (exec_nxos, "nxos")):
        assert options(facts(adapter, platform, user), adapter, device(platform), user, None) == {"untimed": True}
    monkeypatch.setattr(plugin_host.host().oneshot, "kind", lambda profile, platform: "oneshot")
    port, action = request(), sorted(execute.CYCLE_KINDS)[0]
    plain = facts(exec_ios, "ios", port)
    assert options(plain, exec_ios, device("ios"), port, action) == {"port_action": True}
    assert options(plain, exec_ios, device("ios"), port, None) is None
    assert options(plain, exec_nxos, device("nxos"), port, action) is None
    assert junos.checks_clear(exec_junos, object()) and not junos.checks_clear(exec_junos, None)
    assert not junos.checks_clear(exec_ios, object())
    assert junos.restarts(junos_maintenance.Target()) and not junos.restarts(None)


def test_an_unreadable_ios_snapshot_names_the_operation():
    save, port = facts(exec_ios, "ios", request(op="save")), facts(exec_ios, "ios", request())
    service = facts(exec_ios, "ios", request(sorted(ios.ios_services.TABLES)[0]))
    unreadable = SimpleNamespace(category="incomplete")
    for known, saving, expected in ((save, True, ios_save.UNREADABLE), (service, False, "ios_service_read_unreadable")):
        with pytest.raises(errors.Rejected) as refused:
            cisco.refuse_snapshot(known, saving, unreadable)
        assert code(refused) == expected
        cisco.refuse_snapshot(known, saving, SimpleNamespace(category=errors.SNAPSHOT_FIRMWARE_MISMATCH))
    cisco.refuse_snapshot(port, False, unreadable)


@pytest.mark.parametrize("adapter,platform,asked,error,expected", [
    (exec_nxos, "nxos", request(op="save"), AccessError("read timed out"), "nxos_save_read_timeout"),
    (exec_nxos, "nxos", request(sorted(nxos.SERVICE_TABLES)[0]), AccessError("read timed out"),
     "nxos_service_read_timeout"),
    (exec_nxos, "nxos", request(), AccessError("read timed out"), None),
    (exec_ios, "ios", request(sorted(ios.DHCP_TABLES)[0]), TimeoutError(), "ios_dhcp_read_timeout"),
    (exec_ios, "ios", request(op="save"), AccessError("timed out"), ios_save.TIMEOUT),
    (exec_ios, "ios", request(op="save"), AccessError("closed"), ios_save.UNREADABLE),
    (exec_ios, "ios", request(sorted(ios.ios_services.TABLES)[0]), AccessError("timed out"),
     "ios_service_read_timeout"),
    (exec_ios, "ios", request(sorted(ios.ios_services.TABLES)[0]), AccessError("closed"),
     "ios_service_read_unreadable"),
    (exec_ios, "ios", request("port-counters", "clear"), AccessError("timed out"), "clear_read_timeout"),
    (exec_ios, "ios", request("port-counters", "clear"), OSError("closed"), None),
    (exec_ios, "ios", request(), AccessError("timed out"), None),
    (exec_eos, "eos", request(), AccessError("timed out"), None),
], ids=lambda value: "netops_admin.exec_eos" if value is exec_eos else None)
def test_a_failed_cisco_read_has_the_reason_of_its_operation(adapter, platform, asked, error, expected):
    target = SimpleNamespace(table=asked.table) if asked.op == "clear" else None
    refused = cisco.read_refusal(facts(adapter, platform, asked), adapter, asked, error, transaction=False,
                                 saving=asked.op == "save", clear_target=target)
    assert (refused and refused.reason_codes[0]) == expected


def test_a_failed_read_of_a_junos_administrative_profile():
    table = sorted(engine.junos.ADMIN_PROFILES)[0]
    with pytest.raises(errors.Rejected) as refused:
        junos.refuse_read(exec_junos, request(table), TimeoutError())
    assert code(refused) == "junos_profile_read_timeout"
    junos.refuse_read(exec_junos, request(table), ValueError())
    junos.refuse_read(exec_junos, request("no-such-table"), TimeoutError())
    junos.refuse_read(exec_eos, request(table), TimeoutError())


# The plan -------------------------------------------------------------------------------

def test_an_upgrade_predicts_no_configuration(monkeypatch):
    monkeypatch.setattr(cisco_maintenance, "upgrade_plan",
                        lambda *arguments: ("before", "after", ["note"], ["command"]))
    monkeypatch.setattr(cisco_restore, "configuration_digest", lambda *arguments: "digest")
    monkeypatch.setattr(family_cisco_operations, "build_cisco_action_plan", lambda *arguments, **more: (arguments[1:], more))
    target = SimpleNamespace(platform="ios", firmware="15.9")
    plan, text = cisco.action_plan(None, target, request(op="upgrade"), "running")
    assert text is None
    assert plan == (("15.9", request(op="upgrade"), "before", "after", ["note"], ["command"], "digest"),
                    {"recovery": None})


@pytest.mark.parametrize("platform,adapter", [("nxos", exec_nxos), ("ios", exec_ios)])
@pytest.mark.parametrize("state,passes", [
    ({"state": "established", "refresh-capable": True, "queues-empty": True}, True),
    ({"state": "idle", "refresh-capable": True, "queues-empty": True}, False),
    ({"state": "established", "refresh-capable": False, "queues-empty": True}, False),
    ({"state": "established", "refresh-capable": True, "queues-empty": False}, False),
])
def test_a_bgp_refresh_needs_an_established_idle_session(monkeypatch, platform, adapter, state, passes):
    checked = []
    monkeypatch.setattr(plugin_host.host().engine, "adapter_for",
                        lambda name: SimpleNamespace(load=lambda text, firmware: text, short_name=str))
    monkeypatch.setattr(cisco_bgp_profiles, "refresh_before", lambda *arguments: "port")
    monkeypatch.setattr(cisco_routing, "protected_interfaces", lambda *arguments: None)
    monkeypatch.setattr(adapter, "routing_management", lambda *arguments: checked.append(platform))
    monkeypatch.setattr(cisco_bgp_profiles, "refresh_read", lambda access, target: state)
    arguments = (None, device(platform), None, request(endpoint_impact="x"), "text")
    if passes:
        assert cisco._cisco_bgp_prechecks(*arguments) is state
    else:
        with pytest.raises(errors.Rejected):
            cisco._cisco_bgp_prechecks(*arguments)
    assert checked == [platform]


def test_a_save_reads_the_difference_of_its_adapter(monkeypatch):
    monkeypatch.setattr(ios_save, "read", lambda access, firmware, text: ("ios", firmware, text))
    monkeypatch.setattr(exec_nxos, "read_save_diff", lambda access: "nxos")
    monkeypatch.setattr(eos_save, "read_diff", lambda access: "eos")
    target = SimpleNamespace(firmware="15.9")
    assert cisco.read_save_diff(exec_ios, None, target, "text") == ("ios", "15.9", "text")
    assert cisco.read_save_diff(exec_nxos, None, target, "text") == "nxos"
    assert eos.read_save_diff(exec_eos, None, target, "text") == "eos"
    error = eos._target.Rejected(["another difference"])

    def compare(access, diff):
        raise error

    monkeypatch.setattr(eos_save, "compare_check", compare)
    with plugin_host.converting():
        save_refusal = eos._target.save_refusal
        assert save_refusal(exec_eos, None, "eos") is error and save_refusal(exec_nxos, None, "nxos") is None
    monkeypatch.setattr(eos_save, "compare_check", lambda access, diff: None)
    assert eos.save_refusal(exec_eos, None, "eos") is None


def test_only_a_complete_restore_predicts_the_eos_configuration(monkeypatch):
    monkeypatch.setattr(eos_maintenance, "prepare_boot", lambda *arguments: "boot")
    monkeypatch.setattr(eos_maintenance, "prepare_restore", lambda *arguments: ("restore", arguments[-1]))
    monkeypatch.setattr("netops_core.plugins.ar.plan.eos_snmp_user.prepare", lambda *arguments: "user")
    target = device("eos", accounts=["b", "a"])
    boot, restore = request(eos_maintenance.BOOT_TABLE), request(eos_maintenance.RESTORE_TABLE)
    assert eos.needs_baseline(restore) and not eos.needs_baseline(boot)
    inventory = role_callback(cisco_accounts.inventory)
    assert eos.individual_plan(None, None, target, boot, "", None, inventory=inventory) == ("boot", None)
    assert eos.individual_plan(None, None, target, restore, "", None, inventory=inventory) == ("restore", ["a", "b"])
    assert eos.individual_plan(None, None, target, request("snmp"), "", None, inventory=inventory) == ("user", None)


def test_the_undo_of_an_account_finds_the_account_of_the_original(monkeypatch):
    monkeypatch.setattr(plugin_host.host().admin_accounts, "target_tag", lambda *arguments: "tag")
    assert cisco.undoes_account({"table": cisco_accounts.USER})
    assert not cisco.undoes_account(None) and not cisco.undoes_account({"table": cisco_accounts.AAA})
    cisco.require_same_account(None, {"cisco_after": {"target": "tag"}}, {}, "text")
    for original in (None, {}, {"cisco_after": {"target": "other"}}):
        with pytest.raises(errors.Rejected) as refused:
            cisco.require_same_account(None, original, {}, "text")
        assert code(refused) == "undo_identity_mismatch"


def test_the_batch_of_ios_xe_services_and_the_options_of_a_junos_step():
    plan = {"prechecks": []}
    cisco.note_batch(cisco.Facts(False, False, False, False, False), plan)
    assert plan == {"prechecks": []}
    cisco.note_batch(cisco.Facts(False, False, True, False, False), plan)
    assert plan == {"prechecks": ["The IOS XE service batch changes running configuration only"]}
    assert junos.batch_options(exec_junos, "text") == {"baseline_text": "text"}
    assert junos.batch_options(exec_ios, "text") == {}


def test_the_generated_notify_view_belongs_to_an_ios_xe_group(monkeypatch):
    vacm = cisco_snmp_vacm
    monkeypatch.setattr(vacm, "read", lambda access, command, check: (command, check))
    monkeypatch.setattr(vacm, "groups", lambda rows: rows)
    monkeypatch.setattr(vacm, "generated_notify", lambda rows, key: (rows, key))
    group = request(vacm.GROUP, key="g")
    assert cisco.snmp_notify(None, device("iosxe"), group) == (("show snmp group", False), "g")
    assert cisco.snmp_notify(None, device("ios"), group) is None
    assert cisco.snmp_notify(None, device("iosxe"), request()) is None


def test_the_junos_authorization_is_bound_in_the_plan(monkeypatch):
    table = sorted(junos_aaa.TARGETS)[0]
    assert junos.binds_authorization(device("junos"), request(table))
    assert not junos.binds_authorization(device("eos"), request(table))
    assert not junos.binds_authorization(device("junos"), request())
    seen = []
    monkeypatch.setattr(junos_aaa, "bind", lambda *arguments, **more: seen.append((arguments, more)))
    monkeypatch.setattr(engine, "plan_digest", lambda plan: "digest")
    plan = {}
    junos.bind_authorization("access", "key", plan, "request", "text", None, applying=True,
                             plan_digest=role_callback(engine.plan_digest))
    assert seen == [(("access", "key", plan, "request", "text", None), {"applying": True})]
    assert plan == {"plan_sha256": "digest"}


# The checks after the plan --------------------------------------------------------------

def test_the_nxos_timer_outlasts_the_bounce_of_a_switch_port(monkeypatch):
    monkeypatch.setattr(exec_nxos, "switch_bounce_budget", lambda _device: 100)
    monkeypatch.setattr(exec_nxos, "timer_seconds", lambda _device: 99)
    cisco.require_switch_margin(exec_ios, None)
    with pytest.raises(errors.Rejected) as refused:
        cisco.require_switch_margin(exec_nxos, None)
    assert code(refused) == exec_nxos.SWITCH_MARGIN_CODE
    monkeypatch.setattr(exec_nxos, "timer_seconds", lambda _device: 100)
    cisco.require_switch_margin(exec_nxos, None)


def test_an_undo_of_an_earlier_junos_plan_leaves_the_link_parameters_out():
    link = sorted(engine.junos.LINK_PARAMETERS)[0]
    plan, observed = {"platform": "junos", "table": "interface"}, {"description": "x", link: "1g"}
    earlier = {"predicted": {"before": None, "after": {"description": "x"}}}
    assert junos.undo_view(earlier, plan, observed) == {"description": "x"}
    assert junos.undo_view({"predicted": {"before": {link: "1g"}, "after": None}}, plan, observed) is observed
    assert junos.undo_view({**earlier, "state_schema": 2}, plan, observed) is observed
    assert junos.undo_view(None, plan, observed) is observed
    assert junos.undo_view(earlier, {**plan, "platform": "eos"}, observed) is observed


def test_an_undo_of_an_earlier_eos_plan_compares_the_earlier_state(monkeypatch):
    monkeypatch.setattr("netops_core.plugins.ar.plan.eos.legacy_interface_state", lambda state: ("earlier", state))
    plan = {"platform": "eos", "table": "interface"}
    assert eos.undo_view({"op": "update"}, plan, "e", "o") == (("earlier", "e"), ("earlier", "o"))
    for undo_plan, table in ((None, "interface"), ({"state_schema": 2}, "interface"), ({"op": "update"}, "vlan")):
        assert eos.undo_view(undo_plan, {**plan, "table": table}, "e", "o") == ("e", "o")


def test_an_snmp_access_change_asks_for_its_own_preview():
    vacm = cisco_snmp_vacm
    assert cisco.preview_reason("iosxe", vacm.GROUP) == "snmp_vacm_preview_required"
    assert cisco.preview_reason("iosxe", "interface") is None
    for table, expected in ((vacm.GROUP, "snmp_vacm_preview_required"), ("interface", "plan_changed")):
        with pytest.raises(errors.Rejected) as refused:
            execute._plan_required(device("iosxe"), request(table), None)
        assert refused.value.reason_codes == [expected]
