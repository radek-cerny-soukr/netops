"""The clear, save and restart steps of one vendor live in its family module or plugin; execute_clear keeps the order."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import execute, execute_clear, plugin_host
from netops_admin.access import AccessError
from netops_admin.errors import Rejected
from netops_core import api
from netops_core.plugins.cs.plan import cisco_bgp_profiles

junos_maintenance = plugin_host.family_layer("junos", "adapter.junos_maintenance")

PACKAGE = Path(execute.__file__).parent
MOVED = {
    "family_cisco_clear": ("_execute_cisco_checkpoint", "_execute_ios_save", "_execute_cisco_bgp_refresh"),
    "family_junos_clear": ("_execute_junos_reboot", "_verify_junos_reboot"),
    "clear_extreme": ("_execute_exos_save",),
}
VENDOR_MODULES = {
    "exec_eos", "exec_ios", "exec_junos", "exec_junos_srx", "exec_nxos", "exec_exos", "exec_fortiadc", "exec_fortios",
    "eos_clear", "eos_save", "nxos_clear", "junos_maintenance", "cisco_bgp_profiles", "cisco_capture_profiles",
    "cisco_routing", "engine", "fortinet_execution",
}


def family(name):
    if name in ("family_junos_clear", "family_eos_clear"):
        return plugin_host.family_layer(name.split("_")[1], "adapter." + name)
    if name == "clear_extreme":
        return plugin_host.xt_layer("adapter.clear_extreme")
    if name == "clear_fortinet":
        return plugin_host.family_layer("fortios", "adapter.clear_fortinet")
    return plugin_host.cisco_layer("adapter." + name)


def functions():
    tree = ast.parse((PACKAGE / "execute_clear.py").read_text(encoding="utf-8"))
    return tree, {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


@pytest.mark.parametrize("module,name", [(module, name) for module, names in MOVED.items() for name in names])
def test_a_moved_function_is_only_in_its_family(module, name):
    assert callable(getattr(family(module), name))
    assert name not in functions()[1] and not hasattr(execute, name)


def test_the_shared_steps_reach_no_module_of_a_vendor():
    tree, _ = functions()
    used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    used |= {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names}
    assert not used & VENDOR_MODULES


@pytest.mark.parametrize("module,platform,table,op,expected", [
    ("family_cisco_clear", "ios", "arp", "clear", {"own-send", "refused-unsent"}),
    ("family_cisco_clear", "iosxe", "arp", "clear", {"own-send", "refused-unsent", "config-verified"}),
    ("family_cisco_clear", "nxos", "port-counters", "clear", {"timed"}),
    ("family_cisco_clear", "nxos", "mac-address-table", "clear", {"timed"}),
    ("family_cisco_clear", "nxos", "arp", "clear", set()),
    ("family_junos_clear", "junos", "arp", "clear", set()),
    ("family_junos_clear", "junos", "chassis-cluster", "failover", {"own-send"}),
    ("clear_extreme", "exos", "port-counters", "clear", set()),
    ("clear_fortinet", "fortiadc", "any", "clear", {"own-send", "refused-unsent", "exact-readback"}),
    ("clear_fortinet", "fortios", "any", "clear", set()),
])
def test_the_family_answers_the_questions_of_the_shared_clear(module, platform, table, op, expected):
    assert family(module).clear_traits({"platform": platform, "table": table, "op": op}, None) == expected


def test_the_tables_of_fortios_and_eos_choose_their_steps():
    eos_clear = plugin_host.family_layer("eos", "adapter.eos_clear")

    fortios, wireless = plugin_host.exports("fortios"), plugin_host.exports("fortios_ap")
    traits = family("clear_fortinet").clear_traits
    assert traits({"platform": "fortios", "table": fortios.SESSION_TABLE}, None) == {"own-run"}
    assert traits({"platform": "fortios", "table": fortios.IPSEC_TUNNEL}, None) == {"recovery"}
    assert traits({"platform": "fortios", "table": wireless.CLIENT}, None) == {"recheck", "named-failure"}
    traits = family("family_eos_clear").clear_traits
    assert traits({"platform": "eos", "table": eos_clear.COUNTERS}, None) == {"timed"}
    assert traits({"platform": "eos", "table": eos_clear.BGP}, None) == set()


def test_a_target_with_its_own_course_runs_as_a_whole():
    refresh = cisco_bgp_profiles.RefreshTarget.__new__(cisco_bgp_profiles.RefreshTarget)
    assert family("family_cisco_clear").clear_traits({"platform": "nxos", "table": "arp"}, refresh) == {"own-run"}
    assert family("family_junos_clear").clear_traits({"op": "reboot"}, junos_maintenance.Target()) == {"own-run"}


def test_a_failed_wireless_readback_keeps_the_code_of_a_refusal():
    failure = family("clear_fortinet").readback_failure
    assert failure(None) == ("wireless readback unavailable", "clear_readback_unreadable")
    assert failure(["scope_changed"]) == ("wireless readback unavailable", "scope_changed")


class Journal:
    """The runtime of one operation as far as the journal steps need it."""

    def __init__(self):
        self.saved, self.events, self.blocked = [], [], []
        self.store = SimpleNamespace(save=lambda record: self.saved.append(record["steps"][-1]["step"]),
                                     block=lambda device, change, reason: self.blocked.append(reason))
        self.audit = SimpleNamespace(event=lambda name, **fields: self.events.append(name))
        self.config = SimpleNamespace(devices={}, limits=None, audit_file=None, export_status_file=None,
                                      export_status_require_audit_file=False)
        self.notifier = None


@pytest.mark.parametrize("failure,reason,detail", [
    (Rejected(["the save was refused"], reason_codes=["save_refused"]), "the save was refused", "save_refused"),
    (AccessError("line 1 was refused by the device: no"), "Switch Engine save acceptance or readback is unverified",
     "save acceptance or readback unavailable"),
])
def test_a_refused_switch_engine_save_keeps_its_reason_across_the_plugin_boundary(monkeypatch, failure, reason, detail):
    def refused(access, spec):
        raise failure

    monkeypatch.setattr(execute._adapters()["exos"], "persist", refused)
    monkeypatch.setattr("netops_core.plugins.xt.adapter.exos_save.prewrite", lambda access, spec, plan: None)
    monkeypatch.setattr("netops_admin.execute_journal.export_state", lambda config: ("not-configured", None))
    runtime = Journal()
    record = {"plan": {"platform": "exos", "table": "startup-config", "op": "save"}, "foreign_sessions": 0,
              "device": "switch", "change_id": "c", "request_id": "r", "hostname": "switch"}
    result = family("clear_extreme")._execute_exos_save(runtime, object(), record)
    assert (result["result"], result["reason"]) == ("unknown", reason)
    assert [(step["step"], step["detail"]) for step in result["steps"]] == [
        ("change_start", None), ("postcheck_failed", detail)]
    assert runtime.blocked == [reason]


def test_the_refusal_of_the_plugin_reaches_the_shared_clear_as_an_admin_refusal(monkeypatch):
    def changed(*args):
        raise api.Rejected(["FortiADC HA role changed during the operation"], reason_codes=["fortiadc_ha_role_changed"])

    monkeypatch.setattr("netops_core.plugins.ft.plan.fortiadc.require_ha_write", changed)
    with pytest.raises(Rejected) as caught:
        family("clear_fortinet").send_clear(None, object(), {"plan": {}}, None, None)
    assert caught.value.reason_codes == ["fortiadc_ha_role_changed"]
    assert execute_clear.Rejected is Rejected


def test_the_fortios_session_clear_runs_in_the_plugin_with_the_host_and_its_access(monkeypatch):
    seen = []
    monkeypatch.setattr("netops_core.plugins.ft.adapter.clear.execute_fortios_clear",
                        lambda runtime, access, record, target, *, host: seen.append((access, host)) or record)
    record = {"plan": {"platform": "fortios"}}
    assert family("clear_fortinet").run_clear(None, object(), record, None, None) is record
    (access, host), = seen
    assert isinstance(access, plugin_host.PluginAccess) and host is plugin_host.host()


@pytest.mark.parametrize("answer,expected", [
    ({"entries": []}, None),
    ({"entries": ["other"]}, ("wireless association changed", "plan_changed")),
    (api.Rejected(["the station is protected"], reason_codes=["clear_protected_target"]),
     ("the station is protected", "clear_protected_target")),
])
def test_the_wireless_recheck_returns_its_refusal_to_the_role(monkeypatch, answer, expected):
    def station(access, target, protected):
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr("netops_core.plugins.ft.adapter.exec_fortios.wireless_station", station)
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"ap": SimpleNamespace(protected={})}))
    record = {"device": "ap", "plan": {"predicted": {"before": {"entries": []}}}}
    assert family("clear_fortinet").recheck_clear(runtime, object(), record, None) == expected
