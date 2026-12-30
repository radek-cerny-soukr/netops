"""The undo, its preview and the observed unblock ask the family for its part; the role keeps the common order."""

import ast
from pathlib import Path

import pytest

from netops_admin import execute, execute_values, plugin_host
from netops_admin.errors import Rejected

PACKAGE = Path(execute.__file__).parent
LAYERS = {
    "ft": lambda: plugin_host.family_layer("fortios", "adapter.undo_fortinet"),
    "xt": lambda: plugin_host.xt_layer("adapter.undo_extreme"),
    "lx": lambda: plugin_host.lx_layer("adapter.undo_linux"),
    "ru": lambda: plugin_host.ru_layer("adapter.undo_ruckus"),
}
OFFERED = {
    "ft": "own_undo_request tracked_identity is_schema_plan refuse_schema_unblock schema_access unblock_leftovers "
          "observe_arguments refuse_unreversible undo_impact move_undo require_unblock_plan require_write_scope",
    "xt": "refuse_unreversible irreversible_save requested_impact vlan_kind port_changes secret_changes undoes_pair "
          "undo_pair preview_pair undoes undo preview_plan file_access",
    "lx": "undoes undo preview_undo",
    "ru": "unreadable_plan refuse_unreversible refuse_unverified_create takes_impact inverse_changes undoes undo "
          "preview_undo",
}
# Names of the moved branches that the common steps no longer read.
GONE = {
    "execute_undo": "FABRIC_ENGINE_KIND FABRIC_ENGINE_PAIR_KIND FABRIC_ENGINE_RESTART_KIND ZONEFLEX_KIND "
                    "JUNOS_FAILOVER_KIND family_linux cisco_restore cisco_accounts cisco_capture_profiles "
                    "cisco_snmp_profile cisco_snmp_vacm eos_identity eos_maintenance eos_snmp_user exos exos_save ios_save "
                    "junos junos_g140 junos_maintenance nxos ruckus schema_runtime fortios_scoped_actions certificates",
    "execute_unblock": "cisco_tracking_profiles iosxe_wlc_profiles eos_l2 exec_junos junos_g140 exec_exos_acl "
                       "exec_fortios fortios_ntp fortios_write_scope schema_runtime",
}
CHANGE = "a" * 32


@pytest.mark.parametrize("family", LAYERS)
def test_the_plugin_offers_the_part_of_the_family(family):
    layer = LAYERS[family]()
    assert [name for name in OFFERED[family].split() if not callable(getattr(layer, name, None))] == []


@pytest.mark.parametrize("module", GONE)
def test_the_common_steps_name_no_moved_branch(module):
    tree = ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
    assert names & set(GONE[module].split()) == set()


def test_the_kinds_are_those_of_the_journal():
    from netops_admin import family_linux

    extreme = LAYERS["xt"]()
    assert (extreme.KIND, extreme.RESTART_KIND, extreme.PAIR_KIND) == (
        execute_values.FABRIC_ENGINE_KIND, execute_values.FABRIC_ENGINE_RESTART_KIND,
        execute_values.FABRIC_ENGINE_PAIR_KIND)
    assert LAYERS["ru"]().undoes({"kind": plugin_host.ru_layer("plan.zoneflex_admin").KIND})
    assert LAYERS["lx"]().undoes({"kind": family_linux.operations().KIND})
    assert not any(LAYERS[family]().undoes({"kind": None}) for family in ("xt", "ru", "lx"))


def kinds():
    from netops_core.plugins.cs.adapter import cisco_restore, ios_save
    from netops_core.plugins.cs.plan import nxos
    eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")
    eos_save = plugin_host.family_layer("eos", "adapter.eos_save")
    eos_snmp_user = plugin_host.family_layer("eos", "plan.eos_snmp_user")
    junos_maintenance = plugin_host.family_layer("junos", "adapter.junos_maintenance")

    save = plugin_host.xt_layer("adapter.exos_save")
    return {
        "fabric-engine": (execute_values.FABRIC_ENGINE_KIND, "Fabric Engine operations without a registered inverse"),
        "fabric-engine-restart": (execute_values.FABRIC_ENGINE_RESTART_KIND, "Fabric Engine operations without"),
        "zoneflex": ("zoneflex-compensated", "a ZoneFlex change is undone through its own approved inverse"),
        "eos-snmp-user": (eos_snmp_user.KIND, eos_snmp_user.RETURN),
        "eos-boot": (eos_maintenance.BOOT_KIND, eos_maintenance.BOOT_RETURN),
        "eos-restore": (eos_maintenance.RESTORE_KIND, "restore the encrypted backup of the preceding configuration"),
        "eos-save": (eos_save.KIND, eos_save.NO_UNDO),
        "nxos-save": (nxos.SAVE_KIND, eos_save.NO_UNDO),
        "ios-save": (ios_save.KIND, eos_save.NO_UNDO),
        "junos-reboot": (junos_maintenance.KIND, "a Junos reboot has no Admin undo"),
        "junos-failover": (execute_values.JUNOS_FAILOVER_KIND, "Review the redundancy group"),
        "checkpoint": (cisco_restore.TABLE, "checkpoint operations require a separate approved action"),
        "exos-save": (save.KIND, "save is irreversible"),
        "exos-clear": (execute_values.CLEAR_KIND, "clear is irreversible"),
        "fortios-restore": ("fortios-restore", "a FortiOS restore returns through admin fortios-restore --undo"),
    }


@pytest.mark.parametrize("name", (
    "fabric-engine", "fabric-engine-restart", "zoneflex", "eos-snmp-user", "eos-boot", "eos-restore", "eos-save",
    "nxos-save", "ios-save", "junos-reboot", "junos-failover", "checkpoint", "exos-save", "exos-clear",
    "fortios-restore"))
def test_an_irreversible_record_is_refused_with_the_text_of_its_family(name):
    kind, text = kinds()[name]
    with pytest.raises(Rejected) as caught:
        execute.undo_request({"kind": kind, "change_id": CHANGE}, "return")
    assert type(caught.value) is Rejected
    assert caught.value.reasons[0].startswith(text) and caught.value.reason_codes == ["undo_not_applicable"]


def test_a_returned_capture_is_refused_before_the_common_check():
    from netops_core.plugins.cs.plan import cisco_capture_profiles

    record = {"status": "finished", "result": "reverted", "reason": cisco_capture_profiles.SPAN_COMPLETE,
              "plan": {"platform": "iosxe"}}
    with pytest.raises(Rejected, match="temporary SPAN session already returned"):
        execute.undo_request(record, "return")
    with pytest.raises(Rejected, match="only a confirmed operation can be undone"):
        execute.undo_request(dict(record, plan={"platform": "nxos"}), "return")


class Journal:
    """The runtime of an undo that ends before any device is reached."""

    def __init__(self, kind):
        self.store = self
        self.undoing = False
        self.record = {"kind": kind, "change_id": CHANGE, "device": "lab"}

    def operation(self, change_id):
        return self.record if change_id == CHANGE else None


@pytest.fixture
def counted(monkeypatch):
    seen = []
    monkeypatch.setattr(execute, "_count_rejection", seen.append)
    return seen


@pytest.mark.parametrize(("kind", "text", "count"), [
    (execute_values.FABRIC_ENGINE_KIND, "Fabric Engine undo requires standalone approval", 1),
    (execute_values.FABRIC_ENGINE_PAIR_KIND, "Fabric Engine pair undo requires its own approval", 0),
    ("zoneflex-compensated", "ZoneFlex undo requires standalone approval", 1),
    ("linux-guarded", "Linux undo requires standalone approval", 1),
])
def test_a_changeset_cannot_undo_a_guarded_change(counted, kind, text, count):
    with pytest.raises(Rejected) as caught:
        execute.undo(Journal(kind), CHANGE, "return", changeset_owner="owner")
    assert caught.value.reasons == [text] and caught.value.reason_codes == ["action_unsupported"]
    assert len(counted) == count


@pytest.mark.parametrize("preview", (False, True))
def test_a_repeated_fabric_engine_undo_keeps_its_two_answers(monkeypatch, counted, preview):
    def repeated(*_arguments):
        raise Rejected([execute.REUSED_REQUEST], reason_codes=["request_id_reused"])

    monkeypatch.setattr(execute, "_fabric_engine_undo_request", repeated)
    with pytest.raises(Rejected) as caught:
        (execute.preview_undo if preview else execute.undo)(
            Journal(execute_values.FABRIC_ENGINE_KIND), CHANGE, "return")
    assert caught.value.reason_codes == (["request_id_reused"] if preview else ["undo_already_done"])
    assert len(counted) == 1


@pytest.mark.parametrize("preview", (False, True))
def test_the_undo_of_an_snmp_user_is_counted_before_its_refusal_is_created(monkeypatch, preview):
    from netops_core import api
    from netops_core.plugins.cs.adapter import aback
    from netops_core.plugins.cs.plan.cisco_snmp_profile import USER
    from netops_admin.slots import SECRET_CREATE

    order = []

    class Refusal(api.Rejected):
        def __init__(self, *arguments, **fields):
            order.append("refused")
            super().__init__(*arguments, **fields)

    monkeypatch.setattr(aback, "Rejected", Refusal)
    monkeypatch.setattr(execute, "_count_rejection", lambda _runtime: order.append("counted"))
    journal = Journal(SECRET_CREATE)
    journal.record["plan"] = {"table": USER}
    with pytest.raises(Rejected) as caught:
        (execute.preview_undo if preview else execute.undo)(journal, CHANGE, "return")
    assert caught.value.reasons == ["the SNMP user has no independent credential identity for automatic undo"]
    assert caught.value.reason_codes == ["undo_not_applicable"]
    assert order == ["counted", "refused"]


def test_the_unbound_roaming_plan_keeps_both_reasons():
    from netops_admin.errors import StateUnreadable

    unreadable = StateUnreadable(["the state file cannot be read"])
    layer = LAYERS["ru"]()
    assert layer.unreadable_plan(Rejected(["other"], reason_codes=["other"]), unreadable) is unreadable
    joined = layer.unreadable_plan(Rejected(["unbound"], reason_codes=["ruckus_smart_roam_unbound"]), unreadable)
    assert type(joined) is StateUnreadable
    assert joined.reasons == ["the state file cannot be read", "unbound"]
    assert joined.reason_codes == ["state_unreadable", "ruckus_smart_roam_unbound"]
