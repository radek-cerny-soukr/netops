"""The Cisco layer of the apply and change: its names, the arguments of the services and its place in the shared order."""

import ast
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

ROOT = "netops_core.plugins.cs"
SIBLINGS = ("apply", "change", "clear", "dispatch", "return")
SOURCE = Path(__file__).parents[1] / "src" / "netops_admin"

# (function of the layer, step, number of arguments) -> (module, function) that gets the same arguments
PASSED = {
    ("execute_adapters___adapters", None, 0): ("dispatch", "adapters"),
    ("execute_adapters___adapter", None, 2): ("dispatch", "vlan_adapter"),
    ("execute_adapters___other_clear_kinds", "nxos", 0): ("dispatch", "nxos_clear_kinds"),
    ("execute_adapters___other_clear_kinds", "ios", 0): ("dispatch", "ios_clear_kinds"),
    ("execute_adapters___save_kinds", None, 0): ("dispatch", "save_kinds"),
    ("execute_adapters___irreversible_kinds", None, 0): ("dispatch", "irreversible_kinds"),
    ("execute_apply__apply", "require_port_preview", 4): ("apply", "require_port_preview"),
    ("execute_apply__apply", "reject_user_update", 2): ("apply", "reject_user_update"),
    ("execute_apply___action", "exec_action", 3): ("apply", "exec_action"),
    ("execute_apply___action", "wireless_client", 2): ("apply", "wireless_client"),
    ("execute_apply___action", "own_clear", 2): ("apply", "own_clear"),
    ("execute_apply___action", "clear_takes_impact", 1): ("apply", "clear_takes_impact"),
    ("execute_apply___action", "cycle_action", 4): ("apply", "cycle_action"),
    ("execute_apply___apply", "refuse_upgrade", 1): ("apply", "refuse_upgrade"),
    ("execute_apply___apply", "is_checkpoint", 1): ("apply", "is_checkpoint"),
    ("execute_apply___apply", "is_snmp_user", 2): ("apply", "is_snmp_user"),
    ("execute_apply___apply", "checkpoint_kind", 0): ("apply", "checkpoint_kind"),
    ("execute_apply___apply", "execute_user", 6): ("apply", "execute_user"),
    ("execute_change___execute", "changes_identity", 1): ("change", "changes_identity"),
    ("execute_change___execute", "bounce_refusal", 5): ("change", "bounce_refusal"),
    ("execute_change___execute", "identity_recheck_failure", 7): ("change", "identity_recheck_failure"),
    ("execute_change___execute", "recheck_before_write", 4): ("change", "recheck_before_write"),
    ("execute_change___execute", "write_spec", 4): ("change", "write_spec"),
    ("execute_change___execute", "require_accepted", 3): ("change", "require_accepted"),
    ("execute_change___execute", "new_login", 8): ("change", "new_login"),
    ("execute_change___execute", "journals_accounts", 3): ("change", "journals_accounts"),
    ("execute_change___execute", "left_to_safeguard", 1): ("change", "left_to_safeguard"),
    ("execute_change___execute", "require_identity", 9): ("change", "require_identity"),
    ("execute_journal___finish", None, 3): ("dispatch", "finalize_accounts"),
}
NAMES = {name for name, _step, _count in PASSED} | {
    "execute_change___check_account_read", "execute_clear___execute_clear", "execute_clear___execute_save",
    "execute_values__EXPIRY_ONLY_REASONS", "execute_values__SAVE_PREVIEW_REQUIRED"}


@pytest.fixture
def profiles_loaded_once():
    """The isolated tests use no Admin profile loader."""


@pytest.fixture
def approval_off_unless_set():
    """These tests have no approval store or Admin configuration."""


@pytest.fixture
def admin_gate_warn_unless_set():
    """These tests set no security mode."""


class Sibling(ModuleType):
    """A Cisco module that notes its calls; answers holds the results that are not the default token."""

    def __init__(self, name, calls):
        super().__init__(ROOT + ".adapter.family_cisco_" + name)
        self.__dict__.update(short=name, calls=calls, answers={})

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def call(*args, **kwargs):
            self.calls.append((self.short, name, args, kwargs))
            return self.answers.get(name, (self.short, name))
        return call


def _siblings():
    """Put the noting modules in place of the Cisco modules, whether the tree already has them or not."""
    package, calls, found = import_module(ROOT + ".adapter"), [], {}
    for name in SIBLINGS:
        found[name] = sys.modules[ROOT + ".adapter.family_cisco_" + name] = Sibling(name, calls)
        setattr(package, "family_cisco_" + name, found[name])
    return SimpleNamespace(**found), calls


def _isolated_layer():
    from netops_core import plugins, registry
    from netops_core.api import Family

    layer = registry.layer(Family.CISCO, "adapter.aapply")
    assert {name for name in sys.modules if name.startswith("netops_core.plugins.")} == {
        ROOT, ROOT + ".adapter", ROOT + ".adapter.aapply"}
    assert {name for name in vars(layer) if name.startswith("execute_")} == NAMES
    assert layer.execute_values__EXPIRY_ONLY_REASONS == ("temporary SPAN session verified",)
    assert list(layer.execute_values__SAVE_PREVIEW_REQUIRED.items()) == [
        ("nxos", "nxos_save_preview_required"), ("ios", "ios_save_preview_required"),
        ("iosxe", "ios_save_preview_required")]

    cisco, calls = _siblings()
    for (name, step, count), (module, service) in PASSED.items():
        args = tuple(object() for _ in range(count))
        assert getattr(layer, name)(*(() if step is None else (step,)), *args) == (module, service)
        assert calls == [(module, service, args, {})], (name, step)
        calls.clear()

    apply, a = layer.execute_apply___apply, [object() for _ in range(7)]
    cisco.apply.CLEAR_HELP = "help"
    assert layer.execute_apply___action("clear_help") == "help" and not calls
    apply("journal_fields", *a[:3], irreversible=True)
    assert calls == [("apply", "journal_fields", tuple(a[:3]), {"irreversible": True})]
    calls.clear()
    for step, count, asked, module, service in (
            ("run_checkpoint", 7, "is_checkpoint", "clear", "_execute_cisco_checkpoint"),
            ("run_ios_save", 4, "saves_ios", "clear", "_execute_ios_save")):
        cisco.apply.answers[asked] = False
        assert apply(step, *a[:count]) is None
        assert calls == [("apply", asked, (a[0],), {})]
        cisco.apply.answers[asked] = True
        assert apply(step, *a[:count]) == (module, service)
        assert calls[1:] == [("apply", asked, (a[0],), {}), (module, service, tuple(a[1:count]), {})]
        calls.clear()

    runtime, access, plan, device, due = a[:5]
    waits = ("change", "waits_for_link", (device, plan), {})
    cisco.change.answers["waits_for_link"] = False
    assert layer.execute_change___check_account_read(runtime, access, plan, device, due) is None
    cisco.change.answers["waits_for_link"] = True
    # A link observed as None is still an observation.
    cisco.change.answers["observe_link"] = None
    assert layer.execute_change___check_account_read(runtime, access, plan, device, due) == (None,)
    assert calls == [waits, waits, ("change", "observe_link", (runtime, access, plan, device, due), {})]
    calls.clear()

    change = layer.execute_change___execute
    assert change("accounts_after", False, *a) is NotImplemented and not calls
    assert change("accounts_after", True, *a) == ("change", "accounts_after")
    assert calls == [("change", "accounts_after", tuple(a), {})]
    calls.clear()
    assert change("return_unproven", True) is True and change("return_unproven", False) is False
    assert change("cycles") is cisco.change
    assert layer.execute_clear___execute_clear() is layer.execute_clear___execute_save("nxos") is cisco.clear
    assert all(layer.execute_clear___execute_save(platform) is None for platform in ("ios", "iosxe", "eos"))
    for call in (layer.execute_apply__apply, layer.execute_apply___action, apply, change,
                 layer.execute_adapters___other_clear_kinds):
        for step in ("unknown", *(("changes_identity",) if call is change else ())):
            with pytest.raises(ValueError):
                call(step)
    assert not calls
    assert "PACKAGES" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_admin", "netops_auditor", "netops_helper"}.intersection(sys.modules)
    assert not any(name.startswith("netops_core.plugins.") and not name.startswith(ROOT) for name in sys.modules)


def _isolated_shared():
    """The shared steps with the real layer over the noting modules."""
    from netops_admin import errors, execute, execute_apply, execute_change, execute_clear, plugin_host

    cisco, calls = _siblings()

    def seen():
        found = [(module, name) for module, name, _args, _kwargs in calls]
        calls.clear()
        return found

    cisco.dispatch.answers.update(nxos_clear_kinds={"nxos": "n"}, ios_clear_kinds={"ios": "i", "iosxe": "i"},
                                  irreversible_kinds=("restore",), save_kinds={"nxos": "s"}, vlan_adapter=None)
    kinds = list(execute._other_clear_kinds())
    assert seen() == [("dispatch", "nxos_clear_kinds"), ("dispatch", "ios_clear_kinds")]
    assert kinds.index("nxos") < kinds.index("eos") < kinds.index("ios") < kinds.index("iosxe")
    assert list(execute._save_kinds())[-1] == "nxos" and "restore" in execute._irreversible_kinds()
    assert seen() == [("dispatch", "save_kinds"), ("dispatch", "irreversible_kinds")]

    adapter = object()
    cisco.dispatch.answers["adapters"] = {"ios": adapter}
    assert execute._adapter("ios", table="hostname") is adapter
    assert calls[-1] == ("dispatch", "vlan_adapter", ("ios", "hostname"), {})
    assert seen() == [("dispatch", "adapters"), ("dispatch", "vlan_adapter")]
    cisco.dispatch.answers["vlan_adapter"] = other = object()
    assert execute._adapter("ios", table="vlan") is other
    calls.clear()

    device = SimpleNamespace(platform="ios", name="lab")
    request = SimpleNamespace(op="clear", table="unknown", key="k", changes={}, endpoint_impact="x")
    order = ["exec_action", "wireless_client", "own_clear", "clear_takes_impact"]
    cisco.apply.CLEAR_HELP = "the Cisco tables,"
    cisco.apply.answers.update(dict.fromkeys((*order, "cycle_action"), False))
    with pytest.raises(errors.Rejected, match="and the Cisco tables,") as refused:
        execute_apply._action(device, request, None)
    assert refused.value.reason_codes == ["action_unsupported"]
    # The table has no clear, so the impact is not asked.
    assert seen() == [("apply", name) for name in order[:3]]
    for index, name in enumerate(order[:3], 1):
        cisco.apply.answers[name] = True
        assert execute_apply._action(device, request, None) is None
        assert seen() == [("apply", item) for item in order[:index]]
        cisco.apply.answers[name] = False

    steps, finished = [], []

    def finish(_runtime, _record, result, reason=None, **fields):
        finished.append((result, reason, fields))
        return result

    execute._finish, execute._spec = finish, lambda record: "spec"
    execute._step = lambda runtime, record, name, detail=None: steps.append(name)
    approved = {"diff": "d"}
    record = {"plan": {"platform": "nxos", "commands": ["save"], "snapshot_sha256": "sha",
                       "predicted": {"before": approved, "after": approved}}}
    access = SimpleNamespace(apply=lambda commands, spec: 1, snapshot=lambda: "text", reconnect=lambda: None)
    import_module("netops_admin.access").fresh_ssh_readback = lambda reader: None
    cisco.clear.answers.update(read_save=(approved, "sha"), unsaved=None, save_digest="sha")
    assert execute_clear._execute_save(None, access, record) == "confirmed"
    # The NX-OS save gets the access of the role itself.
    assert calls[0] == ("clear", "read_save", (access, approved), {}) and calls[0][2][0] is access
    assert seen() == [("clear", "read_save"), ("clear", "unsaved"), ("clear", "save_digest")]
    assert steps == ["change_start", "change_applied", "postcheck_passed"]
    cisco.clear.answers["read_save"], cisco.clear.SAVE_UNREADABLE = None, "unreadable_code"
    assert execute_clear._execute_save(None, access, record) == "rejected"
    assert finished[-1] == ("rejected", "save preflight is unreadable", {"reason_code": "unreadable_code"})
    calls.clear()

    fortinet = SimpleNamespace(management_readback=lambda *args: None)
    plugin_host.family_layer = lambda platform, name: {"fortios": fortinet}[platform]
    plugin_host_access, cisco.change.answers["observe_link"] = object(), "up"
    execute_change.as_api = lambda reader: reader
    assert execute_change._check_account_read(None, None, plugin_host_access, {}, device, 9) == ("up", None)
    assert calls[1] == ("change", "observe_link", (None, plugin_host_access, {}, device, 9), {})
    assert seen() == [("change", "waits_for_link"), ("change", "observe_link")]

    # The names that CiscoExecution reads stay replaceable at execute.
    assert all(name in vars(execute) for name in ("_adapter", "_snapshot", "load_profiles", "time"))
    args = tuple(object() for _ in range(4))
    assert execute._wait_for_ios_enrollment_expiry(*args) == ("return", "_wait_for_ios_enrollment_expiry")
    assert calls == [("return", "_wait_for_ios_enrollment_expiry", args, {})]


@pytest.mark.parametrize("part", ["layer", "shared"])
def test_in_a_clean_process(part):
    result = subprocess.run([sys.executable, "-B", __file__, part], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


def test_constants_are_those_of_the_dispatch():
    from netops_core import registry
    from netops_core.api import Family
    from netops_admin import execute_values

    family_cisco_dispatch = registry.layer(Family.CISCO, "adapter.family_cisco_dispatch")

    layer = registry.layer(Family.CISCO, "adapter.aapply")
    assert layer.execute_values__EXPIRY_ONLY_REASONS == family_cisco_dispatch.EXPIRY_ONLY_REASONS
    assert (list(layer.execute_values__SAVE_PREVIEW_REQUIRED.items())
            == list(family_cisco_dispatch.SAVE_PREVIEW_REQUIRED.items()))
    assert execute_values.EXPIRY_ONLY_REASONS == ("enrollment self-test", "interrupted",
                                                  *family_cisco_dispatch.EXPIRY_ONLY_REASONS)
    assert list(execute_values.SAVE_PREVIEW_REQUIRED)[-4:] == ["nxos", "ios", "iosxe", "exos"]


def _order(module, function):
    """Every question to a family in the order of the source; a step of the Cisco layer as cisco:<step>."""
    tree = ast.parse((SOURCE / (module + ".py")).read_text(encoding="utf-8"))
    body = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == function)
    found = []
    for node in ast.walk(body):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        owner = ast.unparse(node.func.value)
        if node.func.attr.startswith("execute_") and owner == "cisco":
            found.append((node.lineno, node.col_offset, "cisco:" + node.args[0].value))
        elif owner in ("ft", "extreme", "xt", "linux", "ruckus", "actions", "eos", "junos") or owner.startswith("family_"):
            found.append((node.lineno, node.col_offset, node.func.attr))
    return " ".join(name for _line, _column, name in sorted(found))


@pytest.mark.parametrize("module, function, order", [
    ("execute_apply", "apply", """
        fortiadc_dos_clear runs_apply refuse_shared runs_apply apply runs_apply apply is_transaction
        is_transaction require_save_preview is_transaction cisco:require_port_preview is_transaction
        cisco:reject_user_update require_preview"""),
    ("execute_apply", "_action", """
        is_transaction transaction_action batch_change_action refuse_batched refuse_batched
        cisco:exec_action execute_apply__action save_action wireless_client cisco:wireless_client
        scoped_runtime_action execute_action fortiadc_counters_clear cisco:own_clear fortios_clear
        cisco:clear_takes_impact clear_takes_impact cisco:clear_help execute_apply__action cycle_action
        cisco:cycle_action fortios_switch_action"""),
    ("execute_apply", "_apply", """
        cisco:refuse_upgrade refuse_execute is_transaction redeems_cycle audit_scope reads_scope scope_gap
        cisco:is_checkpoint is_runtime_action cisco:is_snmp_user execute_apply__apply bind_file_plan
        recovery_kind cisco:checkpoint_kind change_count journal_fields measurement_target
        cisco:journal_fields audited_attributes transaction_counts slot_changes execute_apply__apply
        run_action cisco:run_checkpoint cisco:run_ios_save execute_apply__apply run cisco:execute_user"""),
    ("execute_change", "_execute", """
        cisco:changes_identity write_spec cisco:bounce_refusal changes_trusthost trusthost_refusal
        execute_change__execute execute_change__execute ntp_safeguard log_access execute_change__execute
        install_batch execute_change__execute execute_change__execute trusthost_write_refusal cisco:cycles
        switch_port_changed ntp_checkpoint settle_ntp cisco:identity_recheck_failure changes_api_admin
        api_prewrite stop_api_before_write phase2_prewrite stop_ipsec_before_write
        cisco:recheck_before_write write_spec cisco:write_spec write_commands cisco:require_accepted
        execute_change__execute new_login new_login cisco:new_login audited_snapshot cisco:accounts_after
        proves_trusthost cisco:journals_accounts bind_committed_secret bind_generated audit_source
        is_transaction transaction_audit public_findings created_identity check_plans check_created_uuid
        community_readback verify_api_change new_identity expected_identity execute_change__execute
        readback_codes cisco:left_to_safeguard execute_change__execute cisco:require_identity
        trusthost_too_late cisco:return_unproven journal_identity journal_new_identity
        cisco:require_identity check_api_removal check_trusthost_removal cisco:return_unproven
        journal_confirmed separate_save_refusal saved_snapshot saved_check_result"""),
])
def test_the_shared_order_asks_the_layer_at_the_same_places(module, function, order):
    assert _order(module, function) == " ".join(order.split())


def test_the_shared_modules_name_no_cisco_module():
    for path in (SOURCE / "execute.py", *(SOURCE / ("execute_%s.py" % name) for name in (
            "adapters", "apply", "change", "clear", "compensating", "journal", "values", "wait"))):
        names = {node.id for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Name)}
        imported = {alias.name for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                    if isinstance(node, (ast.Import, ast.ImportFrom)) for alias in node.names}
        assert not [name for name in names | imported if name.startswith("family_cisco")], path.name


if __name__ == "__main__":
    {"layer": _isolated_layer, "shared": _isolated_shared}[sys.argv[1]]()
