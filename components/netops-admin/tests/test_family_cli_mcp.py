"""The command line and the MCP replies ask the family for its part; the role keeps the parser, the audit and the order."""

import ast
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import cli, execute_values, plugin_host
from netops_admin.errors import Rejected

mcp_server = pytest.importorskip("netops_admin.mcp_server")

PACKAGE = Path(cli.__file__).parent
OFFERED = {
    "ft": "cycles exports_configuration source_identity maintenance maintenance_exit restore_request restore "
          "restore_exit fortios cleanup_instruction needs_current_plan",
    "xt": "ports enrollment_options recovery_pending cycle_request preview_cycle apply_cycle _fabric_engine_files "
          "run_device_command device_command_exit backup unseal switch_engine is_pair transaction explicit_save "
          "cycle_action cycles apply_approved_cycle preview_requested_cycle journal_request",
    "lx": "enrolls_without_probe",
    "ru": "check_enrollment enrolls_without_probe require_unleashed maintenance maintenance_exit transaction",
    "cisco": "cycles cycle_modules",
    "eos": "cycles cycle_modules",
    "junos": "cycles cycle_modules",
}
# Names of the moved branches that the shared steps no longer read.
GONE = {
    "cli": "_management_exos _fabric_engine_files exos_poe backup_exos backup_fabric_engine exos_maintenance exos_restore "
           "fortios_restore family_ruckus FABRIC_ENGINE_KIND FABRIC_ENGINE_RESTART_KIND",
    "mcp_server": "exos_save FABRIC_ENGINE_KIND FABRIC_ENGINE_PAIR_KIND ZONEFLEX_KIND family_ruckus cleanup_pending "
                  "request_fingerprint eos_cycle junos_cycle exec_nxos",
}


def family(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_cli")
    layers = {"ft": lambda: plugin_host.family_layer("fortios", "adapter.cli_fortinet"),
              "xt": lambda: plugin_host.xt_layer("adapter.cli_extreme"),
              "lx": lambda: plugin_host.lx_layer("adapter.cli_linux"),
              "ru": lambda: plugin_host.ru_layer("adapter.cli_ruckus")}
    return layers[name]() if name in layers else importlib.import_module("netops_admin.family_%s_cli" % name)


@pytest.mark.parametrize("name", OFFERED)
def test_the_family_offers_its_part(name):
    module = family(name)
    assert [each for each in OFFERED[name].split() if not callable(getattr(module, each, None))] == []


@pytest.mark.parametrize("module", GONE)
def test_the_shared_steps_name_no_moved_branch(module):
    tree = ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)} - {"_fabric_engine_files"}
    names |= {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    names |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
    assert names & set(GONE[module].split()) == set()


@pytest.mark.parametrize(("platform", "zoneflex", "text"), [
    ("ruckus_zoneflex", False, "ZoneFlex enrollment requires --zoneflex"),
    ("fortios", True, "--zoneflex requires a Ruckus ZoneFlex standalone device"),
    ("ruckus_zoneflex", True, None),
    ("fortios", False, None),
])
def test_the_enrollment_option_must_match_the_device(platform, zoneflex, text):
    device, args = SimpleNamespace(platform=platform), SimpleNamespace(zoneflex=zoneflex)
    if text is None:
        assert family("ru").check_enrollment(device, args) is None
        return
    with pytest.raises(Rejected) as caught:
        family("ru").check_enrollment(device, args)
    assert type(caught.value) is Rejected and caught.value.reasons == [text]


@pytest.mark.parametrize(("platform", "command", "expected"), [
    ("eos", "poe-cycle", True), ("fortios", "poe-cycle", True), ("junos", "port-bounce", True),
    ("ios", "poe-cycle", True), ("iosxe", "port-bounce", True), ("nxos", "port-bounce", True),
    ("nxos", "poe-cycle", False), ("exos", "poe-cycle", False), ("linux", "port-bounce", False),
])
def test_the_command_line_finds_the_family_with_a_cycle_module(platform, command, expected):
    assert any(each.cycles(platform, command) for each in cli.CYCLE_FAMILIES) is expected


@pytest.mark.parametrize("platform", ("eos", "fortios", "junos", "nxos", "ios", "iosxe", "exos", "linux"))
@pytest.mark.parametrize("action", ("port-bounce", "poe-cycle"))
def test_mcp_routes_a_cycle_to_the_module_of_the_platform(platform, action):
    from netops_admin import exec_nxos, ios_cycle
    from netops_admin.fortinet_execution import exec_fortios
    eos_cycle = plugin_host.family_layer("eos", "adapter.eos_cycle")
    junos_cycle = plugin_host.family_layer("junos", "adapter.junos_cycle")

    modules = {"eos": eos_cycle, "fortios": exec_fortios, "junos": junos_cycle, "nxos": exec_nxos,
               "ios": ios_cycle, "iosxe": ios_cycle}
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"lab": SimpleNamespace(platform=platform)}))
    expected = (None, None)
    if platform in modules and action in modules[platform].TABLES:
        expected = modules[platform], action
        table = modules[platform].TABLES[action]
    else:
        table = action
        if platform == "exos":
            expected = mcp_server.exos_poe, action
    found = mcp_server._cycle(runtime, {"device": "lab", "table": table})
    assert found[0] is expected[0] and found[1] == expected[1]
    assert mcp_server._cycle(runtime, {"device": "lab", "table": "vlan"}) == (None, None)
    assert mcp_server._cycle(runtime, {"device": "other", "table": table}) == (None, None)
    assert mcp_server._family_cycles(platform) is (platform in modules)


@pytest.mark.parametrize("kind", (execute_values.FABRIC_ENGINE_KIND, execute_values.FABRIC_ENGINE_RESTART_KIND, "apply"))
@pytest.mark.parametrize("status", ("running", "finished"))
def test_an_unfinished_fabric_engine_record_leaves_recover_unconfirmed(kind, status):
    pending = family("xt").recovery_pending([{"kind": "apply", "status": "running"}, {"kind": kind, "status": status}])
    assert pending is (kind != "apply" and status == "running")


def test_the_exit_codes_are_those_of_the_role():
    def codes(function):
        return {name: function({"result": name}, unknown=cli.EXIT_UNKNOWN) for name in (
            "ready", "read", "confirmed", "restarting", "switching", "incomplete", "refused", "rejected", "unknown")}

    waiting, refused, unknown = cli.EXIT_NOT_CONFIRMED, cli.EXIT_REJECTED, cli.EXIT_UNKNOWN
    assert codes(family("xt").device_command_exit) == {
        "ready": 0, "read": 0, "confirmed": 0, "restarting": waiting, "switching": waiting, "incomplete": waiting,
        "refused": refused, "rejected": waiting, "unknown": unknown}
    assert codes(family("ft").restore_exit) == {
        "ready": 0, "read": waiting, "confirmed": 0, "restarting": waiting, "switching": waiting, "incomplete": waiting,
        "refused": waiting, "rejected": refused, "unknown": unknown}
    assert codes(family("ft").maintenance_exit) == {
        "ready": 0, "read": unknown, "confirmed": 0, "restarting": 0, "switching": 0, "incomplete": unknown,
        "refused": unknown, "rejected": unknown, "unknown": unknown}
    assert codes(family("ru").maintenance_exit) == {
        "ready": 0, "read": unknown, "confirmed": 0, "restarting": unknown, "switching": unknown, "incomplete": unknown,
        "refused": refused, "rejected": refused, "unknown": unknown}


def test_a_device_of_another_system_is_no_unleashed_device():
    for device in (None, SimpleNamespace(platform="ruckus_zoneflex")):
        with pytest.raises(Rejected, match="device lab is not a Ruckus Unleashed device of the configuration"):
            family("ru").require_unleashed(device, "lab")


def test_fortios_maintenance_is_refused_before_the_configuration_is_read(capsys, tmp_path):
    code = cli.main(["fortios-maintenance", "restart", "--config", str(tmp_path / "missing.json"), "--device", "lab",
                     "--execute"])
    assert code == cli.EXIT_REJECTED
    assert "fortios_maint_request_invalid" in capsys.readouterr().out


@pytest.mark.parametrize(("record", "steps", "saved"), [
    ({"kind": "exos-save"}, ["change_applied", "postcheck_passed"], True),
    ({"kind": "exos-save"}, ["change_applied", "configuration_saved"], False),
    ({"kind": "apply"}, ["configuration_saved"], True),
    ({"kind": "apply"}, ["change_applied", "postcheck_passed"], False),
])
def test_the_saved_configuration_of_switch_engine(record, steps, saved):
    assert mcp_server._configuration_saved(record, steps) is saved


def test_the_summary_keeps_the_fields_of_each_family():
    base = {"steps": [{"step": "safeguard_cleanup_pending"}], "status": "running", "result": "unknown"}
    guarded = mcp_server.summary(dict(base, kind=execute_values.FABRIC_ENGINE_KIND,
                                      fabric_engine_transaction={"phase": "armed"}))
    assert (guarded["transaction_phase"], guarded["recovery_required"]) == ("armed", True)
    zoneflex = mcp_server.summary(dict(base, kind="zoneflex-compensated", zoneflex_transaction={"phase": "written"}))
    assert (zoneflex["transaction_phase"], zoneflex["recovery_required"]) == ("written", True)
    pair = mcp_server.summary(dict(base, kind=execute_values.FABRIC_ENGINE_PAIR_KIND, pair_devices=["a", "b"],
                                   plan={"peers": [{"commands": ["x", "y"]}, {"commands": ["z"]}]}))
    assert (pair["commands"], pair["peers"]) == (3, ["a", "b"])
    plain = mcp_server.summary(dict(base, kind="apply"))
    assert not {"transaction_phase", "peers", "safeguard_cleanup", "configuration_saved"} & set(plain)


@pytest.mark.parametrize(("plan", "kind", "needed"), [
    ({"platform": "fortios", "oneshot": {}}, "apply", False),
    ({"platform": "fortios", "oneshot": {"steps": []}}, "apply", True),
    ({"platform": "fortios"}, "poe-cycle", True),
    ({"platform": "eos", "oneshot": {"steps": []}}, "poe-cycle", False),
])
def test_only_a_fortios_action_needs_the_current_plan(plan, kind, needed):
    assert bool(family("ft").needs_current_plan(plan, {"kind": kind}, execute_values.CYCLE_KINDS)) is needed


def test_only_the_pair_tool_has_its_own_journal_request():
    assert family("xt").journal_request("admin_apply", {}) is None
    with pytest.raises(Rejected):
        family("xt").journal_request("admin_fabric_engine_pair_apply", dict(
            table="virtual-ist", op="create", key="global", peers=[], reason="r", user_request="u",
            request_id="pair-0001", endpoint_impact="global"))
