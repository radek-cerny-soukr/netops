"""Plan decisions exercised independently of registration and the Admin engine."""

import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ar.plan import aplan as eos_plan
from netops_core.plugins.ju.plan import aplan as junos_plan, junos


@pytest.mark.parametrize("family", ["ar", "ju"])
def test_layer_loads_without_roles_or_other_plugins(family):
    script = f"""
import importlib
import sys
from types import SimpleNamespace
from netops_core import plugins

root = "netops_core.plugins.{family}"
plan = importlib.import_module(root + ".plan.aplan")
if "{family}" == "ar":
    assert plan.engine_operations__build_batch("eos", (), ())
    undo, impact = plan.engine_build_document__write_document(SimpleNamespace(undo=True, platform="eos"))
    assert undo((), ())
else:
    assert plan.engine_operations__build_batch("junos", []) == ["One exclusive candidate and one commit confirmed"]
    assert plan.engine_build_document__write_document(SimpleNamespace(), True)[0] is False
assert not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {{"netops_admin", "netops_auditor", "netops_helper"}}.intersection(sys.modules)
assert all(name.startswith(root + ".") or name == root for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("platform,undo,expected", [
    ("eos", False, False), ("eos", True, True), ("fortios", True, True),
    ("ruckus", True, True), ("ios", True, False),
])
def test_undo_prechecks(platform, undo, expected):
    flag, _ = eos_plan.engine_build_document__write_document(SimpleNamespace(platform=platform, undo=undo))
    assert flag(("fortios",), ("ruckus",)) is expected


@pytest.mark.parametrize("flag,expected", [
    ("eos_bgp_state", "Explicit impact accepted for the BGP neighbor peer and its routes"),
    ("exos_bgp_peer", "Explicit impact accepted for the BGP neighbor peer and its routes"),
    ("eos_service_state", "Explicit service impact accepted for peer"),
    ("nxos_service", "Explicit service impact accepted for peer"),
    ("ios_service_state", "Explicit service impact accepted for peer"),
    ("phase2", "Explicit service impact accepted for peer"),
    (None, None),
])
def test_impact_precedence_and_fallback(flag, expected):
    p = SimpleNamespace(key="peer", eos_bgp_state=False, exos_bgp_peer=False, eos_service_state=False,
                        nxos_service=False, ios_service_state=False, phase2=False)
    if flag:
        setattr(p, flag, True)
    if flag == "eos_bgp_state":
        p.phase2 = True
    document = {"prechecks": ["first"]}
    _, append = eos_plan.engine_build_document__write_document(p)
    assert append(document) is (expected is not None)
    assert document["prechecks"] == (["first", expected] if expected else ["first"])


@pytest.mark.parametrize("skip", ["junos_link_change", "cisco_routing_state", "cisco_port_change", "cisco_identity_change"])
def test_adapter_prechecks(skip):
    p = SimpleNamespace(junos_link_change=False, cisco_routing_state=False, cisco_port_change=False, cisco_identity_change=False)
    assert junos_plan.engine_build_document__write_document(p, False)[0] is True
    setattr(p, skip, True)
    assert junos_plan.engine_build_document__write_document(p, False)[0] is False


@pytest.mark.parametrize("platform,table,expected", [
    ("junos", "vlan-membership", False), ("junos", "interface", True),
    ("ios", "vlan-membership", True), ("ios", "vlan", False),
])
def test_port_impact(platform, table, expected):
    p = SimpleNamespace(platform=platform, profile=SimpleNamespace(table=table))
    _, port_table, _ = junos_plan.engine_build_document__write_document(p, True)
    assert port_table() is expected


def test_default_route_validation_is_deferred():
    p = SimpleNamespace(platform="junos", profile=SimpleNamespace(table="static-route"), key="invalid")
    _, port_table, default_route = junos_plan.engine_build_document__write_document(p, True)
    assert not port_table()
    with pytest.raises(Rejected) as refused:
        default_route()
    assert refused.value.reasons == ["use a canonical network prefix for the static route"]
    assert refused.value.reason_codes == ["junos_l3_scope"]
    p.key = "0.0.0.0/0"
    assert default_route()


@pytest.mark.parametrize("platform,expected", [("eos", True), ("fortios", True), ("ios", True), ("junos", False)])
def test_one_step(platform, expected):
    assert eos_plan.engine_operations__build_batch(platform, ("fortios",), ("ios",)) is expected


def test_batch_prechecks_are_independent():
    checks = junos_plan.engine_operations__build_batch("junos", [])
    checks.append("later")
    assert junos_plan.engine_operations__build_batch("junos", []) == ["One exclusive candidate and one commit confirmed"]
    fallback = ["common"]
    assert junos_plan.engine_operations__build_batch("ios", fallback) is fallback


def test_command_order_and_single_use_fallback():
    edits = ["delete vlans first", "delete vlans second"]
    steps = [{"inverse": junos._session([edit])} for edit in edits]
    inverse = reversed(steps)
    assert junos_plan.engine_operations__batch_commands("ios", inverse, "inverse") is None
    assert junos_plan.engine_operations__batch_commands("junos", inverse, "inverse") == [
        junos.SCREEN, junos.ENTER, junos.BATCH_BASELINE, *reversed(edits), junos.BATCH_COMPARE,
        junos.CHANGE_COMMIT, junos.LEAVE,
    ]
    with pytest.raises(Rejected) as refused:
        junos_plan.engine_operations__batch_commands("junos", [{"commands": []}], "commands")
    assert refused.value.reason_codes == ["action_unsupported"]


@pytest.mark.parametrize("matches", [False, True])
def test_batch_restoration_uses_only_the_applicable_verdict(matches):
    restored = junos_plan.engine_operations__batch_step_restored
    assert restored("junos", {"object_matches": matches}) is matches
    assert restored("ios", {"result": "match" if matches else "mismatch"}) is matches
