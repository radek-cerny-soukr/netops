"""Preview refusals at the Admin boundary using the recorded switch transport."""

import ast
import hashlib
import importlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

import pytest

TESTS = Path(__file__).resolve().parents[1]
ADMIN = TESTS.parents[1] / "netops-admin"
CASES = {
    "exos_aaa": ("account", "aaa"),
    "exos_access_profiles": ("dhcp-snooping", "ipSecurity"),
    "exos_acl": ("acl-attachment", "acl"),
    "exos_g44": ("stpd", "stp"),
    "exos_g46": ("ospf-area", "ospf"),
    "exos_netlogin": ("netlogin-mac", "netLogin"),
    "exos_port_controls": ("inline-power-port", "poe"),
    "exos_secrets": ("account", None),
    "exos_services": ("ntp-server", "ntp"),
    "exos_vlan_vr": ("vlan-tag", None),
    "live_admin_builds": ("ports", None),
    "membership": ("vlan", None),
    "plan": ("ports", None),
    "refusal": ("inline-power", None),
}


def preview(name, directory):
    # Load the Admin fixtures with their own conftest, just as in the profile replay.
    sys.path.insert(0, str(ADMIN / "tests"))
    from test_exos_aaa import AaaExos, make_runtime
    from fake_exos import FakeExos
    from test_exos_plan import CASES as requests, UPDATES
    from netops_admin import errors, execute, gate
    from netops_admin.request import parse_request

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    table, missing = CASES[name]
    key, changes, *impact = requests[table]
    if table in ("ports", "inline-power"):
        changes = {"admin-state": "disabled"}
    if name == "membership":
        changes = {"tag": 3943, "tagged-ports": ["10"]}
    if name == "refusal":
        key = "13"
    body = dict(table=table, key=key, op="update" if table in UPDATES else "create", changes=changes,
                reason="Test a switch profile", user_request="Preview a switch change", request_id="switch-check-0001")
    if impact:
        body["endpoint_impact"] = impact[0]
    request = parse_request(json.dumps(body).encode())
    device = AaaExos() if name == "exos_secrets" else FakeExos()
    runtime = make_runtime(directory, device)
    if name == "membership":
        snapshot = device.snapshot
        device.snapshot = lambda: snapshot().replace("# Module vlan configuration.",
                                                     "# Module vlan configuration.\nenable sharing 1 grouping")
    if missing:
        snapshot = device.snapshot
        device.snapshot = lambda: snapshot().replace(f"# Module {missing} configuration.", "#")
    if name in ("live_admin_builds", "exos_secrets", "exos_vlan_vr"):
        # The outer snapshot check requires vlan. Valid plans never trip the placeholder
        # check and the measured build lookup has no refusal input.
        from netops_core import api, registry
        module = (importlib.import_module("netops_admin." + name) if name == "live_admin_builds"
                  else registry.layer(api.Family.EXTREME, "plan." + name))
        rejection = errors.Rejected if name == "live_admin_builds" else api.Rejected
        member = {"live_admin_builds": "support", "exos_secrets": "check_plan", "exos_vlan_vr": "entries"}[name]
        original = getattr(module, member)

        def refuse(*args, **kwargs):
            if name == "live_admin_builds" and kwargs.get("function") != "the port admin state":
                return original(*args, **kwargs)
            raise rejection(["incomplete " + name], reason_codes=["read_failed"],
                            reason_details=[{"table": table}])

        setattr(module, member, refuse)

    chain = []
    caught = []

    def trace(frame, event, arg):
        if name == "membership" and frame.f_code.co_name == "port_prechecks":
            if event == "return":
                caught.append(arg)
            return trace
        if frame.f_code is execute._preview.__code__:
            if event == "exception":
                error = arg[1]
                while error is not None:
                    chain.append([type(error).__module__, type(error).__name__, str(error),
                                  getattr(error, "reason_codes", []), getattr(error, "reason_details", [])])
                    error = error.__cause__
            return trace

    sys.settrace(trace)
    try:
        result = execute.preview(runtime, "sw", request)
    finally:
        sys.settrace(None)
    if name == "membership":
        assert caught == [result["reasons"]]
    assert not device.applied_blocks
    if result["result"] == "ready":
        result = {key: result[key] for key in ("result", "commands", "inverse_commands", "prechecks", "predicted")}
    return result, chain


if __name__ == "__main__":
    print(json.dumps(preview(sys.argv[1], Path(sys.argv[2])), sort_keys=True))
    sys.exit()


def test_layer_members(monkeypatch):
    from netops_admin import plugin_host
    from netops_core import api, registry

    raw = registry.layer(api.Family.EXTREME, "plan.exos")
    view = plugin_host.xt_layer("plan.exos")
    with pytest.raises(TypeError):
        plugin_host.xt_layer("plan.exos", _error="NotInlinePower")
    assert view is plugin_host.xt_layer("plan.exos")
    assert view.cli_error is view.cli_error
    for module in raw.SCOPED_MODULES:
        assert getattr(raw, module.__name__.split(".")[-1]) is module
        assert view.scoped_module(next(iter(module.TABLES))) is module
    monkeypatch.setattr(raw, "scoped_module", lambda table: None)
    assert view.scoped_module(None) is None


def test_no_global_changes():
    fresh("""
from netops_core import api, registry
plan = registry.layer(api.Family.EXTREME, "plan.exos")
def fingerprint():
    return {key: id(value) for key, value in vars(plan).items()}
before = fingerprint()
from netops_admin import audit_gate
from test_exos_plan import build, test_admin_refusal_through_planner
from pytest import MonkeyPatch
build("vlan")
with MonkeyPatch.context() as patch:
    test_admin_refusal_through_planner("acl-policy", patch)
assert fingerprint() == before
""")


def fresh(code):
    subprocess.run([sys.executable, "-B", "-c", code], cwd=Path(__file__).parent, check=True)


def test_import_audit_first():
    fresh("""
from netops_admin import audit_gate
from test_exos_plan import build
assert build("vlan")[0]["table"] == "vlan"
""")


def test_without_role_call():
    fresh("""
from netops_core import api, registry, host
plan = registry.layer(api.Family.EXTREME, "plan.exos")
try:
    plan.fdb_locations("MAC VLAN Name( Tag) Age Flags Port / Virtual Port List")
except host.HostUnavailable:
    pass
else:
    raise AssertionError("missing host accepted")
""")


def test_active_host():
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import plugin_host
    from netops_core import host
    from netops_core.domain import Role
    from test_exos_plan import build

    provide_admin_configuration()
    plugin_host.host()
    seen = []

    def observe(frame, event, arg):
        if event != "call":
            return
        if frame.f_code.co_name == "invoke" and frame.f_back.f_code is plugin_host.plugin_call.__code__:
            supplied = frame.f_locals["bound"].services.host
            assert host.current_host(Role.ADMIN) is supplied
            assert supplied is not plugin_host.host()
            seen.append("handler")
        if frame.f_code.co_name == "load" and frame.f_globals["__name__"].endswith(".plan.exos"):
            assert host.current_host(Role.ADMIN) is plugin_host.host()
            seen.append("plan")

    previous = sys.getprofile()
    sys.setprofile(observe)
    try:
        plugin_host.plugin_call("execution", "fortiadc")
        build("vlan")
    finally:
        sys.setprofile(previous)
    assert {"handler", "plan"} <= set(seen)


def test_admin_handlers():
    from netops_admin import plugin_host
    from netops_core.plugins.xt.plan import fabric_engine_admin, fabric_engine_fabric
    from netops_core import api, registry

    gates = runpy.run_path(str(ADMIN / "tests/support/check_gates.py"))
    assert gates["import_errors"](ADMIN) == []
    refused = registry.layer(api.Family.EXTREME, "plan.fabric_engine_l2").Refused
    assert fabric_engine_admin.l2.Refused is fabric_engine_fabric.Refused is plugin_host.xt_layer("adapter.fabric_engine_execution").Refused is refused
    assert not issubclass(refused, api.PluginError)
    error = refused("invalid_key")
    assert plugin_host.to_role(error) is error


# Digests of the public preview fields from the original Admin planner.
EXPECTED = {
    "membership": "0949f84dd0f4290a97b4b25afc1becfdcaacf2872214801741288a1ef1ffc400",
    "exos_aaa": "9135c7d1bb7e8330b2e123eb8ea21b76c365dcf5ecb42fa28525046da485d835",
    "exos_access_profiles": "53493d575c03629198daee9e530fa5c6d890bb84235d426ecea773eef1297e41",
    "exos_acl": "cd9d5207691af554f54be483a210dbff9b7440c6f73c05f4131e69d33ec08f22",
    "exos_g44": "cd296117b0a7d388e21b63132405572ea7b99325a8f7787b779fff993bdfa99d",
    "exos_g46": "e901a87311c40d6cf5ff60d0ac371ab33644817de2da0d665a8c4e9d575036e4",
    "exos_netlogin": "b4a54366b9a4a163c6bd10744b562c0e8b868ef0a8cfd4a54e8e024d6fa200ff",
    "exos_port_controls": "7231666da171a1a4b2c800a67c7d0ebaa7a79f28d3b083291c282d0da409d0c4",
    "exos_secrets": "40fe3b3d90e13167bc93dfb965ba3531abe1f32d0367d38a0c9a930929a2d75d",
    "exos_services": "ead0641e95a290b6efa74bfa19dd507f82187ca3cd3ce31c97a786cb21f620b0",
    "exos_vlan_vr": "4fc49e86333e078eefefd31d9c55557a865495577c6dadec46b90a8f74cdfd40",
    "live_admin_builds": "445bf7a8658b66c1e7bd42d65496858544a108f241bea432ce567220d1b24d7c",
    "plan": "a3e543e4aa1acd664cb05420970327ec2fb0133c7194a7e9bc7ef0a6c206daf8",
    "refusal": "2c11e9b3cf9d4db7d19d09ee60ae6d9ae480373410fad840abe2c7b983e26e3b",
}


@pytest.mark.parametrize("name", ["membership", "plan", "refusal"])
def test_preview(name, tmp_path):
    output = subprocess.check_output([sys.executable, "-B", __file__, name, str(tmp_path)], text=True)
    result, chain = json.loads(output)
    assert hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest() == EXPECTED[name], result
    if name == "plan":
        assert result["result"] == "ready" and chain == []
        return
    assert result["result"] == "rejected"
    sources = ["netops_admin.errors"]
    # The execution adapter recognizes the measured answer before the row parser.
    if name == "refusal":
        sources.append("netops_core.plugins.xt.plan.exos")
    elif name == "membership":
        # The state of the plan is built in the plugin, so its own refusal is the cause of the Admin error.
        sources.append("netops_core.api")
    else:
        sources.extend(["netops_core.api", "netops_admin.errors"])
    kind = "NotInlinePower" if name == "refusal" else "Rejected"
    assert chain == [[source, kind, "; ".join(result["reasons"]), result["reason_codes"], result["reason_details"]]
                     for source in sources]


def test_specific_refusal_round_trip():
    from netops_admin import errors, plugin_host
    from netops_core import api, registry

    original = errors.NotInlinePower(["port unavailable"], reason_codes=["poe_not_capable"],
                                     reason_details=[{"port": "13"}])
    plugin = plugin_host.to_api(original)
    assert type(plugin) is registry.layer(api.Family.EXTREME, "plan.exos").NotInlinePower
    restored = plugin_host.to_role(plugin)
    assert type(restored) is errors.NotInlinePower
    assert vars(restored) == vars(plugin) == vars(original)
    assert str(restored) == str(plugin) == str(original)


def test_no_interim_bindings():
    gates = runpy.run_path(str(TESTS / "support/check_gates.py"))
    assert gates["XT_INTERIM"] == ()
    plugin = TESTS.parent / "src/netops_core/plugins/xt"
    for path in plugin.rglob("*.py"):
        tree = ast.parse(path.read_bytes())
        aliases = gates["_aliases"](tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                assert gates["_qualified"](node.func, aliases) != "netops_core.host.interim", (path, node.lineno)


def test_module_binding():
    from netops_core import api, registry

    plan = registry.layer(api.Family.EXTREME, "plan.exos")
    for name in CASES:
        if name.startswith("exos_") or name == "membership":
            assert getattr(plan, name) is registry.layer(api.Family.EXTREME, "plan." + name)
