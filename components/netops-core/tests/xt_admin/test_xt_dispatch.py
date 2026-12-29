"""Admin dispatch with distinct views of the same Switch Engine and Fabric Engine modules."""
import ast
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

HERE = Path(__file__).resolve().parent
COMPONENTS = HERE.parents[2]


@pytest.mark.parametrize("modules", ["engine, execute", "operation_host"])
def test_import_without_write_layers(modules):
    code = f"""import sys
from netops_admin import {modules}
loaded = [m for m in sys.modules if m.startswith(('netops_core.plugins.xt.adapter', 'netops_core.plugins.xt.plan'))]
assert not loaded, loaded
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True)


def test_snapshot(monkeypatch):
    from netops_admin import access
    from netops_core import ssh

    capture = COMPONENTS / "netops-auditor/tests/fixtures/exos-switch-engine/5320-48T-8XE__show-configuration.conf"
    build = HERE.parent / "fixtures/switch-engine_33.7.1.6-patch1-32"
    replies = {"show configuration": capture, "show version": build / "5320-version.out",
               "show switch": build / "5320-switch.out"}
    calls = []

    def transport(address, port, user, credential, line, command, **options):
        calls.append(command)
        if len(calls) > len(replies):
            raise ssh.SshError("offline")
        return SimpleNamespace(rc=0, stdout=replies[command].read_bytes(), stderr=b"")

    monkeypatch.setattr(ssh, "run_command", transport)
    monkeypatch.setattr(access.hostkey, "scan", lambda *args, **kwargs: "pinned")
    reader = access.DeviceAccess.__new__(access.DeviceAccess)
    reader.device = SimpleNamespace(platform="exos", name="sw", address="192.0.2.1", port=22, legacy_ssh=None,
                                    host_key_fingerprint="SHA256:" + "A" * 43)
    reader.credential = SimpleNamespace(login="reader", kind="password", use=lambda: "".join(("synthetic", "only")))
    assert reader.snapshot() == capture.read_text()
    assert calls == list(replies)
    with pytest.raises(access.AccessError) as caught:
        reader.snapshot()
    assert str(caught.value) == "snapshot collection failed: reader@192.0.2.1 show configuration: offline"
    assert calls == [*replies, "show configuration"]


def test_catalogues_belong_to_the_plugin():
    from netops_admin import audit_gate
    from netops_core import rules

    for platform, key in (("exos", "exos"), ("fabric_engine", "fabric-engine")):
        engine = audit_gate.ENGINES[platform]
        assert isinstance(engine, rules.RuleEngine)
        assert engine.catalog_path(key).parent == HERE.parents[1] / "src/netops_core/plugins/xt/audit/catalog"
        assert audit_gate.rule_count(platform) == len(engine.load_catalog(key))


def test_fabric_dispatch(monkeypatch):
    from netops_admin import engine, execute, plugin_host

    from netops_admin.errors import Rejected

    platforms = {"exos", "eos", "ios", "iosxe", "nxos", "junos", "ruckus", "fortios", "fortiadc"}
    assert set(engine._adapters()) == set(execute._adapters()) == platforms
    with pytest.raises(Rejected, match="unknown platform"):
        engine.adapter_for("fabric_engine")
    with pytest.raises(Rejected, match="no plan and apply adapter"):
        execute._adapter("fabric_engine")

    # Only the dedicated entry points ask for these layers. Stop before any I/O.
    class LayerSelected(Exception):
        pass

    original = plugin_host.xt_layer

    def select(name):
        layer = original(name)
        if name in ("plan.fabric_engine_admin", "adapter.transaction_fabric_engine"):
            raise LayerSelected(layer)
        return layer

    monkeypatch.setattr(plugin_host, "xt_layer", select)
    with pytest.raises(LayerSelected) as plan:
        engine.fabric_engine_plan(None, None, None, None, None, None)
    assert plan.value.args[0] is original("plan.fabric_engine_admin")
    with pytest.raises(LayerSelected) as execution:
        execute._fabric_engine_status(None)
    assert execution.value.args[0] is original("adapter.transaction_fabric_engine")


# One scenario for each original branch. The replay uses the Admin fixtures in a separate process
# so the Admin conftest and its security mode do not change the Core test session.
CASES = {
    1361: "service", 777: "service", 787: "ports", 833: "stage", 2577: "file", 2625: "service",
    2639: "ports", 2661: "unreadable", 2716: "save", 2834: "name", 2837: "link", 2840: "vr",
    2911: "vlan", 3089: "service", 3159: "binding", 3346: "file", 3441: "save", 4593: "service",
    5278: "recover", 5616: "unblock", 516: "cycle", 693: "cycle",
}


@pytest.mark.parametrize("line", CASES)
def test_dispatch(line, replays):
    assert replays[str(line)] == "ok"


@pytest.fixture(scope="module")
def replays(tmp_path_factory):
    directory = tmp_path_factory.mktemp("dispatch")
    result = subprocess.check_output([sys.executable, "-B", __file__, str(directory)], text=True)
    return json.loads(result)


def exercise(case, path, patch):
    from netops_admin import access, approval, execute, mcp_server
    from netops_admin.request import parse_request
    from test_exos_service_plans import scenario

    if case == "service":
        from test_exos_switch_dhcp import test_confirmed_service_and_exact_undo
        test_confirmed_service_and_exact_undo(path, "x440", "33.7.1.6", "syslog-target")
    elif case == "save":
        from test_exos_switch_dhcp import test_save_is_separate_confirmed_and_never_undoable
        test_save_is_separate_confirmed_and_never_undoable(path, False)
    elif case == "name":
        from test_exos_live_defects_1018 import test_factory_system_name_is_changed_and_returned_to_the_factory_name
        test_factory_system_name_is_changed_and_returned_to_the_factory_name(path, True)
    elif case == "ports":
        from test_exos_execution import recorded
        assert recorded(path, "ports") == "9ff111a5c0a00943b99c2f5389a7b5eebb1ab08aed38178ddb05756cc42aeab8"
    elif case == "link":
        from test_exos_switch_aggregation import Links, args, setup
        device = Links()
        runtime = setup(patch, path, device)
        item = parse_request(json.dumps(args("port-link", {"jumbo-frame": "enabled"})).encode())
        assert execute.preview(runtime, "sw", item)["result"] == "ready"
    elif case == "binding":
        from test_exos_stpd_vlan_port import BindingSwitch, BUILD, request, setup

        class Mismatch(BindingSwitch):
            def check_query(self, command):
                self.bound = True
                try:
                    return super().check_query(command)
                finally:
                    self.bound = False

        runtime = setup(patch, path, Mismatch(), firmware=BUILD)
        answer = execute.preview(runtime, "sw", parse_request(json.dumps(request("create")).encode()))
        assert answer["reason_codes"] == ["exos_stpd_binding_scope"]
    elif case in ("vlan", "unreadable", "vr"):
        wire, runtime, item = scenario(path, "virtual-router" if case == "vr" else "vlan")
        if case == "unreadable":
            def unavailable():
                raise access.AccessError("offline")
            wire.snapshot = unavailable
            answer = execute.preview(runtime, "sw", item)
            assert "the Switch Engine VLAN preflight could not read the device" in answer["reasons"]
        else:
            answer, _ = execute._preview(runtime, "sw", item, changeset=case == "vlan")
            assert answer["result"] == "ready", answer.get("reason_codes")
    elif case == "cycle":
        from test_exos_oneshot_endpoints import Port3Switch, poe_runtime
        runtime = poe_runtime(path, Port3Switch())
        patch.setattr(mcp_server, "configured_runtime", lambda: runtime)
        body = dict(device="sw", table="poe-cycle", op="update", key="3", changes={"admin-state": "disabled"},
                    reason="endpoint maintenance", user_request="restart the endpoint on port 3",
                    request_id="exos-endpoint-preview", endpoint_impact="3")
        preview = mcp_server._admin_preview("sw", body)
        assert preview["result"] == "ready"
        approval.approve(runtime.store, runtime.audit, preview["approval"]["preview_id"])
        assert mcp_server._admin_apply("sw", body, preview["plan_sha256"], None)["result"] == "confirmed"
    else:
        import test_exos_acl as acl
        wire, runtime = acl.runtime_for(patch, path)
        fields = acl.file_request("create", {acl.exos_acl.CONTENT: acl.POLICY})
        item = parse_request(json.dumps(fields).encode())
        preview = execute.preview(runtime, "sw", item)
        assert preview["result"] == "ready"
        if case == "stage":
            wire.fail_install_check = wire.fail_remove_once = True
        record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
        if case == "stage":
            assert record["result"] == "reverted" and wire.transfers.count("rm") == 2 and not wire.files
            return
        assert record["result"] == "confirmed" and wire.files == {acl.NAME + ".pol": acl.POLICY.encode()}
        if case == "recover":
            record.update(status="running", result=None)
            runtime.store.save(record)
            assert execute.recover(runtime, "sw")[0]["result"] == "confirmed"
        if case == "unblock":
            record.update(result="unknown")
            runtime.store.save(record)
            runtime.store.block("sw", record["change_id"], "unknown")
            assert execute._unblock_check(runtime, runtime.config.devices["sw"]) is not None


# Where each original branch is now: the file, the function and a statement that runs only in the branch. The condition
# itself stands for the branch where the scenario must reach it but not enter it (4593) or where it has no own statement.
ROLE, ADAPTER = "netops-admin/src/netops_admin/", "netops-core/src/netops_core/plugins/xt/adapter/"
BRANCHES = {
    516: (ADAPTER + "cli_extreme.py", "apply_approved_cycle", "return planner.apply("),
    693: (ADAPTER + "cli_extreme.py", "preview_requested_cycle", "return planner.preview("),
    777: (ROLE + "execute_return.py", "_persist", "extreme.configures(plan) and "),
    787: (ADAPTER + "return_extreme.py", "record_save", "exos_restore.record_save("),
    833: (ADAPTER + "return_extreme.py", "recover_stage", "access.recover_stage()"),
    1361: ("netops-core/src/netops_core/plugins/xt/plan/build_commands_extreme.py", "render_service",
           '"service" if p.profile.table in p.exos_services.TABLES'),
    2577: (ADAPTER + "prepare_extreme.py", "file_access", "return exec_exos_acl.wrap_access("),
    2625: (ADAPTER + "prepare_extreme.py", "allows_unsaved", "request.table in exec_exos.RUNNING_ONLY"),
    2639: (ROLE + "execute_prepare.py", "_prepared", "ports = (adapter.ports("),
    2661: (ADAPTER + "prepare_extreme.py", "vlan_read_refusal", "return StateUnreadable("),
    2716: (ADAPTER + "prepare_extreme.py", "prepare_save", "return exos_save.prepare("),
    2834: (ADAPTER + "prepare_extreme.py", "plan_options", 'options["exos_sysname"] ='),
    2837: (ADAPTER + "prepare_extreme.py", "plan_options", "exec_exos.link_model("),
    2840: (ADAPTER + "prepare_extreme.py", "plan_options", "exec_exos.vr_model("),
    2911: (ADAPTER + "prepare_extreme.py", "check_changeset_ports", "exec_exos.changeset_vlan_ports("),
    3089: (ADAPTER + "prepare_extreme.py", "restored_rule", 'return "exos.logging.no-syslog-target"'),
    3159: (ADAPTER + "prepare_extreme.py", "refuse_membership", "exos_g44.binding_refuse("),
    3346: (ADAPTER + "apply_extreme.py", "bind_file_plan", "access.bind_plan(plan)"),
    3441: (ROLE + "execute_apply.py", "_apply", '"adapter.clear_extreme")._execute_exos_save'),
    4593: (ADAPTER + "change_extreme.py", "separate_save_refusal", 'plan["table"] in exec_exos.SEPARATE_SAVE'),
    5278: (ADAPTER + "recover_extreme.py", "file_access", "exec_exos_acl.wrap_access("),
    5616: (ADAPTER + "undo_extreme.py", "file_access", "exec_exos_acl.wrap_access("),
}


def dispatch_lines():
    """The source line of each original branch in the module that holds it now."""
    assert BRANCHES.keys() == CASES.keys()
    locations = {}
    for key, (name, function, marker) in BRANCHES.items():
        path = COMPONENTS / name
        source = path.read_text(encoding="utf-8")
        node = next(node for node in ast.parse(source).body if getattr(node, "name", None) == function)
        hits = [number for number, line in enumerate(source.splitlines(), 1)
                if node.lineno <= number <= node.end_lineno and marker in line]
        assert len(hits) == 1, (key, hits)
        locations[key] = str(path), hits[0]
    assert len(set(locations.values())) == len(CASES)
    return locations


def replay(root):
    sys.path.insert(0, str(COMPONENTS / "netops-admin/tests"))
    from netops_admin import engine, execute, gate, mcp_server, plugin_host
    from netops_core import api, host, registry
    from netops_core.domain import Role

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    original = plugin_host.xt_layer

    def distinct(name):
        raw = registry.layer(api.Family.EXTREME, name)
        if name.startswith(("plan.", "adapter.")) and name != "plan":
            return host.ConvertingObject(raw, plugin_host.to_role, to_api=plugin_host.to_api,
                                         host=plugin_host.host, role=Role.ADMIN)
        return original(name)

    cycle = mcp_server._cycle

    def selected(runtime, body):
        module, action = cycle(runtime, body)
        return (distinct("plan.exos_poe"), action) if action else (module, action)

    baseline = root.name == "baseline"
    locations = {} if baseline else dispatch_lines()
    sources = {filename for filename, _ in locations.values()}

    def trace(frame, event, arg):
        if frame.f_code.co_filename in sources:
            if event == "line":
                seen.add((frame.f_code.co_filename, frame.f_lineno))
            return trace

    results = {}
    for case in dict.fromkeys(CASES.values()):
        keys = [key for key, scenario in CASES.items() if scenario == case]
        seen = set()
        try:
            with pytest.MonkeyPatch.context() as patch:
                if not baseline:
                    patch.setattr(plugin_host, "xt_layer", distinct)
                    patch.setattr(mcp_server, "_cycle", selected)
                    assert "fabric_engine" not in engine._adapters()
                    assert "fabric_engine" not in execute._adapters()
                    assert engine._adapters()["exos"] is not original("plan.exos")
                    assert execute._adapter("exos", table="vlan") is not original("adapter.exec_exos")
                    assert execute._adapter("exos", table=plugin_host.xt_layer("plan.exos_acl").POLICY) is not original("adapter.exec_exos_acl")
                    sys.settrace(trace)
                try:
                    exercise(case, root / case, patch)
                finally:
                    sys.settrace(None)
            for key in keys:
                results[key] = "ok" if baseline or locations[key] in seen else "branch not reached"
        except Exception as exc:
            import traceback
            frames = traceback.extract_tb(exc.__traceback__)[-5:]
            for key in keys:
                results[key] = [type(exc).__name__, *[f"{Path(f.filename).name}:{f.lineno}" for f in frames]]
    print(json.dumps(results))


if __name__ == "__main__":
    replay(Path(sys.argv[1]))
