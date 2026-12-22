"""Switch Engine (EXOS) port plans, audit and one-shot routing through Admin."""
import ast
import hashlib
import importlib
import json
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

import pytest

HERE = Path(__file__).resolve().parent
MODULES = ("exos_netlogin", "exos_port_controls", "exos_poe")
ACTIONS = ("poe-cycle", "port-bounce")


def fingerprint(device, runtime, records):
    from test_exos_port_admin_poe import steps

    assert not device.timers and not device.profiles
    audit = [json.loads(row) for row in Path(runtime.config.audit_file).read_text().splitlines()]
    assert audit
    events = [{k: row[k] for k in ("event", "device", "table", "op", "result", "step", "status") if k in row}
              for row in audit]
    trace = [device.applied_blocks, events]
    for record, preview in records:
        assert record["result"] == "confirmed" and preview["result"] == "ready"
        trace.append([record["result"], record.get("reason"), steps(record), record.get("audit_coverage"),
                      record.get("readback"), preview.get("commands"), preview.get("cycle_commands"),
                      preview.get("inverse_commands"), preview.get("predicted")])
    # UPM timer and profile names include the random first six digits of the change ID.
    stable = re.sub(r"netops[0-9a-f]{6}([pt])", r"netops-ID-\1", json.dumps(trace, sort_keys=True, default=str))
    return hashlib.sha256(stable.encode()).hexdigest()


def replay(directory):
    sys.path.insert(0, str(HERE.parents[2] / "netops-admin/tests"))
    from test_exos_aaa import AaaExos, approved, change, make_runtime, undone
    from test_exos_oneshot_endpoints import Port3Switch, poe_runtime
    from test_exos_switch_aggregation import Links, args
    from test_exos_plan import build, EXPECTED
    from netops_admin import approval, engine, errors, execute, gate, mcp_server
    from netops_admin.request import parse_request

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    for table in (*ACTIONS, "port-link", "netlogin-mac", "netlogin-port"):
        plan, raw = build(table)
        assert engine.verify(plan, raw, expect="before")["result"] == "match"
        fields = {k: plan[k] for k in ("commands", "inverse", "steps", "prechecks", "predicted", "exos_secret") if k in plan}
        assert hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest() == EXPECTED[table]

    results = {}
    for action in ACTIONS:
        device = Port3Switch()
        runtime = poe_runtime(directory / action, device)
        body = dict(device="sw", table=action, op="update", key="3", changes={"admin-state": "disabled"},
                    reason="endpoint maintenance", user_request="restart the endpoint on port 3",
                    request_id="exos-endpoint-preview", endpoint_impact="3")
        with patch.object(mcp_server, "configured_runtime", return_value=runtime):
            preview = mcp_server._admin_preview("sw", body)
            assert preview["result"] == "ready" and not device.applied_blocks
            approval.approve(runtime.store, runtime.audit, preview["approval"]["preview_id"])
            answer = mcp_server._admin_apply("sw", body, preview["plan_sha256"], None)
        assert answer["result"] == "confirmed"
        record = runtime.store.operation(answer["change_id"])
        with pytest.raises(errors.Rejected) as refused:
            execute.undo(runtime, record["change_id"], "return the test change")
        assert refused.value.reason_codes == ["undo_not_applicable"]
        results[action] = fingerprint(device, runtime, [(record, preview)])

    device = Links()
    runtime = poe_runtime(directory / "port-link", device)
    before = device.snapshot()
    body = args("port-link", {"autonegotiation": "disabled", "speed": "100", "duplex": "full", "jumbo-frame": "enabled"})
    link = approved(runtime, parse_request(json.dumps(body).encode()))
    results["port-link"] = fingerprint(device, runtime, [link, undone(runtime, link[0])])
    assert device.snapshot() == before

    device = AaaExos()
    runtime = make_runtime(directory / "netlogin", device)
    before = device.snapshot()
    mac = approved(runtime, change("netlogin-mac", "mac", "create", {"vlan": "e19-nl", "radius": "enabled"}, 2))
    port = approved(runtime, change("netlogin-port", "5", "create", {}, 4, "5"))
    results["netlogin"] = fingerprint(device, runtime, [mac, port, undone(runtime, port[0]), undone(runtime, mac[0])])
    assert device.snapshot() == before
    from legacy_cycle import legacy_cycle
    from test_exos_port_admin_poe import FakeExos, cycle_request
    from netops_admin import audit_gate

    # Legacy records use timed safeguards. Observe the actual filter passed to the audit.
    device = FakeExos()
    runtime = poe_runtime(directory / "legacy", device)
    seen = []

    def observe(frame, event, arg):
        if event == "call" and frame.f_code is audit_gate.new_blocking.__code__:
            seen.append(frame.f_locals["own"])

    with pytest.MonkeyPatch.context() as changes:
        legacy_cycle.__wrapped__(changes)
        cycle = mcp_server.exos_poe
        request = cycle_request()
        preview = cycle.preview(runtime, "sw", request)
        previous = sys.getprofile()
        try:
            sys.setprofile(observe)
            record = cycle.apply(runtime, "sw", request, expected_plan_sha256=preview["plan_sha256"])
        finally:
            sys.setprofile(previous)
        assert "netops-sg-" + record["change_id"][:12] + "-" in seen
        results["legacy"] = fingerprint(device, runtime, [(record, preview)])
    return results


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1]))))
    sys.exit()


def test_plans_and_audit(tmp_path):
    output = subprocess.check_output([sys.executable, "-B", __file__, str(tmp_path)], text=True)
    assert json.loads(output) == {
        "poe-cycle": "c9d6a67d5350fe70644ca752062762c9b958c5c5a117a35dd5ec828d1c40d84e",
        "port-bounce": "0007880c24805ad9643d6492a085d4d23ecf3c4ea13e0987e5cb9e1fd1da05b4",
        "port-link": "aad86b20c40bd330d007993513641deb0c89a4dfb4f7a7fb764b778708561b56",
        "netlogin": "5d673b0bc856eb14394a44cd11ecaf37ea5f6c170162a32b29a8b3b207efb276",
        "legacy": "eddaa7e4441156d83375caa6f31ecce7080967286c45efa82f13929ca8bc4382",
    }


@pytest.mark.parametrize("name", MODULES)
def test_module_binding(name):
    from netops_admin import mcp_server, plugin_host
    from netops_core import api, registry

    with pytest.raises(ModuleNotFoundError) as missing:
        importlib.import_module("netops_admin." + name)
    assert missing.value.name == "netops_admin." + name
    module = registry.layer(api.Family.EXTREME, "plan." + name)
    if name == "exos_poe":
        assert mcp_server.exos_poe is plugin_host.xt_layer("plan.exos_poe")
        assert module.SAFEGUARD_PREFIX == "netops-sg-"
    else:
        assert module is getattr(plugin_host.xt_layer("plan.exos"), name)


def test_import_without_host_or_other_adapter():
    subprocess.run([sys.executable, "-B", "-c", """
import sys
from unittest.mock import patch
with patch("netops_core.host.current_host", side_effect=AssertionError) as host:
    from netops_core.plugins.xt.plan import exos_poe
    host.assert_not_called()
assert not any(name.startswith(("netops_core.plugins.ft", "netops_admin")) for name in sys.modules)
"""], check=True)


def test_no_admin_imports():
    base = HERE.parents[1] / "src/netops_core/plugins/xt"
    for layer in ("plan", "adapter"):
        for path in (base / layer).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom):
                    assert (node.module or "").split(".")[0] != "netops_admin", path
                if isinstance(node, ast.Import):
                    assert all(alias.name.split(".")[0] != "netops_admin" for alias in node.names), path


@pytest.mark.parametrize("name", MODULES[:2])
def test_preview(name, tmp_path):
    from test_exos_plan import RecordedSwitch, build
    from test_exos_plan_n7 import CASES, EXPECTED
    from netops_admin import errors
    from netops_core import api

    output = subprocess.check_output([sys.executable, "-B", str(HERE / "test_exos_plan_n7.py"), name, str(tmp_path)],
                                     text=True)
    result, chain = json.loads(output)
    assert result["result"] == "rejected"
    assert hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest() == EXPECTED[name]
    assert [row[0] for row in chain] == ["netops_admin.errors", "netops_core.api"]
    table, module = CASES[name]
    raw = RecordedSwitch(table).query("show configuration")
    with pytest.raises(errors.Rejected) as rejected:
        build(table, snapshot=raw.replace(f"# Module {module} configuration.", "#"))
    assert isinstance(rejected.value.__cause__, api.Rejected)
    assert rejected.value.reason_codes == result["reason_codes"]


@pytest.mark.parametrize("name,table,key", [
    ("exos_netlogin", "netlogin-port", "5"),
    ("exos_port_controls", "inline-power-port", "2"),
])
def test_check_read_refusal(name, table, key):
    from netops_admin import access, errors, plugin_host
    from netops_core import api

    class Unavailable:
        def check_query_status(self, command):
            raise access.AccessError("check account unavailable")

    planner = plugin_host.xt_layer("plan." + name)
    adapter = plugin_host.xt_layer("adapter.exec_exos")
    with pytest.raises(errors.Rejected) as caught:
        adapter.observe(Unavailable(), {"table": table, "key": key})
    assert caught.value.reason_codes == [planner.UNREADABLE]
    assert isinstance(caught.value.__cause__, api.Rejected)
    assert isinstance(caught.value.__cause__.__context__, api.AccessError)


def test_driver_is_built_for_the_call():
    from netops_admin import oneshot, plugin_host

    layer = plugin_host.xt_layer("plan.exos_poe")
    plan = {"platform": "exos"}
    driver = oneshot.driver_for(plan)
    assert isinstance(driver, oneshot.OffOn)
    assert driver is not oneshot.driver_for(plan)
    assert driver.instruction == "On the console, run the enable command in the on step."
    assert driver.off is layer._action_off and driver.on is layer._action_restored
    assert driver.ready is layer._action_ready and driver.oneshot_send is layer._action_send
    assert driver.neighbor_ages({}, "3") is None
