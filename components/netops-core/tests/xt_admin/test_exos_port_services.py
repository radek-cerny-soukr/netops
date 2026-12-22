"""Switch Engine (EXOS) port checks through the Admin host on recorded X440 replies."""
import ast
from contextlib import nullcontext
import json
from pathlib import Path
import subprocess
import sys
from typing import get_type_hints
from unittest.mock import patch

import pytest

ADMIN_TESTS = Path(__file__).resolve().parents[3] / "netops-admin/tests"


def adapter():
    from netops_core import api, registry

    return registry.layer(api.Family.EXTREME, "adapter.exec_exos")


def test_port_services_belong_to_host():
    from netops_admin import plugin_host
    from netops_core.host import AdminHost

    groups = {"endpoint_neighbors", "port_guard"}
    for group in groups:
        assert isinstance(getattr(plugin_host.host(), group), get_type_hints(AdminHost)[group])
    forbidden = {"netops_admin." + group for group in groups}
    for node in ast.walk(ast.parse(Path(adapter().__file__).read_text())):
        if isinstance(node, ast.Import):
            assert forbidden.isdisjoint(alias.name for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module not in forbidden
            if node.module == "netops_admin":
                assert groups.isdisjoint(alias.name for alias in node.names)


def test_port_without_neighbor_needs_only_the_summary():
    # The complete X440 summary lists ports 1 and 7. Port 10 needs no Admin detail reader.
    summary = (ADMIN_TESTS / "fixtures/exos_port_poe/x440__03-lldp.out").read_text()
    assert adapter().port_neighbors({"show lldp neighbors": summary}.__getitem__, "10") == (0, [])


def check_apply(path, scenario):
    from test_exos_port_admin_poe import FakeExos, make_runtime, port_request
    from test_exos_port_guard import Port3Switch, PortWithoutNeighbor, endpoint_request, enforce_mode, poe_runtime
    from netops_admin import errors, execute, plugin_host
    from netops_core import api

    exos_poe = plugin_host.xt_layer("plan.exos_poe")

    if scenario == "ports":
        device = FakeExos()
        runtime, item = make_runtime(path, device), port_request()
        preview = execute.preview(runtime, "sw", item)
        assert preview["result"] == "ready"
        record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
        assert record["result"] == "confirmed" and device.ports_disabled == {"10"}
        events = [json.loads(row) for row in Path(runtime.config.audit_file).read_text().splitlines()]
        assert [row["event"] for row in events if row["event"] != "step"] == ["start", "result"]
        assert [row["step"] for row in events if row["event"] == "step"] == [s["step"] for s in record["steps"]]
        assert events[-1]["result"] == "confirmed" and events[-1]["change_id"] == record["change_id"]
        return

    guard = scenario == "port_guard"
    device = PortWithoutNeighbor() if guard else Port3Switch()
    runtime = poe_runtime(path, device)
    item = endpoint_request(exos_poe.BOUNCE)
    group = getattr(plugin_host.host(), scenario)
    member = "refusal" if guard else "read_confirmed"
    code = "port_neighbor_unreadable" if guard else "port_lldp_neighbor"
    with enforce_mode(path) if guard else nullcontext():
        preview = exos_poe.preview(runtime, "sw", item, action=exos_poe.BOUNCE)
        assert preview["result"] == "ready"
        if guard:
            device.fdb_text = "incomplete"
        else:
            device.detail = ""
        audit = Path(runtime.config.audit_file)
        before = audit.read_bytes() if audit.exists() else b""
        with patch.object(group, member, wraps=getattr(group, member)) as service, pytest.raises(errors.Rejected) as exc:
            exos_poe.apply(runtime, "sw", item, action=exos_poe.BOUNCE, expected_plan_sha256=preview["plan_sha256"])
        service.assert_called_once()
        plugin_error = exc.value.__cause__
        assert isinstance(plugin_error, api.Rejected)
        assert plugin_error.reason_codes == exc.value.reason_codes == [code]
        if not guard:
            assert isinstance(plugin_error.__cause__, errors.Rejected)
        assert runtime.store.rejections_since(0) == 1
        assert not device.applied_blocks
        assert (audit.read_bytes() if audit.exists() else b"") == before


@pytest.mark.parametrize("scenario", ["ports", "endpoint_neighbors", "port_guard"])
def test_apply_port_checks(tmp_path, scenario):
    # Load Admin's transport fixtures with their own conftest in a fresh interpreter.
    subprocess.run([sys.executable, "-B", __file__, str(tmp_path), scenario], check=True)


if __name__ == "__main__":
    sys.path.insert(0, str(ADMIN_TESTS))
    from netops_admin import gate

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    check_apply(Path(sys.argv[1]), sys.argv[2])
