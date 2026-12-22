"""Fabric Engine (VOSS) pair rollback and the service layer through Admin."""

import ast
from importlib import import_module
import json
from pathlib import Path
import runpy

import pytest

HERE = Path(__file__).resolve().parent
ADMIN = HERE.parents[2] / "netops-admin/tests"


@pytest.mark.parametrize("suffix", ["pair", "services"])
def test_layer(suffix):
    from netops_admin import plugin_host

    name = "fabric_engine_" + suffix
    with pytest.raises(ModuleNotFoundError) as missing:
        import_module("netops_admin." + name)
    assert missing.value.name == "netops_admin." + name
    layer = plugin_host.xt_layer("plan." + name)
    assert layer.__name__ == "netops_core.plugins.xt.plan." + name


def test_no_admin_imports():
    plugin = HERE.parents[1] / "src/netops_core/plugins/xt"
    files = list(plugin.rglob("*fabric_engine*.py"))
    assert any(path.stem == "fabric_engine_admin" for path in files)
    for path in files:
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] != "netops_admin", path
            elif isinstance(node, ast.Import):
                assert all(item.name.split(".")[0] != "netops_admin" for item in node.names), path


def test_service_rendering():
    from netops_admin import profiles

    domain = profiles.fabric_engine_domain("ntp-server")
    assert domain is profiles.fabric_engine_domain("system-name")
    assert domain.ntp_create("192.0.2.10", "no") == ("ntp server 192.0.2.10", "no ntp server 192.0.2.10 enable")
    with pytest.raises(domain.Refused) as refused:
        domain.ntp_create("192.0.2.10", "invalid")
    assert refused.value.code == "invalid_value"


def test_second_peer_fails(tmp_path, monkeypatch):
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import approval, gate, mcp_server
    from netops_core.session import SessionError

    provide_admin_configuration()
    monkeypatch.setitem(gate._FALLBACK, "input", gate.Input(document={
        "schema": "netops-security-modes-1", "admin_gate": "warn"}))
    monkeypatch.setattr(approval, "DEFAULT", approval.OFF)
    monkeypatch.syspath_prepend(str(ADMIN))
    sample = runpy.run_path(str(ADMIN / "test_fabric_engine_pair.py"))
    lab, runtime, body, names = sample["mcp_pair_lab"](tmp_path, monkeypatch)
    transport = sample["Transport"]
    finish = transport.finish_config

    def fail_second(channel):
        if channel.index == 1:
            lab.events.append(("refused", 1))
            raise SessionError("Second peer unavailable", code="disconnected")
        finish(channel)

    monkeypatch.setattr(transport, "finish_config", fail_second)
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    assert preview["result"] == "ready" and preview["plan"]["devices"] == list(names)
    result = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    events = [json.loads(row) for row in Path(runtime.config.audit_file).read_text().splitlines()]
    history = [event for event in events if event.get("change_id") == result["change_id"]]
    steps = [event["step"].removeprefix("fabric_engine_pair_") for event in history if event["event"] == "step"]
    assert steps == ["arming", "armed", "arming", "armed", "applying", "verified", "first_readback",
                     "second_baseline", "applying", "recovery_pending", "verified", "recovery_pending",
                     "verified", "canceling", "confirmed", "canceling", "confirmed"]
    assert result["result"] == "reverted" and result["reason_codes"] == ["fabric_engine_apply_unverified"]
    assert lab.events == [("arm", 0), ("arm", 1), ("write", 0), ("pending-read", 0),
                          ("refused", 1), ("inverse", 0),
                          ("cancel", 0), ("cancel", 1)]
    assert lab.sides == [0, 0] and not any(lab.armed)
    assert history[0]["event"] == "start" and history[-1]["event"] == "result"
    assert history[-1]["result"] == "reverted"
