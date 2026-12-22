"""Switch Engine (EXOS) planning, approved writes and refusal paths on recorded transports."""

import ast
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

TESTS = Path(__file__).resolve().parents[1]
MODULES = ("exos_secrets", "exos_services", "exos_vlan_vr")
TABLES = ("snmpv3-user", "dhcp-server", "bootprelay", "dns-server", "ntp-server", "vlan", "vlan-tag", "virtual-router")


def scenario(path, table):
    import test_exos_aaa as aaa
    import test_exos_switch_access_control as dhcp
    import test_exos_switch_dhcp as services
    import test_exos_switch_port_controls as controls
    import test_exos_switch_rest as vlan

    if table == "snmpv3-user":
        device = aaa.AaaExos()
        _, key, changes, _ = aaa.SCENARIOS["snmp-user"]
        runtime = aaa.make_runtime(path, device)
        item = aaa.change(table, key, "create", changes, 1)
    elif table in ("dhcp-server", "bootprelay"):
        device = dhcp.DHCPDevice()
        runtime = dhcp.make_runtime(path, device, firmware=dhcp.FIRMWARE)
        item = dhcp.request(table, dhcp.POOL if table == "dhcp-server" else dhcp.RELAY)
    elif table in services.SCENARIOS:
        device = services.ServiceExos("x440", table)
        device.firmware = "33.7.1.6"
        runtime = services.make_runtime(path, device, firmware=device.firmware)
        item = services.request(table=table, key=device.key, op="create", changes={})
    elif table == "vlan":
        device = vlan.G43Exos()
        runtime = vlan.make_runtime(path, device)
        item = vlan.req(changes={"tag": 3943, "description": "switch-rest test",
                                 "tagged-ports": ["2", "3"], "untagged-ports": ["10"]})
    else:
        device = controls.ControlExos()
        values = controls.SCENARIOS["tag" if table == "vlan-tag" else "vr"]
        runtime, item = controls.run(path, device, *values[:5])
    return device, runtime, item


def replay(directory):
    # Keep the Admin fixture modules and their conftest out of the Core test process.
    sys.path.insert(0, str(TESTS.parents[1] / "netops-admin/tests"))
    from test_exos_aaa import stored_text
    from test_exos_plan import build
    from netops_admin import access, engine, errors, execute, gate

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    captures = {}
    for table in TABLES:
        path = directory / table
        path.mkdir()
        plan, raw = build(table)
        verdict = engine.verify(plan, raw, expect="before")
        assert verdict["result"] == "match"
        device, runtime, item = scenario(path, table)
        if table in ("ntp-server", "dns-server"):
            selected = engine.exos.scoped_module(table)
            assert selected.__name__.split(".")[-1] == "exos_services"
            assert selected is engine.exos.exos_services
        extra = []
        if table == "snmpv3-user":
            entries = sorted(item.changes[k] for k in ("auth-password-ref", "privacy-password-ref"))
            values = {entry: "".join(chr(65 + i + j) for j in range(18)) for i, entry in enumerate(entries)}

            def unavailable(name):
                raise errors.Rejected(["vault entry unavailable"])

            device.secret_value = unavailable
            refused = execute.preview(runtime, "sw", item)
            assert refused["result"] == "rejected"
            assert refused["reason_codes"] == ["secret_ref_unusable"]
            assert "vault entry unavailable" in refused["reasons"][0]
            assert not device.applied_blocks
            device.secret_value = values.__getitem__
        preview = execute.preview(runtime, "sw", item)
        assert preview["result"] == "ready", (table, preview.get("reason_codes"))
        with pytest.raises(errors.Rejected) as denied:
            execute.apply(runtime, "sw", item)
        assert not device.applied_blocks
        record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
        assert record["result"] == "confirmed", table
        if table == "snmpv3-user":
            line = next(line for line in device.typed if "snmpv3 add user" in line)
            error = device.exos_secret_bundle.hide(line)
            answer = "readback " * 16 + error + " failed" * 25
            detail = execute._change_failure(plan, access.AccessError(answer))
            assert detail.endswith("...") and len(detail) == execute.FAILURE_DETAIL_LIMIT
            for value in values.values():
                if value not in line or value in json.dumps([preview, verdict, plan, record, str(denied.value),
                                                             detail, error]) or value in stored_text(path):
                    raise AssertionError("incorrect secret transport or masking")
            extra.extend([detail, error])
        fields = [preview[k] for k in ("commands", "inverse_commands", "prechecks", "predicted")]
        public = [plan, verdict, fields, denied.value.reasons, denied.value.reason_codes, record["result"], extra]
        captures[table] = hashlib.sha256(json.dumps(public, sort_keys=True).encode()).hexdigest()
    return captures


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1]))))
    sys.exit()


def test_recorded_writes(tmp_path):
    output = subprocess.check_output([sys.executable, "-B", __file__, str(tmp_path)], text=True)
    assert json.loads(output) == {
        "snmpv3-user": "f0eaee7472868f4004c419a6ded46701e15bd66daf9a702e87ba0b195d1078c1",
        "dhcp-server": "f01e4e1ef034dd1f4faca6a0287537412bf830b29ee04b638d5d498a1edf22fe",
        "bootprelay": "00bb523d7c9e7232e04b6c57aab05fa1787fb8d32567ec6e622b4b80b59efb7e",
        "dns-server": "627d4b2fcd0a887c232e0216f2fa11b481ceed3cef378f6ecff818b308b60a42",
        "ntp-server": "ce5b7be83f1c295baf17566362d6a67ffb366e512bbdfcef1b4f7efdfd329992",
        "vlan": "268e3ab426f75e099343c147a0412e1d8ba792363dd2da5aca4dbae1eb94aafc",
        "vlan-tag": "8d4de4a0a455de15af63df5186f338f9de0867a409f855ad13300c16c3df66c6",
        "virtual-router": "811a840b0e7d5b9a45181b7095afc543c30eae8e5f0eaf2fc8adb86afa6dc4d9",
    }


@pytest.mark.parametrize("name", MODULES)
def test_plugin_location(name):
    from netops_admin import engine, execute, plugin_host

    with pytest.raises(ModuleNotFoundError) as caught:
        importlib.import_module("netops_admin." + name)
    assert caught.value.name == "netops_admin." + name
    layer = plugin_host.xt_layer("plan." + name)
    if name == "exos_services":
        assert engine.exos_services is execute.exos_services is layer


def test_aaa_has_no_admin_import():
    from netops_core import api, registry

    aaa = registry.layer(api.Family.EXTREME, "plan.exos_aaa")
    tree = ast.parse(Path(aaa.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "netops_admin"
        elif isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "netops_admin" for alias in node.names)


def test_secret_refusal_in_aaa(monkeypatch):
    from netops_admin import errors
    from netops_core import api, registry
    from test_exos_plan import build

    secrets = registry.layer(api.Family.EXTREME, "plan.exos_secrets")
    placeholder = secrets.placeholder

    def invalid(entry):
        secrets.check_plan(None, "snmpv3-user", {"predicted": {"after": {"name": placeholder(entry)}}})

    monkeypatch.setattr(secrets, "placeholder", invalid)
    with pytest.raises(errors.Rejected) as refused:
        build("snmpv3-user")
    plugin = refused.value.__cause__
    assert isinstance(plugin, api.Rejected)
    assert refused.value.reason_codes == plugin.reason_codes == [secrets.REF_UNUSABLE]
    assert refused.value.reasons == plugin.reasons == ["a predicted state names a secret"]
    assert any(frame.name == "render" for frame in pytest.ExceptionInfo.from_exception(plugin).traceback)


@pytest.mark.parametrize("name", MODULES)
def test_preserved_preview(name, tmp_path):
    from test_exos_plan_n7 import EXPECTED

    script = Path(__file__).with_name("test_exos_plan_n7.py")
    output = subprocess.check_output([sys.executable, "-B", str(script), name, str(tmp_path)], text=True)
    refused, chain = json.loads(output)
    assert refused["result"] == "rejected"
    assert hashlib.sha256(json.dumps(refused, sort_keys=True).encode()).hexdigest() == EXPECTED[name]
    assert chain == [[source, "Rejected", "; ".join(refused["reasons"]), refused["reason_codes"], refused["reason_details"]]
                     for source in ("netops_admin.errors", "netops_core.api")]


@pytest.mark.parametrize(("table", "code"), [
    ("dns-server", "exos_service_readback_unreadable"),
    ("vlan-tag", "exos_vlan_vr_readback_unreadable"),
    ("netlogin-mac", "exos_netlogin_readback_unreadable"),
    ("inline-power-port", "exos_port_control_readback_unreadable"),
])
def test_scoped_read_failure(table, code):
    from netops_admin import access, errors, plugin_host
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    class FailedRead:
        def check_query_status(self, command):
            raise access.AccessError("read failed")

    with pytest.raises(errors.Rejected) as refused:
        exec_exos.observe(FailedRead(), {"table": table, "key": "2"})
    assert refused.value.reason_codes == [code]
