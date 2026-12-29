"""Switch Engine (EXOS) Admin plan and preview replay with the recorded transports."""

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
MODULES = ("exos_aaa", "exos_access_profiles", "exos_acl")
TABLES = ("account", "radius-server", "tacacs-server", "dhcp-snooping", "acl-policy", "acl-attachment")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def replay(directory, failure=False):
    # Import the real Admin fixtures with their own conftest in a fresh interpreter.
    sys.path.insert(0, str(ADMIN / "tests"))
    import test_exos_aaa as aaa
    import test_exos_acl as acl
    import test_exos_switch_port_controls as controls
    from test_exos_plan import build
    from netops_admin import engine, errors, execute, gate
    from netops_core import api, registry

    exos_secrets = registry.layer(api.Family.EXTREME, "plan.exos_secrets")

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    value = "".join(chr(65 + n) for n in range(16))
    result = {}
    for table in TABLES:
        path = directory / table
        path.mkdir()
        with pytest.MonkeyPatch.context() as patch:
            if table.startswith("acl-"):
                device, runtime = acl.runtime_for(patch, path)
                if table == "acl-policy":
                    item = aaa.change(table, acl.NAME, "create", {"policy-content": acl.POLICY}, 1)
                else:
                    device.files[acl.NAME + ".pol"] = acl.POLICY.encode()
                    item = aaa.change(table, "vlan:" + acl.VLAN, "create", {"policy": acl.NAME}, 1)
            elif table == "dhcp-snooping":
                device = controls.ControlExos()
                runtime, item = controls.run(path, device, *controls.SCENARIOS["snooping"][:5])
            else:
                device = aaa.AaaExos()
                runtime = aaa.make_runtime(path, device)
                if table == "account":
                    item = aaa.change(table, "svc-backup", "create",
                                      {"role": "user", "password-ref": next(iter(aaa.VAULT))}, 1)
                else:
                    _, key, changes, impact = aaa.SCENARIOS[table.split("-")[0]]
                    item = aaa.change(table, key, "create", changes, 1, impact)
                patch.setattr(device, "secret_value", lambda name: value)

            if failure:
                # Trigger the real plugin refusal at placeholder construction.
                placeholder = exos_secrets.placeholder

                def checked(entry):
                    exos_secrets.check_plan(None, table, {"predicted": {"after": {"name": placeholder(entry)}}})

                patch.setattr(exos_secrets, "placeholder", checked)
                with pytest.raises(errors.Rejected) as caught:
                    build(table)
                refused = execute.preview(runtime, "sw", item)
                assert refused["result"] == "rejected"
                assert refused["reason_codes"] == [exos_secrets.REF_UNUSABLE]
                assert not device.applied_blocks
                role = caught.value
                plugin = role.__cause__
                assert isinstance(plugin, api.Rejected)
                assert plugin.__cause__ is None
                assert any(frame.name == "render" for frame in pytest.ExceptionInfo.from_exception(plugin).traceback)
                for error in (role, plugin):
                    assert error.reason_codes == refused["reason_codes"]
                    assert error.reasons == refused["reasons"]
                return refused["reason_codes"]

            plan, raw = build(table)
            verdict = engine.verify(plan, raw, expect="before")
            assert verdict["result"] == "match"
            preview = execute.preview(runtime, "sw", item)
            assert preview["result"] == "ready", (table, preview.get("reason_codes"))
            assert not device.applied_blocks
            if table in TABLES[:3]:
                if not any(value in line for line in device.exos_secret_bundle.resolve_all(preview["commands"])):
                    raise AssertionError("vault placeholder was not resolved")
                if value in json.dumps([preview, plan, verdict]) or value in aaa.stored_text(path):
                    raise AssertionError("unmasked vault value")
            fields = {k: preview[k] for k in ("commands", "inverse_commands", "prechecks", "predicted")}
            result[table] = digest([plan, verdict, fields])
    return result


if __name__ == "__main__":
    from exos_reference import pin_admin_version

    pin_admin_version()
    print(json.dumps(replay(Path(sys.argv[1]), len(sys.argv) > 2)))
    sys.exit()


def test_plan_verify_and_preview(tmp_path):
    output = subprocess.check_output([sys.executable, "-B", __file__, str(tmp_path)], text=True)
    assert json.loads(output) == {
        "account": "71f370a01d9fe3742a26376655b3372bc5acb6d2d06e6281b47a583c76fb6f87",
        "radius-server": "2c134de4dceb94738ce9ffbb0facdb3204d1527f55b85f58362646e89b5b85db",
        "tacacs-server": "9127d56da25953dac0158362ae7de77ed57475f1a9d6a080583244b8e188f160",
        "dhcp-snooping": "b07ed29ffcd039ab1cca0fff480ea92aad84ec93fb9f9cc7dce5f1e2cb0302de",
        "acl-policy": "29e65f69413f7c168c741198dd21f68583d1e9b3da92947cb1008ee628a277b2",
        "acl-attachment": "913c91813d04d035f655f605bf334a3f2d01f53a2c62b7d1d055281208c18f5a",
    }


@pytest.mark.parametrize("name", MODULES)
def test_plugin_location(name):
    from netops_admin import plugin_host

    with pytest.raises(ModuleNotFoundError) as caught:
        importlib.import_module("netops_admin." + name)
    assert caught.value.name == "netops_admin." + name
    layer = plugin_host.xt_layer("plan." + name)
    assert layer.TABLES and layer is plugin_host.xt_layer("plan." + name)


def test_conversion_in_other_admin_modules(tmp_path):
    gate = runpy.run_path(str(ADMIN / "tests/support/check_gates.py"))
    package = tmp_path / "src/netops_admin/nested"
    package.mkdir(parents=True)
    (package / "other.py").write_text("with plugin_host.converting():\n    first()\n    second()\n")
    assert any("conversion block" in error for error in gate["import_errors"](tmp_path))


def test_secret_refusal(tmp_path):
    subprocess.run([sys.executable, "-B", __file__, str(tmp_path), "exos_secrets"], check=True)


@pytest.mark.parametrize("name", MODULES)
def test_preview_refusal(name, tmp_path):
    # Keep exercising these captures after they leave the temporary import table.
    from test_exos_plan_n7 import EXPECTED

    script = Path(__file__).with_name("test_exos_plan_n7.py")
    output = subprocess.check_output([sys.executable, "-B", str(script), name, str(tmp_path)], text=True)
    refused, chain = json.loads(output)
    assert refused["result"] == "rejected"
    assert digest(refused) == EXPECTED[name]
    assert [entry[0] for entry in chain] == ["netops_admin.errors", "netops_core.api"]
