"""Switch Engine (EXOS) link and routing planners through the Admin boundary."""

import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

HERE = Path(__file__).resolve().parent
ADMIN_TESTS = HERE.parents[2] / "netops-admin" / "tests"


def replay(directory):
    # Load the recorded transports with the Admin conftest in a fresh interpreter.
    sys.path.insert(0, str(ADMIN_TESTS))
    import test_exos_stpd_vlan_port as binding
    import test_exos_switch_dynamic_routing as routing
    from test_exos_switch_aggregation import Links, PeerLinks, SharingLinks
    from test_exos_switch_vlan_admin import args, setup
    from test_exos_plan import build
    from netops_admin import engine, execute, gate
    from netops_admin.request import parse_request

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    peer = PeerLinks()
    peer.peer = "192.0.2.2"
    domain = Links()
    domain.stp = True
    cases = (
        (PeerLinks(), args("mlag-peer", {"peer-ip": peer.peer}, "host04", op="create")),
        (peer, args("mlag-port", {"peer": "host04", "mlag-id": 104}, "8", op="create")),
        (SharingLinks(), args("sharing", {"members": ["10"]}, op="create")),
        (domain, args("stpd", {"priority": 28672}, "g44stp")),
        (binding.BindingSwitch(), binding.request("create")),
        (routing.RoutingExos(), args("ospf-area", {}, "ospf:" + routing.AREA, op="create")),
    )
    result = {}
    for device, body in cases:
        table = body["table"]
        path = directory / table
        path.mkdir()
        plan, raw = build(table)
        verdict = engine.verify(plan, raw, expect="before")
        assert verdict["result"] == "match"
        with pytest.MonkeyPatch.context() as patch:
            if table == "ospf-area":
                runtime = routing.runtime_for(path, device)
            else:
                options = {"firmware": binding.BUILD} if table == binding.TABLE else {}
                runtime = setup(patch, path, device, **options)
                if table.startswith("mlag-"):
                    runtime.simulate_unmeasured_profiles = True
            request = parse_request(json.dumps(body).encode())
            preview = execute.preview(runtime, "sw", request)
            assert preview["result"] == "ready", (table, preview.get("reason_codes"))
            assert not device.applied_blocks
        fields = {k: preview[k] for k in ("commands", "inverse_commands", "prechecks", "predicted")}
        result[table] = hashlib.sha256(json.dumps([plan, verdict, fields], sort_keys=True).encode()).hexdigest()
    return result


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1]))))
    sys.exit()


def test_plan_verify_and_preview(tmp_path):
    output = subprocess.check_output([sys.executable, "-B", __file__, str(tmp_path)], text=True)
    assert json.loads(output) == {
        "mlag-peer": "7ca063cd04beae2f777a0e3bf3676e5a2e71efc45d2352513ad41eb68e5ed678",
        "mlag-port": "8c5f158b79b101869110eb9b9ed398f1d86b64f36e053c82a181b9938f47b863",
        "sharing": "080caa06afff9bb1ce42cee1bf5e65bff97895dd1cef679d34c4517f8c452274",
        "stpd": "525bd72ac84c2adb575b3db781707f798ef9973d64c024fdf050eaf4406458b6",
        "stpd-vlan-port": "69c9b6edcc4c96e6c043a6bc0fa06a747dc7d68471fa24fce62d15fa62ec34d7",
        "ospf-area": "221a5b022a3ed67c18bf83aa542b66c65403c4bc5cb7df23817468a270fe6097",
    }


@pytest.mark.parametrize("name", ["exos_g44", "exos_g46"])
def test_planner_binding(name):
    from netops_admin import engine, plugin_host, prediction
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    from netops_core import api, registry

    with pytest.raises(ModuleNotFoundError) as caught:
        importlib.import_module("netops_admin." + name)
    assert caught.value.name == "netops_admin." + name
    layer = plugin_host.xt_layer("plan." + name)
    for consumer in (engine, prediction):
        assert getattr(consumer, name) is layer
    assert getattr(exec_exos, name) is getattr(engine.exos, name) is registry.layer(api.Family.EXTREME, "plan." + name)


@pytest.mark.parametrize("name", ["exos_g44", "exos_g46"])
def test_missing_module_preview(name, tmp_path):
    # Keep the original refusal fingerprints when the temporary role imports disappear.
    from test_exos_plan import RecordedSwitch, build
    from test_exos_plan_n7 import CASES, EXPECTED
    from netops_admin import errors
    from netops_core import api

    output = subprocess.check_output([sys.executable, "-B", str(HERE / "test_exos_plan_n7.py"), name, str(tmp_path)],
                                     text=True)
    result, chain = json.loads(output)
    assert result["result"] == "rejected"
    assert hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest() == EXPECTED[name]
    assert chain == [[source, "Rejected", "; ".join(result["reasons"]), result["reason_codes"], result["reason_details"]]
                     for source in ("netops_admin.errors", "netops_core.api")]

    table, module = CASES[name]
    raw = RecordedSwitch(table).query("show configuration")
    with pytest.raises(errors.Rejected) as rejected:
        build(table, snapshot=raw.replace(f"# Module {module} configuration.", "#"))
    assert isinstance(rejected.value.__cause__, api.Rejected)
    assert rejected.value.reason_codes == result["reason_codes"]


def test_invalid_ospf_area_does_not_hide_valid_entries():
    from test_exos_plan import RecordedSwitch, build
    from netops_admin import engine

    raw = RecordedSwitch("ospf-area").query("show configuration")
    header = "# Module ospf configuration."
    plan, snapshot = build("ospf-area", snapshot=raw.replace(header, header + "\ncreate ospf area invalid"))
    assert engine.verify(plan, snapshot, expect="before")["result"] == "match"
