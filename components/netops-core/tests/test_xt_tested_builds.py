"""Connection and consumer evidence frozen before moving the Extreme builds to the plugin."""

import ast
from itertools import product
from pathlib import Path

from netops_core import firmware_warnings, platforms, tested
from netops_core.plugins.xt.identity import fabric_engine

COMPONENTS = Path(__file__).resolve().parents[2]
SE = (("5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32"),
      ("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32"))
FE = (("5520-24T", "FEGNS3.9.3.1.0.GA"), ("5320-48T-8XE", "9.3.3.0.GA"),
      ("4220-12P-4X", "9.3.3.0.GA"))
X4XX = "33.7.1.6-patch1-11"
CONNECTION = {"exos": ("33.6.1.14", "33.7.1.6", X4XX, *SE), "fabric_engine": FE}


def test_consumer_builds():
    from netops_core.plugins.xt.audit import l1_fabric_engine as audit
    from netops_core.plugins.xt.disclosure import config_exos_adapter as config
    from netops_core.plugins.xt.plan import fabric_engine_enrollment as enrollment

    assert tested.FABRIC_ENGINE_CORE_BUILDS == FE
    assert tested.SWITCH_ENGINE_CORE_BUILDS == SE
    assert {os: tested.VERIFIED_FIRMWARE[os] for os in CONNECTION} == CONNECTION
    assert audit.VM_BUILD == FE[0]
    assert audit.DEFAULT_BUILDS == enrollment._GUARD_BUILDS == frozenset(FE)
    assert config.TESTED == ("X440G2-12p-10G4", "33.7.1.6", "patch1-11")
    assert config.TESTED_VM == ("EXOS-VM", "33.6.1.14", "")
    assert config.TESTED_SWITCH_ENGINE == tuple((model, "33.7.1.6", "patch1-32") for model, _ in SE)


def check_connection(os, model, build):
    device = (platforms.device_identity(os, build, model) if os == "exos"
              else platforms.device_identity(os, None, model, build=build))
    version = device.version if os == "exos" else device.build
    actual = tested.device_firmware(device.os, version, device.model)
    assert actual == tested.support(os, build, CONNECTION[os], model=model)
    return actual


def test_connection_matrix():
    models = [None, "EXOS-VM", "X440G2-12p-10G4", *(model for model, _ in SE + FE)]
    builds = {*CONNECTION["exos"][:3], *(build for _, build in SE + FE)}
    for case in product(CONNECTION, models, builds):
        check_connection(*case)
    for os in CONNECTION:
        assert check_connection(os, None, None)["status"] == "unknown"


def test_real_switch_engine_banners():
    root = COMPONENTS / "netops-helper/tests/fixtures"
    real = root / "real/exos"
    for path, model, build in (
        (real / "exosvm_33.6.1.14/version.txt", "EXOS-VM", "33.6.1.14"),
        (real / "x440g2-12p-10g4_33.7.1.6/version.txt", "X440G2-12p-10G4", X4XX),
        (real / "switch-engine_33.7.1.6-patch1-32/5320-version.out", *SE[0]),
        (real / "switch-engine_33.7.1.6-patch1-32/4220-version.out", *SE[1]),
        (root / "identity/extreme_exos.txt", None, "21.1.2.6"),
        (root / "identity/full_extreme_exos.txt", None, "31.1.0.631"),
    ):
        with firmware_warnings.firmware_result() as finish:
            firmware_warnings.observe_cli("device", "exos", "show version", 0, path.read_text())
            if model:
                switch = path.with_name(path.name.replace("version", "switch"))
                firmware_warnings.observe_cli("device", "exos", "show switch", 0, switch.read_text())
            device = firmware_warnings.observed_identity("device")
            assert (device.model, device.version) == (model, build)
            result = check_connection(device.os, device.model, device.version)
            assert bool(finish({}).get("warnings")) == (result["status"] == "untested")


def test_real_fabric_engine_banners():
    fixtures = Path(__file__).parent / "fixtures"
    for folder, suffix, expected in (("9.3.1.0", "", FE[0]), ("9.3.3.0", "", FE[1]), ("9.3.3.0", "-4220", FE[2])):
        root = fixtures / ("fabric-engine-" + folder)
        observed = fabric_engine.identity((root / f"sys-info{suffix}.txt").read_text(),
                                          (root / f"software{suffix}.txt").read_text())
        assert (observed.model, observed.build) == expected
        assert observed.firmware_support() == check_connection("fabric_engine", *expected)


def test_no_parallel_connection_declarations():
    names = {"FABRIC_ENGINE_CORE_BUILDS", "SWITCH_ENGINE_CORE_BUILDS", "_ADAPTED_FIRMWARE",
             "X4XX", "VM_BUILD", "DEFAULT_BUILDS", "_GUARD_BUILDS", "TESTED", "TESTED_VM", "TESTED_SWITCH_ENGINE"}
    literals = {"patch1-11", "patch1-32", *CONNECTION["exos"][:3],
                *(build for _, build in SE + FE)}
    duplicates = []
    for path in COMPONENTS.glob("netops-*/src/**/*.py"):
        text = path.read_text(encoding="utf-8")
        if not any(name in text for name in names):
            continue
        for node in ast.parse(text).body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned = {t.id for target in targets for t in ast.walk(target) if isinstance(t, ast.Name)}
            if not assigned & names or node.value is None:
                continue
            values = {item.value for item in ast.walk(node.value) if isinstance(item, ast.Constant)}
            # OS IDs are legitimate arguments of a query, but never keys of the adapted table.
            if values & literals or ("_ADAPTED_FIRMWARE" in assigned and values & CONNECTION.keys()):
                duplicates.append((path.name, node.lineno))
    assert not duplicates


def test_unique_x435_x440_live_admin_build():
    marked = [row.build for row in tested.identities("exos")
              if row.model is None and getattr(row.build, "purpose", None)]
    assert marked == [X4XX]
    assert marked[0].purpose == "live-admin-switch-engine-patch"
