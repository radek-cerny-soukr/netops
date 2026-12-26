"""Enrollment binds file names and bytes independently of the installation root."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

ADMIN_TESTS = Path(__file__).resolve().parents[3] / "netops-admin/tests"


# Captured with the same device, transport and manifest encoding on the 1.0.24 release. The 29 exos-* profiles
# whose measured_evidence names the platform Switch Engine / EXOS-VM (1.0.25, was ExtremeXOS / ExtremeXOS VM) change
# the exos- value; 1.0.24 had 90a0a3d32e67c0664eca82bf04f7cc47c2bb732d6f024559fa7fe1bf52712179.
# 1.0.28 changes the text rollback_evidence of fabric-engine-smlt and fabric-engine-virtual-ist, and with it the
# fabric-engine- value and the binding; 1.0.24 had a0fe1e9af95e97ecaaac2e2ecb3e6d53894c8a862894af7a75ed81e3d4630d7c and
# 8c3a37c82b21b30e9f91450e6c40b7745409875175ade59b06a1e35180f216fa.
EXPECTED = {
    "exos-": "3f6eba13e3c95929ad17636bca3388e6f1290fa301e023c3394cc7688eaf8826",
    "fabric-engine-": "749e48ef5b83bced296e82028aeef022381bc099596099edfd8a4f48370392a9",
    "binding": "3e1bc986abe24d04ce02cccba4695435c9b4a02fccec2d992c1cfe2d61628f75",
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fabric_replay():
    from netops_admin.config import Device

    workflow = runpy.run_path(str(ADMIN_TESTS / "test_fabric_engine_mcp_workflows.py"))
    device = Device(name="example", platform="fabric_engine", address="192.0.2.1", port=22,
                    host_key_fingerprint="", vault="", credential="setter", firmware="9.3.1.0",
                    safeguard_seconds=60, confirm_margin_seconds=20, protected={}, check_credential="reader",
                    fabric_engine_isolated=(("vlan", "3999"), ("interface", "vlan 3999")))
    return device, workflow["Wire"]()


def fingerprints():
    from netops_admin import enrollment

    manifest = enrollment.profile_manifest()
    result = {}
    for prefix, count in (("exos-", 50), ("fabric-engine-", 23)):
        selected = {name: value for name, value in manifest.items() if name.startswith(prefix)}
        assert len(selected) == count
        result[prefix] = digest(selected)
    device, wire = fabric_replay()
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(None, device, writer, checker, enrolled=False)
    result["binding"] = proof.binding
    return result


if __name__ == "__main__":
    from netops_admin import profiles

    if len(sys.argv) > 1:
        root = Path(sys.argv[1])
        for package in ("netops_admin", "netops_core"):
            assert Path(sys.modules[package].__file__).is_relative_to(root)
        sources = profiles.profile_sources()
        profiles.profile_sources = lambda: reversed(sources)
    print(json.dumps(fingerprints(), sort_keys=True))


def test_xt_profile_fingerprints(tmp_path):
    assert fingerprints() == EXPECTED
    for package in ("netops_admin", "netops_core"):
        shutil.copytree(Path(sys.modules[package].__file__).parent, tmp_path / package)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(tmp_path), *sys.path]))
    other = subprocess.check_output([sys.executable, "-B", __file__, str(tmp_path)], env=env, text=True)
    assert json.loads(other) == EXPECTED
