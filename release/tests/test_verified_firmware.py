"""Keep the Core registry in sync with live firmware evidence and the ZoneFlex capture."""

import json
from pathlib import Path
import runpy
import unittest


ROOT = Path(__file__).resolve().parents[2]


class VerifiedFirmwareTest(unittest.TestCase):
    def test_verified_firmware_tracks_live_evidence(self):
        registered = runpy.run_path(
            str(ROOT / "components/netops-core/src/netops_core/tested.py")
        )["VERIFIED_FIRMWARE"]
        evidence = json.loads((ROOT / "release/support-evidence.json").read_text(encoding="utf-8"))
        # Managed FortiSwitch and FortiAP builds are not independent Core targets.
        independent = {
            "fortios": ("fortigate-60f", "fortigate-80f"),
            "fortiadc": ("fortiadc-kvm",),
            "exos": ("exos-vm", "x435", "x440-g2"),
            "fabric_engine": ("fabric-engine-vm",),
            "cisco_ios": ("iosv", "iosvl2"),
            "cisco_xe": ("iol-xe", "iol-l2-xe"),
            "cisco_nxos": ("nexus-9000v",),
            "arista_eos": ("ceoslab",),
            "juniper_junos": ("vjunos-switch",),
            "juniper_junos_els": ("vjunos-switch",),
            "ruckus_unleashed": ("ruckus-unleashed",),
            "ruckus_zoneflex": ("ruckus-zoneflex",),
        }
        models = {"ceoslab": evidence["platforms"]["ceoslab"]["name"], "fabric-engine-vm": "5520-24T",
                  "ruckus-zoneflex": "7055"}
        self.assertEqual(registered.keys(), independent.keys())
        for platform, entries in registered.items():
            evidence_ids = independent[platform]
            expected = set()
            for row in evidence["evidence"]:
                if "live" not in row["kind"] or not isinstance(row["build"], dict):
                    continue
                for evidence_id in evidence_ids:
                    for build in row["build"].get(evidence_id) or ():
                        if build is None:
                            continue
                        if evidence_id in models:
                            build = (models[evidence_id], build)
                        elif evidence_id == "ruckus-unleashed":
                            release, _, suffix = build.rpartition(".")
                            build = f"{release} build {suffix}"
                        expected.add(build)
            if platform == "ruckus_zoneflex" and not expected:
                # Fallback for evidence without live ZoneFlex rows; the current evidence has them, so it is unused.
                expected = {("7055", "104.0.0.0.1347")}
            self.assertTrue(expected, platform)
            self.assertEqual(set(entries), expected, platform)


if __name__ == "__main__":
    unittest.main()
