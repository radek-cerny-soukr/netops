"""Keep the Core registry in sync with live firmware evidence and the ZoneFlex capture."""

import ast
import json
from pathlib import Path
import runpy
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from release.support_records import fortinet_audit_resources  # noqa: E402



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
            "exos": ("exos-vm", "x435", "x440-g2", "exos.4220", "exos.5320"),
            "fabric_engine": ("fabric_engine.vm", "fabric_engine.5320", "fabric_engine.4220"),
            "cisco_ios": ("iosv", "iosvl2"),
            "cisco_xe": ("iol-xe", "iol-l2-xe"),
            "cisco_nxos": ("nexus-9000v",),
            "arista_eos": ("ceoslab",),
            "juniper_junos": ("vjunos-switch",),
            "juniper_junos_els": ("vjunos-switch",),
            "ruckus_unleashed": ("ruckus-unleashed",),
            "ruckus_zoneflex": ("ruckus-zoneflex",),
        }
        models = {"ceoslab": evidence["platforms"]["ceoslab"]["name"], "fabric_engine.vm": "5520-24T",
                  "fabric_engine.5320": evidence["platforms"]["fabric_engine.5320"]["name"],
                  "fabric_engine.4220": evidence["platforms"]["fabric_engine.4220"]["name"], "ruckus-zoneflex": "7055",
                  # Switch Engine on universal hardware: the System Type that show switch prints for the model
                  "exos.4220": evidence["platforms"]["exos.4220"]["name"] + "-SwitchEngine",
                  "exos.5320": evidence["platforms"]["exos.5320"]["name"] + "-SwitchEngine"}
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
            pending = {build for device in evidence["devices"]["rows"] for item in device["firmware"]
                       if item.get("awaiting_live") for key in evidence_ids
                       for build in item["builds"].get(key, ())}
            self.assertTrue(expected.isdisjoint(pending), platform)
            self.assertEqual(set(entries), expected | pending, platform)

    def test_tested_fortiswitch_builds_track_the_auditor_evidence(self):
        # Managed switches keep their own tested list in the FortiSwitch Auditor (firmware warnings only).
        source = (fortinet_audit_resources() / "fortiswitch_audit.py").read_text(encoding="utf-8")
        assignment = next(node for node in ast.parse(source).body if isinstance(node, ast.Assign)
                          and any(getattr(target, "id", None) == "TESTED_SWITCH_FIRMWARE" for target in node.targets))
        registered = set(ast.literal_eval(assignment.value))
        evidence = json.loads((ROOT / "release/support-evidence.json").read_text(encoding="utf-8"))
        models = {"fortiswitch-108e": "FortiSwitch-108E", "fortiswitch-224e-poe": "FortiSwitch-224E-POE",
                  "fortiswitch-324g": "FortiSwitch-324G"}
        expected = {(models[platform], build)
                    for row in evidence["evidence"] if row["function"].get("profile") == "fortiswitch"
                    and {"live", "replay"} & set(row["kind"])
                    for platform, builds in row["build"].items() for build in builds if build is not None}
        # A build without a historical role record rests on its scoped Auditor measurement (a live read or a replayed capture).
        records = json.loads((ROOT / "release/support-records.json").read_text(encoding="utf-8"))
        for row in records["measurements"]:
            device = row["device"]
            if ((row["role"], device["os"]) == ("Auditor", "fortiswitch") and row["kind"] in ("read", "archive")
                    and row["result"] in ("success", "limited")):
                build = f"{device['version']} build{device['build']}"
                self.assertTrue(any(model == device["model"] and build in evidence["platforms"][platform]["builds"]
                                    for platform, model in models.items()), row["id"])
                expected.add((device["model"], build))
        self.assertTrue(expected)
        self.assertEqual(registered, expected)


if __name__ == "__main__":
    unittest.main()
