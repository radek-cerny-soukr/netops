"""firmware_support of the tested Fortinet builds stays as it was before the plugin declared them (podpora-api).

Every identity is read from a real banner of the fixtures (get system status of FortiGate and FortiADC, the managed
FortiSwitch and FortiAP status, the FortiExtender sys-info). For each one the test records what Core and Admin answer:
the connection firmware_support (tested.device_firmware), the firmware warning of the banner (firmware_warnings), and
the Admin firmware_support of every Fortinet profile of the controller OS (as measured, unmeasured, and for the
operations update, create and delete), with status, platform, tested versions and message. The expected answers
(fixtures/ft_firmware_support_parity.json) were recorded with the same function on the tree before the move; a
refusal follows from the status (admin_gate refuses firmware_not_verified for untested and unknown).

Run as a script, it prints the current answers as the expected document.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

COMPONENTS = Path(__file__).resolve().parents[2]
EXPECTED = Path(__file__).resolve().parent / "fixtures/ft_firmware_support_parity.json"
STATUS = re.compile(r"Version:\s+(\S+)\s+v(\d+\.\d+\.\d+),build(\d+)")
EXTENDER = re.compile(r"sw_version:\s+(\S+)-v(\d+\.\d+\.\d+)-build(\d+)")

# label: (fixture, OS of the identity, controller OS of the Admin profiles or None, banner command or None)
BANNERS = {
    "60F 7.6.9": ("netops-auditor/tests/fixtures/fortiswitch/fg60f-7.6.9/good/ro/001-get_system_status.txt",
                  "fortios", "fortios", "get system status"),
    "80F 8.0.3": ("netops-helper/tests/fixtures/real/fortinet/fortigate80f_8.0.3_build0253/status.txt",
                  "fortios", "fortios", "get system status"),
    "FortiADC-KVM 7.6.7": ("netops-admin/tests/fixtures/fortiadc_767_0676/get_system_status.txt",
                           "fortiadc", "fortiadc", "get system status"),
    "108E 7.4.9": ("netops-auditor/tests/fixtures/fortiswitch/fg60f-7.6.9/good/ro/"
                   "050-diagnose_switch_controller_switch_info_status_serial2.txt", "fortiswitch", None, None),
    "224E-POE 8.0.2": ("netops-auditor/tests/fixtures/fortiswitch/fg80f-ha-8.0.3/good/ro/"
                       "061-diagnose_switch_controller_switch_info_status_serial4.txt", "fortiswitch", None, None),
    "FortiAP 231K 8.0.1": ("netops-admin/tests/fixtures/fortios_oneshot/managed-ap/ap.txt", "fortios", None, None),
    "FEX 101F 8.0.1": ("netops-helper/tests/fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3/"
                       "sys-info-unit1.out", "fortios", None, None),
}
# FortiGate-VM 8.0.3 build0253 has no status capture in the fixtures; its build is the one of the 80F banner and the
# model the evidence names (release/support-evidence.json, platform fortigate-vm).
SAME_BUILD = {"FortiGate-VM 8.0.3": ("80F 8.0.3", "FortiGate-VM")}
VARIANTS = (("measured", {}), ("unmeasured", {"unmeasured_operation": True}),
            *((operation, {"unmeasured_operation": True, "operation": operation})
              for operation in ("update", "create", "delete")))


def identity(path):
    """(model, "<version> build<build>") of the one banner line of a fixture."""
    text = (COMPONENTS / path).read_text(encoding="utf-8")
    found = STATUS.findall(text) or EXTENDER.findall(text)
    assert len(found) == 1, (path, found)
    model, version, build = found[0]
    return model, f"{version} build{build}"


def _support(result):
    if result is None:
        return None
    return [result["status"], result["platform"], result["device_version"], result["model"],
            result["tested_versions"], result["message"]]


def snapshot():
    from netops_admin.profiles import firmware_support, load_profiles
    from netops_core import firmware_warnings, tested

    profiles = load_profiles()
    result = {}
    identities = {label: (identity(path), os, controller, command)
                  for label, (path, os, controller, command) in BANNERS.items()}
    for label, (source, model) in SAME_BUILD.items():
        (_, build), os, controller, _ = identities[source]
        identities[label] = ((model, build), os, controller, None)
    for label, ((model, build), os, controller, command) in sorted(identities.items()):
        entry = {"identity": [model, build],
                 "connection": _support(tested.device_firmware(os, build, model)),
                 "connection_without_model": _support(tested.device_firmware(os, build))}
        if command:
            with firmware_warnings.firmware_result() as finish:
                firmware_warnings.observe_cli("device", os, command, 0,
                                              (COMPONENTS / BANNERS[label][0]).read_bytes())
                entry["warnings"] = finish({}).get("warnings", [])
        if controller:
            admin = {}
            for (platform, table), profile in sorted(profiles.items()):
                if platform != controller:
                    continue
                for name, options in VARIANTS:
                    admin[f"{table}|{name}"] = _support(firmware_support(profile, build, **options))
            entry["admin"] = admin
        result[label] = entry
    return result


def test_firmware_support_of_the_tested_fortinet_builds_is_unchanged():
    expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
    current = json.loads(json.dumps(snapshot()))
    assert sorted(current) == sorted(expected)
    for label in expected:
        assert current[label] == expected[label], label


def test_the_banners_name_the_builds_of_the_evidence():
    assert {label: identity(path) for label, (path, *_) in BANNERS.items()} == {
        "60F 7.6.9": ("FortiGate-60F", "7.6.9 build3752"),
        "80F 8.0.3": ("FortiGate-80F", "8.0.3 build0253"),
        "FortiADC-KVM 7.6.7": ("FortiADC-KVM", "7.6.7 build0676"),
        "108E 7.4.9": ("FortiSwitch-108E", "7.4.9 build0946"),
        "224E-POE 8.0.2": ("FortiSwitch-224E-POE", "8.0.2 build0107"),
        "FortiAP 231K 8.0.1": ("FortiAP-23JK", "8.0.1 build0085"),
        "FEX 101F 8.0.1": ("FXTE11F", "8.0.1 build058"),
    }


if __name__ == "__main__":
    json.dump(snapshot(), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
