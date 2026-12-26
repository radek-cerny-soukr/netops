"""One Switch Engine (EXOS) image banner parser behind the Core identity interface (implementation in P/xt/identity).

Every distinct banner line of the EXOS fixtures (ExtremeXOS and Extreme Networks Switch Engine, EXOS-VM 33.6.1.14 and
switch-engine_33.7.1.6-patch1-32 included), the real show version and show switch outputs, the other real lines that
name a version, and negative cases (Fabric Engine, Cisco, empty, truncated) go through the six readers that used to
carry their own copy of the expression, by their own entry points and without the new interface, so the same test
runs on the base commit (where it records EXPECTED) and after the change. The Core interface has its own test
(INTERFACE), and one more test finds every definition of the banner expression in the repository sources.
"""

from pathlib import Path
import re

import pytest

from netops_core.api import Family

COMPONENTS = Path(__file__).resolve().parents[2]
EXOS = COMPONENTS / "netops-helper" / "tests" / "fixtures" / "real" / "exos"
IDENTITY = COMPONENTS / "netops-helper" / "tests" / "fixtures" / "identity"
FABRIC_ENGINE = Path(__file__).parent / "fixtures" / "fabric-engine-9.3.3.0"
# The Auditor reads the banner of show version beside a real X440-G2 show configuration dump (the dump without the
# paging notice of the interactive capture, as the Auditor collection tests use it) and its show switch.
X440_GOLDEN = COMPONENTS / "netops-admin" / "tests" / "golden" / "exos" / "33.7.1.6-patch1-11" / "X440G2-12p-10G4"
X440_DUMP = X440_GOLDEN / "show-configuration" / "X440-G2-12p-10G4__normal-redacted-secrets.conf"
X440_SWITCH = EXOS / "x440g2-12p-10g4_33.7.1.6" / "switch.txt"

FILES = {
    "exosvm-33.6.1.14-version": EXOS / "exosvm_33.6.1.14" / "version.txt",
    "x435-33.7.1.6-version": EXOS / "x435-8p-4s_33.7.1.6" / "version.txt",
    "x440g2-33.7.1.6-version": EXOS / "x440g2-12p-10g4_33.7.1.6" / "version.txt",
    "health-vm-version": EXOS / "switch-health" / "vm-version.out",
    "health-x440-version": EXOS / "switch-health" / "x440-version.out",
    "5320-switch-engine-version": EXOS / "switch-engine_33.7.1.6-patch1-32" / "5320-version.out",
    "4220-switch-engine-version": EXOS / "switch-engine_33.7.1.6-patch1-32" / "4220-version.out",
    "5320-switch-engine-switch": EXOS / "switch-engine_33.7.1.6-patch1-32" / "5320-switch.out",
    "identity-21.1.2.6": IDENTITY / "extreme_exos.txt",
    "identity-31.1.0.631": IDENTITY / "full_extreme_exos.txt",
    "fabric-engine-sys-info": FABRIC_ENGINE / "sys-info-4220.txt",
    "fabric-engine-software": FABRIC_ENGINE / "software-4220.txt",
}
LINES = {
    # The distinct banner lines of the EXOS fixtures.
    "line-switch-engine-patch1-32":
        "Image   : Extreme Networks Switch Engine version 33.7.1.6 33.7.1.6-patch1-32 by release-manager",
    "line-extremexos-patch1-11": "Image   : ExtremeXOS version 33.7.1.6 33.7.1.6-patch1-11 by release-manager",
    "line-extremexos-vm-33.6.1.14": "Image   : ExtremeXOS version 33.6.1.14 by release-manager",
    "line-extremexos-31.1.0.631": "Image   : ExtremeXOS version 31.1.0.631 by release-manager",
    "line-extremexos-21.1.2.6": "Image : ExtremeXOS version 21.1.2.6 by release-manager",
    "line-switch-engine-crlf":
        "Image   : Extreme Networks Switch Engine version 33.7.1.6 33.7.1.6-patch1-32 by release-manager\r\n",
    # Other real lines that name a version: no banner.
    "line-created-by-switch-engine": "primary.cfg       Created by Extreme Networks Switch Engine version 33.7.1.6",
    "line-created-by-extremexos": "primary.cfg       Created by ExtremeXOS version 33.7.1.6",
    "line-lldp-description": '    - System Description: "ExtremeXOS (X440G2-12p-10G4) version 33.7.1.6 33.\\',
    # Negative cases.
    "fabric-engine-sysdescr": "\tSysDescr     : 5320-48T-8XE-FabricEngine (9.3.3.0)",
    "cisco": "Cisco IOS Software, IOSv Software (VIOS-ADVENTERPRISEK9-M), Version 15.9(3)M12, RELEASE SOFTWARE (fc1)",
    "empty": "",
    "truncated-after-version": "Image   : ExtremeXOS version",
    "truncated-in-name": "Image   : Extreme Networks Switch Eng",
    "truncated-before-builder": "Image   : ExtremeXOS version 33.7.1.6 33.7.1.6-patch1-11",
    "truncated-in-patch": "Image   : Extreme Networks Switch Engine version 33.7.1.6 33.7.1.6-pat",
}
NAMES = (*FILES, *LINES)


def text(name):
    return FILES[name].read_text(encoding="utf-8") if name in FILES else LINES[name]


def _outcome(call):
    try:
        found = call()
    except Exception as error:  # noqa: BLE001  (the refusal is part of the result)
        return [type(error).__name__, str(error)]
    return list(found) if isinstance(found, tuple) else found


READERS = ("xt.identity.firmware_extreme.exos_version", "admin.exos.image_versions",
           "xt.audit.exos_collect._exos_metadata integrity_reason, complete, identity version, model",
           "xt.disclosure.config_exos_adapter.version_identity", "helper.normalization.parse_identity os_version",
           "helper.triage_health.exos_firmware device_version, status")


def readers(output):
    """The results of the six readers of the image banner (Core, Admin, Auditor, P/xt, Helper x2), as READERS.

    A refusal is [exception class, text]. The Auditor result is the snapshot metadata of a real X440-G2 dump with this
    output as its show version and the X440-G2 show switch as its model read: the banner decides whether the dump
    end can be proven. exos_firmware runs on the version that parse_identity read (as in the Helper), and only the
    banner's part of firmware_support is kept: the version it compares and the status.
    """
    from netops_admin import plugin_host as admin_host
    from netops_auditor import collect, plugin_host
    exos = admin_host.xt_layer("plan.exos")
    from netops_core.plugins.xt.disclosure import config_exos_adapter
    from netops_core.plugins.xt.identity import firmware_extreme
    from netops_helper import normalization, triage_health

    def auditor():
        dump = X440_DUMP.read_text(encoding="utf-8").split("\n", 1)[1]
        found = plugin_host.xt_layer("audit.exos_collect")._exos_metadata(
            dump, {"version": output, "model": X440_SWITCH.read_text(encoding="utf-8")}, plugin_host.host().collect,
            collect.PLATFORM_EXOS)
        identity = found.identity
        return [found.integrity_reason, found.complete, identity and identity.version, identity and identity.model]

    identity = _outcome(lambda: normalization.parse_identity("exos", output))
    version = identity.get("os_version") if isinstance(identity, dict) else None
    support = None
    if version is not None:
        found = triage_health.exos_firmware({"os_version": version, "model": None}, output, "triage_health")
        support = [found["firmware_support"]["device_version"], found["firmware_support"]["status"]]
    return [
        _outcome(lambda: firmware_extreme.exos_version(output)),
        _outcome(lambda: exos.image_versions(output)),
        _outcome(auditor),
        _outcome(lambda: config_exos_adapter.version_identity(output)),
        version if isinstance(identity, dict) else identity,
        support,
    ]


@pytest.mark.parametrize("name", NAMES)
def test_six_readers_keep_the_base_results(name):
    assert readers(text(name)) == EXPECTED[name]


@pytest.mark.parametrize("name", NAMES)
def test_core_interface_image_banners(name):
    from netops_core.identity import image_banners

    found = image_banners(Family.EXTREME, text(name))
    assert [[item.version, item.build, item.signed, item.number, item.release] for item in found] == INTERFACE[name]


def test_fabric_engine_output_has_no_switch_engine_banner_and_other_families_have_no_parser():
    from netops_core.identity import image_banners

    assert image_banners(Family.EXTREME, text("fabric-engine-sys-info")) == ()
    with pytest.raises(KeyError):
        image_banners(Family.CISCO, LINES["cisco"])


SWITCH_ENGINE = EXOS / "switch-engine_33.7.1.6-patch1-32"


@pytest.mark.parametrize("profile", ["exos", "extreme_exos", "extreme_switch_engine"])
def test_switch_engine_firmware_observation_stays_for_every_profile(profile):
    # observe_cli asks the plugin (registry.firmware_records) for every profile name of Switch Engine; the profiles keep
    # their observed release and patch.
    from netops_core import firmware_warnings as warnings

    outputs = {"x435": FILES["x435-33.7.1.6-version"], "5320": SWITCH_ENGINE / "5320-version.out",
               "vm": FILES["exosvm-33.6.1.14-version"]}
    with warnings.firmware_result():
        for target, path in outputs.items():
            warnings.observe_cli(target, profile, "show version", 0, path.read_text(encoding="utf-8"))
        observed = {target: warnings.observed_identity(target) for target in outputs}
    assert warnings.catalog_platform(profile) == "exos"
    assert {target: found and found.version for target, found in observed.items()} == {
        "x435": "33.7.1.6-patch1-11", "5320": "33.7.1.6-patch1-32", "vm": "33.6.1.14"}


# Any definition of the banner expression: the two names joined as a regular expression alternation (in either
# order), a name closed by a group before "version", or a name with escaped white space. The search covers every file
# of the repository sources (components/ and src/), tests, fixtures and documents included; this file is left out,
# because it spells the search itself.
DEFINITION = re.compile(
    r"(?:ExtremeXOS|Switch Engine|Extreme Networks)\|[A-Z(]"
    r"|\|(?:ExtremeXOS|(?:Extreme Networks )?Switch Engine)\)"
    r"|(?:ExtremeXOS|Engine)\)\??(?:[ \t]|\\s|\[ \\t\])[+*]?version"
    r"|(?:ExtremeXOS|Switch|Networks)(?:\\s|\[ \\t\])[+*]?(?:Engine|Switch|version)")
REPOSITORY = COMPONENTS.parent


def test_one_definition_of_the_banner_expression_in_the_sources():
    found = set()
    for root in (REPOSITORY / "components", REPOSITORY / "src"):
        for path in root.rglob("*"):
            if path.is_file() and path != Path(__file__).resolve() and "__pycache__" not in path.parts:
                if DEFINITION.search(path.read_bytes().decode("utf-8", "replace")):
                    found.add(str(path.relative_to(REPOSITORY)))
    banner = "components/netops-core/src/netops_core/plugins/xt/identity/banner.py"
    assert sorted(found) == [banner], f"{len(found)} files: " + ", ".join(sorted(found))
    source = (REPOSITORY / banner).read_text(encoding="utf-8")
    assert len(re.findall(r"re\.compile\([^)]*ExtremeXOS", source)) == 1


# Computed on the base commit (before the copies were replaced) by readers() above, in the order of READERS.
REJECTED = ["Rejected", "the switch does not report its software version"]
UNVERIFIED = ["ValueError", "configuration identity could not be verified"]
MISMATCH = ["IdentityError", "identity_os_mismatch"]
EXPECTED = {
    "exosvm-33.6.1.14-version": [
        "33.6.1.14", ["33.6.1.14", "33.6.1.14"], ["", True, "33.6.1.14", "X440G2-12p-10G4"], ["33.6.1.14", ""],
        "33.6.1.14", ["33.6.1.14", "tested"]],
    "x435-33.7.1.6-version": [
        "33.7.1.6-patch1-11", ["33.7.1.6", "33.7.1.6-patch1-11"],
        ["", True, "33.7.1.6-patch1-11", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-11"], "33.7.1.6",
        ["33.7.1.6-patch1-11", "tested"]],
    "x440g2-33.7.1.6-version": [
        "33.7.1.6-patch1-11", ["33.7.1.6", "33.7.1.6-patch1-11"],
        ["", True, "33.7.1.6-patch1-11", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-11"], "33.7.1.6",
        ["33.7.1.6-patch1-11", "tested"]],
    "health-vm-version": [
        "33.6.1.14", ["33.6.1.14", "33.6.1.14"], ["", True, "33.6.1.14", "X440G2-12p-10G4"], ["33.6.1.14", ""],
        "33.6.1.14", ["33.6.1.14", "tested"]],
    "health-x440-version": [
        "33.7.1.6-patch1-11", ["33.7.1.6", "33.7.1.6-patch1-11"],
        ["", True, "33.7.1.6-patch1-11", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-11"], "33.7.1.6",
        ["33.7.1.6-patch1-11", "tested"]],
    "5320-switch-engine-version": [
        "33.7.1.6-patch1-32", ["33.7.1.6", "33.7.1.6-patch1-32"],
        ["", True, "33.7.1.6-patch1-32", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-32"], "33.7.1.6",
        ["33.7.1.6-patch1-32", "untested"]],
    "4220-switch-engine-version": [
        "33.7.1.6-patch1-32", ["33.7.1.6", "33.7.1.6-patch1-32"],
        ["", True, "33.7.1.6-patch1-32", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-32"], "33.7.1.6",
        ["33.7.1.6-patch1-32", "untested"]],
    "5320-switch-engine-switch": [
        None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "identity-21.1.2.6": [
        "21.1.2.6", ["21.1.2.6", "21.1.2.6"], ["", True, "21.1.2.6", "X440G2-12p-10G4"], ["21.1.2.6", ""],
        "21.1.2.6", ["21.1.2.6", "untested"]],
    "identity-31.1.0.631": [
        "31.1.0.631", ["31.1.0.631", "31.1.0.631"], ["", True, "31.1.0.631", "X440G2-12p-10G4"], ["31.1.0.631", ""],
        "31.1.0.631", ["31.1.0.631", "untested"]],
    "fabric-engine-sys-info": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "fabric-engine-software": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "line-switch-engine-patch1-32": [
        "33.7.1.6-patch1-32", ["33.7.1.6", "33.7.1.6-patch1-32"],
        ["", True, "33.7.1.6-patch1-32", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-32"], "33.7.1.6",
        ["33.7.1.6-patch1-32", "untested"]],
    "line-extremexos-patch1-11": [
        "33.7.1.6-patch1-11", ["33.7.1.6", "33.7.1.6-patch1-11"],
        ["", True, "33.7.1.6-patch1-11", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-11"], "33.7.1.6",
        ["33.7.1.6-patch1-11", "tested"]],
    "line-extremexos-vm-33.6.1.14": [
        "33.6.1.14", ["33.6.1.14", "33.6.1.14"], ["", True, "33.6.1.14", "X440G2-12p-10G4"], ["33.6.1.14", ""],
        "33.6.1.14", ["33.6.1.14", "tested"]],
    "line-extremexos-31.1.0.631": [
        "31.1.0.631", ["31.1.0.631", "31.1.0.631"], ["", True, "31.1.0.631", "X440G2-12p-10G4"], ["31.1.0.631", ""],
        "31.1.0.631", ["31.1.0.631", "untested"]],
    "line-extremexos-21.1.2.6": [
        "21.1.2.6", ["21.1.2.6", "21.1.2.6"], ["", True, "21.1.2.6", "X440G2-12p-10G4"], ["21.1.2.6", ""],
        "21.1.2.6", ["21.1.2.6", "untested"]],
    "line-switch-engine-crlf": [
        "33.7.1.6-patch1-32", ["33.7.1.6", "33.7.1.6-patch1-32"],
        ["", True, "33.7.1.6-patch1-32", "X440G2-12p-10G4"], ["33.7.1.6", "patch1-32"], "33.7.1.6",
        ["33.7.1.6-patch1-32", "untested"]],
    "line-created-by-switch-engine": [
        None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "line-created-by-extremexos": [
        None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "line-lldp-description": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "fabric-engine-sysdescr": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "cisco": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "empty": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "truncated-after-version": [
        None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "truncated-in-name": [None, REJECTED, ["unknown-end-format", False, None, None], UNVERIFIED, MISMATCH, None],
    "truncated-before-builder": [
        None, ["33.7.1.6", "33.7.1.6-patch1-11"], ["", True, None, "X440G2-12p-10G4"], UNVERIFIED, "33.7.1.6",
        ["33.7.1.6-patch1-11", "tested"]],
    "truncated-in-patch": [
        None, ["33.7.1.6", None], ["", True, None, "X440G2-12p-10G4"], UNVERIFIED, "33.7.1.6",
        ["33.7.1.6", "untested"]],
}
# The Core interface on the same inputs: [version, build, signed, number, release] per banner line.
INTERFACE = {
    "exosvm-33.6.1.14-version": [["33.6.1.14", "", True, "33.6.1.14", "33.6.1.14"]],
    "x435-33.7.1.6-version": [["33.7.1.6", "patch1-11", True, "33.7.1.6", "33.7.1.6-patch1-11"]],
    "x440g2-33.7.1.6-version": [["33.7.1.6", "patch1-11", True, "33.7.1.6", "33.7.1.6-patch1-11"]],
    "health-vm-version": [["33.6.1.14", "", True, "33.6.1.14", "33.6.1.14"]],
    "health-x440-version": [["33.7.1.6", "patch1-11", True, "33.7.1.6", "33.7.1.6-patch1-11"]],
    "5320-switch-engine-version": [["33.7.1.6", "patch1-32", True, "33.7.1.6", "33.7.1.6-patch1-32"]],
    "4220-switch-engine-version": [["33.7.1.6", "patch1-32", True, "33.7.1.6", "33.7.1.6-patch1-32"]],
    "5320-switch-engine-switch": [],
    "identity-21.1.2.6": [["21.1.2.6", "", True, "21.1.2.6", "21.1.2.6"]],
    "identity-31.1.0.631": [["31.1.0.631", "", True, "31.1.0.631", "31.1.0.631"]],
    "fabric-engine-sys-info": [],
    "fabric-engine-software": [],
    "line-switch-engine-patch1-32": [["33.7.1.6", "patch1-32", True, "33.7.1.6", "33.7.1.6-patch1-32"]],
    "line-extremexos-patch1-11": [["33.7.1.6", "patch1-11", True, "33.7.1.6", "33.7.1.6-patch1-11"]],
    "line-extremexos-vm-33.6.1.14": [["33.6.1.14", "", True, "33.6.1.14", "33.6.1.14"]],
    "line-extremexos-31.1.0.631": [["31.1.0.631", "", True, "31.1.0.631", "31.1.0.631"]],
    "line-extremexos-21.1.2.6": [["21.1.2.6", "", True, "21.1.2.6", "21.1.2.6"]],
    "line-switch-engine-crlf": [["33.7.1.6", "patch1-32", True, "33.7.1.6", "33.7.1.6-patch1-32"]],
    "line-created-by-switch-engine": [],
    "line-created-by-extremexos": [],
    "line-lldp-description": [],
    "fabric-engine-sysdescr": [],
    "cisco": [],
    "empty": [],
    "truncated-after-version": [],
    "truncated-in-name": [],
    "truncated-before-builder": [["33.7.1.6", "patch1-11", False, "33.7.1.6", None]],
    "truncated-in-patch": [["33.7.1.6", None, False, "33.7.1.6", None]],
}
