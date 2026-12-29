"""xt-nazvy N1: one name table of the two Extreme OS families in Core (netops_core.platforms.NAMES).

The Admin name tables (profiles.PLATFORM_NAMES, and config.PLATFORM_NAMES through it) read their Extreme entries from
that table.
The names of the secret classes (disclosure.classes.PLATFORM_NAMES) keep their literals, because classes.py imports only
the standard library and its own package (test_disclosure_classes); their Extreme entries must equal the long form of
the table. No output changes: every value equals the value of 1.0.25 before the table (pinned below as literals, in
the same key order).

xt-nazvy N2: the firmware_support platform name of the xt plugin (backup, maintenance, port and L3 support) is read
from the same table and stays Switch Engine. The 29 exos-* profiles whose measured_evidence names Switch Engine /
EXOS-VM change their fingerprints, so an Admin enrollment bound to the 1.0.24 fingerprints refuses the write plan
before any write. Fabric Engine and ZoneFlex enrollments bind their own profiles: a Fabric Engine enrollment still holds,
a ZoneFlex one ended with the two profiles that 1.0.27 added."""
import ast
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

import pytest

from netops_core import platforms, readiness
from netops_core.disclosure import classes

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "components/netops-admin/src/netops_admin/config.py"
PROFILES = ROOT / "components/netops-admin/src/netops_admin/profiles.py"
CLASSES = ROOT / "components/netops-core/src/netops_core/disclosure/classes.py"
XT = ROOT / "components/netops-core/src/netops_core/plugins/xt"
ADMIN_TESTS = ROOT / "components/netops-admin/tests"
FINGERPRINT_TEST = Path(__file__).resolve().parent / "xt_admin/test_xt_profile_fingerprints.py"
# The inline firmware_support platform names of the xt plugin that read the table (file, number of calls).
INLINE_NAMES = {"adapter/backup_exos.py": 1, "adapter/exos_maintenance.py": 2, "plan/exos.py": 2}

# The values before the table (BASE of xt-nazvy), pinned as literals.
CONFIG_NAMES = {
    "exos": "Switch Engine", "eos": "EOS", "ios": "Cisco IOS", "iosxe": "Cisco IOS XE", "nxos": "NX-OS",
    "junos": "Junos", "ruckus": "Ruckus Unleashed", "fabric_engine": "Fabric Engine",
    "ruckus_zoneflex": "Ruckus ZoneFlex standalone", "linux": "Linux",
}
PROFILE_NAMES = {
    "fortios": "FortiOS", "exos": "Switch Engine", "eos": "Arista EOS", "ios": "Cisco IOS",
    "iosxe": "Cisco IOS XE", "fortiadc": "FortiADC", "nxos": "Cisco NX-OS", "junos": "Junos",
    "ruckus": "Ruckus Unleashed", "fabric_engine": "Fabric Engine",
    "ruckus_zoneflex": "Ruckus ZoneFlex standalone", "linux": "Linux",
}
CLASS_NAMES = {
    "ios": "Cisco IOS / IOS XE", "nxos": "Cisco NX-OS", "eos": "Arista EOS",
    "exos": "Extreme Switch Engine (EXOS)", "junos": "Juniper Junos", "fabric_engine": "Extreme Fabric Engine (VOSS)",
    "fortios": "FortiOS / FortiSwitchOS", "fortiadc": "FortiADC", "ruckus": "Ruckus Unleashed / ZoneFlex",
    "linux": "Linux", "arubaos-switch": "ArubaOS-Switch", "aos-cx": "Aruba AOS-CX", "asa": "Cisco ASA",
    "huawei": "Huawei VRP", "mikrotik": "MikroTik RouterOS", "wlc": "Cisco WLC",
}

# SHA-256 of the 29 exos-* profile files of 1.0.24 (and of 1.0.25 before xt-nazvy N2): the fingerprints an Admin
# enrollment of 1.0.24 bound. Their measured_evidence named the platform ExtremeXOS / ExtremeXOS VM.
FINGERPRINTS_1_0_24 = {
    "exos-acl-attachment.json": "5b0b28d5d7ff717639a0d5bc6fec4d082a1f9d893b02e49a289d9e01a1e52f8b",
    "exos-acl-policy.json": "fa588ea816a270584f03b06dc6d7cd3d542b4d12de1a4b12b7692d89de31dc0b",
    "exos-bgp-neighbor.json": "eec7c6e44b54bf75807bce733d5b68f72deb78df487cbc64fedb0df0ca5bd863",
    "exos-bgp.json": "e8b35a0423617df0a2398060c58da2eb623ee251fe7165d8c3d9e0a407754122",
    "exos-bootprelay.json": "f022b9f46842433b9cb173a33d79fc104e048346c4ce5daf1ad1b89f0caac2c4",
    "exos-dhcp-server.json": "efb1286177656f50b9ff5e2d3e7f9bb4265abd503d7b8f4017d2e068e0c45a98",
    "exos-dns-server.json": "dab9ed4571c90b97341e4e0e272a742e619076002b7e28b633e8200a6733e70f",
    "exos-dns-suffix.json": "7cab4ed254b38d17aa52f09b9693f6f12141befa569631a5eff2d166189406e9",
    "exos-elrp.json": "c38cfb1045abd7420d9f0f063539bc1d1cf2a63fd5f0b05feab14074f735b990",
    "exos-iproute.json": "677528c745bca04d7583d0f278c70aa1879089254c8b808c4ecbf1d13bdf7218",
    "exos-jumbo-frame-size.json": "920ab98468ccb9e584a8cacd32001018eb6664d0e4b274257161fa17265bc1e7",
    "exos-mlag-peer.json": "e2e85805eb354415c8b294f1d15a85318a1f4d3c889b941bf1cc43dc842beacb",
    "exos-mlag-port.json": "0659b2fd137867d97cbb7d260422b527c9a137c18b186e16c3c67206054c8ebe",
    "exos-ntp-server.json": "c30ec30ca56996cf6e485ecd8ecf8f0fc189a72365eb1011c9b6aa4da30040e9",
    "exos-ntp.json": "0f4b2008bffbd396192761df20d802a3138ca2e8fecccb859d1939d94a708cea",
    "exos-ospf-area.json": "78c25558c6e6f5bd70908061b1f93b473b2707e9c8a215f08eb6b76a694e19c3",
    "exos-ospf-interface.json": "1cb1b1b8eb3d0340b58dd42136c4b3dad464ee7ce91f4387392209ec775a0984",
    "exos-ospf.json": "8d84d0f35616d51530e28ef174af19f62532fd1949537924aecad59f80c9bbb2",
    "exos-port-link.json": "9c8218f5da25383fa35f138c8fa7616cb4a805d4c97ad1f20bcb3b5220110e0a",
    "exos-ports.json": "fa07bad79dcb0529fb6bcde483832580ec2776060b531914de07b3a63d66e4fe",
    "exos-sharing.json": "6ebe1c73c055ae64f8ce44063c753c5d912a4714d19af104b10677909c86c430",
    "exos-sntp-server.json": "3bfab582d8ae2c227d2f48072788eeced20b6b05d287e84836497f518116cadb",
    "exos-stpd-port.json": "459b14f740efba3be30593add47224d5d334b42fe5ca83476aacfb300bae0f5a",
    "exos-stpd.json": "e1820fa79dd06b205a5a2b77edf4844ea30a4befce88f302821f850383266ab6",
    "exos-syslog-target.json": "157ea690d53b54ef772a9c0abe72dfe667209282fb5a8531abb7782c81a6c2f0",
    "exos-system-name.json": "1a62ca6f9103d7254948a47b163ca6868652b19fd36b1996ae810122840d42eb",
    "exos-vlan-membership.json": "0c38ddf8ee091874ad3e11ca41a7367b5ab241bcd07eac502bbc4a875dffcbbc",
    "exos-vlan.json": "de9f1545084e88c86392776862ade07990c612197d49bac6a116372ce669bb6b",
    "exos-vrrp.json": "0e1e525edc4bfd81d0d0fb401527222c26acf109f1e28c355945d1b803a6617f",
}


def test_the_core_table_holds_name_family_and_vendor_of_both_extreme_ids():
    assert dict(platforms.NAMES) == {
        "exos": platforms.PlatformName("Switch Engine", "EXOS", "Extreme"),
        "fabric_engine": platforms.PlatformName("Fabric Engine", "VOSS", "Extreme"),
    }
    assert set(platforms.NAMES) <= set(platforms.MANIFEST)


def test_short_and_long_names_are_composed_from_the_same_entry():
    assert platforms.display_name("exos") == "Switch Engine"
    assert platforms.display_name("fabric_engine") == "Fabric Engine"
    assert platforms.long_name("exos") == "Extreme Switch Engine (EXOS)"
    assert platforms.long_name("fabric_engine") == "Extreme Fabric Engine (VOSS)"
    # accepted input aliases lead to the same entry
    assert platforms.display_name("extreme_exos") == "Switch Engine"
    assert platforms.long_name("voss") == "Extreme Fabric Engine (VOSS)"


def test_the_three_name_tables_keep_their_values_byte_for_byte():
    from netops_admin import config, profiles

    for current, pinned in ((config.PLATFORM_NAMES, CONFIG_NAMES), (profiles.PLATFORM_NAMES, PROFILE_NAMES),
                            (classes.PLATFORM_NAMES, CLASS_NAMES)):
        assert list(current.items()) == list(pinned.items())
        assert [value.encode() for value in current.values()] == [value.encode() for value in pinned.values()]


def _extreme_entries(path):
    """Key -> value node of the Extreme entries of the module level PLATFORM_NAMES dict literal."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "PLATFORM_NAMES" for t in node.targets):
            # Unpacked Cisco name tables have no key node in ast.Dict.
            return {key.value: value for key, value in zip(node.value.keys, node.value.values)
                    if key is not None and key.value in platforms.NAMES}
    raise AssertionError("no PLATFORM_NAMES in %s" % path)


def test_the_admin_extreme_entries_read_the_core_table_instead_of_literals():
    # profiles.py calls the Core table; config.py (whose Core imports the Admin import gate limits) takes the same
    # entries from profiles.PLATFORM_NAMES, imported as PROFILE_NAMES
    entries = _extreme_entries(PROFILES)
    assert set(entries) == set(platforms.NAMES)
    for key, value in entries.items():
        assert isinstance(value, ast.Call), key
        assert ast.unparse(value.func) == "platforms.display_name", key
        assert [arg.value for arg in value.args] == [key], key
    entries = _extreme_entries(CONFIG)
    assert set(entries) == set(platforms.NAMES)
    for key, value in entries.items():
        assert ast.unparse(value) == "PROFILE_NAMES[%r]" % key, key
    source = CONFIG.read_text(encoding="utf-8")
    assert "from netops_admin.profiles import " in source and "PLATFORM_NAMES as PROFILE_NAMES" in source


def test_the_secret_class_names_equal_the_long_form_of_the_core_table():
    entries = _extreme_entries(CLASSES)
    assert set(entries) == set(platforms.NAMES)
    for key in platforms.NAMES:
        assert classes.PLATFORM_NAMES[key] == platforms.long_name(key)


def _display_name_calls(path):
    return [node for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, ast.Call) and ast.unparse(node.func) == "platforms.display_name"]


def test_the_xt_firmware_support_names_read_the_core_table_instead_of_literals():
    for relative, count in INLINE_NAMES.items():
        source = (XT / relative).read_text(encoding="utf-8")
        assert "'Switch Engine'" not in source and '"Switch Engine"' not in source, relative
        calls = _display_name_calls(XT / relative)
        assert [[arg.value for arg in call.args] for call in calls] == [["exos"]] * count, relative


def test_the_firmware_support_platform_stays_switch_engine():
    from netops_admin import plugin_host

    backup_exos = plugin_host.xt_layer("adapter.backup_exos")
    maintenance = plugin_host.xt_layer("adapter.exos_maintenance")
    exos = plugin_host.xt_layer("plan.exos")
    state = {"running": "33.7.1.6-patch1-11", "system_type": "X440G2-12p-10G4"}
    supports = [
        backup_exos.firmware("33.7.1.6-patch1-11", "X440G2-12p-10G4")[0],
        maintenance._support(None, state, action="not-measured"),
        maintenance._support(None, state, action="status"),
        exos.port_action_support("33.7.1.6-patch1-11", "port-bounce"),
        exos.l3_support("33.7.1.6-patch1-11"),
    ]
    assert [support["platform"] for support in supports] == ["Switch Engine"] * 5
    assert platforms.display_name("exos") == "Switch Engine"


def test_only_the_29_exos_profiles_left_their_1_0_24_fingerprints_and_the_manifest_ignores_the_path(tmp_path):
    from netops_admin import enrollment

    manifest = enrollment.profile_manifest()
    assert len(FINGERPRINTS_1_0_24) == 29 and set(FINGERPRINTS_1_0_24) <= set(manifest)
    assert [name for name, digest in FINGERPRINTS_1_0_24.items() if manifest[name] == digest] == []
    # the same bytes on another path give the same manifest entries (the key is the file name)
    directory = XT / "plan/profiles"
    for name in FINGERPRINTS_1_0_24:
        shutil.copyfile(directory / name, tmp_path / name)
    moved = readiness.profile_manifest((entry.name, entry.read_bytes()) for entry in sorted(tmp_path.iterdir()))
    assert moved == {name: manifest[name] for name in FINGERPRINTS_1_0_24}
    assert all(hashlib.sha256((directory / name).read_bytes()).hexdigest() == manifest[name]
               for name in FINGERPRINTS_1_0_24)


def test_declared_fingerprint_change_matches_the_29_shipped_profiles(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from release import api_changes

    path = ROOT / api_changes.declaration_path("1.0.24", "1.0.25")
    changes = api_changes.read(None, path)["behavior"]
    change, = (entry for entry in changes if entry.get("point") == "fingerprint")
    assert change["before"] == FINGERPRINTS_1_0_24
    directory = XT / "plan/profiles"
    assert change["after"] == {
        name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in FINGERPRINTS_1_0_24}


def scenario(name, directory):
    """One enrollment scenario through the Admin write path with a fake transport (run in a subprocess, like
    xt_admin/test_exos_service_plans.py, to keep the Admin fixture modules and their conftest out of this process)."""
    sys.path.insert(0, str(ADMIN_TESTS))
    from netops_admin import approval, enrollment, gate, plugin_host
    from netops_admin.errors import Rejected

    # the defaults of the Admin test session (conftest autouse fixtures)
    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    approval.DEFAULT = approval.OFF
    if name == "fabric_engine":
        from fake_exos import FakeExos
        from test_execute_exos import make_runtime

        fingerprints = runpy.run_path(str(FINGERPRINT_TEST))
        protocol = plugin_host.xt_layer("plan.fabric_engine_enrollment").PROTOCOL
        runtime = make_runtime(directory, FakeExos())
        device, wire = fingerprints["fabric_replay"]()
        result = {}
        # the Fabric Engine binding captured on 1.0.24 (test_xt_profile_fingerprints), and a foreign one
        for label, stored in (("bound_1_0_24", fingerprints["EXPECTED"]["binding"]), ("other", "0" * 64)):
            runtime.store.save_enrollment(device.name, {"protocol": protocol, "binding": stored})
            with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
                try:
                    proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
                    result[label] = ["valid", proof.binding == stored]
                except Rejected as error:
                    result[label] = ["rejected", list(error.reason_codes)]
        return result
    if name == "ruckus_zoneflex":
        import test_zoneflex_admin as zf

        # Let pytest manage the Admin fixture in this isolated process.
        sys.exit(pytest.main([__file__ + "::check_zoneflex", "-o", "python_functions=check_zoneflex",
                              "-p", "no:cacheprovider", "--basetemp", str(directory / "pytest")], plugins=[zf]))
    from approved_apply import approved_apply

    if name == "exos":
        from fake_exos import FakeExos
        from test_execute_exos import make_runtime, request
        device, target = "sw", FakeExos()
    elif name == "ios":
        from test_ios import FakeIos, make_runtime, request
        device, target = "lab-ios", FakeIos("iosv")
    else:
        from fake_fortios import FakeFortiOS
        from test_execute import make_runtime, request
        device, target = "lab", FakeFortiOS()
    # enrolled while the Admin profile files carried the 1.0.24 bytes
    current = enrollment.profile_manifest
    enrollment.profile_manifest = lambda: {**current(), **FINGERPRINTS_1_0_24}
    try:
        runtime = make_runtime(directory, target)
    finally:
        enrollment.profile_manifest = current
    enrolled = runtime.store.enrollment(device) is not None
    try:
        item = request(target) if name == "ios" else request()
        outcome = ["applied", approved_apply(runtime, device, item)["result"]]
    except Rejected as error:
        outcome = ["rejected", list(error.reason_codes)]
    return {"enrolled": enrolled, "outcome": outcome, "writes": len(target.applied_blocks)}


def run_scenario(name, directory):
    return json.loads(subprocess.check_output([sys.executable, "-B", __file__, name, str(directory)], text=True))


@pytest.mark.parametrize("platform", ["exos", "fortios", "ios"])
def test_an_enrollment_bound_to_the_1_0_24_fingerprints_refuses_the_write_plan_with_zero_writes(tmp_path, platform):
    # every Admin enrollment but Fabric Engine and ZoneFlex binds the exos-* profiles, not only Switch Engine ones
    assert run_scenario(platform, tmp_path) == {
        "enrolled": True, "outcome": ["rejected", ["enrollment_required"]], "writes": 0}


def test_a_fabric_engine_enrollment_of_1_0_24_still_holds(tmp_path):
    assert run_scenario("fabric_engine", tmp_path) == {
        "bound_1_0_24": ["valid", True], "other": ["rejected", ["enrollment_required"]]}


def check_zoneflex(zoneflex, monkeypatch, tmp_path):
    import test_zoneflex_admin as zf
    from netops_core import ssh
    from netops_core.plugins.ru.adapter import zoneflex_execution

    # The installed product calls /usr/bin/ssh (netops_core._image); the fake AP is the ssh client on PATH.
    monkeypatch.setattr(ssh, "SSH_BINARY", "ssh")

    # Captured by enrolling the same 7055 fixture on 1.0.24.
    released = "24f49dd6aa07d9558068210bbf075c7d7b5a681c938a8888b7c2de9bd29e106d"
    # the same with the two profiles 1.0.27 added and the texts 1.0.28 changed (1.0.27: 20e80a25...)
    current = "5c790ddd319616373d8934155249f3609583916cf450c81509d44a2bbafe7685"
    added = {"ruckus-zoneflex-ntp.json", "ruckus-zoneflex-management-access.json"}
    sentence = b"in the session of the return and in a new SSH session."
    older = tmp_path / "profiles-1.0.24"
    older.mkdir()
    for entry in (ROOT / "components/netops-admin/src/netops_admin/profiles").iterdir():
        if entry.name.startswith("ruckus-zoneflex-") and entry.name not in added:
            # only this sentence differs from the profiles of 1.0.24; device-name is unchanged
            text = entry.read_bytes()
            assert text.count(sentence) == (entry.name != "ruckus-zoneflex-device-name.json")
            (older / entry.name).write_bytes(text.replace(sentence, b"in the original and a new SSH session."))
    with monkeypatch.context() as patch:
        patch.setattr(zoneflex_execution, "_profile_directory", lambda: older)
        runtime, ap, _ = zf.enrolled(zoneflex)
        assert runtime.store.enrollment("ap")["binding"] == released
        assert zf.approved(runtime, ap)["result"] == "ready"
    with pytest.raises(zf.Rejected) as refused:
        zf.execute.preview(runtime, "ap", zf.request())
    assert list(refused.value.reason_codes) == ["enrollment_required"]
    zf.enrolled(zoneflex)
    certificate = runtime.store.enrollment("ap")
    assert certificate["binding"] == current
    assert zf.approved(runtime, ap)["result"] == "ready"
    runtime.store.save_enrollment("ap", {**certificate, "binding": "0" * 64})
    with pytest.raises(zf.Rejected) as refused:
        zf.execute.preview(runtime, "ap", zf.request())
    assert list(refused.value.reason_codes) == ["enrollment_required"]
    assert ap.writes() == []


def test_a_zoneflex_enrollment_of_1_0_24_holds_only_with_the_profiles_of_that_release(tmp_path):
    subprocess.run([sys.executable, "-B", __file__, "ruckus_zoneflex", str(tmp_path)], check=True)


if __name__ == "__main__":
    print(json.dumps(scenario(sys.argv[1], Path(sys.argv[2]))))
    sys.exit()
