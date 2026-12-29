from pathlib import Path

import pytest

from netops_core import firmware_warnings as warnings, registry, tested
from netops_core.plugins.cs.identity import ksys as cisco
from netops_core.plugins.ft.identity import firmware_fortinet
from netops_core.plugins.ju.identity import ksys as junos
from netops_core.plugins.xt.identity import firmware_extreme


FIXTURES = Path(__file__).resolve().parents[2] / "netops-admin/tests/fixtures"
IDENTITIES = {
    "fortios": "fortios_admin_trusthost/7.6.8/version.txt",
    "fortiadc": "fortiadc_767_0676/get_system_status.txt",
    "ruckus_unleashed": "ruckus_wireless_wlans/show_sysinfo.out",
    "exos": "exos_maintenance/x440__show-version.out",
    "cisco_ios": "ios_c45/iosv/show-version.txt",
    "cisco_xe": "ios_c45/iolxe/show-version.txt",
    "cisco_nxos": "nxos_9_3_12/show-version.txt",
    "arista_eos": "eos_4_36_1F/show-version.txt",
    "juniper_junos": "junos_26_2R1_7/show-version-match__hostname-model-junos.txt",
    "juniper_junos_els": "junos_26_2R1_7/show-version-match__hostname-model-junos.txt",
}


def identity_commands(platform):
    records = registry.firmware_records(platform)
    return (cisco.FIRMWARE_RECORDS[platform] if records is None else records).commands


@pytest.mark.parametrize("platform", IDENTITIES)
def test_every_identity_command_can_be_observed(platform):
    output = (FIXTURES / IDENTITIES[platform]).read_bytes()
    for command in sorted(identity_commands(platform)):
        with warnings.firmware_result() as finish:
            warnings.observe_cli("device", platform, command, 0, output)
            assert "warnings" not in finish({}), command


@pytest.mark.parametrize(("platform", "command", "version_prefix"), [
    ("fortios", "get system status", "Version:"),
    ("cisco_nxos", "show version", "NXOS: version"),
])
def test_identity_without_a_version_warns(platform, command, version_prefix):
    capture = (FIXTURES / IDENTITIES[platform]).read_text()
    lines = capture.splitlines(keepends=True)
    assert sum(line.lstrip().startswith(version_prefix) for line in lines) == 1
    output = "".join(line for line in lines if not line.lstrip().startswith(version_prefix))

    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", platform, command, 0, output)
        [warning] = finish({})["warnings"]

    assert (warning["code"], warning["platform"], warning["device_version"]) == (
        "firmware_version_unknown", platform, None,
    )


@pytest.mark.parametrize("version,build,status", [
    ("7.6.8", "0711", "tested"),
    ("7.6.8", "0700", "untested"),
    ("7.6.9", "0711", "untested"),
])
def test_fortiadc_connection_requires_the_exact_version_and_build(version, build, status):
    # Derive the banner from the original capture, changing only the version and build.
    capture = (FIXTURES / IDENTITIES["fortiadc"]).read_text()
    output = capture.replace("v7.6.7,build0676", f"v{version},build{build}")
    firmware = f"{version} build{build}"
    assert tested.device_firmware("fortiadc", firmware)["status"] == status
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "fortiadc", "get system status", 0, output)
        result = finish({})
    if status == "tested":
        assert "warnings" not in result
    else:
        [warning] = result["warnings"]
        assert (warning["code"], warning["device_version"]) == ("firmware_untested", firmware)


def test_nxos_warning_retains_an_untested_version_without_a_model():
    capture = (FIXTURES / IDENTITIES["cisco_nxos"]).read_text()
    output = "".join(line for line in capture.splitlines(keepends=True)
                     if not line.lstrip().startswith("cisco Nexus"))
    assert output != capture and "9.3(12)" in output
    output = output.replace("9.3(12)", "99.3(12)")

    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "cisco_nxos", "show version", 0, output)
        [warning] = finish({})["warnings"]

    assert (warning["code"], warning["device_version"], warning["model"]) == (
        "firmware_untested", "99.3(12)", None,
    )


def test_unknown_platform_produces_no_warning():
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "unregistered-platform", "show version", 0, "")
        assert finish({}) == {}


@pytest.mark.parametrize("platform", ["juniper_junos", "juniper_junos_els"])
@pytest.mark.parametrize("registered", [False, True])
def test_junos_identity_without_a_version_record(monkeypatch, platform, registered):
    output = (FIXTURES / IDENTITIES[platform]).read_bytes()
    monkeypatch.setattr(junos, "VERSION_PATTERN", None)
    if not registered:
        # A copy without the platform: deleting from the process dict and restoring it would move the platform
        # to the end and change the release order that other tests read.
        monkeypatch.setattr(tested, "VERIFIED_FIRMWARE",
                            {os: builds for os, builds in tested.VERIFIED_FIRMWARE.items() if os != platform})

    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", platform, "show version | no-more", 0, output)
        codes = [warning["code"] for warning in finish({}).get("warnings", ())]
    assert codes == (["firmware_version_unknown"] if registered else [])


SWITCH_ENGINE = Path(__file__).resolve().parents[2] / (
    "netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32")


@pytest.mark.parametrize("switch", ["5320", "4220"])
def test_switch_engine_banner_without_the_model_is_an_untested_exos_build(switch):
    # Universal hardware prints "Extreme Networks Switch Engine version" for the ExtremeXOS image. The build is tested
    # on named models only and show version names none: without show switch the build stays untested.
    output = (SWITCH_ENGINE / f"{switch}-version.out").read_bytes()
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "exos", "show version", 0, output)
        [warning] = finish({})["warnings"]
    assert (warning["code"], warning["platform"], warning["device_version"]) == (
        "firmware_untested", "exos", "33.7.1.6-patch1-32",
    )
    old = (FIXTURES / IDENTITIES["exos"]).read_text().replace("33.7.1.6-patch1-11", "33.7.1.6-patch1-32")
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "exos", "show version", 0, old)
        [same] = finish({})["warnings"]
    assert same["device_version"] == warning["device_version"]


MODELS = {"5320": "5320-48T-8XE-SwitchEngine", "4220": "4220-12P-4X-SwitchEngine"}


@pytest.mark.parametrize("switch", sorted(MODELS))
@pytest.mark.parametrize("order", ["switch-first", "version-first"])
def test_switch_engine_build_on_its_live_tested_model_makes_no_warning(switch, order):
    # show version of ExtremeXOS has no model line; show switch, read by every role, names it in System Type.
    # 5320-48T-8XE and 4220-12P-4X with 33.7.1.6-patch1-32 have live evidence of all three roles (1.0.18).
    version = (SWITCH_ENGINE / f"{switch}-version.out").read_bytes()
    switch_text = (SWITCH_ENGINE / f"{switch}-switch.out").read_text()
    reads = [("show version", version), ("show switch", switch_text)]
    with warnings.firmware_result() as finish:
        for command, output in (reads if order == "version-first" else reversed(reads)):
            warnings.observe_cli("device", "exos", command, 0, output)
        assert warnings.observed_model("device") == MODELS[switch]
        assert warnings.observed_model("other") is None
        assert finish({}) == {}
    assert tested.is_tested(tested.device_firmware("exos", "33.7.1.6-patch1-32", MODELS[switch]))


@pytest.mark.parametrize("model", ["5420F-48P-4XE-SwitchEngine", "5320-24T-8XE-SwitchEngine"])
@pytest.mark.parametrize("order", ["switch-first", "version-first"])
def test_exos_warning_names_the_model_of_show_switch(model, order):
    # Another universal model with the same build is not tested; the warning names the model of show switch.
    version = (SWITCH_ENGINE / "5320-version.out").read_bytes()
    switch_text = (SWITCH_ENGINE / "5320-switch.out").read_text().replace(MODELS["5320"], model)
    reads = [("show version", version), ("show switch", switch_text)]
    with warnings.firmware_result() as finish:
        for command, output in (reads if order == "version-first" else reversed(reads)):
            warnings.observe_cli("device", "exos", command, 0, output)
        assert warnings.observed_model("device") == model
        [warning] = finish({})["warnings"]
    assert (warning["code"], warning["model"], warning["device_version"]) == (
        "firmware_untested", model, "33.7.1.6-patch1-32")
    assert "5320-48T-8XE-SwitchEngine 33.7.1.6-patch1-32" in warning["verified_versions"]


def test_show_switch_alone_makes_no_warning_and_a_refused_one_no_model():
    switch_text = (SWITCH_ENGINE / "5320-switch.out").read_text()
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "exos", "show switch", 0, switch_text)
        assert finish({}) == {}
    version = (SWITCH_ENGINE / "5320-version.out").read_text()
    with warnings.firmware_result() as finish:
        warnings.observe_cli("device", "exos", "show switch", 1, switch_text)
        warnings.observe_cli("device", "exos", "show version", 0, version)
        [warning] = finish({})["warnings"]
    assert warning["model"] is None
    # Without a result scope nothing is observed.
    assert warnings.observed_model("device") is None
    warnings.observe_cli("device", "exos", "show switch", 0, switch_text)


def test_fortios_equivalent_records_keep_build_and_display_model():
    capture = (Path(__file__).parent / "fixtures/fortios-identity/80f-status.txt").read_bytes()
    with warnings.firmware_result() as finish:
        warnings.observe_cli("cli", "fortinet", "get system status", 0, capture)
        # Derived configuration header and REST projection of the same version.
        firmware_fortinet.observe_fortios_config(
            "file", "#config-version=FGT80F-8.0.3-FW-build0253-261125:opmode=0:vdom=0")
        firmware_fortinet.observe_fortios_api("api", {"version": "v8.0.3", "build": 253})
        cli, file, api = (warnings.observed_identity(name) for name in ("cli", "file", "api"))
        assert (cli.vendor, cli.os, cli.version, cli.build) == ("fortinet", "fortios", "8.0.3", "0253")
        assert cli.key == file.key
        assert (cli.model, file.model) == ("FortiGate-80F", "FGT80F")
        assert api.build == "0253" and api.model is None and api.key != cli.key
        assert warnings.observed_version("cli") == "8.0.3 build0253"
        assert finish({}) == {}


def test_equivalent_exos_banners_and_separate_targets():
    version = (SWITCH_ENGINE / "5320-version.out").read_text()
    old = version.replace("Extreme Networks Switch Engine", "ExtremeXOS")
    switch = (SWITCH_ENGINE / "5320-switch.out").read_text()
    with warnings.firmware_result() as finish:
        warnings.observe_cli("a", "exos", "show version", 0, version)
        warnings.observe_cli("b", "exos", "show version", 0, old)
        a = warnings.observed_identity("a")
        assert a.model is None and a.key == warnings.observed_identity("b").key
        assert a.version == "33.7.1.6-patch1-32"
        warnings.observe_cli("a", "exos", "show switch", 0, switch)
        assert warnings.observed_identity("a").model == MODELS["5320"]
        assert warnings.observed_identity("b").model is None
        warnings.observe_cli("c", "exos", "show version", 0, old.replace("patch1-32", "patch1-11"))
        assert warnings.observed_identity("c").key != a.key
        assert [row["target"] for row in finish({})["warnings"]] == ["b"]
    assert warnings.observed_identity("a") is None
    with warnings.firmware_result():
        assert warnings.observed_identity("a") is None


def test_fabric_engine_release_survives_unknown_image_without_changing_warning():
    from netops_core.plugins.xt.identity import fabric_engine

    info = "SysDescr : 5520-24T-FabricEngine (9.3.1.0)"
    with warnings.firmware_result() as finish:
        firmware_extreme.observe_fabric_engine("a", fabric_engine.identity(info))
        firmware_extreme.observe_fabric_engine("b", fabric_engine.identity(info, "Active Image: FEGNS3.9.3.1.0.GA"))
        a, b = warnings.observed_identity("a"), warnings.observed_identity("b")
        assert a.version == b.version == "9.3.1.0"
        assert a.build is None and b.build == "FEGNS3.9.3.1.0.GA"
        assert a.key != b.key and warnings.observed_version("a") is None
        [warning] = finish({})["warnings"]
        assert (warning["target"], warning["code"]) == ("a", "firmware_version_unknown")


def test_unleashed_build_and_exact_admin_profile_names():
    from netops_core import platforms

    with warnings.firmware_result():
        warnings.observe_cli("ap", "ruckus", "show sysinfo", 0, (FIXTURES / IDENTITIES["ruckus_unleashed"]).read_bytes())
        identity = warnings.observed_identity("ap")
        assert (identity.version, identity.build) == ("200.15.6.212", "27")
        assert identity.key == platforms.device_identity("ruckus_unleashed", "200.15.6.212.27", identity.model).key
        assert warnings.observed_version("ap") == "200.15.6.212 build 27"
    for profile, os in platforms.ADMIN_PROFILES.items():
        assert warnings.catalog_platform(profile) == os
    assert warnings.catalog_platform(" IOS ") is None


def test_mismatched_or_duplicate_fortinet_record_stays_unknown():
    from netops_core import platforms

    capture = (FIXTURES / IDENTITIES["fortios"]).read_text()
    for platform, output in (("fortiadc", capture), ("fortios", capture + "\n" + capture)):
        with pytest.raises(platforms.PlatformError):
            platforms.require_identity(platform, output)
        with warnings.firmware_result() as finish:
            warnings.observe_cli("device", platform, "get system status", 0, output)
            record = warnings.observed_identity("device")
            assert (record.version, record.build, record.model) == (None, None, None)
            [warning] = finish({})["warnings"]
            assert warning["code"] == "firmware_version_unknown"


def test_managed_switch_observation_does_not_replace_controller_firmware():
    from netops_core.platforms import SessionIdentity

    with warnings.firmware_result() as finish:
        warnings.observe("controller", "fortios", "8.0.3 build0253", "FortiGate-80F")
        warnings.observe_tested("switch", tested.support(
            "fortiswitch", "8.0.2 build0107", ["8.0.1 build0069"], model="FortiSwitch-224E-POE"))
        reading = SessionIdentity("switch", object(), warnings.observed_identity("switch"),
                                  warnings.observed_identity("controller"))
        assert (reading.controller.build, reading.device.build) == ("0253", "0107")
        [warning] = finish({})["warnings"]
        assert (warning["target"], warning["device_version"]) == ("switch", "8.0.2 build0107")


@pytest.mark.parametrize("software", [None, "", "Active Image: FEGNS3.9.3.1.0.GA",
                                      "Active Image: FEGNS3.9.3.1.0.OTHER"])
def test_fabric_image_warning_matches_original_observe_call(software):
    from netops_core.plugins.xt.identity import fabric_engine

    info = "SysDescr : 5520-24T-FabricEngine (9.3.1.0)"
    identity = None if software is None else fabric_engine.identity(info, software)
    with warnings.firmware_result() as finish:
        # The complete 1.0.22 implementation of observe_fabric_engine.
        warnings.observe("target", fabric_engine.PLATFORM, identity.build if identity else None,
                         identity.model if identity else None)
        expected = finish({}), warnings.observed_model("target"), warnings.observed_version("target")
    with warnings.firmware_result() as finish:
        firmware_extreme.observe_fabric_engine("target", identity)
        assert (finish({}), warnings.observed_model("target"), warnings.observed_version("target")) == expected


def test_poe_header_and_status_name_only_one_model():
    # Derived from the 80F status and header above, with the PoE suffix.
    with warnings.firmware_result():
        warnings.observe_cli("cli", "fortios", "get system status", 0,
                             "Version: FortiGate-80F-POE v8.0.3,build0253,release")
        firmware_fortinet.observe_fortios_config(
            "file", "#config-version=FGT80FPOE-8.0.3-FW-build0253-261125:opmode=0:vdom=0")
        cli, file = (warnings.observed_identity(name) for name in ("cli", "file"))
        assert cli.model == "FortiGate-80F-POE" and file.model == "FGT80FPOE"
        assert cli.key == file.key
        assert cli.key[-1] != "FGT80F"
        firmware_fortinet.observe_fortios_config(
            "hyphen", "#config-version=FGT80F-POE-8.0.3-FW-build0253-261125:opmode=0:vdom=0")
        assert cli.key == warnings.observed_identity("hyphen").key
