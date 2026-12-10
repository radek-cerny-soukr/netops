from pathlib import Path

import pytest

from netops_core import firmware_warnings as warnings, tested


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


@pytest.mark.parametrize("platform", warnings._IDENTITY_COMMANDS)
def test_every_identity_command_can_be_observed(platform):
    output = (FIXTURES / IDENTITIES[platform]).read_bytes()
    for command in sorted(warnings._IDENTITY_COMMANDS[platform]):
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
    monkeypatch.delitem(warnings._VERSION_RECORDS, platform)
    if not registered:
        monkeypatch.delitem(tested.VERIFIED_FIRMWARE, platform)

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
