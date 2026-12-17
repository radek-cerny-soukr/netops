import pytest

from netops_core import tested


def test_listed_version_is_tested_without_a_message():
    result = tested.support("FortiOS", "7.6.8 build3744", ["7.6.8 build3744", "8.0.2 build0251"])
    assert result == {"status": "tested", "platform": "FortiOS", "device_version": "7.6.8 build3744", "model": None,
                      "tested_versions": ["7.6.8 build3744", "8.0.2 build0251"], "message": None}
    assert tested.is_tested(result) and tested.valid(result)


@pytest.mark.parametrize("version", ["7.6.9 build3800", "7.6.8 build3745", "7.6.8", "8.0.2 build0251 "])
def test_any_other_version_is_untested_exact_string_comparison(version):
    result = tested.support("FortiOS", version, ["7.6.8 build3744", "8.0.2 build0251"], function="triage_health")
    assert result["status"] == "untested" and result["device_version"] == version
    # No qualifying sentence for an untested version
    assert result["message"] is None
    assert not tested.is_tested(result) and tested.valid(result)


def test_model_is_compared_only_when_the_list_names_it():
    pairs = [("FortiGate-60F", "7.6.8 build3744"), ("FortiGate-80F", "8.0.2 build0251")]
    assert tested.support("FortiOS", "7.6.8 build3744", pairs, model="FortiGate-60F")["status"] == "tested"
    other = tested.support("FortiOS", "7.6.8 build3744", pairs, model="FortiGate-80F")
    assert other["status"] == "untested" and other["model"] == "FortiGate-80F" and other["message"] is None
    assert other["tested_versions"] == ["FortiGate-60F 7.6.8 build3744", "FortiGate-80F 8.0.2 build0251"]
    assert tested.support("ExtremeXOS", "33.7.1.6", ["33.7.1.6"], model="X435-8P-4S")["status"] == "tested"


@pytest.mark.parametrize("version", [None, ""])
def test_unreadable_version_is_unknown(version):
    result = tested.support("ExtremeXOS", version, ["33.7.1.6"])
    assert result["status"] == "unknown" and result["device_version"] is None
    assert "could not be read" in result["message"] and tested.valid(result)


@pytest.mark.parametrize("listed", [[], [""], [("model",)], [3]])
def test_a_function_needs_tested_versions(listed):
    with pytest.raises(ValueError):
        tested.support("FortiOS", "7.6.8 build3744", listed)


@pytest.mark.parametrize("damage", [
    {"status": "maybe"}, {"tested_versions": "7.6.8"}, {"message": 3}, {"extra": 1}, {"platform": None},
    {"status": "tested", "message": "text"},
])
def test_valid_rejects_damaged_structures(damage):
    result = tested.support("FortiOS", "7.6.9 build1", ["7.6.8 build3744"])
    assert not tested.valid(dict(result, **damage))
    assert not tested.valid(None) and not tested.valid([])


def test_untested_support_without_a_message_and_a_stored_message_are_valid():
    """A new untested structure has no message; a plan stored by 1.0.13 keeps its message."""
    result = tested.support("FortiOS", "7.6.9 build1", ["7.6.8 build3744"])
    assert result["message"] is None and tested.valid(result)
    assert tested.valid(dict(result, message="FortiOS 7.6.9 build1 is not among the versions ..."))
    assert not hasattr(tested, "MESSAGE")


@pytest.mark.parametrize(("platform", "version", "model", "expected"), [
    ("cisco_ios", "15.9(3)M12", "IOSv", "tested"),
    ("cisco_ios", "15.2(7)E", "WS-C2960", "untested"),
    ("cisco_ios", None, None, "unknown"),
    ("arista_eos", "4.36.1F", "cEOSLab", "tested"),
    ("arista_eos", "4.36.1F", "DCS-7050SX3", "untested"),
    ("arista_eos", "4.36.1F", None, "untested"),
    ("fabric_engine", "FEGNS3.9.3.1.0.GA", "5520-24T", "tested"),
])
def test_device_firmware_uses_the_platform_registry(platform, version, model, expected):
    result = tested.device_firmware(platform, version, model)
    assert result["status"] == expected
    assert result["device_version"] == version
    if expected != "unknown":
        assert result["message"] is None


def test_platforms_without_firmware_evidence_do_not_warn():
    assert tested.device_firmware("linux", "6.12.111") is None


def test_historical_firmware_is_independent_of_release_qualification():
    for version, status in (("8.0.3 build0253", "tested"), ("8.0.3 build253", "untested"), (None, "unknown")):
        result = tested.device_firmware("fortios", version, "FortiGate-80F")
        assert result["status"] == status
        assert result["tested_versions"] == [
            "7.6.8 build3744", "7.6.9 build3752", "8.0.2 build0251", "8.0.3 build0253"]
