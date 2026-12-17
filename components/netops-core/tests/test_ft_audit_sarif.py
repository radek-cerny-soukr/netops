"""SARIF device projection of the FortiADC audit report.

Expected values are pinned literals taken from the 1.0.23 Auditor ``sarif._device_properties`` and the
device step of ``sarif.merge``; the original is not imported (parity with it is a separate one-off run).
"""
import pytest

from netops_core.plugins.ft.audit import sarif

ADC_REPORT = {
    "tenant": "t1", "device": "adc1", "platform": "fortiadc", "snapshot_sha256": "ab" * 32,
    "rules_version": "1", "rule_coverage": {"checked": 3}, "evaluation": "complete",
    "evaluation_complete": True, "rule_status": {"r1": "pass"}, "coverage": 1.0,
    "findings": [], "extra": "dropped",
}
ADC_DEVICE = {
    "tenant": "t1", "device": "adc1", "platform": "fortiadc", "rules_version": "1",
    "rule_coverage": {"checked": 3}, "evaluation": "complete", "evaluation_complete": True,
    "rule_status": {"r1": "pass"}, "coverage": 1.0,
}
FOS_REPORT = {
    "tenant": "t1", "device": "fw1", "platform": "fortios", "snapshot_sha256": "cd" * 32,
    "rules_version": "1", "findings": [], "extra": "dropped",
}
FOS_DEVICE = {
    "tenant": "t1", "device": "fw1", "platform": "fortios", "snapshot_sha256": "cd" * 32, "rules_version": "1",
}


def test_device_keys_pinned():
    assert sarif.DEVICE_KEYS == (
        "tenant", "device", "platform", "snapshot_sha256", "rules_version", "rule_coverage", "evaluation",
        "evaluation_complete", "rule_status", "coverage",
    )


def test_fortiadc_report_has_no_digest_and_no_unknown_keys():
    assert sarif.device_properties(ADC_REPORT) == ADC_DEVICE


def test_other_platform_keeps_digest_and_drops_unknown_keys():
    assert sarif.device_properties(FOS_REPORT) == FOS_DEVICE


def test_absent_keys_are_omitted():
    assert sarif.device_properties({"platform": "fortiadc", "device": "a"}) == {"device": "a", "platform": "fortiadc"}


def test_key_order_follows_device_keys():
    report = dict(reversed(list(ADC_REPORT.items())))
    assert list(sarif.device_properties(report)) == list(ADC_DEVICE)


def test_missing_platform_with_digest_is_original_keyerror():
    with pytest.raises(KeyError):
        sarif.device_properties({"snapshot_sha256": "x"})


def test_missing_platform_without_digest_is_accepted():
    assert sarif.device_properties({"device": "a"}) == {"device": "a"}


def test_merged_fortiadc_record_is_projected_again():
    assert sarif.merged_device(ADC_REPORT) == ADC_DEVICE


def test_merged_other_record_is_kept_unchanged():
    record = dict(FOS_REPORT)
    assert sarif.merged_device(record) is record
    assert record == FOS_REPORT


def test_merged_record_without_platform_is_kept():
    record = {"device": "a", "snapshot_sha256": "x"}
    assert sarif.merged_device(record) is record
