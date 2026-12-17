"""Derived journal examples with outcomes from the original Admin execution path."""

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ft.adapter import recover

NTP = {"platform": "fortios", "table": "system ntp"}
ADC = {"platform": "fortiadc"}
UUID = {"fortios_object_uuid": "one"}


def journal(plan, *steps):
    return {"status": "finished", "result": "unknown", "reason": "safeguard not verified",
            "plan": plan, "steps": [{"step": name} for name in steps]}


CASES = [
    ("adc_compensation_pending", (dict(journal(ADC, "change_start", "compensation_recovery_pending"), status="running"),), False),
    ("adc_compensation_pending", (dict(journal(ADC, "change_start", "compensation_recovery_pending"), result="ok"),), False),
    ("unverified_safeguard", (dict(journal(ADC, "safeguard_not_verified"), reason="other"),), None),
    ("require_unblock_plan", ({"plan": ADC, "result": "reverted"},), None),
    ("adc_compensation_pending", (None,), False),
    ("adc_compensation_pending", (journal(ADC, "change_start", "compensation_recovery_pending"),), True),
    ("adc_compensation_pending", (journal(ADC, "change_start", "compensation_start",
                                          "compensation_failed", "revert_unverified"),), True),
    ("adc_compensation_pending", (journal(ADC, "change_start", "compensation_failed", "revert_unverified"),), False),
    ("adc_compensation_pending", (journal(ADC, "compensation_recovery_pending"),), False),
    ("adc_compensation_pending", (journal(NTP, "change_start", "compensation_recovery_pending"),), False),
    ("unverified_safeguard", (None,), None),
    ("unverified_safeguard", (journal(ADC, "safeguard_not_verified"),),
     {"status": "finished", "result": "unknown", "reason": "safeguard not verified",
      "plan": {"platform": "fortiadc"}, "steps": [{"step": "safeguard_not_verified"}]}),
    ("unverified_safeguard", (journal(NTP, "safeguard_not_verified"),), None),
    ("unverified_safeguard", (journal(ADC, "safeguard_not_verified", "change_start"),), None),
    ("unverified_safeguard", (journal(ADC, "safeguard_not_verified", "safeguard_removed"),), None),
    ("api_interrupted_before_write", ({"table": "system api-user"}, set()), True),
    ("api_interrupted_before_write", ({"table": "system api-user"}, {"change_start"}), False),
    ("api_interrupted_before_write", (NTP, set()), False),
    ("matches_object_uuid", ({}, UUID), True),
    ("matches_object_uuid", (UUID, UUID), True),
    ("matches_object_uuid", (UUID, {}), False),
    ("matches_object_uuid", (UUID, {"fortios_object_uuid": "two"}), False),
    ("adc_primary", ({"fortiadc_ha_role": "primary"},), True),
    ("adc_primary", (ADC,), False),
    ("require_unblock_plan", ({"kind": "certificate-import"},), None),
    ("require_unblock_plan", ({"plan": NTP, "result": "unknown"},), None),
    ("require_unblock_kind", ({"kind": "change"},), None),
    ("ntp_leftovers", (["z", "netops-sg-123456789012-s", "a"], {"change_id": "123456789012345"}),
     ["a", "netops-sg-123456789012-s", "z"]),
    ("ntp_leftovers", ([], {"change_id": "123456789012345"}), ["netops-sg-123456789012-s"]),
    ("require_ntp_cleanup", (ADC,), None),
]

NTP_REASON = "inspect the device, resolve any remaining NTP safeguard objects, then run admin unblock"
MAINTENANCE = "Inspect the FortiOS maintenance result before running the operator command admin unblock"
REFUSALS = [
    ("require_unblock_plan", {"change_id": "123"}, "unblock_operator_only",
     "operation 123 has no stored plan; inspect the device, then run the operator command admin unblock"),
    ("require_unblock_plan", {"plan": NTP, "result": "reverted"}, "unblock_operator_only", NTP_REASON),
    ("require_unblock_kind", {"kind": "certificate-import"}, "unblock_operator_only",
     "run admin recover to verify the certificate import"),
    ("require_unblock_kind", {"kind": "fortios-maintenance"}, "unblock_operator_only", MAINTENANCE),
    ("require_unblock_kind", {"kind": "fortios-restore"}, "unblock_operator_only", MAINTENANCE),
    ("require_ntp_cleanup", {"platform": "fortios", "table": "system ntp/ntpserver"},
     "unblock_state_unverified", NTP_REASON),
]


@pytest.mark.parametrize("name,args,expected", CASES)
def test_journal_checks(name, args, expected):
    assert getattr(recover, name)(*args) == expected


@pytest.mark.parametrize("name,value,code,reason", REFUSALS)
def test_unblock_refusals(name, value, code, reason):
    with pytest.raises(Rejected) as caught:
        getattr(recover, name)(value)
    assert caught.value.reason_codes == [code]
    assert caught.value.reasons == [reason]
    assert caught.value.reason_details == []
