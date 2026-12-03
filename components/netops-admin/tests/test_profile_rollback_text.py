"""§54 (2026-11-28): the rollback_evidence of a profile, which the preview returns, describes the return mechanism only.

Where and when a return was measured, and what was not, is recorded in docs/verified-support.md ("Rollback
measurements of Admin profiles"), not in the product text.
"""
import re

import pytest

from netops_admin import profiles

QUALIFICATION = re.compile(
    r"(?i)\bmeasur|live (verification|write|create|undo|on)\b|verified live|\bpending:|(?<!timer )\b(is|are|remain|remains|still) pending"
    r"|\bautomated\s+(?:\w+\s+)?tests\b|automated coverage|simulated device only|simulator only"
    r"|verification record|\bhardware\s+verification\b|\brequires?\s+hardware\b|\blab\b|GNS3"
    r"|\b20\d\d-\d\d-\d\d\b|\b1\.0\.1\d\b|\bfixtures/")


@pytest.mark.parametrize("key", sorted(profiles.load_profiles()))
def test_rollback_evidence_has_no_qualification_status(key):
    text = profiles.load_profiles()[key].rollback_evidence
    assert text and QUALIFICATION.search(text) is None, (key, QUALIFICATION.search(text))


@pytest.mark.parametrize("key", [("junos", "security-policy"), ("junos", "nat-source-rule"),
                                 ("fortios", "wireless-controller vap")])
def test_former_pending_texts_describe_the_mechanism(key):
    text = profiles.load_profiles()[key].rollback_evidence
    assert "pending" not in text.lower() and ("inverse" in text or "Undo" in text)
