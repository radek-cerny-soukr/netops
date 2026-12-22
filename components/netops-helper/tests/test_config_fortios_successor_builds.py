"""FortiOS 7.6.9 build3752 and 8.0.3 build0253 read with the field policy of their predecessor.

A live field inventory of `show full-configuration` (2026-12-05: FortiGate-60F 7.6.9 build3752, FortiGate-80F
8.0.3 build0253) found no configuration table outside the shipped 7.6.8 and 8.0.2 policies. On 7.6.9 the one field
outside both policies is `user setting` `pre-auth-session-timeout`; it stays hidden as unverified (fail-closed).
No policy file is added for these builds, so they keep the policy and its identifier across the upgrade and
report config_read as untested until live evidence is recorded.
"""
from netops_helper import configuration as config_host
import pytest

from netops_core.plugins.ft.disclosure import config_fortios


@pytest.mark.parametrize(("firmware", "policy"), [
    (("FortiGate-60F", "7.6.9", "3752"), "7.6.8"),
    (("FortiGate-80F", "8.0.3", "0253"), "8.0.2"),
])
def test_successor_build_uses_the_predecessor_policy_and_is_untested(firmware, policy):
    predecessor = (firmware[0], policy, config_fortios._BUILDS[policy])
    assert config_fortios.policy_firmware(firmware) == policy
    assert config_fortios.policy_for(firmware, configuration=config_host).identifier == config_fortios.policy_for(predecessor, configuration=config_host).identifier
    support = config_fortios.firmware_support(firmware)
    assert support["status"] == "untested" and support["message"] is None
    assert support["device_version"] == "%s build%s" % firmware[1:]
    assert config_fortios.firmware_support(predecessor)["status"] == "tested"


def test_the_new_769_field_stays_outside_the_public_policy():
    policy = config_fortios.policy_for(("FortiGate-60F", "7.6.9", "3752"), configuration=config_host)
    field = (("user setting",), "pre-auth-session-timeout")
    assert field not in policy.public_fields and field not in policy.secret_fields
