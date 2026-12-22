"""Switch Engine (EXOS) management checks with an unvalidated policy."""

import json
from pathlib import Path

import pytest

from netops_auditor import engine, management
from netops_auditor.plugin_host import xt_layer


@pytest.mark.parametrize(("name", "key", "code", "count"), [
    ("vlan-empty", "vlan/guest", "no-visible-ports", 1),
    ("vlan-policy", "vlan/guest", "tag-outside-policy", 1),
    ("port-policy", "ports/10/untagged/guest", "membership-outside-policy", 1),
    ("port-native", "ports/10", "native-vlan-count", 2),
    ("port-description", "ports/10", "description-policy", 1),
])
def test_management_checks_preserve_unvalidated_policy_behavior(name, key, code, count):
    """The policy loader validates the version. The registered checks receive the policy as supplied."""
    rule, = [item for item in engine.load_catalog("exos") if item.id == "exos.management." + name]
    directory = Path(__file__).parent / "fixtures" / "rules" / rule.id
    policy = json.loads((directory / "positive.policy.json").read_text(encoding="utf-8"))
    policy["version"] = True
    with pytest.raises(management.PolicyError, match="policy version must be 1"):
        management.validate_policy(policy, "exos")

    parser = xt_layer("audit.l1_exos")
    tree = parser.parse((directory / "positive.conf").read_text(encoding="utf-8"))
    findings, states = engine.evaluate(tree, "tenant-example", "device-example", [rule], policy)
    assert states == {rule.id: ("evaluated", "")}
    finding, = findings
    assert (finding.rule_id, finding.object_key) == (rule.id, key)
    assert dict(finding.evidence) == {"code": code, "count": count}

    # The engine normally skips evaluation on an incomplete snapshot. Exercise the registered callback directly.
    check = engine.rule_engine().checks[rule.check]
    incomplete = parser.parse("# Module upm configuration.\ncreate upm profile example\n")
    assert check.status(incomplete, policy) == ("not-evaluated", "unterminated-upm-profile")
    with pytest.raises(management.PolicyError, match="unterminated UPM profile"):
        tuple(check.function(incomplete, policy))
