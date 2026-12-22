"""The Admin checks an audit policy with the Core check and the facts of its own registry (no Auditor import)."""
import json

from netops_admin import config
from netops_auditor import management


def test_admin_policy_facts_match_the_auditor():
    admin, auditor = config.policy_facts(), management.FACTS
    assert admin.platforms == auditor.platforms
    assert dict(admin.rules) == dict(auditor.rules)
    assert (admin.certificate_field, admin.max_certificate_days) == (
        auditor.certificate_field, auditor.max_certificate_days)
    assert admin.ruckus_version is auditor.ruckus_version
    assert admin.fortiswitch_serial is None


def test_admin_and_auditor_load_the_same_policy(tmp_path):
    path = tmp_path / "policy.json"
    for data in ({"version": 1, "platform": "fortios", "required_rules": ["address-policy"],
                  "address_networks": ["192.0.2.0/24"]},
                 {"version": 1, "platform": "exos", "required_rules": ["vlan-policy"], "vlan_tags": [[1, 100]]},
                 {"version": 1, "platform": "fortiadc", "certificate_expiry_warning_days": 21}):
        path.write_text(json.dumps(data))
        assert config.load_policy(path, data["platform"]) == management.load_policy(path, data["platform"])

