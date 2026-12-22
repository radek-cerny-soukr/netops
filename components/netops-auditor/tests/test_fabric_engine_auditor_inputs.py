import io
import json
import os

from netops import auditor_inputs
from netops.files import UIDS
from netops_auditor import cli, management


def test_import_fabric_policy_and_collect_from_file_inventory(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(UIDS, "auditor", os.geteuid())
    data = {"version": 1, "platform": "fabric_engine", "protected_ports": ["1/1"],
            "audit_intent": {"routing_required": True, "ports": {"1/1": {"role": "edge", "native_vlan": 10}}}}
    rc = auditor_inputs.main(tmp_path, ["import-policy", "--name", "policy", "--platform", "fabric_engine"],
                             io.BytesIO(json.dumps(data).encode()))
    assert rc == 0
    policy = tmp_path / "inputs/policy.policy.json"
    assert policy.stat().st_mode & 0o777 == 0o600
    assert management.load_audit_policy(policy, "fabric_engine")[1] == data["audit_intent"]
    capsys.readouterr()

    snapshot = tmp_path / "example.conf"
    snapshot.write_text("config terminal\nno ip routing\ninterface GigabitEthernet 1/1\n shutdown\n"
                        " no auto-sense enable\n default-vlan-id 20\nexit\nend\n")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"version": 2, "devices": [{
        "name": "example-switch", "platform": "fabric_engine", "address": None, "port": None,
        "role": "internal", "credential": None, "host_key_fingerprint": None, "legacy_ssh": None,
        "auditor": {"channel": "file", "source": str(snapshot), "required_sections": ["ports"],
                    "tls_fingerprint": None}, "helper": None,
    }]}))
    rc = cli.main(["collect", "--inventory", str(inventory), "--device", "example-switch",
                   "--tenant", "example", "--policy", str(policy), "--json"])
    captured = capsys.readouterr()
    assert rc == cli.EXIT_INCOMPLETE, captured.err
    report = json.loads(captured.out)
    assert report["platform"] == "fabric_engine" and report["collection"]["channel"] == "file"
    assert {row["rule_id"] for row in report["findings"]} == {
        "fabric-engine.l2.static-pvid", "fabric-engine.l3.routing-disabled", "fabric-engine.ports.protected-disabled",
    }


def test_invalid_fabric_policy_rejects_unscoped_operands(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(UIDS, "auditor", os.geteuid())
    invalid = (
        {"login_role": "administrator"},
        {"minimum_lockout_seconds": True},
        {"mlt_members": {"513": ["1/1"]}},
        {"mlt_members": {"1": ["1/1"], "2": ["1/1"]}},
        {"static_routes": [{"prefix": "192.0.2.0/24", "next_hop": "2001:db8::1"}]},
    )
    for intent in invalid:
        payload = io.BytesIO(json.dumps({"audit_intent": intent}).encode())
        assert auditor_inputs.main(tmp_path, ["import-policy", "--name", "policy",
                                              "--platform", "fabric_engine"], payload) == 2
    assert not (tmp_path / "inputs/policy.policy.json").exists()
    assert not capsys.readouterr().out
