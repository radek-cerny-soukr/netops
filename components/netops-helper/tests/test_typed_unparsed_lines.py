"""Coverage and redaction through the Helper's fixture-backed reads."""

import json

from conftest import _target
from netops_helper import engine
from test_cisco_runbook import invoke  # noqa: F401
from test_eos_health_eos_logs_health import FIXTURE_ROOT, proxy_read  # noqa: F401
from test_firewall_routing_fortigate_routing import _fake
from test_fortios_operational_reads import fixture
from test_nxos_health_nxos_health import lab as nxos_capture
from test_nxos_health_nxos_health import public as nxos_public  # noqa: F401
from test_xe_health_ios_xe_health import public as xe_public  # noqa: F401


def test_fortios_projected_unknown_rows_keep_labels_and_mask_values(monkeypatch):
    query = "admin_sessions"
    known_secret = "synthetic-enrolled-value"
    type7_secret = "synthetic-type7-value"
    output = fixture("admin") + f"  key 7 {type7_secret}\n  operator1 {known_secret}\n"
    _fake(monkeypatch, output)
    result = engine.ssh_read(_target("fortinet", query, secret=known_secret), "fortinet", query, None, 0, 16000)

    assert result["status"] == "unparsed" and not result["complete"]
    assert result["coverage"]["unparsed_entries"] == 2
    assert result["coverage"]["unparsed_lines_text"] == ["  key 7 <REDACTED>", "  operator1 <REDACTED>"]
    assert json.loads(result["untrusted_device_output"])["username"] == "operator1"
    assert known_secret not in json.dumps(result) and type7_secret not in json.dumps(result)


def test_nxos_triage_environment_keeps_unparsed_rows(nxos_public):
    ask, replies, _ = nxos_public
    replies["show environment"] = 0, nxos_capture("environment") + "\n  key 7 synthetic-type7-value\n"
    result = ask("triage_health")

    assert result["verdict"] == "incomplete" and result["environment"]["unparsed_lines"] == 1
    assert result["coverage"]["environment"]["unparsed_lines_text"] == ["  key 7 <REDACTED>"]


def test_xe_gateway_unparsed_line_stays_in_cli_text(xe_public):
    replies, _, ask, _ = xe_public
    replies["show standby"] += "\n  key 7 synthetic-type7-value\n"
    result = ask("ssh_read", {"platform": "cisco_xe", "query": "hsrp_detail"})

    assert result["hsrp"]["unparsed_lines"] == 1 and not result["hsrp"]["complete"]
    assert result["hsrp"]["unparsed_lines_text"] == []
    assert "key 7 <REDACTED>" in result["untrusted_device_output"]


def test_ios_routing_retains_unparsed_ip_sla_line(invoke):
    def replay(label, text):
        return text + "\n  key 7 synthetic-type7-value\n" if label == "sla" else text

    result, _ = invoke("triage_routing", updates={"sla_id": 69}, change=replay)

    assert result["verdict"] == "incomplete" and result["findings"]["ip_sla"]["reason"] == "incomplete"
    assert result["findings"]["ip_sla"]["unparsed_lines_text"] == ["  key 7 <REDACTED>"]


def test_eos_environment_unparsed_line_stays_in_cli_text(proxy_read):
    text = (FIXTURE_ROOT / "real/arista_eos/ceos_4.36.1F/environment.txt").read_text()
    row = {"query": "environment", "command": "show system environment all", "parameters": {}, "rc": 1,
           "text": text + "  key 7 synthetic-type7-value\n"}
    result = proxy_read(row)

    assert result["environment_summary"]["state"] == "incomplete"
    assert result["environment_summary"]["unreadable_lines"] == 1
    assert result["environment_summary"]["unparsed_lines_text"] == []
    assert "key 7 <REDACTED>" in result["untrusted_device_output"]
