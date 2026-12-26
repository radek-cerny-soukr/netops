"""FortiOS triage on the captures of FortiGate-60F 7.6.9 build3752 and FortiGate-80F 8.0.3 build0253.

The device text and the commands come from tests/fixtures/real/fortinet/*_triage (PROVENANCE.md, index.json). Each case
drives the public engine function; only the SSH edge answers from the captures, by the exact recorded command.

DERIVED: the pseudonymised prefix of a `Routing entry for` line can have host bits, which a device never prints; it is
reduced to its network address.
"""

from dataclasses import replace
import ipaddress
import json
from pathlib import Path
import re

import pytest

from conftest import _target
from netops_core.plugins.ft.read import triage_vpn as vpn_plugin
import netops_helper.engine as engine
from test_triage_flow import _patched_session_read

REAL = Path(__file__).parent / "fixtures" / "real" / "fortinet"
F60 = "fortigate60f_7.6.9_build3752_triage"
F80 = "fortigate80f_8.0.3_build0253_triage"
FLOWS = {
    F60: dict(src="203.0.113.249", dst="203.0.113.237", interface="SRV-MGMT"),
    F80: dict(src="203.0.113.238", dst="203.0.113.188", interface="site-w1"),
}
FLOW_QUERIES = ("system_status", "route_lookup", "policy_lookup_ipv4", "policy_routes_ipv4", "policy_route_match_ipv4")
VPN_QUERIES = ("system_status", "ipsec_summary", "routing_table", "ike_errors", "ike_gateway_detail",
               "ipsec_tunnel_detail")
HEALTH_QUERIES = ("system_status", "conserve_state", "performance", "session_stats", "ha_status", "ha_checksum",
                  "ntp_status", "autoupdate_versions", "physical_interfaces", "sdwan_health")
MATCH = "diagnose ip proute match "


def text_of(directory, name):
    text = (REAL / directory / (name + ".txt")).read_text()
    return re.sub(r"(?m)^(Routing entry for )(\S+)$",
                  lambda found: found[1] + str(ipaddress.ip_network(found[2], strict=False)), text)


def captures(directory, *diagnostics):
    """Command -> (rc, text) of the named diagnostics and of the shared identity read."""
    index = json.loads((REAL / directory / "index.json").read_text())
    return {item["command"]: (item["rc"], text_of(directory, name))
            for name, item in index.items() if name == "system_status" or name.split("__")[0] in diagnostics}


@pytest.fixture
def device(monkeypatch):
    def install(answers):
        sent = []

        def read(auth, platform, command, **_):
            sent.append(command)
            answer = answers[command]
            if isinstance(answer, Exception):
                raise answer
            return answer

        monkeypatch.setattr(engine, "read_from_device", read)
        monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
        return sent

    return install


def enrolled(*queries, **inventory):
    return replace(_target("fortinet", "system_status"), enabled_queries=queries, read_inventory=inventory)


def flow(directory, monkeypatch):
    item = FLOWS[directory]
    _patched_session_read(monkeypatch, (REAL / F80 / "triage_flow__sys_session_list.txt").read_text())
    auth = enrolled(*FLOW_QUERIES, diagnostic_recipes=("sessions",), interfaces=(item["interface"],))
    return engine.triage_flow(auth, item["src"], item["dst"], 443, "tcp", 50000)


# ---- triage_vpn --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("directory, diagnostic, tunnel, verdict, status", [
    (F60, "triage_vpn", "tunnel-a01", "fault_found", "connecting"),
    (F80, "triage_vpn_down", "tun-p1", "fault_found", "connecting"),
    (F80, "triage_vpn", "HUB-O1", "no_fault_in_checked_data", "established"),
])
def test_vpn_is_complete_on_a_tested_build_with_the_tunnel_up_and_down(
        device, directory, diagnostic, tunnel, verdict, status):
    sent = device(captures(directory, diagnostic))
    result = engine.triage_vpn(enrolled(*VPN_QUERIES, ipsec_tunnels=(tunnel,)), tunnel)
    assert result["missing"] == [] and result["verdict"] == verdict
    assert result["firmware_support"]["status"] == "tested"
    assert len(sent) == len(VPN_QUERIES)
    detail = result["chain"]["detail"]
    assert detail["status"] == "read"
    gateway, = detail["phase1"]
    assert [sa["status"].split()[0].rstrip(",") for sa in gateway["sas"]] == [status]
    down = status == "connecting"
    assert gateway["ike_sa"] == {"created": [1, 1], "established": [0, 0] if down else [1, 1]}
    assert ("F-VPN-IKE-DOWN" in [item["id"] for item in result["findings"]]) is down


def test_a_gateway_with_an_established_sa_needs_its_established_count():
    text = (REAL / F80 / "triage_vpn__vpn_ike_gateway_list_name_hub_o1.txt").read_text()
    assert vpn_plugin.ike_gateway_detail(text)[0]["ike_sa"]["established"] == [1, 1]
    without = text.replace("IKE SA: created 1/1  established 1/1  time 870/870/870 ms", "IKE SA: created 1/1")
    assert without != text
    with pytest.raises(vpn_plugin.Unparsed):
        vpn_plugin.ike_gateway_detail(without)
    # An unknown tail after the only count is not read as "no established SA".
    down = (REAL / F80 / "triage_vpn_down__vpn_ike_gateway_list_name_tun_p1.txt").read_text()
    assert vpn_plugin.ike_gateway_detail(down)[0]["ike_sa"] == {"created": [1, 1], "established": [0, 0]}
    unknown = down.replace("IKE SA: created 1/1", "IKE SA: created 1/1  unknown 1/1")
    assert unknown != down
    with pytest.raises(vpn_plugin.Unparsed):
        vpn_plugin.ike_gateway_detail(unknown)


# ---- triage_health, triage_routing -------------------------------------------------------------------------------

@pytest.mark.parametrize("directory", [F60, F80])
def test_health_and_routing_are_complete_on_a_tested_build(device, directory):
    device(captures(directory, "triage_health"))
    result = engine.triage_health(enrolled(*HEALTH_QUERIES))
    assert result["verdict"] == "no_fault_in_checked_data"
    assert {item["reason"] for item in result["missing"]} <= {"not_applicable"}
    assert result["firmware_support"]["status"] == "tested"

    device(captures(directory, "triage_routing"))
    address = FLOWS[directory]["dst"]
    result = engine.triage_routing(enrolled(
        "system_status", "route_lookup", "policy_routes_ipv4", "sdwan_health", "arp_table", addresses=(address,)), address)
    assert {item["reason"] for item in result["missing"]} <= {"not_applicable"}
    assert result["verdict"] != "incomplete" and result["firmware_support"]["status"] == "tested"


# ---- triage_flow -------------------------------------------------------------------------------------------------

def test_flow_denied_without_a_covering_policy_route_is_complete_when_the_match_is_refused(device, monkeypatch):
    sent = device(captures(F60, "triage_flow"))
    result = flow(F60, monkeypatch)
    assert result["missing"] == [] and result["verdict"] == "denied_by_policy"
    assert result["firmware_support"]["status"] == "tested"
    egress = result["chain"]["egress"]
    assert egress["policy_route_candidates"]["state"] == "no_destination_candidate"
    assert egress["policy_route_lookup"] == {"state": "refused", "reason": "device_cli_error"}
    assert "policy_route_lookup" not in result["checked"]
    assert [command for command in sent if command.startswith(MATCH)] == [MATCH + "203.0.113.237 203.0.113.249 SRV-MGMT 6 443 50000"]


def test_flow_with_a_covering_rule_stays_incomplete_when_the_match_is_refused(device, monkeypatch):
    device(captures(F80, "triage_flow"))
    result = flow(F80, monkeypatch)
    assert result["verdict"] == "incomplete" and result["firmware_support"]["status"] == "tested"
    assert result["missing"] == [
        {"step": "policy_route_lookup", "reason": "device_cli_error"},
        {"step": "policy_route_candidates", "reason": "forwarding_selection_unverified"}]
    assert result["chain"]["policy"]["action"] == "accept" and result["chain"]["session"]["matching"] == 0


@pytest.mark.parametrize("answer, reason", [
    (RuntimeError("no connection"), "device_cli_error"), ((0, ""), "empty"), ((0, "unknown shape\n"), "unparsed"),
])
def test_flow_match_that_failed_without_a_refusal_stays_missing(device, monkeypatch, answer, reason):
    answers = captures(F60, "triage_flow")
    command, = (item for item in answers if item.startswith(MATCH))
    answers[command] = answer
    device(answers)
    result = flow(F60, monkeypatch)
    assert result["verdict"] == "incomplete"
    assert result["missing"] == [{"step": "policy_route_lookup", "reason": reason}]


def test_flow_match_refused_with_an_unevaluated_policy_route_stays_incomplete(device, monkeypatch):
    answers = captures(F60, "triage_flow")
    # DERIVED: one entry with an internet service, whose destination the listing does not name.
    rc, listing = answers["diagnose firewall proute list"]
    answers["diagnose firewall proute list"] = (rc, listing + "\nid=1 dscp_tag=0xfc 0xfc flags=0x0 iif=0(any)\n"
                                                "internet service(1): Example-Service(65536)\n")
    device(answers)
    result = flow(F60, monkeypatch)
    assert result["verdict"] == "incomplete"
    assert result["missing"][0] == {"step": "policy_route_lookup", "reason": "device_cli_error"}


@pytest.mark.parametrize("directory", [F60, F80])
def test_flow_under_an_account_without_diagnose_reports_permission_denied(device, monkeypatch, directory):
    device(captures(directory, "triage_flow_ro_sa"))
    result = flow(directory, monkeypatch)
    assert result["verdict"] == "incomplete"
    assert result["missing"] == [{"step": step, "reason": "permission_denied"} for step in (
        "policy_route_candidates", "policy_route_lookup", "policy_lookup")]


# ---- wifi_triage -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("directory, status", [(F80, "tested"), (F60, "untested")])
def test_wifi_triage_is_tested_only_on_the_unit_with_access_points(device, monkeypatch, directory, status):
    device(captures(directory, "wifi_triage_rest"))
    log = (REAL / directory / "wifi_triage__log_display.txt").read_text()
    monkeypatch.setattr(engine, "_sequence_read", lambda *args: (None, log))
    result = engine.triage_wifi(enrolled("system_status", "wifi_events"), "00:00:5e:00:53:fe", None)
    assert result["firmware_support"]["status"] == status
    if directory == F80:
        assert not [item for item in result["missing"] if item["reason"] == "unparsed"]
        assert "wifi_events" in result["checked"]
