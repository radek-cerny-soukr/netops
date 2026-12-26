"""Compare the FortiOS capability with the Helper on the same recorded reads."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

import pytest

from release_pins import check_release, without_added_builds

from netops_core.api import CapabilityKind, PluginResources
from netops_core.domain import Role
from netops_core.plugins.ft.read import triage_flow as plugin
from netops_core.plugins.ft.read import fortios_diagnostics
from netops_helper import triage_health, triage_routing
from netops_helper import triage_flow as original


FIXTURES = Path(__file__).parent / "fixtures"
FLOW = dict(src="198.51.100.200", dst="192.0.2.123", port=443, proto="tcp", source_port=34567)


def capture(name):
    return (FIXTURES / f"fortios_80f_802_flow_{name}.txt").read_text()


def execute(native, case, flow):
    calls = []
    kernel = case == "kernel"
    captures = FIXTURES / "real/fortinet/fortios_8.0.2_policy_route_match"

    def answer(text):
        return dict(ok=True, text=text, content_sha256=sha256(text.encode()).hexdigest())

    def read(query, slots):
        calls.append((query, slots))
        if query == "system_status":
            status = capture("status")
            if case == "duplicate":
                status += "\n" + status
            if case == "vdom":
                status = status.replace("disable", "enable")
            if case == "untested":
                status = status.replace("0251", "0252")
            return answer(status)
        if query == "route_lookup":
            if slots["address"] == flow["src"]:
                return answer(capture("route_src_lan"))
            if case == "timeout":
                return dict(ok=False, reason="timeout", error_code="ssh_timeout", error="timeout")
            if case == "absent":
                return answer("% Network not in table")
            return answer(capture("route_dst_internet"))
        if query == "policy_routes_ipv4":
            return answer((FIXTURES / "fortios_80f_802_routing_proute.txt").read_text())
        if query == "policy_route_match_ipv4":
            return answer((captures / "match.out").read_text())
        assert query == "policy_lookup_ipv4"
        if case == "refused":
            return dict(ok=False, reason="permission_denied")
        return answer(capture("policy_nomatch" if case == "deny" else "policy_accept"))

    def sessions(interface):
        calls.append(("sessions", interface))
        if case == "scope":
            return dict(ok=False, reason="scope_refused", detail="refused")
        if case == "seen":
            # Derive a single source-port match from the first captured UDP session.
            return answer(capture("session_seen").split("\nsession info:")[0] + "\ntotal session: 1\n")
        text = capture("session_none_pty")
        return answer(text + "\n--More--" if case == "partial" else text)

    def clock():
        return datetime(2026, 11, 8, tzinfo=timezone.utc)

    options = dict(policy_route_evidence=kernel, policy_route_match=kernel)
    services = plugin.FlowServices(read, clock, triage_routing.route_lookup, triage_routing.policy_routes,
                                   triage_routing.vdom_mode, fortios_diagnostics.well_formed,
                                   triage_health.firmware_support, sessions, **options)
    try:
        if native:
            result = plugin.CAPABILITY.handler(PluginResources("fw", services=services), flow)
        else:
            result = original.run(read, clock, original.validate(**flow), "fw", sessions, **options)
    except ValueError as exc:
        result = (type(exc).__name__, str(exc))
    return result, calls


@pytest.mark.parametrize("case, verdict", [
    ("accept", "allowed_no_session"), ("deny", "denied_by_policy"), ("absent", "no_route"),
    ("partial", "incomplete"), ("timeout", "incomplete"), ("scope", "incomplete"),
    ("refused", "incomplete"), ("unknown", "incomplete"), ("kernel", "incomplete"),
    ("untested", "allowed_no_session"), ("seen", "allowed_and_session_seen"),
])
def test_flow_parity(request, case, verdict):
    flow = FLOW.copy()
    if case == "unknown":
        del flow["source_port"]
    if case == "seen":
        flow.update(src="192.0.2.11", dst="203.0.113.53", proto="udp", port=53, source_port=40640)
    result, calls = execute(True, case, flow)
    assert (result, calls) == execute(False, case, flow)
    check_release(request.node.name, without_added_builds((result, calls)))
    assert result["verdict"] == verdict
    if case == "kernel":
        assert result["chain"]["egress"]["policy_route_lookup"]["state"] == "selected"


@pytest.mark.parametrize("case, changes", [
    ("duplicate", {}), ("vdom", {}), ("invalid", {"source_port": True}), ("invalid", {"port": 0}),
    ("invalid", {"proto": "icmp"}), ("invalid", {"src": "invalid"}),
])
def test_refusal_parity(request, case, changes):
    result, calls = execute(True, case, FLOW | changes)
    assert (result, calls) == execute(False, case, FLOW | changes)
    check_release(request.node.name, (result, calls))
    assert result[0] == ("ValueError" if changes else "UnsupportedPlatform")
    assert calls == ([] if changes else [("system_status", None)])


def test_contract_and_ipv6_before_read():
    cap = plugin.CAPABILITY
    assert (cap.role, cap.kind, cap.operation) == (Role.HELPER, CapabilityKind.QUERY, "triage_flow")
    assert cap.slots == ("src", "dst", "port", "proto", "source_port")
    flow = FLOW | {"dst": "2001:db8::1"}
    result, calls = execute(True, "ipv6", flow)
    assert result["reason"] == original.validate(**flow)["unsupported"]
    assert calls == []
