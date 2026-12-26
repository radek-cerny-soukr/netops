"""FortiOS plugin parity using the documented IPsec capture and derived failures."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import count
from types import SimpleNamespace

import pytest

from release_pins import check_release, without_added_builds

from netops_core.api import CapabilityKind, PluginResources
from netops_core.domain import Role
from netops_core.plugins.ft.read import triage_flow, triage_vpn as plugin
from netops_helper import plugin_host
from netops_core.plugins.ft.disclosure.sanitize_forti import redact_fortios_ipsec_keys
from test_ipsec_status_fortios_ipsec import DOWN, OUTPUTS, UP, cleaned


def test_query_contract():
    cap = plugin.CAPABILITY
    assert (cap.role, cap.kind, cap.operation, cap.slots) == (
        Role.HELPER, CapabilityKind.QUERY, "triage_vpn", ("tunnel",))
    assert plugin.PLANNED_READS == 6
    assert plugin.DETAIL_STEPS == plugin_host.capability("proxy.family", "fortios").vpn_detail_steps


def invoke(module, tunnel, changes):
    calls = []
    ticks = count()
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def clock():
        return start + timedelta(seconds=next(ticks))

    def read(query, parameters=None):
        calls.append((query, parameters))
        return changes[query]

    try:
        if module is plugin_host:
            result = plugin_host.triage_call("triage_vpn", {"tunnel": tunnel},
                                             services=SimpleNamespace(read=read, clock=clock))
        else:
            resources = PluginResources("device", services=SimpleNamespace(read=read, clock=clock))
            result = plugin.CAPABILITY.handler(resources, {"tunnel": tunnel})
    except ValueError as exc:
        result = type(exc).__name__, str(exc)
    return calls, result


def reply(text):
    return {"ok": True, "text": text, "content_sha256": sha256(text.encode()).hexdigest()}


@pytest.mark.parametrize("tunnel", [UP, DOWN, "absent"])
def test_full_response_and_slots(request, tunnel):
    names = list(OUTPUTS.values())
    files = names[:4] + (names[6:] if tunnel == DOWN else names[4:6])
    values = {query: reply(redact_fortios_ipsec_keys(cleaned(name)))
              for (_, query), name in zip(plugin.STEPS + plugin.DETAIL_STEPS, files, strict=True)}
    calls, result = invoke(plugin, tunnel, values)
    assert (calls, result) == invoke(plugin_host, tunnel, values)
    check_release(request.node.name, without_added_builds((calls, result)))
    assert result["missing"] == []
    assert calls == [(q, None) for _, q in plugin.STEPS] + (
        [] if tunnel == "absent" else [(q, {"tunnel": tunnel}) for _, q in plugin.DETAIL_STEPS])


@pytest.mark.parametrize("query,answer", [
    ("ipsec_summary", reply("")),
    ("ipsec_summary", reply("unexpected")),
    ("routing_table", {"ok": False, "reason": "truncated"}),
    ("ike_errors", {"ok": False, "reason": "permission_denied"}),
    ("ike_gateway_detail", {"ok": False, "reason": "timeout", "error_code": "timeout"}),
    ("ipsec_tunnel_detail", reply("unexpected")),
    ("system_status", reply("Version: FortiGate-60F v7.6.9,build3745,260115\n"
                            "Virtual domain configuration: multiple\nCurrent virtual domain: blue\n")),
])
def test_partial_results(request, query, answer):
    values = {q: reply(cleaned(name)) for (_, q), name in zip(plugin.STEPS, list(OUTPUTS.values())[:4], strict=True)}
    values.update({q: {"ok": False, "reason": "not_enrolled"} for _, q in plugin.DETAIL_STEPS})
    values[query] = answer
    actual = invoke(plugin, UP, values)
    assert actual == invoke(plugin_host, UP, values)
    check_release(request.node.name, without_added_builds(actual))
    assert actual[1]["verdict"] == ("fault_found" if answer == reply("") else "incomplete")


@pytest.mark.parametrize("tunnel,status", [
    ("bad name", None), ("a" * 36, None), (UP, {"ok": False}), (UP, reply("")),
    (UP, reply("Version: FortiADC-100F v7.6.8,build3744,260115\n")),
])
def test_refusal_stops_reads(request, tunnel, status):
    answers = {"system_status": status}
    calls, result = invoke(plugin, tunnel, answers)
    assert (calls, result) == invoke(plugin_host, tunnel, answers)
    check_release(request.node.name, without_added_builds((calls, result)))
    assert calls == ([] if status is None else [("system_status", None)])
    assert result[0] == ("ValueError" if status is None else "UnsupportedPlatform")


def test_shared_triage_errors():
    with pytest.raises(triage_flow.UnsupportedPlatform):
        plugin.identity("")
    assert plugin.Unparsed is triage_flow.Unparsed


@pytest.mark.parametrize("status, mode", [
    ("", "unverified"),
    ("Virtual domain configuration: multiple", "multiple"),
    ("Virtual domain configuration: disable\nCurrent virtual domain: other", "disable"),
])
def test_unverified_scope_preserves_known_mode(status, mode):
    assert plugin.vdom_scope(status) == {"vdom_mode": mode, "vdom": None}
