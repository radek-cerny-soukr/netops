"""FortiOS flow rules behind the Helper triage: the policy lookup and session list parsers and the start of the triage.

The runner and the parsers it owns are in `triage_flow`. The role keeps its public names as calls of this module and turns
`api.Unparsed` into its own."""

# The rest of the flow rules, so that the role finds all of them in one module.
from .triage_flow import (  # noqa: F401
    HEAD_LINES, HEAD_WIDTH, INGRESS_ASSUMPTION, NOT_SIMULATED, PLANNED_READS, SESSION_NOTE, SESSION_REPORTED, STEPS,
    VERDICTS, _ADDRESS, _ORG_HOOK, _PROMPT_LINE, _SESSION_TOTAL, _empty_list, head, policy_lookup, sessions,
)


def run(read, clock, flow, alias, read_sessions=None, *, policy_route_evidence=False, policy_route_match=False,
        plugin_host, routing):
    """The FortiOS flow triage of the plugin. `read(query, parameters)` returns the read answer; `read_sessions(interface)`
    the session text or a reason string, `None` when the target does not enrol the session recipe. The role supplies its
    `plugin_host` and the parsers of the reads (`routing`, its `triage_routing`), which refuse with the errors of the role."""
    services = plugin_host.capability("triage_flow.FlowServices", "fortios")(
        read, clock, routing.route_lookup, routing.policy_routes, routing.vdom_mode, plugin_host.read_catalogue().well_formed,
        plugin_host.host().triage_health.firmware_support, read_sessions,
        policy_route_evidence=policy_route_evidence, policy_route_match=policy_route_match)
    return plugin_host.triage_call("triage_flow", dict(flow), services=services, target=alias)
