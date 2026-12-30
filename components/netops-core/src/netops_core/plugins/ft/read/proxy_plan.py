"""FortiOS parts of the proxy's planning: the cost of an overview read, the planned reads of one target, the
optional REST token and the public scope of a target.

These are pure functions. The role keeps the vault, the locks, the rate-limit windows and the session secrets
and hands in what it owns as data or as callables (`PlanServices`). A refusal of the role's policy is raised by
the role's own callable; the pure code only has to know which exception classes mean "refused" (`refusals`).
The role translates the errors of this module (`api.PolicyScopeError`, `RestTokenUnavailable`,
`RestTokenInvalid`, `tools.PlanArgumentError`) into its own errors with the same text.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from netops_core import api, tools
from netops_core.plugins.ft.read import fortigate_tables, fortios_vdom, proxy_tools

FORTINET = "fortinet"
REST_CLIENTS = "wifi_clients"
REST_TOKEN_HINT = ("Replace the referenced api-token credential with a valid FortiOS REST token; "
                   "see docs/fortios-wifi-rest.md")
# Tools that read through the FortiOS REST monitor (the role adds the Wi-Fi triage, which has its own cost).
REST_TOKEN_TOOLS = proxy_tools.WIFI_REST_TOOLS | {"wifi_triage"}
API_TOKEN_KIND = "api-token"


class RestTokenUnavailable(api.PluginError):
    """The REST read of an overview step has no usable token or pinned certificate."""


class RestTokenInvalid(api.PluginError):
    """The enrolled REST credential is not a valid FortiOS token (the value is never part of the error)."""

    hint = REST_TOKEN_HINT


@dataclass(frozen=True, slots=True)
class PlanServices:
    """What the role provides to plan the reads of one target."""

    refusals: tuple[type[BaseException], ...]   # the role's refusal classes (ProxyError)
    authorize: Callable[..., None]              # (tool, arguments, entry, section, *, table_source=False)
    port_allowed: Callable[[Any, Any, str], bool]
    scope: Callable[..., Any]                   # (platform, enabled_queries, read_inventory, device_types, https)
    planner: Callable[[str], Callable[..., Any]]
    step_arguments: Callable[[Any, Any, str | None], tuple[str, dict[str, Any]]]
    step_sources: Callable[[Any, str, dict[str, Any]], list[dict[str, Any]]]
    identity_query: Callable[[str], str | None]
    source: Callable[..., dict[str, Any]]
    commands: Callable[[dict[str, Any], Mapping[str, Any]], int]
    command_cap: Callable[[str, str], int]
    credential: Callable[[Any], Any]            # (planned REST credential name) -> credential with use()/kind
    checked_token: Callable[[Any], Any]
    auth_context: Callable[[Any], Any]          # (token) -> the session envelope of the target
    session_secrets: Callable[[], tuple[str, ...]]
    # (platform) -> True when the cost of every read already holds the identity query of its session
    identity_included: Callable[[str], bool] = lambda platform: False


def credential_names(section):
    return (section.fortios_rest_credential,) if section.fortios_rest_credential else ()


def rest_context(tool, section, rest_token):
    """Only TLS and certificate reads can use the pin without a monitor token."""
    from .costs import CERTIFICATE_PLATFORMS

    fields = {}
    needs_pin = tool == "tls_probe" or (
        tool == "ssh_read" and section.catalog_platform() in CERTIFICATE_PLATFORMS
        and "certificate_inventory" in section.enabled_queries
    )
    if needs_pin and getattr(section, "fortios_rest_certificate_sha256", None):
        fields["fortios_rest_certificate_sha256"] = section.fortios_rest_certificate_sha256
        fields["fortios_rest_port"] = section.fortios_rest_port
    if rest_token is not None:
        fields.update(fortios_rest_token=rest_token,
                      fortios_rest_port=section.fortios_rest_port,
                      fortios_rest_certificate_sha256=section.fortios_rest_certificate_sha256,
                      fortios_rest_rate_limit=section.rate_limit)
    return fields


def locate_extra_reads(profile, section, rest_token):
    from .costs import locate_switch_reads

    # A usable token adds the Wi-Fi client's, managed AP's and device's GETs.
    return locate_switch_reads(profile, section) + (3 if rest_token else 0)


def overview_cost(spec, entry, section, token, *, authorize, port_allowed, rest_tools, read_cost):
    """The reserved cost of one overview read; a read outside the enrolled scope raises `PolicyScopeError`."""
    if spec.transport == "https":
        authorize(rest_tools[spec.query], {}, entry, section)
        if token is None or section.fortios_rest_certificate_sha256 is None:
            raise RestTokenUnavailable()
        return spec.cost
    platform = section.catalog_platform()
    if platform == FORTINET and not section.fortios_output_standard_verified:
        raise api.PolicyScopeError()
    parameters = dict(spec.parameters)
    authorize("ssh_read", {"platform": platform, "query": spec.query, "parameters": parameters}, entry, section)
    if not port_allowed(entry.port, section.egress, "tcp"):
        raise api.PolicyScopeError()
    cost = read_cost(platform, spec.query, parameters, section.read_inventory)
    if platform == FORTINET and spec.query != "system_status":
        # A contextual read can prove the login VDOM after global navigation
        # is refused. Reserve both scope proof commands and any membership read.
        if section.read_inventory.get("diagnostic_vdoms"):
            cost += 2
            cost += (spec.query in fortios_vdom.MEMBERSHIP_READS
                     and fortios_vdom.MEMBERSHIP_QUERY in section.enabled_queries)
    return max(spec.cost, cost)


def planned_rest_token(section, *, credential, checked_token):
    """The optional FortiOS REST token of a target, or None: it never blocks independent SSH reads."""
    token = None
    if (name := section.fortios_rest_credential):
        try:
            monitor = credential(name)
            if monitor.kind == API_TOKEN_KIND:
                token = checked_token(monitor.use())
        except (ValueError, OSError):
            pass  # The optional HTTPS credential cannot block independent SSH reads.
    return token


def _vdom_source_plan(platform, section, step_tool, arguments, source_plan, source):
    if platform == FORTINET and section.read_inventory.get("diagnostic_vdoms"):
        if (step_tool == "ssh_read" and arguments["query"] in fortios_vdom.MEMBERSHIP_READS
                and fortios_vdom.MEMBERSHIP_QUERY in section.enabled_queries):
            source_plan.append(source(platform, fortios_vdom.MEMBERSHIP_QUERY, required=False))


def planned_target(tool, item, entry, section, args, private_arguments, services: PlanServices):
    """Authorize every read that the tool's planner lists for one target.

    Live reads return their costs for the reservation; a store-backed call reserves nothing, but its steps
    still list exactly the reads the current policy authorizes: a stored snapshot outside them is withheld.
    Returns `(costs, secrets)`. `item` receives the steps and the context, as in the role.
    """
    svc = services
    platform = section.catalog_platform()
    token = planned_rest_token(section, credential=svc.credential, checked_token=svc.checked_token)
    scope = svc.scope(platform, section.enabled_queries, section.read_inventory, section.device_types,
                      bool(token and (section.fortios_rest_certificate_sha256 or section.tls_ca_certificate)))
    public = {name: value for name, value in args.items() if name not in private_arguments}
    try:
        specs = svc.planner(tool)(scope, public)
    except tools.PlanArgumentError:
        # An argument the planner refuses (an unknown kind) refuses the whole call before any reservation.
        raise
    except Exception:
        item["reason"] = "internal_error"
        return (), ()
    if not specs:
        item["reason"] = "unsupported_platform"
    live = tools.live_multi_target(tool, args)
    costs, seen = [], set()
    for spec in specs:
        reason, cost, source_plan = None, None, []
        try:
            step_tool, arguments = svc.step_arguments(spec, entry, platform)
            if spec["id"] in seen:
                raise ValueError("repeated planned read")
            seen.add(spec["id"])
            if tool == "history_capture" and "managed_switches" in args:
                serial = arguments.get("managed_switch")
                serials = args["managed_switches"]
                if (serials and serial not in serials) or (not serials and serial is not None):
                    continue
            svc.authorize(step_tool, arguments, entry, section)
            source_plan = svc.step_sources(scope, step_tool, arguments)
            if not source_plan:
                raise api.PolicyScopeError()
            if step_tool == REST_CLIENTS:
                if platform != FORTINET or not scope.https_enrolled:
                    raise api.PolicyScopeError()
                cost = len(source_plan)
            else:
                if not svc.port_allowed(entry.port, section.egress, "tcp"):
                    raise api.PolicyScopeError()
                if platform == FORTINET and not section.fortios_output_standard_verified:
                    raise api.PolicyScopeError()
                identity = svc.identity_query(platform)
                checked_reads = sum(source["query"] != identity for source in source_plan)
                if identity and checked_reads and all(source["query"] != identity for source in source_plan):
                    source_plan.append(svc.source(platform, identity))
                _vdom_source_plan(platform, section, step_tool, arguments, source_plan, svc.source)
                included = checked_reads and svc.identity_included(platform)
                # A companion read is a checked read of its own that the reader adds to its main read.
                companions = (sum(source["query"] in fortigate_tables.COMPANION_QUERIES for source in source_plan)
                              if platform == FORTINET else 0)
                checked_reads += companions
                cost = companions
                for source in source_plan:
                    query, params = source["query"], source["parameters"]
                    svc.authorize("ssh_read", {"platform": platform, "query": query, "parameters": params},
                                  entry, section, table_source=step_tool == "switch_read")
                    if not (included and query == identity):
                        cost += svc.commands(source, section.read_inventory)
                if identity and checked_reads > 1 and not included:
                    cost += checked_reads - 1  # Normalized table joins verify the product before each read.
                if platform == FORTINET and section.read_inventory.get("diagnostic_vdoms"):
                    # Multi-VDOM context of each checked read: `config vdom`, `edit <vdom>` and `end`, or
                    # for a per-VDOM administrator the refused `config vdom`, the login status and the ARP
                    # probe (`config global` and `end` for a global read fit the same reservation).
                    cost += 3 * checked_reads
            if live and cost > min(svc.command_cap(tool, platform), section.rate_limit["requests"]):
                reason = "source_limit"
        except (*svc.refusals, ValueError, KeyError, TypeError):
            reason = "policy_scope"
        else:
            if live and reason is None:
                costs.append(cost)
            spec = {**spec, "arguments": {name: value for name, value in arguments.items() if name != "target"}}
        planned = ({name: spec[name] for name in ("id", "tool", "arguments") if name in spec}
                   if isinstance(spec, dict) else {})
        item["steps"].append({"spec": {**planned, "cost": cost, "sources": source_plan}, "reason": reason})
    item["context"] = svc.auth_context(token)
    return tuple(costs), (*svc.session_secrets(), *((token,) if token else ()), item["context"])


def target_scope_payload(alias, entry, section, *, snmp_v3, rate_status, inventory_groups):
    """The public scope of one enrolled target (never a secret): `rate_status(triage)` is the role's window state."""
    return {
        "ok": True, "target": alias, "account_role": section.account_role,
        **({"role_boundary": section.role_boundary} if section.role_boundary else {}),
        "ssh_platform": section.catalog_platform(),
        "enabled_queries": list(section.enabled_queries),
        "legacy_ssh": entry.legacy_ssh,
        "egress": dict(section.egress),
        "read_inventory": {key: list(items) for key, items in section.read_inventory.items()},
        "configuration_limits": section.configuration_limits.as_dict(),
        "sftp_roots": list(section.sftp_roots),
        "fortios_wifi_rest_enrolled": section.fortios_rest_credential is not None,
        "fortios_rest_port": section.fortios_rest_port,
        "snmp_enrolled": snmp_v3,
        "snmp_security": "authPriv" if snmp_v3 else None,
        "host_key_pinned": True,
        "rate_limit": rate_status(False),
        "triage_rate_limit": rate_status(True),
        # Present only for a target that declares inventory groups (netops capture selects by them).
        **({"inventory_groups": sorted(inventory_groups)} if inventory_groups else {}),
    }


def wifi_endpoint(kind, value):
    """True when a locate_endpoint selector can be searched in a Wi-Fi station table (MAC, host name or IPv4)."""
    return kind in ("mac", "hostname") or (kind == "ip" and ":" not in value)


def locate_rest_token_wanted(platform, section, wifi) -> bool:
    """locate_endpoint reads the already enrolled REST credential of a FortiOS target for a Wi-Fi endpoint."""
    return bool(wifi and platform == FORTINET and section.fortios_rest_credential)


def tool_rest_token_wanted(tool, section) -> bool:
    """The Wi-Fi, switch and policy-hit tools read the target's enrolled REST credential, if it has one."""
    return bool(tool in REST_TOKEN_TOOLS and section.fortios_rest_credential)


def check_rest_token(token, *, checked_token):
    """The token itself when valid; otherwise `RestTokenInvalid` (the value is withheld)."""
    try:
        checked_token(token)
    except ValueError:
        raise RestTokenInvalid() from None
    return token


def log_recipe_request(tool, recipe, *, is_log_recipe) -> bool:
    """A FortiOS diagnostics call of a log recipe takes the private redaction handoff."""
    return tool == "fortios_diagnostics" and bool(is_log_recipe(recipe))
