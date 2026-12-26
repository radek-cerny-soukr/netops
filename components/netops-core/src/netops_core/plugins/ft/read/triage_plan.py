"""FortiOS/FortiADC triage and network overview plans: the Fortinet branches of the Helper engine.

Pure functions. The Helper keeps the state (the triage scope variable, the planned-source variable, the overview
budget and endpoint variables, locks, caches, the audit ledger) and the device transport; it hands both over as
arguments (`bind`, `active`, `operation`, `read`, ...) and translates the errors of this module to its own.
Exceptions that belong to the role (`PolicyScopeError`) arrive as the `scope_error` argument and are raised and
caught as such, so a caller sees the same exception type as before. The text of every refusal and every result
field is carried over unchanged.
"""

from __future__ import annotations

import re

from netops_core.transport_read import overview_ssh as read_overview_ssh, overview_transport
from netops_core.read.sources import session_scope, source

from . import fortios_diagnostics, fortios_vdom, triage_vpn, wifi_rest
from ..disclosure.sanitize_forti import FORTIOS_IPSEC_KEY_QUERIES, redact_fortios_ipsec_keys

__all__ = (
    "FLOW_SESSION_BYTES", "FORTIOS_IPSEC_KEY_QUERIES", "OVERVIEW_MONITORS", "admin_refused", "context_read",
    "diagnose_refusal", "flow_session_text", "global_context_read", "needs_fortios_scope", "overview_rest_document",
    "overview_ssh", "overview_transport", "record_planned_scope", "redact_ipsec", "refused_result",
    "scope_found", "scoped_triage", "triage_flow", "triage_health", "triage_routing", "triage_vpn_plan",
    "vdom_admin_refusal", "vdom_owners", "vdom_result_fields",
)

FLOW_SESSION_BYTES = 131072
OVERVIEW_MONITORS = {
    "switch_status": wifi_rest.SWITCH_STATUS, "switch_health": wifi_rest.SWITCH_HEALTH,
    "managed_ap": wifi_rest.MONITOR + "managed_ap", "ap_status": wifi_rest.MONITOR + "ap_status",
}


# --- scope of one triage run ------------------------------------------------------------------------------------

def scoped_triage(alias, inventory, tool, read, execute, *, bind, vantage):
    """Run a FortiOS triage whose later reads follow the VDOM scope of its own system_status read.

    In multi-VDOM only an enrolled session VDOM (diagnostic_vdoms) is read, each read inside its verified
    `config vdom` / `edit <vdom>` context; otherwise the triage stops after the status read with the code.
    `inventory` is the target's read inventory, `bind(holder)` publishes the holder to the reads and answers the
    callable that withdraws it, `vantage(tool)` is the vantage block of the role.
    """
    holder = {"scope": None, "refused": None}

    def scoped(query, *args):
        if query != "system_status" and holder["refused"] is not None:
            # The identity was accepted by the triage; nothing past the status is read for a refused scope.
            raise holder["refused"]
        answer = read(query, *args)
        if query == "system_status" and answer.get("ok"):
            try:
                holder["scope"] = fortios_vdom.scope(answer["text"])
                fortios_vdom.require(holder["scope"], inventory, answer["text"])
            except fortios_vdom.VdomRefused as refused:
                # Raised before the next read, so an unreadable identity is still refused as such first.
                holder["scope"], holder["refused"] = refused.scope, refused
        return answer

    reset = bind(holder)
    try:
        return execute(scoped)
    except fortios_vdom.VdomRefused as refused:
        found = refused.scope
        return {"ok": False, "target": alias, "error_code": refused.code, "failed_step": "system_status",
                "error": str(refused), "missing": [{"step": "system_status", "reason": "vdom_unverified"}],
                "verdict": "incomplete", "vdom_mode": found["vdom_mode"] if found else None,
                "vdom": found["vdom"] if found else None, "current_vdom": found["vdom"] if found else None,
                "vantage": vantage(tool)}
    finally:
        reset()


# --- the FortiOS part of one triage read (the role's _triage_read) -----------------------------------------------

def scope_found(holder, normalized, query):
    """The VDOM scope proved by the system_status read of this triage run, for FortiOS reads after it."""
    return holder.get("scope") if holder is not None and normalized == "fortinet" and query != "system_status" else None


def global_context_read(found, query, sequence):
    """Multi-VDOM: the global system state is read in `config global`, never inside the VDOM (verification)."""
    return bool(fortios_vdom.contextual(found) and query in fortios_vdom.GLOBAL_QUERIES and not sequence)


def vdom_admin_refusal(normalized, query, found, global_read, error):
    return {"ok": False, "platform": normalized, "query": query, "reason": fortios_vdom.VDOM_ADMIN_GLOBAL,
            "error_code": fortios_vdom.VDOM_ADMIN_GLOBAL, "error": error, **fortios_vdom.label(found, query),
            **({"context": fortios_vdom.GLOBAL_CONTEXT} if global_read else {})}


def admin_refused(holder, found, query, membership, refused_commands):
    """A per-VDOM administrator's session, proved by the device earlier in this triage run (verification): reads
    beyond its VDOM are refused without another session. `membership` are the extra commands of the read."""
    return bool(fortios_vdom.contextual(found)
                and (query in fortios_vdom.VDOM_ADMIN_REFUSED_QUERIES
                     or any(extra in refused_commands for extra in membership))
                and holder.get("vdom_admin") is not None and holder.get("vdom_admin") == found["vdom"])


def context_read(holder, found, global_read, command, commands, sequence, membership, *, global_reader, vdom_reader):
    """The read of a multi-VDOM scope, or None when the read is no FortiOS scoped one.

    Answers (rc, output, index, extras, in_vdom_context). `commands()` renders the sequence of the query;
    `global_reader(vdom)` and `vdom_reader(vdom, commands, extra)` are the role's verified-context sessions.
    """
    if global_read:
        rc, output = global_reader(found["vdom"])
        return rc, output, None, (), False
    if fortios_vdom.contextual(found):
        listed = commands() if sequence else (command,)
        # A listing of every VDOM's interfaces carries their owners from `show system interface` (set vdom),
        # read in the same context when the membership query is enrolled.
        rc, output, index, extras = vdom_reader(found["vdom"], tuple(listed), membership)
        if index is None and holder is not None:
            holder["vdom_admin"] = found["vdom"]  # read in the proved login context of a per-VDOM administrator
        return rc, output, index, extras, True
    return None


def refused_result(refused, holder, found, normalized, query, global_read):
    """The answer to a VdomRefused raised by the read of a scoped triage."""
    if refused.code == fortios_vdom.VDOM_ADMIN_GLOBAL:
        if holder is not None:
            holder["vdom_admin"] = found["vdom"]
        return vdom_admin_refusal(normalized, query, found, global_read, str(refused))
    if refused.code == "global_context_not_permitted":
        return {"ok": False, "platform": normalized, "query": query, "reason": "permission_denied",
                "error_code": "permission_denied", "detail": refused.code,
                **fortios_vdom.label(found, query), "context": fortios_vdom.GLOBAL_CONTEXT}
    return {"ok": False, "platform": normalized, "query": query, "reason": "vdom_unverified",
            "error_code": refused.code if global_read else "vdom_context_unverified"}


def redact_ipsec(normalized, query, output):
    """ipsec status: IKE/ESP key material before the hash and the triage parser."""
    if normalized == "fortinet" and query in FORTIOS_IPSEC_KEY_QUERIES:
        return redact_fortios_ipsec_keys(output)
    return output


def diagnose_refusal(normalized, query, rc, command, cleaned, found, index, global_read, in_context):
    """Measured: a profile without diagnose answers `Unknown action 0`, in a verified VDOM context and without VDOMs.

    A `get` answered with the same words alone is refused by the profile too. `Return code -61` is not classified: it
    is also the answer to a command that the model or the build does not have.
    In multi-VDOM outside a verified context the same answer can be a matter of scope and is not classified."""
    single = found is None or found["vdom_mode"] == "disable"
    diagnose = fortios_vdom.diagnose_refused(command, cleaned)
    denied = diagnose or (command.startswith("get ") and cleaned.strip() == "Unknown action 0")
    if (in_context or global_read or single) and denied:
        return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "permission_denied",
                "error_code": "permission_denied", **({"detail": "diagnose_not_permitted"} if diagnose else {}),
                **fortios_vdom.label(found, query, index),
                **({"context": fortios_vdom.GLOBAL_CONTEXT} if global_read else {})}
    return None


def vdom_owners(extras, redact, refused_text):
    """The VDOM of every interface of a listing read in a scoped context; None leaves them unassigned.

    `redact(text)` is the role's output redaction and `refused_text(text)` its CLI-refusal test."""
    if not extras:
        return None
    membership = redact(extras[0])
    if refused_text(membership):
        return None
    try:
        return fortios_vdom.memberships(membership)
    except fortios_vdom.VdomRefused:
        return None  # the triage reports the interfaces as unassigned


def vdom_result_fields(found, query, index, global_read, in_context, owners):
    """The scope labels of a successful FortiOS triage read."""
    return {**(fortios_vdom.label(found, query, index) if in_context else {}),
            **({**fortios_vdom.label(found, query), "context": fortios_vdom.GLOBAL_CONTEXT} if global_read else {}),
            **({"interface_vdoms": owners} if owners is not None else {})}


# --- planned scope of a multi-step plan --------------------------------------------------------------------------

def needs_fortios_scope(item):
    return item["profile"] == "fortinet" and (item["transport"] == "https" or item["query"] != "system_status")


def record_planned_scope(active, profile, query, parameters, result, *, transport="ssh"):
    """Attach the proved VDOM scope of a read to the planned source it served; `active` is (allowed, used) or None."""
    if active is None:
        return
    handle = session_scope(source(profile, query, parameters, transport=transport))
    if not needs_fortios_scope(handle):
        return
    proof = {field: result[field] for field in ("vdom_mode", "vdom", "data_scope", "projection") if field in result}
    if proof.get("vdom_mode") == "disable":
        proof["data_scope"] = "device"
    if proof.get("vdom") and proof.get("data_scope"):
        for item in active[1]:
            if session_scope(item) == handle:
                item["data_scope"] = proof


# --- the triage tools --------------------------------------------------------------------------------------------

def triage_health(alias, *, device_read, scope_error, steps, scoped, run_triage, run, clock):
    """FortiOS triage_health. `device_read(query)` is the role's triage read of this target, `steps(tool)` the progress
    counter, `scoped(tool, read, execute)` and `run_triage(run, read, tool)` the role's bound runners, `run(read,
    clock)` the FortiOS health plan and `clock()` the current UTC time."""
    progress = steps("triage_health")

    def read(query):
        try:
            return device_read(query)
        except scope_error:
            return {"ok": False, "reason": "permission_denied"}
        finally:
            progress.read(query)

    result = scoped("triage_health", read, lambda scoped_read: run_triage(
        lambda checked: run(checked, clock), scoped_read, "triage_health"))
    return {"target": alias, **result}


def triage_routing(alias, address, *, device_read, scope_error, steps, scoped, run_triage, run, clock):
    """FortiOS triage_routing for an address the role already checked as enrolled; `run(read, clock, address, alias)`."""
    progress = steps("triage_routing")

    def read(query, parameters):
        try:
            return device_read(query, parameters)
        except scope_error:
            return {"ok": False, "reason": "permission_denied"}
        finally:
            progress.read(query)

    result = scoped("triage_routing", read, lambda scoped_read: run_triage(
        lambda checked: run(checked, clock, address, alias), scoped_read, "triage_routing"))
    return {"target": alias, **result}


def triage_vpn_plan(alias, platform, tunnel, enabled_queries, inventory, *, device_read, scope_error, steps, scoped,
                    run_triage, clock):
    """FortiOS triage_vpn: the refusals, the enrolled tunnel and the plan of triage_vpn.run."""
    if platform != "fortinet":
        raise ValueError("unsupported_platform: triage_vpn supports FortiOS targets only")
    if not triage_vpn.valid_tunnel(tunnel):
        raise ValueError("invalid_argument: tunnel must match [A-Za-z0-9][A-Za-z0-9_.-]{0,34}")
    if FORTIOS_IPSEC_KEY_QUERIES.intersection(enabled_queries):
        if tunnel not in inventory.get("ipsec_tunnels", ()):
            raise scope_error("tunnel is not enrolled in target inventory")

    progress = steps("triage_vpn")

    def read(query, parameters=None):
        try:
            return device_read(query, parameters)
        except scope_error:
            # An optional detail query (ipsec status) the operator did not enable is not a failed step.
            return {"ok": False, "reason": "not_enrolled" if query in FORTIOS_IPSEC_KEY_QUERIES else "permission_denied"}
        finally:
            progress.read(query)

    result = scoped("triage_vpn", read, lambda scoped_read: run_triage(
        lambda checked: triage_vpn.run(checked, clock, tunnel), scoped_read, "triage_vpn"))
    return {"target": alias, **result}


def triage_flow(alias, interface, enabled_queries, *, device_read, scope_error, run_triage, run, clock, flow,
                read_sessions):
    """FortiOS triage_flow for a flow the role already validated; `run(read, clock, flow, alias, read_sessions,
    policy_route_evidence=, policy_route_match=)` is the plan, `read_sessions(interface)` the session read."""
    if interface is not None:
        raise ValueError("interface applies to Cisco triage_flow")

    def read(query, parameters):
        try:
            return device_read(query, parameters)
        except scope_error:
            return {"ok": False, "reason": "permission_denied"}

    result = run_triage(lambda checked: run(
        checked, clock, flow, alias, read_sessions,
        policy_route_evidence="policy_routes_ipv4" in enabled_queries,
        policy_route_match="policy_route_match_ipv4" in enabled_queries), read, "triage_flow")
    return {"target": alias, **result}


def flow_session_text(flow, interface, auth, *, diagnostics, scope_error, lock, operation, shell, transport_cause,
                      transport_failure, redact_output, capture_max, digest, record_visibility):
    """Read the sessions of one flow through the measured `sessions` recipe machinery: the known source port in the
    filter, or no `sport` selector when the source port is unknown.

    `auth` offers require_ssh_query, fortios_output_standard_verified, read_inventory and host_key_fingerprint;
    `diagnostics` is the bound Diagnostics of this plugin; `lock(fingerprint)` the target lock, `operation()` the
    FortiOS operation (it answers the reader), `shell(session)` the diagnostic shell, `transport_cause(error)` and
    `transport_failure(code)` the role's transport classification (the code and the failure of the target),
    `redact_output(text)`, `capture_max`, `digest(text)` and `record_visibility(text)` its capture services.
    """
    known = {"source_port": flow["source_port"]} if flow.get("source_port") is not None else {"any_source_port": True}
    protocol = {"tcp": 6, "udp": 17}[flow["proto"]]
    try:
        diagnostics.validate("sessions", flow["dst"], interface, 8, 5, 16000, source_address=flow["src"],
                             destination_port=flow["port"], protocol=protocol, **known)
        auth.require_ssh_query("fortinet", "system_status")
        if not auth.fortios_output_standard_verified:
            raise ValueError("FortiOS output standard must be independently verified")
        if ("sessions" not in auth.read_inventory.get("diagnostic_recipes", ())
                or interface not in auth.read_inventory.get("interfaces", ())):
            return {"ok": False, "reason": "not_enrolled"}
    except (ValueError, scope_error):
        return {"ok": False, "reason": "permission_denied"}
    # The target lock is non-blocking, so this substep can safely share
    # the CLI and connection lane already held by the rest of flow triage.
    with lock(auth.host_key_fingerprint):
        with operation() as reader:
            try:
                session = reader.session("fortinet")
                maximum = getattr(session, "max_transcript_bytes", FLOW_SESSION_BYTES)
                try:
                    session.max_transcript_bytes = FLOW_SESSION_BYTES
                    raw, timed_out, _, _ = diagnostics.run(
                        shell(session), "sessions", flow["dst"], interface, 8, 5, None,
                        source_address=flow["src"], destination_port=flow["port"], protocol=protocol,
                        reconnect=lambda: reader.cleanup_shell("fortinet"), **known)
                finally:
                    session.max_transcript_bytes = maximum
            except fortios_diagnostics.RestoreUnverified:
                return {"ok": False, "reason": "restore_unverified", "failed_step": "session",
                        "detail": "Diagnostic state restoration could not be verified: check 'diagnose sys session filter' "
                                  "on the device; if a filter is set, run 'diagnose sys session filter clear'"}
            except fortios_diagnostics.ScopeRefused:
                return {"ok": False, "reason": "scope_refused", "failed_step": "session",
                        "detail": "The enrolled interface belongs to another VDOM"}
            except fortios_diagnostics.UnsupportedPlatform:
                return {"ok": False, "reason": "unsupported"}
            except Exception as error:
                code = transport_cause(error)
                if code is None:
                    return {"ok": False, "reason": "device_cli_error"}
                return {"ok": False, "reason": "timeout" if code == "timeout" else "transport_error",
                        **transport_failure(code)}
    if timed_out:
        return {"ok": False, "reason": "timeout"}
    cleaned = redact_output(raw)
    if len(cleaned.encode("utf-8")) > capture_max:
        return {"ok": False, "reason": "truncated"}
    record_visibility(cleaned)
    return {"ok": True, "content_sha256": digest(cleaned), "text": cleaned}


# --- network overview --------------------------------------------------------------------------------------------

def overview_rest_document(services, monitor, budget, *, redact):
    """One successful root-VDOM GET of a monitor document of the overview; `redact(document)` is the role's."""
    auth = services.auth
    path = OVERVIEW_MONITORS[monitor]
    auth.require_tcp_port(auth.fortios_rest_port)
    if not auth.fortios_rest_token or not auth.fortios_rest_certificate_sha256:
        raise wifi_rest.RestError("configuration", "overview requires an enrolled REST token and pin")
    document = wifi_rest.get(services, path, budget_seconds=budget.remaining())
    if (not isinstance(document, dict) or document.get("status") != "success"
            or document.get("http_method") != "GET" or document.get("vdom") != "root"
            or not isinstance(document.get("results"), (list, dict))):
        raise wifi_rest.RestError("unparsed_envelope", "expected successful root VDOM GET")
    return redact(document)


def _adc_sequence(services, auth, platform, spec, parameters):
    commands = services.render_read_sequence(platform, spec.query, parameters, auth.read_inventory)[1]
    output = []
    for part in commands:
        rc, text = services.read_from_device(auth, platform, part)
        state = services.output_status(text, rc=rc, profile=platform, command=part,
                                   truncated=len(text.encode("utf-8")) > services.capture_max)
        if state == "ok" and (
            services.cli_refused(platform, text, command=part)
            or re.search(r"(?m)^[ \t]*Command fail\. Return code [+-]?[0-9]+[ \t]*\r?$", text)
        ):
            state = "device_cli_error"
        if state != "ok":
            reason = "permission_denied" if services.diagnose_refused(part, text) else state
            return {"ok": False, "reason": reason, "rc": rc}
        output.append(services.redact_output(text, auth))
    return {"ok": True, "text": "\n".join(output), "rc": rc}


def overview_ssh(auth, spec, scope, *, host):
    reader = _adc_sequence if auth.ssh_platform == "fortiadc" else None
    return read_overview_ssh(auth, spec, scope, host=host, sequence_reader=reader)
