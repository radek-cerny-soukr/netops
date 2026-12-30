"""Cisco decisions in shared reads. The caller supplies the Helper services at the point of use."""

from functools import partial, wraps
from inspect import isfunction, signature
import re
from types import MappingProxyType

from netops_core import registry
from netops_core.api import Family
from netops_core.transport_lanes import TRANSPORT_EXEC as _TRANSPORT_EXEC
from netops_core.transport_read import (
    OPENSSH_KNOWN_HOST_ADDED as _OPENSSH_KNOWN_HOST_ADDED, OPENSSH_STDERR_NOTICES as _OPENSSH_STDERR_NOTICES,
)
from netops_core.pages import page_text as _page_text


def _transport():
    return registry.layer(Family.CISCO, "read.family_cisco_transport")


# The names, not the catalogue contents, are needed to enumerate platforms.
query_catalog__READ_QUERIES = MappingProxyType({
    "cisco_ios": "IOS_QUERIES",
    "cisco_xe": "IOS_XE_QUERIES",
    "cisco_nxos": "NXOS_QUERIES",
})
query_catalog__OVERVIEW_QUERY_MODULES = MappingProxyType({
    "cisco_ios": "overview_cisco", "cisco_xe": "overview_cisco", "cisco_nxos": "overview_cisco",
})


def query_catalog___Catalogue____getitem__(self, platform, *, IPV4_ADDRESS, IPV6_ADDRESS):
    model = registry.layer(Family.CISCO, "read.query_catalog.model")
    model.bind_addresses(IPV4_ADDRESS=IPV4_ADDRESS, IPV6_ADDRESS=IPV6_ADDRESS)
    catalogue = registry.layer(Family.CISCO, "read.query_catalog.cisco")
    queries = getattr(catalogue, query_catalog__READ_QUERIES[platform])
    if callable(queries):
        return queries(IPV4_ADDRESS=IPV4_ADDRESS, IPV6_ADDRESS=IPV6_ADDRESS)
    return queries


def query_catalog____getattr__(name):
    return {value: key for key, value in query_catalog__READ_QUERIES.items()}.get(name)


def overview___ar_services__load_tables():
    return registry.layer(Family.CISCO, "read.tables").tables__cisco


def _overview():
    return registry.layer(Family.CISCO, "read.overview.cisco")


_overview.module_name = f"{__package__}.overview.cisco"


def overview___adapters():
    return {
        "cisco_ios": "cisco", "cisco_xe": "cisco", "cisco_nxos": "cisco",
    }, {"cisco": _overview}


def overview_model___identity_queries():
    return ("cisco_ios", "cisco_xe", "cisco_nxos")


def sources__switch_sources(scope, args, *, query, parameters, add, port_errors):
    """Select bounded reads before the primary query and preserve their individual costs."""
    profile = scope.platform
    enabled = scope.enabled_queries
    inventory = scope.read_inventory
    interface = args.get("interface")
    if profile == "cisco_nxos" and interface is not None:
        if (detail := port_errors.nxos_detail_scope(interface, enabled, inventory)) is not None:
            query, parameters = "interface_details", detail
    if profile in ("cisco_ios", "cisco_xe") and interface is not None:
        bounded = port_errors.bounded_queries(profile, interface, enabled, inventory)
        if bounded:
            for name, slots in bounded.items():
                add(name, slots, required=len(bounded) == 1)
            return None
    if profile in ("cisco_ios", "cisco_xe"):
        add("interfaces_details", required=False, optional_query=True)
        return query, parameters, True
    return query, parameters, False


def voice_source(profile, interface, add, *, port_vlan):
    if profile in port_vlan.IOS_VOICE_PROFILES and interface is not None:
        add(port_vlan.SWITCHPORT, {"interface": interface}, required=False, optional_query=True)


def extra_source(profile, table, query, args, add):
    if table == "vlan" and profile in ("cisco_ios", "cisco_xe"):
        add("interfaces_trunk", required=False, optional_query=True)
    elif table == "route" and profile in ("cisco_ios", "cisco_xe") and query == "route_lookup":
        add("route_table", required=False, optional_query=True)
    elif table == "ip_interface":
        if profile == "cisco_nxos" and args.get("vrf") is not None:
            add("route_table_vrf", {"vrf": args["vrf"]}, optional_query=True)
        else:
            return False
    else:
        return False
    return True


# The engine publishes these names lazily, including constants and exception types.
_ENGINE = (
    "_NxosTraceTimeout", "_IOS_EXEC_PROMPT", "_IOS_LOGIN_PROMPT_QUIET_SECONDS", "_IOS_XE_INVALID_PROBE",
    "_ios_probe_prompt", "_ios_family_adapter", "_ios_family_redactor", "_adapter_platform",
    "_ios_capture_consumer", "_NXOS_PROBES", "_nxos_probe_complete", "_NXOS_LINK_READS", "_nxos_firmware",
    "_IOS_SECURITY_QUERIES", "_ios_security_firmware", "_ios_xe_port_firmware", "_nxos_ports_read",
    "_ios_ports_read", "_IOS_PROBES", "_IOS_XE_TRACE_HOP", "_IOS_XE_PING_SENT", "_IOS_XE_PING_TOTAL",
    "_ios_probe_result", "_ios_xe_ping", "_ios_xe_trace", "_ios_xe_probe_result", "_ios_routing_read",
    "_c9800_triage_read", "_cisco_runbook", "triage_nxos_path", "_ios_config_read", "_ios_identity",
    "_ios_capture", "_startup_live_diff", "vpc_compare",
)
_CATALOGUE = (
    "IOS_SECURITY_QUERIES", "IOS_QOS_NAT_VPN_QUERIES", "IOS_MANAGEMENT_QUERIES", "XE_SECURITY_QUERIES",
    "IOS_XE_PORT_QUERIES", "IOS_XE_PROBE_QUERIES", "XE_LOG_HISTORY", "NXOS_OPERATIONAL_QUERIES",
    "NXOS_FORWARDING_QUERIES", "NXOS_MANAGEMENT_QUERIES", "NXOS_QOS_HARDWARE_QUERIES", "NXOS_OVERLAY_QUERIES",
    "NXOS_LOG_HISTORY",
)
ENGINE_EXPORTS = (*_ENGINE, *_CATALOGUE, "_IOSV_SSH_LICENSE", "_CISCO_AUTOCOMMAND_REFUSAL",
                  "redact_access_session_redirect", "vpc_summarize")


def _bind(function, services, host, *, forward=()):
    """Keep data and types by identity. Resolve named services when an exported function runs."""
    if not isfunction(function):
        return function
    parameters = signature(function).parameters
    requested = {key for key, parameter in parameters.items() if parameter.kind == parameter.KEYWORD_ONLY}
    if any(p.kind == p.VAR_KEYWORD for p in parameters.values()):
        requested.update(forward)
    if not requested:
        return function

    @wraps(function)
    def bound(*args, **kwargs):
        available = services()
        if "host" in requested:
            kwargs["host"] = host()
        for name, service in available.items():
            if name in requested:
                kwargs[name] = service
        return function(*args, **kwargs)

    return bound


def engine____getattr__(name, *, services=None, host=None):
    if name == "_SSH_TRANSPORTS":
        return {
            "cisco_ios": _TRANSPORT_EXEC,
            "cisco_xe": _TRANSPORT_EXEC,
            "cisco_nxos": _TRANSPORT_EXEC,
        }
    if name == "_CLI_REFUSALS":
        _CISCO_AUTOCOMMAND_REFUSAL = _transport()._CISCO_AUTOCOMMAND_REFUSAL
        return {
            "cisco_ios": _CISCO_AUTOCOMMAND_REFUSAL,
            "cisco_xe": _CISCO_AUTOCOMMAND_REFUSAL,
        }
    if name == "_IOSV_SSH_LICENSE":
        return engine___IOSV_SSH_LICENSE
    if name == "_CISCO_AUTOCOMMAND_REFUSAL":
        return _transport()._CISCO_AUTOCOMMAND_REFUSAL
    if name == "redact_access_session_redirect":
        return registry.layer(Family.CISCO, "read.sanitize_cisco_mgmt").redact_access_session_redirect
    if name == "vpc_summarize":
        return registry.layer(Family.CISCO, "read.switch_vpc").summarize
    if name in _CATALOGUE:
        return getattr(registry.layer(Family.CISCO, "read.query_catalog.cisco"), name)
    if name in _ENGINE:
        value = getattr(registry.layer(Family.CISCO, "read.family_cisco_engine"), name)
        return _bind(value, services, host)
    raise AttributeError(name)


def remaining_refusals():
    return {
        "cisco_nxos": re.compile(
            r"(?m)^[ \t]*(?:Syntax error while parsing '[^'\r\n]*'"
            r"|% Permission denied for the role)[ \t]*\r?$"
        ),
    }


engine___IOSV_SSH_LICENSE = re.compile(
    r"(?m)^\*{20,}[ \t]*\n\* IOSv is strictly limited to use for evaluation,[^\r\n]*\*[ \t]*\n"
    r"(?:\* [^*\r\n]+\*[ \t]*\n){4}\* Cisco in writing\.[ \t]+\*[ \t]*\n"
    r"\*{20,}[ \t]*(?:\n|$)"
)


def engine___exec_command(auth, address, known_hosts_line, credential, command, platform, stdout_consumer=None,
                          *, stream_options):
    return _transport().trace_output(platform, command, stream_options)


def exec_options(platform, stream_options, *, _READ_SCOPE):
    _transport().exec_options(platform, _READ_SCOPE.get() or {}, stream_options)


def trace_timeout(trace_output, exc, *, _transport_status, _engine):
    if trace_output and _transport_status(exc) == "timeout":
        raise _engine._NxosTraceTimeout(bytes(trace_output)) from exc


def engine___exec_read(auth, platform, command, stdout_consumer=None, *, result, text, address):
    return partial(
        _transport().unexpected_stderr, platform, command, result=result, text=text,
        notices=_OPENSSH_STDERR_NOTICES, known_host_added=_OPENSSH_KNOWN_HOST_ADDED,
        address=address, port=auth.port, license_text=engine___IOSV_SSH_LICENSE)


def stderr_platform(platform):
    return platform in _transport().STDERR_PLATFORMS


def management_read(holder, probe):
    return holder is not None and holder.get("ios_management") and not probe.get()


def banner_stderr(platform, refusals):
    return _transport().banner_stderr(platform, refusals)


def engine__read_from_device(auth, platform, command, *, stdout_consumer=None, prompt=False, normalized):
    return normalized in _transport().CAPTURE_PLATFORMS


def prompt_read(auth, normalized, command, stdout_consumer, *, probe):
    return _transport().prompt_read(auth, normalized, command, stdout_consumer, probe=probe)


def engine___cli_refused(platform, output, *, command=None):
    return _transport().cli_refused(platform, output, command)


def engine___check_identity(auth, platform, read, *, holder, identity):
    _transport().keep_identity(platform, holder, identity)


def engine___verified_read(auth, platform, command, prompt=False, *, holder, _triage_read):
    _transport().log_clock(holder, clock=lambda: _triage_read(auth, platform, "clock"))


def engine___ssh_read_state(auth, platform, query, parameters, inventory=None, *, normalized):
    _transport().require_log_clock(normalized, query, auth)


# The shared page owns the steps and supplies the functions, in the original order.
def engine_page___FRESH_STEPS(_page_read, _page_vendor_text, _page_mask, _page_masked_text):
    return (_page_read, _page_vendor_text, _page_mask, _page_masked_text)


def engine_page___PAGE_STEPS(_page_refusal, _page_capture_state, _page_structured):
    return (_page_refusal, _page_capture_state, _page_structured)


def engine_page___page_families():
    return (registry.layer(Family.CISCO, "read.family_cisco_page"),)


engine_page___FAMILY_FLAGS = (
    "nxos_overlay", "nxos_management", "nxos_log", "nxos_gateway", "nxos_operational", "ios_security", "c9800_read",
    "ios_qos_nat_vpn", "qfp_read", "xe_probe", "xe_log", "ios_warnings", "xe_detail", "xe_logs_or_details",
    "ios_management",
)


def engine_page___page_empty_records():
    return getattr(engine_page___page_families()[0], "EMPTY_RECORDS_PLATFORMS", ())


# Wrappers accepting **services must forward only the services of the wrapped step.
_PAGE_SERVICES = {
    "firmware": ("_engine",),
    "vendor_secrets": ("_engine", "host"),
    "masked_log": ("_engine", "host"),
    "masked_text": ("_engine", "host"),
    "structured": ("host",),
}


def engine_page___family_step(platform, name, *, services, host):
    family, = engine_page___page_families()
    if platform in family.PLATFORMS:
        return _bind(getattr(family, name, None), services, host, forward=_PAGE_SERVICES.get(name, ()))


def engine_page___page_query(auth, platform, query, parameters, offset, max_bytes, content_sha256, *, p):
    # The QFP parser classifies a blank capture as incomplete.
    p.empty_allowed = p.empty_allowed or p.qfp_read


def initialize_query(p):
    p.ios_management_refusal = None
    p.xe_source_privileged = False


def engine_page___page_read(p):
    return p.xe_probe or p.xe_logs_or_details or p.nxos_operational


def trace_failure(p, exc, *, _redact_output, _transport_failure):
    hops = "".join(line for line in exc.output.decode("utf-8", "replace").splitlines(keepends=True)
                   if line.endswith("\n") and re.match(r"[ \t]*(?:[1-9]|[12][0-9]|30)[ \t]+", line))
    p.cleaned = _redact_output(hops, p.auth)
    return {
        "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
        "transport": p.transport, "status": "timeout", "complete": False, **p.labels,
        **_transport_failure("timeout", p.auth),
        "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"],
    }


def engine_page___page_firmware(p, *, step):
    step(p)


def engine_page___page_read_failed(p, exc):
    return p.labels if p.xe_probe or p.xe_logs_or_details else {}


def engine_page___page_vendor_text(p):
    return not p.xe_log or not p.output.strip()


def stderr_labels(p):
    return p.labels if p.ios_qos_nat_vpn else {}


def engine_page___page_mask(p, *, rule):
    return rule(p) if rule else None


def engine_page___page_masked_text(p):
    return p.xe_logs_or_details or p.nxos_operational


def pop_management(p):
    p.management_state = p.labels.pop("_nxos_management_state", None)
    p.snmp_table_masked = p.labels.pop("_snmp_table_masked", False)


def management_refused(p):
    return p.ios_management_refusal is not None


def engine_page___page_refusal(p, *, nxos=None):
    if nxos is None:
        nxos = p.normalized == "cisco_nxos"
    forwarding_failed = (nxos and p.query == "forwarding_ipv4_route"
                         and (p.rc not in (0, None) or re.search(r"(?m)^\s*Cmd exec error\.[ \t]*$", p.cleaned)))
    partial_forwarding = forwarding_failed and not p.refused and re.search(r"(?m)^IPv4 routes for table ", p.cleaned)
    xe_missing_vrf = (p.xe_probe and (p.parameters or {}).get("vrf") and re.search(
        r"(?m)^vrf " + re.escape(p.parameters["vrf"]) + r" does not exist(?:[ \t]+\^)?[ \t]*$", p.cleaned,
    ))
    xe_invalid_source = p.xe_source_privileged and not xe_missing_vrf
    management_failed = (
        p.nxos_management and (p.rc not in (0, None) or p.management_state in {"permission_denied", "unsupported"})
    ) or (p.ios_management and not p.empty_output and p.rc not in (0, None))
    return management_failed, forwarding_failed, partial_forwarding, xe_missing_vrf, xe_invalid_source


def refusal_fields(p, management_failed, forwarding_failed, partial_forwarding, xe_missing_vrf, xe_invalid_source,
                   traceroute_failed, *, _family_step):
    return {
        "error_code": "invalid_argument" if xe_invalid_source else "device_cli_error",
        "error": ("The enrolled VRF does not exist on the device" if xe_missing_vrf else
                  "The device rejected a probe parameter; check that the source interface exists and can be used"
                  if xe_invalid_source else
                  "Traceroute returned a diagnostic without any hop results" if traceroute_failed and not p.refused else
                  "The device returned a partial forwarding table before the command failed" if partial_forwarding else
                  "The requested RADIUS server is not configured on the device"
                  if p.nxos_management and p.query == "radius_statistics" and p.management_state == "not_applicable" else
                  text if (step := _family_step(p.normalized, "refused_text")) and (text := step(p)) is not None else
                  "The device command exited unsuccessfully" if management_failed and not p.refused else
                  "The device CLI refused the command; check its supported features and account permissions"),
        **({"status": p.management_state, "complete": False} if p.nxos_management else {}),
        **({"complete": False} if forwarding_failed else {}),
        **({"status": p.ios_management_refusal} if p.ios_management_refusal else {}),
        **({"status": "not_applicable"} if xe_missing_vrf else {}),
        **({"status": "unparsed"} if xe_invalid_source else {}),
    }


def incomplete_refusal(p):
    return (p.xe_probe or p.ios_qos_nat_vpn or p.xe_logs_or_details or p.nxos_overlay
            or p.ios_management or p.nxos_operational)


def overlay(p):
    return p.nxos_overlay


def classify_empty(p):
    return p.nxos_overlay or p.c9800_read


def incomplete_empty(p):
    return p.xe_probe or p.xe_logs_or_details or p.nxos_overlay or p.nxos_operational


def management_state(p):
    if p.ios_management:
        if p.capture_state == "ok" and not p.management_complete:
            p.capture_state = "unparsed"
        if p.capture_state == "unparsed":
            p.page["complete"] = False


def management_labels(p, labels):
    if p.ios_management:
        labels["_management_complete"] = p.management_complete


def engine_page___page_capture_state(p):
    p.nxos_health_details = {}
    p.xe_summary = {}


def engine_page___page_structured(p):
    p.nxos_diagnostics = {}
    p.ios_diagnostics = {}
    p.c9800_payload = {}
    p.qfp_payload = {}


def engine_page___page_response(p):
    return p.nxos_overlay and p.rc not in (0, None)


def controller_payload(p):
    return p.c9800_payload


def processor_payload(p):
    return p.qfp_payload


def response_status(p, overlay_failed):
    return {
        **({"status": p.capture_state} if p.ios_management else {}),
        **({"error_code": "device_cli_error", "error": "The device command exited unsuccessfully",
            "complete": False} if overlay_failed else {}),
    }


def response_warnings(p, exit_warnings):
    warnings = exit_warnings + (["snmp_community_table_unrecognized"] if p.snmp_table_masked else [])
    return {
        **({"_warnings": warnings} if warnings else {}),
        **({"status": p.management_state} if p.nxos_management else {}),
    }


def response_vpc(p):
    return ({"vpc": registry.layer(Family.CISCO, "read.switch_vpc").summarize(p.cleaned, p.capture_state)}
            if p.normalized == "cisco_nxos" and p.query == "vpc_status" else {})


def response_ports(p, *, ports):
    return ports(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state, p.rc, p.verified_device)


def response_routing(p, *, routing, probe):
    return {
        **(routing(p.query, p.cleaned, p.parameters, p.capture_state, p.normalized)
           if p.normalized in {"cisco_ios", "cisco_xe"} and not p.xe_probe else {}),
        **(probe(p.query, p.cleaned, p.parameters, p.capture_state) if p.xe_probe else {}),
    }


def response_interfaces(p, *, ports):
    return (ports(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state,
                  (p.identity_response or {}).get("os_version"))
            if p.normalized in ("cisco_ios", "cisco_xe") else {})


def response_diagnostics(p):
    return {
        **p.nxos_diagnostics,
        **p.nxos_health_details,
        **p.ios_diagnostics,
        **p.xe_summary,
    }


def engine_page__ssh_read(auth, platform, query, parameters, offset, max_bytes, content_sha256=None, *, result, step):
    step(query, offset, result)
