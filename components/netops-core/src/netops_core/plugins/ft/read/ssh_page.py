"""Fortinet SSH result projections before caching and after byte pagination."""

import json
import re
from functools import partial

from netops_core import api, tested
from netops_core.host import HelperSanitize
from ..disclosure import sanitize_forti
from . import (
    _vpn_health, fortiadc_diagnostics as adc, fortiextender as fex, fortigate_tables,
    fortios_bgp_paths, fortios_monitoring as monitor, fortios_vdom, switch_mclag, triage_vpn, wifi,
)
from .triage_health import SDWAN_NOT_RUNNING

EXTENDERS = frozenset({fex.EXTENDER_LIST_QUERY, fex.EXTENDER_MODEM_QUERY, fex.EXTENDER_FIRMWARE_QUERY})


def capture_flags(query):
    """Extra identity fields needed during a FortiOS read."""
    fields = {}
    if query in EXTENDERS or query in sanitize_forti.FORTIOS_IPSEC_KEY_QUERIES:
        fields["fortios_firmware"] = True
    if query in monitor.UNAVAILABLE_FORM_QUERIES or query == "firmware_upgrade_matrix":
        fields["fortios_form_identity"] = True
    return fields


def labels(query, *, identity, scope, index=None):
    fields = fortios_vdom.label(scope, query, index)
    if identity is None:
        return fields
    if query in EXTENDERS:
        measured = (("FortiGate-80F", "8.0.3 build0253"),)
        if query == fex.EXTENDER_MODEM_QUERY:
            measured = ("5.4 (Fortinet CLI fixture, build unspecified)", *measured)
        fields.update(_vpn_health.firmware_fields(tested.support(
            "FortiOS", f"{identity.version} build{identity.build}", measured,
            model=identity.model, function=query)))
    elif query in sanitize_forti.FORTIOS_IPSEC_KEY_QUERIES:
        ident = dict(product=identity.model, version=identity.version, build=identity.build)
        fields.update(_vpn_health.firmware_fields(_vpn_health.firmware_support(
            ident, triage_vpn.DETAIL_IDENTITIES, query)))
    return fields


def _extender(query, body, parameters, refused, redact_log, sanitize: HelperSanitize):
    safe = "" if refused else redact_log(body)
    mask = partial(sanitize_forti.redact_operational_credentials, sanitize=sanitize)
    result = {"ok": not refused, "pagination_source": "fresh"}
    if query == fex.EXTENDER_LIST_QUERY:
        summary = fex.fortiextender_list(safe)
        result["fortiextender_serials"] = summary["serials"]
        label = "list"
    elif query == fex.EXTENDER_MODEM_QUERY:
        summary = fex.fortiextender_modem_status(
            safe, (parameters or {}).get("modem"), redact_operational_credentials=mask)
        result["fortiextender_modem"] = {key: summary[key] for key in ("modems", "identifiers_redacted")}
        label = "modem"
    else:
        summary = fex.fortiextender_firmware(safe, parameters["serial"], redact_operational_credentials=mask)
        result["fortiextender_firmware"] = {**summary["firmware"], "identity_check": summary["identity_check"]}
        label = "firmware"
        if not refused and summary["identity_check"] == "model-mismatch":
            result.update(ok=False, error_code="identity_mismatch",
                          error="The firmware image names another FortiExtender model than the serial number")
    result.update(status=summary["status"], complete=summary["complete"])
    if refused:
        hint = None if label == "list" else fex.refusal_hint(body)
        if label == "list":
            result.update(status="incomplete", complete=False)
        result.update(error_code="device_cli_error",
                      error=f"The FortiExtender {label} query was refused" + (f": {hint}" if hint else ""))
    return result


def page(platform, query, text, *, identity, scope, command, rc, strip_controls, cli_refused,
         output_status, redact, redact_log, sanitize: HelperSanitize, parameters=None, index=None,
         extras=(), unexpected_stderr=False, requires_device_permission=None):
    """Return (text, metadata) for paging or ("", terminal result with ok).

    Only terminal results contain the key "ok", including successful extender
    replies. Metadata merged into the page must omit it.
    identity is the command-form identity tuple. Redactors are bound by the
    caller to the session. Never carry extender text into page history.
    """
    if platform == "fortiadc":
        return text, {}
    if platform != "fortinet":
        raise api.UnsupportedPlatform(platform)
    fields = {}
    verified = rc in (0, None) and not unexpected_stderr
    if query == "sdwan_health" and verified and text.strip() in SDWAN_NOT_RUNNING:
        fields["status"] = "not_applicable"
    if query in monitor.ADMIN_REQUIRED or query in EXTENDERS or query in monitor.QUERIES:
        body = strip_controls(text)
    if query in monitor.ADMIN_REQUIRED:
        if monitor.REFUSED_61.search(body):
            if monitor.syntax_unavailable(command, body, identity):
                return "", {
                    "ok": False, "status": "unsupported", "complete": False, "error_code": "device_cli_error",
                    "reason": "command_not_available_on_firmware",
                    "error": "FortiOS rejected this command form (-61) on a firmware build where it is measured "
                             "to be absent for every account profile.",
                }
            return "", {
                "ok": False, "status": "permission_denied", "complete": False, "error_code": "permission_denied",
                "reason": "administrator_profile_required",
                "error": (monitor.WIFI_PERMISSION_ADVICE if requires_device_permission
                          else "FortiOS refused this read (-61). It was verified with the super_admin profile."),
            }
        if query == "wifi_access_points" and verified:
            vdom = scope["vdom"] if fortios_vdom.contextual(scope) else None
            count = wifi.fortios_wtp_count(body, vdom)
            if count is not None:
                fields.update(status="ok" if count else "empty", access_point_count=count)
    if query in EXTENDERS:
        refused = rc not in (0, None) or cli_refused(platform, body, command=command)
        return "", _extender(query, body, parameters, refused, redact_log, sanitize)
    if query in monitor.QUERIES:
        state = output_status(body, rc=rc, profile=platform, command=command)
        if cli_refused(platform, body, command=command) or state not in {"ok", "empty"} or unexpected_stderr:
            return "", {
                "ok": False, "status": state if state not in {"ok", "empty"} else "unparsed", "complete": False,
                "error_code": "permission_denied" if state == "permission_denied" else "device_cli_error",
                "error": "FortiOS operational read did not return a verified reply",
            }
        args = {"parameters": parameters}
        if query == "firmware_upgrade_matrix":
            args["identity"] = identity
        try:
            if fortios_vdom.contextual(scope):
                args.update(vdom=scope["vdom"], vdom_index=index)
                if query == "lldp_details":
                    if len(extras) != 1 or output_status(extras[0]) != "ok":
                        raise fortios_vdom.VdomRefused("vdom_membership_unverified", scope)
                    args["owners"] = fortios_vdom.memberships(extras[0])
            text, metadata = monitor.project(
                query, redact(body), station_signal=wifi.fortios_station_signal,
                lldp_details=fortigate_tables.lldp_details, assign=fortios_vdom.assign, **args)
        except fortios_vdom.VdomRefused as exc:
            return "", {"ok": False, "status": "incomplete", "complete": False,
                        "error_code": exc.code, "error": str(exc)}
        fields.update(metadata)
    if query in sanitize_forti.FORTIOS_IPSEC_KEY_QUERIES:
        text = sanitize_forti.redact_fortios_ipsec_keys(text)
    return text, fields


def refusal(platform, query, text, *, command, rc, refused, sequence=False, vdom_mode=None,
            requires_device_permission=None, account_role=None):
    """Classify cleaned output before the caller evicts a failed snapshot."""
    fortios = platform == "fortinet"
    interface = platform == "fortiadc" and query in adc.INTERFACE_EXEC_QUERIES
    failed = interface and rc not in (0, None)
    lookup = (fortios and query in {"policy_lookup_ipv4", "policy_lookup_ipv6"}
              and re.search(r"(?m)^[ \t]*Error code: err_route[ \t]*\r?$", text))
    if refused and fortios and query in switch_mclag.MCLAG_QUERIES and switch_mclag.not_supported(query, text):
        refused = False
    if not (refused or lookup or failed):
        return None
    wifi_denied = (
        fortios and requires_device_permission == "wifi read-write"
        and re.search(r"(?m)^[ \t]*command parse error before 'wireless-controller'[ \t]*\r?$", text, re.I)
        and re.search(r"(?m)^[ \t]*Command fail\. Return code -61[ \t]*\r?$", text, re.I)
    )
    diagnose = vdom_mode == "multiple" and not sequence and fortios_vdom.diagnose_refused(command, text)
    adc_diagnose = platform == "fortiadc" and not sequence and adc.diagnose_refused(command, text)
    denied = interface and account_role == "read-only" and adc.interface_exec_refusal(command, text) is not None
    result = {"ok": False, "error_code": "device_cli_error"}
    if wifi_denied or diagnose or denied or adc_diagnose:
        result["error_code"] = "permission_denied"
    if diagnose or adc_diagnose:
        result["reason"] = "diagnose_not_permitted"
    if wifi_denied:
        result["error"] = monitor.WIFI_PERMISSION_ADVICE
    elif diagnose:
        result["error"] = fortios_vdom.ADVICE["diagnose_not_permitted"]
    elif denied:
        result["error"] = "The FortiADC read-only profile was denied access to this interface command"
    elif adc_diagnose:
        result["error"] = adc.DIAGNOSE_NOT_PERMITTED_ADVICE
    elif failed and not refused:
        result.update(error_code="incomplete_output",
                      error="The FortiADC interface command exited unsuccessfully; its output may be incomplete")
    elif lookup:
        result["error"] = "Policy lookup could not resolve a route for the supplied flow"
    else:
        result["error"] = "The device CLI refused the command; check its supported features and account permissions"
    if interface:
        result["complete"] = False
    return result


def _interfaces(text, window):
    offset = window["offset"]
    if offset and text.encode("utf-8")[offset - 1:offset] != b"\n":
        raise api.Unparsed("offset is not an interface row boundary; use next_offset")
    try:
        complete = all(row.get("complete") is True for row in map(json.loads, text.splitlines()))
        rows = [json.loads(line) for line in window["untrusted_device_output"].splitlines()]
    except (AttributeError, ValueError):
        return {"ok": False, "complete": False, "error_code": "incomplete_output",
                "error": "The FortiADC interface summary could not be represented safely"}
    result = {"interfaces": rows}
    if not complete:
        result.update(complete=False, interface_summary_note="Interface source data is missing for one "
                      "or more rows. See missing_sources and missing_fields in the affected rows.")
    return result


# Parsers still shared with the caller are supplied by query, without session data.
_TABLES = {
    "switch_dhcp_bindings": "dhcp_bindings", "dhcp_leases_all": "dhcp_leases",
    "hardware_sensors": "sensors", "crash_log": "crash_log",
    "routing_table_database": "route_database", "ipv6_routing_table_database": "route_database",
    "bgp_neighbor_detail": "bgp_neighbors", "ipv6_bgp_neighbor_detail": "bgp_neighbors",
}


def payload(platform, query, text, *, window, labels, parameters, rc, capture_state,
            table_parser=None, wifi_payload=None):
    """Evaluate coverage against the whole capture after selecting a byte window.

    Return mergeable fields without "ok", or a terminal failure with "ok" set
    to False. The Helper dispatches on the presence of the key.
    """
    offset = window["offset"]
    complete = window["complete"]
    fields = {}
    if platform == "fortinet":
        if query in monitor.QUERIES:
            complete = complete and labels["coverage"]["complete"]
        if query in fortios_bgp_paths.QUERIES and not offset and complete:
            summary = fortios_bgp_paths.summarize(text, parameters["prefix"])
            fields["bgp_paths"] = summary
            complete = summary["complete"]
        if query in switch_mclag.MCLAG_QUERIES:
            fields["mclag"] = switch_mclag.summarize(query, text, parameters)
        end = offset + window["returned_bytes"]
        if query == fortigate_tables.INTERFACE_LIST_QUERY:
            fields["interfaces"] = fortigate_tables.interface_list(text, offset, end)
        elif query == fortigate_tables.USER_DEVICES_QUERY:
            fields["devices"] = fortigate_tables.user_devices(text, offset, end)
        elif query in _TABLES:
            if table_parser is None:
                raise TypeError(f"table_parser is required for the query {query}")
            fields[_TABLES[query]] = table_parser(text, offset, end)
        if wifi_payload is not None:
            fields.update(wifi_payload)
    elif platform == "fortiadc":
        if query == "interface_summary":
            fields = _interfaces(text, window)
            if "ok" in fields:
                return fields
            complete = fields.get("complete", complete)
    else:
        raise api.UnsupportedPlatform(platform)
    if capture_state == "truncated":
        complete = False
    if platform == "fortiadc":
        if query == "traffic_group_detail":
            detail = adc.traffic_group_detail(text, complete=complete and not offset and rc in (0, None))
            complete = detail["complete"]
            fields["traffic_groups"] = detail
        elif query == "ha_standby_status":
            fields["ha_standby"] = adc.standby_status(text, complete=complete and not offset)
    return {**fields, "complete": complete}
