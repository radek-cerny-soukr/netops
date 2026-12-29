"""Cisco: the steps of an SSH read page that only IOS, IOS XE or NX-OS has.

The role asks for a step by its name at a fixed point and hands over the state `p` of the read. A step that needs the
role gets the services of its engine as `_engine` and its host as `host`."""

from __future__ import annotations

import re

from netops_core.disclosure.sanitize_rules import strip_terminal_controls
from netops_core.pages import page_text as _page_text

from . import family_cisco_engine

PLATFORMS = frozenset({"cisco_ios", "cisco_xe", "cisco_nxos"})
EMPTY_RECORDS_PLATFORMS = frozenset({"cisco_ios", "cisco_xe"})


def query_flags(p):
    from . import fhrp
    from .query_catalog.cisco import (
        IOS_MANAGEMENT_QUERIES, IOS_QOS_NAT_VPN_QUERIES, IOS_XE_PROBE_QUERIES, NXOS_LOG_HISTORY, NXOS_MANAGEMENT_QUERIES,
        NXOS_OPERATIONAL_QUERIES, NXOS_OVERLAY_QUERIES, XE_LOG_HISTORY,
    )

    p.nxos_overlay = p.normalized == "cisco_nxos" and p.query in NXOS_OVERLAY_QUERIES
    p.nxos_management = p.normalized == "cisco_nxos" and p.query in NXOS_MANAGEMENT_QUERIES
    p.nxos_log = p.normalized == "cisco_nxos" and p.query in {NXOS_LOG_HISTORY, "log_messages"}
    p.nxos_gateway = p.normalized == "cisco_nxos" and p.query in fhrp.NXOS_GATEWAY_QUERIES
    p.nxos_operational = p.nxos_log or p.normalized == "cisco_nxos" and p.query in NXOS_OPERATIONAL_QUERIES
    p.ios_security = p.query in family_cisco_engine._IOS_SECURITY_QUERIES.get(p.normalized, {})
    p.c9800_read = p.normalized == "cisco_xe" and p.query.startswith("c9800_")
    p.ios_qos_nat_vpn = p.normalized in {"cisco_ios", "cisco_xe"} and p.query in IOS_QOS_NAT_VPN_QUERIES
    p.qfp_read = p.normalized == "cisco_xe" and p.query in {"qfp_drops", "qfp_utilization"}
    p.xe_probe = p.normalized == "cisco_xe" and p.query in IOS_XE_PROBE_QUERIES
    p.xe_log = p.normalized in {"cisco_ios", "cisco_xe"} and p.query == XE_LOG_HISTORY
    p.ios_warnings = p.normalized in {"cisco_ios", "cisco_xe"} and p.query == "log_warnings"
    p.xe_detail = p.normalized in {"cisco_ios", "cisco_xe"} and p.query in fhrp.XE_DETAIL_KEYS
    p.xe_logs_or_details = p.xe_log or p.xe_detail
    p.ios_management = p.normalized in {"cisco_ios", "cisco_xe"} and p.query in IOS_MANAGEMENT_QUERIES


def prepare(p):
    if p.normalized == "cisco_ios" and p.empty_allowed:
        p.holder["ios_empty_allowed"] = True
    if p.ios_qos_nat_vpn:
        p.holder["ios_qos_nat_vpn"] = True
    if p.ios_management:
        p.holder["ios_management"] = True
    if p.xe_log:
        p.holder["xe_log_history"] = True
    if p.xe_detail:
        p.holder["xe_detail"] = True
    if p.ios_security:
        p.holder["ios_security_read"] = True


def firmware(p, *, _engine):
    if p.normalized == "cisco_nxos":
        p.labels.update(family_cisco_engine._nxos_firmware(p.holder, p.query, _engine=_engine))
    elif p.ios_security:
        p.labels.update(family_cisco_engine._ios_security_firmware(p.holder, p.normalized, p.query, _engine=_engine))
    elif p.normalized == "cisco_xe":
        p.labels.update(family_cisco_engine._ios_xe_port_firmware(p.holder, p.query, _engine=_engine))
    if p.c9800_read and (identity := p.holder.get("product_identity")) is not None:
        from netops_core import tested
        from ..identity import c9800

        p.labels.update(_engine._firmware_fields(tested.support(
            "IOS XE", identity["os_version"], c9800.DOCUMENTED_RELEASES,
            model=identity["model"], function=p.query,
        )))
    if p.qfp_read and (identity := p.holder.get("product_identity")) is not None:
        from netops_core import tested

        # Cisco's QFP examples identify the platform family but omit its running release.
        p.labels.update(_engine._firmware_fields({
            "status": tested.UNTESTED, "platform": "IOS XE", "device_version": identity["os_version"],
            "model": identity["model"], "tested_versions": [],
            "message": "Cisco's published hardware QFP samples do not identify a tested IOS XE release.",
        }))
    if (p.xe_probe or p.ios_management) and (identity := p.holder.get("product_identity")) is not None:
        from netops_core import tested
        os_name, versions = (
            ("IOS", ("15.9(3)M12", "15.2(20200924:215240)")) if p.normalized == "cisco_ios"
            else ("IOS XE", ("17.18.2",))
        )
        p.labels.update(_engine._firmware_fields(tested.support(
            os_name, identity["os_version"], versions, model=identity["model"], function=p.query,
        )))
    if p.xe_probe:
        p.xe_source_privileged = p.holder.get("xe_source_privileged", False)
    if p.ios_qos_nat_vpn and (identity := p.holder.get("product_identity")) is not None:
        from netops_core import tested

        os_name, versions = (("IOS", ("15.9(3)M12",)) if p.normalized == "cisco_ios"
                        else ("IOS XE", ("17.18.2",)))
        if p.query == "qos_queues":
            # Vendor captures supply the populated hardware queue results.
            versions = ((("Catalyst 2960-X", "15.2(6)E"),) if p.normalized == "cisco_ios"
                        else (("Catalyst 9300", "16.12.3"),))
        p.labels.update(_engine._firmware_fields(tested.support(
            os_name, identity["os_version"], versions, model=identity["model"], function=p.query,
        )))
    if p.xe_logs_or_details and (identity := p.holder.get("product_identity")) is not None:
        from netops_core import tested
        from . import hdiag
        p.labels.update(_engine._firmware_fields(tested.support(
            "IOS" if p.normalized == "cisco_ios" else "IOS XE", identity["os_version"],
            (hdiag.triage_health__IOS_HEALTH_TESTED if p.normalized == "cisco_ios"
             else hdiag.triage_health__XE_HEALTH_TESTED),
            model=identity["model"], function=p.query,
        )))
    if p.normalized == "cisco_ios" and p.query == "etherchannel_load_balance":
        p.identity_response = p.holder.get("product_identity")


def vendor_secrets(p, *, _engine, host):
    """The repair and masking of the raw text; it may add community names for the common masking."""
    if p.ios_qos_nat_vpn and p.query in {"ikev1_sa", "ikev2_sa", "ipsec_sa"}:
        from . import hcfg
        p.output = hcfg.sanitize__redact_cisco_sa_keys(p.output)
    if p.normalized == "cisco_ios" and p.query == "qos_policy":
        p.output = re.sub(r"[ \t]+(--More--)[ \t\r\n]*\Z", r"\n\1\n", p.output, flags=re.I)
    if p.normalized == "cisco_xe" and p.query == "authentication_sessions_interface":
        from .sanitize_cisco_mgmt import redact_access_session_redirect
        # Cisco redirect URLs can include per-session tokens of any length.
        p.output = redact_access_session_redirect(p.output)
    if p.ios_management:
        state = host.normalization.output_status(strip_terminal_controls(p.output), rc=p.rc, profile=p.normalized,
                                                 command=p.command)
        if state in {"permission_denied", "unsupported"}:
            p.ios_management_refusal = state
        p.output, p.management_complete = _engine.redact_ios_management(
            p.query, p.output, classic_ios=p.normalized == "cisco_ios")
    if p.normalized == "cisco_xe" and p.query == "c9800_client_deletes":
        from . import hwifi
        p.output = hwifi.wifi_parse__c9800_preserve_numeric_counters(p.output)
    if p.nxos_management:
        if p.query == "snmp_statistics":
            _, p.labels["_snmp_table_masked"] = _engine.redact_nxos_snmp_communities(
                p.output, community_secrets=p.community_secrets)
        state = host.normalization.output_status(p.output, rc=p.rc, profile=p.normalized, command=p.command)
        p.output, recognized = _engine.nxos_management_output(p.query, p.output)
        if p.query == "radius_statistics" and p.output.strip() == "RADIUS server not found":
            state = "not_applicable"
        elif state == "ok" and not recognized:
            state = "unparsed"
        p.labels["_nxos_management_state"] = state
    if (p.xe_detail or p.nxos_gateway) and p.query in {"hsrp_detail", "vrrp_detail", "vrrpv3_detail"}:
        from . import fhrp
        ios_paged = p.normalized == "cisco_ios" and host.normalization.output_status(
            strip_terminal_controls(p.output), rc=p.rc, profile=p.normalized, command=p.command,
        ) == "truncated"
        p.output = fhrp.xe_redact_fhrp(p.output)
        if ios_paged and not p.output.rstrip().endswith("--More--"):
            p.output = p.output.rstrip() + "\n--More--\n"


def mask(p):
    """Returns nothing: the common masking follows."""
    if p.normalized in {"cisco_ios", "cisco_xe", "cisco_nxos"} and p.query in {"boot_variables", "boot_switch"}:
        from .cisco_system_state import redact_boot_urls
        p.output = redact_boot_urls(p.output)


def masked_log(p, *, _engine, host):
    if p.ios_warnings and not _engine._cli_refused(p.normalized, p.cleaned, command=p.command):
        from . import log_cisco
        if host.normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command) == "truncated":
            p.labels["status"] = "truncated"
        p.cleaned = log_cisco.ios_log_warnings(p.cleaned)


def masked_text(p, *, _engine, host):
    # A failed installer precheck exits non-zero after printing only its start line (measured 9.3(12)).
    nxos_impact = p.normalized == "cisco_nxos" and p.query == "upgrade_impact"
    if (p.nxos_operational or nxos_impact) and (p.rc not in (0, None) or _engine._cli_refused(p.normalized, p.cleaned, command=p.command)):
        state = host.normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
            "transport": p.transport, "rc": p.rc, "complete": False,
            "status": state if state in {"permission_denied", "unsupported"} else "unparsed",
            "error_code": "device_cli_error", "error": "The device command failed or was refused", **p.labels,
        }
    if p.xe_logs_or_details and p.rc not in (0, None):
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
            "transport": p.transport, "rc": p.rc, "status": "unparsed", "complete": False,
            "error_code": "device_cli_error", "error": "The device command exited unsuccessfully", **p.labels,
        }
    if p.xe_log and not _engine._cli_refused(p.normalized, p.cleaned, command=p.command):
        from . import log_cisco
        state = host.normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command)
        p.cleaned, coverage = log_cisco.xe_log_history(
            p.cleaned, p.parameters or {}, p.holder.get("xe_log_clock", {}), state, profile=p.normalized)
        p.labels["log_history"] = coverage
    if p.nxos_log and not _engine._cli_refused(p.normalized, p.cleaned, command=p.command):
        if p.stderr_failure is not None and not p.cleaned.strip():
            return p.stderr_failure
        from . import log_cisco
        from .query_catalog.cisco import NXOS_LOG_HISTORY
        state = host.normalization.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command)
        p.cleaned, p.labels["log_history"] = log_cisco.nxos_log_history(
            p.cleaned, p.parameters if p.query == NXOS_LOG_HISTORY else {"count": "200"}, state,
            latest=p.query == "log_messages")


def probe_result(p):
    if p.normalized == "cisco_nxos" and p.query in family_cisco_engine._NXOS_PROBES and not p.empty_output:
        failed = p.rc not in (0, None, 1) or re.search(r"(?mi)^traceroute:|^ping6?:.*(?:invalid|not local|cannot|error)", p.cleaned)
        if failed or not family_cisco_engine._nxos_probe_complete(p.query, p.cleaned, p.parameters or {}):
            return {
                "ok": False, "target": p.auth.alias, "platform": p.normalized,
                "query": p.query, "transport": p.transport, "rc": p.rc,
                "error_code": "device_cli_error" if failed else "incomplete_output",
                "error": "The device probe failed" if failed else "The bounded probe returned no complete statistics or final hop",
                "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"],
            }


def text_state(p):
    """What the text says about the state of the capture, before the common checks of the page."""
    if p.nxos_management:
        p.capture_state = p.management_state
        if p.capture_state != "ok":
            p.page["complete"] = False
    if p.ios_warnings and p.labels.get("status") == "truncated":
        p.capture_state = "truncated"


def capture_state(p):
    if p.nxos_overlay and p.offset:
        # A continuation page cannot supply a complete set of normalized records.
        p.page["complete"] = False
    if p.xe_log and "log_history" in p.labels:
        p.capture_state = p.labels["log_history"]["status"]
        if not p.labels["log_history"]["complete"]:
            p.page["complete"] = False
        p.labels["status"] = p.capture_state
    if p.nxos_log and (coverage := p.labels.get("log_history")) is not None:
        p.labels["status"] = coverage["status"]
        p.capture_state = coverage["status"] if coverage["complete"] else "unparsed"
        if not coverage["complete"]:
            p.page["complete"] = False
    if p.normalized == "cisco_nxos" and (p.nxos_gateway or p.query == "logging_info"):
        if p.nxos_gateway:
            from . import fhrp
            summary = fhrp.nxos_gateway_detail(p.query, p.cleaned, p.capture_state)
            p.nxos_health_details["gateway"] = summary
        else:
            from . import log_cisco
            summary = log_cisco.nxos_logging_info(p.cleaned, p.capture_state)
            p.nxos_health_details["logging"] = summary
        p.nxos_health_details["status"] = summary["status"]
        if not summary["complete"]:
            p.page["complete"] = False
    from . import fhrp
    p.xe_summary = (fhrp.xe_detail(p.query, p.cleaned, p.capture_state)
                    if p.xe_detail and not p.offset and p.page["next_offset"] is None else {})
    if p.normalized == "cisco_ios" and p.xe_detail and not p.xe_summary:
        p.page["complete"] = False


def structured(p, *, host):
    if p.normalized == "cisco_nxos" and not p.offset and p.page["next_offset"] is None:
        from . import tables
        from .query_catalog.cisco import NXOS_FORWARDING_QUERIES, NXOS_QOS_HARDWARE_QUERIES

        if p.nxos_overlay:
            normalized_table = tables.tables__nxos_overlay_diagnostics(p.query, p.cleaned, p.capture_state)
        elif p.query in tables.tables__NXOS_SCOPED_TABLES:
            table = ("neighbor_l3" if p.query in tables.tables__NXOS_LOOKUPS else
                     "dhcp_binding" if p.query == "dhcp_snooping_binding" else "mac_entry")
            normalized_table = host.tables.parse(p.normalized, table, p.query, p.cleaned, rc=p.rc, status=p.capture_state,
                                                 command=p.command, identity=p.verified_device)
        elif p.query in NXOS_FORWARDING_QUERIES or p.query == "access_lists":
            normalized_table = tables.tables__parse_nxos_forwarding(p.query, p.cleaned, p.parameters or {}, p.capture_state)
        elif p.query in NXOS_QOS_HARDWARE_QUERIES:
            normalized_table = tables.tables__parse_nxos_qos_hardware(
                p.query, p.cleaned, p.parameters or {}, p.capture_state, p.rc)
        else:
            normalized_table = None
        if normalized_table is not None:
            p.nxos_diagnostics = {"normalized": normalized_table}
            if not normalized_table["coverage"]["complete"]:
                p.nxos_diagnostics["complete"] = False
    if p.ios_security and not p.offset and p.page["next_offset"] is None:
        from . import tables
        table = tables.tables__IOS_FORWARDING_TABLES.get(p.query)
        if table:
            p.ios_diagnostics["normalized"] = host.tables.parse(
                p.normalized, table, p.query, p.cleaned, rc=p.rc, status=p.capture_state, command=p.command,
                identity=p.verified_device)
        else:
            diagnostic = tables.tables__ios_security_diagnostic(
                p.normalized, p.query, p.cleaned, p.capture_state, p.parameters or {})
            if diagnostic is not None:
                p.ios_diagnostics["normalized"] = diagnostic
        if p.ios_diagnostics and not p.ios_diagnostics["normalized"]["coverage"]["complete"]:
            p.ios_diagnostics["complete"] = False
    if p.ios_qos_nat_vpn:
        from . import tables

        if not p.offset and p.page["next_offset"] is None:
            summary = tables.tables__ios_qos_nat_vpn_diagnostics(
                p.normalized, p.query, p.cleaned, p.parameters or {}, p.capture_state)
            p.ios_diagnostics["normalized"] = summary
            p.page["complete"] = summary["coverage"]["complete"]
        else:
            p.page["complete"] = False
    if p.c9800_read:
        from . import hwifi
        parsed = hwifi.wifi_parse__summarize_c9800(p.query, p.cleaned, status=p.capture_state)
        if p.query == "c9800_client_detail":
            expected_mac = host.normalization.normalize_mac((p.parameters or {})["mac"])
            if not parsed["records"] or parsed["records"][0]["mac"] != expected_mac:
                parsed.update(records=[], complete=False, status="incomplete")
        if p.query == "c9800_ap_tag_detail":
            if not parsed["records"] or parsed["records"][0]["name"] != (p.parameters or {})["ap_name"]:
                parsed.update(records=[], complete=False, status="incomplete")
        if p.offset or p.page["next_offset"] is not None:
            parsed.update(records=[], complete=False, status="incomplete")
        p.c9800_payload = {"wifi": parsed, "status": parsed["status"],
                           "complete": p.page["complete"] and parsed["complete"]}
    if p.qfp_read:
        from . import tables

        diagnostic = tables.tables__ios_xe_qfp_diagnostic(
            p.query, p.cleaned, p.capture_state, full_page=not p.offset and p.page["next_offset"] is None)
        p.qfp_payload = {"normalized": diagnostic, "complete": diagnostic["coverage"]["complete"]}


def cache_labels(p, cache_labels):
    if p.nxos_management:
        cache_labels.update(_nxos_management_state=p.management_state, _snmp_table_masked=p.snmp_table_masked)


def reply_state(query, offset, result):
    """The completeness of the finished `ssh_read` reply."""
    from .query_catalog.cisco import IOS_MANAGEMENT_QUERIES, NXOS_MANAGEMENT_QUERIES, NXOS_QOS_HARDWARE_QUERIES

    if result["platform"] == "cisco_nxos" and query in NXOS_MANAGEMENT_QUERIES:
        result["normalized"]["coverage"]["complete"] = result.get("complete", False)
    if result["platform"] in {"cisco_ios", "cisco_xe"} and query in IOS_MANAGEMENT_QUERIES:
        result["complete"] = result["ok"] and result.get("complete", False) and result["status"] in {
            "ok", "empty", "not_applicable",
        }
        result["normalized"]["coverage"]["complete"] = result["complete"] and not offset
    if result["platform"] == "cisco_nxos":
        if query in NXOS_QOS_HARDWARE_QUERIES:
            result["complete"] = result["normalized"]["coverage"]["complete"]
            if result["status"] in {"unsupported", "permission_denied", "transport_error"}:
                result["ok"] = False
