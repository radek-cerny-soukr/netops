"""The SSH read pages of the Helper engine: ssh_read and ssh_read_capture.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from functools import partial
import hashlib
import re
from types import SimpleNamespace
from typing import Any, Callable

from netops_core.pages import named_snapshot as _named_snapshot, page_text as _page_text
from netops_core.read.capture import chassis_page as _chassis_page, optics_payload
from netops_core.transport_read import EMPTY_READ_STDERR_ERROR as _EMPTY_READ_STDERR_ERROR

from . import engine as _engine
from . import deferred, optics, plugin_host
from . import derived_visibility
from . import (
    family_cisco_page, family_extreme_page, family_fortinet_page, family_linux_page,
    family_ruckus_page,
)
from .auth import TargetAuth
from . import login_pseudonyms, normalization
from .device_logs import is_log_query
from .sanitize import _mask_log_values, redact_device_log
from . import wifi_parse
from .switch_vpc import summarize as vpc_summarize

_audit_device_call = _engine._audit_device_call


def _wifi_payload(auth: TargetAuth, query: str, text: str, mac_filter: dict[str, Any] | None,
                  mac_literal: str | None) -> dict[str, Any]:
    parsed = wifi_parse.summarize(query, text)
    if query == "wifi_ap_status":
        _engine._remember_wtp_ids(auth, [item["serial"] for item in parsed["records"]])
    if mac_literal:
        parsed["mac_filter"] = mac_filter or {"mac_literal": mac_literal, "scanned_lines": None, "matched": None,
                                              "note": "continuation page of an already filtered snapshot"}
    return {"wifi": parsed}


def _ssh_read(
    auth: TargetAuth,
    platform: str,
    query: str,
    parameters: dict[str, str] | None,
    offset: int,
    max_bytes: int,
    content_sha256: str | None = None,
) -> dict[str, Any]:
    result = _ssh_read_page(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    if derived_visibility.active() and isinstance(result, dict):
        derived_visibility.record(_engine.normalize_platform(platform), query, result.get("untrusted_device_output"),
                                  parameters=parameters)
    return result


# The families whose steps live in their own files. The order of the steps stays here.
@deferred.once
def _page_families():
    return (family_cisco_page, *plugin_host.ar_page()._FAMILIES, family_extreme_page, family_fortinet_page,
            *plugin_host.ju_page()._FAMILIES, family_linux_page, family_ruckus_page)


# What only Cisco or Junos sets in its `query_flags`; the common steps ask about it for every platform.
_FAMILY_FLAGS = (
    "nxos_overlay", "nxos_management", "nxos_log", "nxos_gateway", "nxos_operational", "ios_security", "c9800_read",
    "ios_qos_nat_vpn", "qfp_read", "xe_probe", "xe_log", "ios_warnings", "xe_detail", "xe_logs_or_details",
    "ios_management", "junos_security", "junos_platform", "junos_els_redundancy",
)


# The platforms whose empty answer is an empty list of records.
@deferred.once
def _page_empty_records():
    return frozenset().union(*(getattr(family, "EMPTY_RECORDS_PLATFORMS", ()) for family in _page_families()))


# The platforms whose family reads a page by itself, without the common steps.
@deferred.once
def _page_standalone_reads():
    return {platform: family.standalone_read for family in _page_families()
            for platform in getattr(family, "STANDALONE_PLATFORMS", ())}


def _family_step(platform: str, name: str) -> Callable[..., Any] | None:
    """What the family of `platform` does at this point of the read, or None."""
    family = next((family for family in _page_families() if platform in family.PLATFORMS), None)
    if family in plugin_host.ar_page()._FAMILIES:
        if name == "vendor_text":
            return partial(family.vendor_text, mask_log_values=_mask_log_values)
        if name == "masked_text":
            return partial(plugin_host.ar_page().masked_text, output_status=normalization.output_status, cli_refused=_engine._cli_refused)
    if family in plugin_host.ju_page()._FAMILIES:
        if name == "classified_text":
            return partial(family.classified_text, _engine=plugin_host.junos_classified_services())
        if name == "structured":
            return partial(family.structured, _engine=plugin_host.junos_structured_services())
    return getattr(family, name, None)


def _ssh_read_page(
    auth: TargetAuth,
    platform: str,
    query: str,
    parameters: dict[str, str] | None,
    offset: int,
    max_bytes: int,
    content_sha256: str | None = None,
) -> dict[str, Any]:
    """One page of a read. A step returns the finished reply, or None when the next step follows.

    The text is masked before it is parsed, hashed or cached."""
    p = _page_query(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    for step in ((_page_continuation,) if p.offset else _FRESH_STEPS) + _PAGE_STEPS:
        if (answer := step(p)) is not None:
            return answer
    return _page_response(p)


def _page_query(auth, platform, query, parameters, offset, max_bytes, content_sha256):
    """The state of one read, shared by all steps: the arguments and what the catalogue says about the query."""
    from .read_policy import is_read_sequence, render_read_sequence

    if not isinstance(platform, str) or not isinstance(query, str):
        raise ValueError("platform and query must be strings")
    p = SimpleNamespace(auth=auth, query=query, parameters=parameters, content_sha256=content_sha256)
    p.offset, p.max_bytes = _engine._validate_pagination(offset, max_bytes)
    p.normalized, p.command, p.cache_key = _engine._ssh_read_state(auth, platform, query, parameters)
    p.entry = _engine.READ_QUERIES[p.normalized].get(p.query)
    p.device_log = is_log_query(p.normalized, p.query)
    p.ruckus_settings = _engine._label_preserving_ssh_read(p.normalized, p.query)
    p.fortinet = p.normalized in _engine._IDENTITY_PLATFORMS
    vars(p).update(dict.fromkeys(_FAMILY_FLAGS, False))
    if step := _family_step(p.normalized, "query_flags"):
        step(p)
    p.extender = p.normalized == "fortinet" and p.query in p.queries.extenders
    p.fortios_monitor = p.normalized == "fortinet" and p.query in p.queries.monitor
    p.empty_allowed = p.fortios_monitor or p.entry is not None and p.entry.empty_allowed
    p.sequence = is_read_sequence(p.normalized, p.query)
    p.adc_interface_read = p.normalized == "fortiadc" and p.query in p.queries.interfaces
    p.adc_summary = p.normalized == "fortiadc" and p.query == "interface_summary"
    p.prompt = p.entry is not None and p.entry.pty
    p.transport = _engine._TRANSPORT_PTY if p.prompt or (p.sequence and not p.adc_summary) else _engine._SSH_TRANSPORTS[p.normalized]
    p.output_filter = {}
    if p.sequence:
        _, p.commands, p.output_filter = render_read_sequence(p.normalized, p.query, p.parameters, _engine._read_inventory(p.auth))
    p.pagination_source = "fresh"
    p.identity_response = None
    # The QFP parser classifies a blank capture as incomplete.
    p.empty_allowed = p.empty_allowed or p.qfp_read
    p.exos_log = p.normalized == "exos" and p.query == plugin_host.xt_layer("read.query_catalog.extreme").LOG_HISTORY
    p.exos_buffer_log = p.normalized == "exos" and p.query in _engine._EXOS_LOG_QUERIES
    p.exos_management = p.normalized == "exos" and p.query in {"management", "snmp_targets"}
    p.management_complete = False
    p.ios_management_refusal = None
    p.xe_source_privileged = False
    p.labels = {}
    p.junos_labels = {}
    p.eos_log_metadata = None
    p.stderr_failure = None
    p.ruckus_config_refused = False
    p.ruckus_wifi = None
    p.exos_log_refused = False
    p.verified_device = None
    return p


def _page_continuation(p):
    if not _named_snapshot(p.content_sha256):
        raise _engine._pagination_refused(_engine._SSH_SNAPSHOT_UNNAMED)
    cached = _engine._load_continuation((*p.cache_key, p.content_sha256), p.auth, device_log=p.device_log,
                                        known_secrets_only=p.ruckus_settings)
    if cached is None:
        raise _engine._pagination_refused(_engine._SSH_SNAPSHOT_EXPIRED)
    p.rc, p.cleaned = cached
    with _engine._SSH_CACHE_LOCK:
        capture = _engine._SSH_PAGE_CACHE.get((*p.cache_key, p.content_sha256))
        if capture is not None:
            p.identity_response, cached_labels, p.eos_log_metadata = capture[4:]
            p.labels = dict(cached_labels or {})
            p.management_complete = p.labels.pop("_management_complete", False)
            p.ruckus_wifi = p.labels.pop("_ruckus_wifi", None)
            if step := _family_step(p.normalized, "continuation"):
                step(p)
    p.pagination_source = "cached"


def _page_read(p):
    try:
        membership = _engine._membership_commands(p.auth, p.normalized, p.query, None) if p.query == "lldp_details" else ()
        with _engine._scope_capture(membership) as p.holder:
            if step := _family_step(p.normalized, "prepare"):
                step(p)
            try:
                if p.adc_summary:
                    p.rc, p.output, failed_command = _engine._verified_fortiadc_interface_summary(p.auth, p.commands)
                    if failed_command is not None:
                        p.command = failed_command
                else:
                    p.rc, p.output = (_engine._verified_sequence(p.auth, p.normalized, p.commands) if p.sequence
                                      else _engine._verified_read(p.auth, p.normalized, p.command, p.prompt))
                if step := _family_step(p.normalized, "after_command"):
                    step(p)
            finally:
                _page_firmware(p)
    except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport,
            "error_code": exc.code, "error": str(exc), **p.labels,
            **({"status": "incomplete", "complete": False} if exc.code == "vdom_operational_scope_unverified" else {}),
        }
    except _engine._ProductIdentityError as exc:
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": exc.rc,
            "error_code": "product_identity", "error": str(exc),
            **({"complete": False} if p.adc_interface_read or p.xe_probe or p.xe_logs_or_details or p.nxos_operational or p.exos_log else {}),
            **({"reason": exc.reason} if p.normalized in normalization.IDENTITY_PROFILES
               or exc.reason == "identity_refused" else {}),
        }
    except _engine._NxosTraceTimeout as exc:
        hops = "".join(line for line in exc.output.decode("utf-8", "replace").splitlines(keepends=True)
                       if line.endswith("\n") and re.match(r"[ \t]*(?:[1-9]|[12][0-9]|30)[ \t]+", line))
        p.cleaned = _engine._redact_output(hops, p.auth)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
            "transport": p.transport, "status": "timeout", "complete": False, **p.labels,
            **_engine._transport_failure("timeout", p.auth),
            "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"],
        }
    except Exception as exc:
        return _page_read_failed(p, exc)


def _page_firmware(p):
    """What the read proved about the device. It runs even when the read failed."""
    if step := _family_step(p.normalized, "firmware"):
        step(p)
    p.verified_device = p.holder.get("device_identity")
    p.read_scope = {"scope": p.holder.get("scope")}


def _page_read_failed(p, exc):
    status = _engine._transport_status(exc) if p.normalized in normalization.IDENTITY_PROFILES else None
    failure = _engine._read_failure(exc, p.auth)
    if step := _family_step(p.normalized, "read_failed"):
        status = step(p, status, failure)
    return {
        "ok": False, "target": p.auth.alias, "platform": p.normalized,
        "query": p.query, "transport": p.transport, **failure,
        **({"complete": False} if p.adc_interface_read or p.xe_probe or p.xe_logs_or_details or p.nxos_operational or p.exos_log else {}),
        **(p.labels if p.xe_probe or p.xe_logs_or_details else {}),
        **({"status": status} if status else {}),
        **({"status": "incomplete", "complete": False} if p.extender else {}),
    }


def _page_vendor_text(p):
    """The vendor's own repair and masking of the text, before the common masking."""
    if p.holder.get("journal_denied"):
        # Exit status 0 and "-- No entries --" do not prove an empty log: the account cannot see its messages.
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc, "status": "permission_denied", "complete": False,
            "error_code": "permission_denied",
            "error": plugin_host.lx_layer("read.read_policy_linux").JOURNAL_DENIED_ERROR,
        }
    if p.empty_allowed and p.holder.get("unexpected_stderr") and (not p.xe_log or not p.output.strip()):
        p.stderr_failure = {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc, "status": "unparsed",
            "error_code": "device_cli_error", "error": _EMPTY_READ_STDERR_ERROR,
            **(p.labels if p.ios_qos_nat_vpn else {}),
            **({"complete": False} if p.xe_logs_or_details or p.nxos_operational or p.exos_log else {}),
        }
    if (step := _family_step(p.normalized, "vendor_text")) and (answer := step(p)) is not None:
        return answer
    p.community_secrets = set()
    if (step := _family_step(p.normalized, "vendor_secrets")) and (answer := step(p)) is not None:
        return answer


def _page_mask(p):
    p.cleaned = None  # a family that classifies its text itself sets it here
    if (step := _family_step(p.normalized, "classified_text")) and (answer := step(p)) is not None:
        return answer
    if p.cleaned is None and p.device_log:
        p.cleaned = redact_device_log(p.output, _engine._redaction_secret_forms(p.auth), platform=p.normalized)
        p.cleaned = login_pseudonyms.pseudonymize(p.cleaned, p.auth, p.normalized)
        if step := _family_step(p.normalized, "masked_log"):
            step(p)
    elif p.cleaned is None:
        rule = _family_step(p.normalized, "mask")
        p.cleaned = rule(p) if rule else None
        if p.cleaned is None:
            p.cleaned = _engine._redact_output(p.output, p.auth, extra_secrets=p.community_secrets)
    if (step := _family_step(p.normalized, "mask_check")) and (answer := step(p)) is not None:
        return answer


def _page_masked_text(p):
    """The size limit, the log filters and the completeness checks, all on masked text."""
    if len(p.cleaned.encode("utf-8")) > _engine._SSH_CAPTURE_MAX_BYTES:
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error": "SSH output exceeds the 2000000-byte safety cap",
            **({"complete": False} if p.adc_interface_read or p.xe_logs_or_details or p.nxos_operational or p.exos_log else {}),
            **({"status": "incomplete"} if p.exos_log else {}),
        }
    try:
        p.cleaned = _engine._fortiswitch_configuration_output(p.normalized, p.query, p.parameters, p.cleaned, p.read_scope)
    except plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()) as exc:
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error_code": exc.code, "error": str(exc), **p.labels,
        }
    if (step := _family_step(p.normalized, "masked_text")) and (answer := step(p)) is not None:
        return answer


def _page_refusal(p):
    """A CLI refusal or an empty output. The order of the conditions is part of the behavior."""
    p.management_state = p.labels.pop("_nxos_management_state", None)
    p.snmp_table_masked = p.labels.pop("_snmp_table_masked", False)
    p.empty_output = not p.cleaned.strip()
    p.empty_allowed = plugin_host.ju_page().empty_allowed(p)
    p.mac_filter = None
    p.refused = (p.ruckus_config_refused or p.ios_management_refusal is not None or p.exos_log_refused
                 or _engine._cli_refused(p.normalized, p.cleaned, command=None if p.sequence else p.command))
    traceroute_failed = plugin_host.ju_page()._page_refusal(p)
    if p.output_filter.get("mac_literal") and not p.offset and not p.empty_output and not p.refused:
        p.cleaned, p.mac_filter = plugin_host.family_layer("fortinet", "read.wifi_parsers").filter_events_by_mac(
            p.cleaned, p.output_filter["mac_literal"])
    p.cache_key = (*p.cache_key, hashlib.sha256(p.cleaned.encode("utf-8")).hexdigest())
    if (step := _family_step(p.normalized, "refusal")) and (answer := step(p)) is not None:
        return answer
    p.junos_unavailable = unavailable = plugin_host.ju_page().unavailable(p)
    # These EXOS protocol reads return exactly one newline with status 250 when there is no state.
    p.exos_empty_250 = (
        p.normalized == "exos" and p.rc == 250 and p.cleaned == "\n"
        and p.query in _engine._EXOS_BLANK_STATUS_250_QUERIES and p.empty_allowed
    )
    p.exos_success_250 = p.exos_empty_250 or normalization.exos_exit_250(p.normalized, p.rc, p.cleaned, command=p.command)
    exos_250_error = p.normalized == "exos" and p.rc == 250 and not p.empty_output and not p.exos_success_250
    forwarding_failed = (p.normalized == "cisco_nxos" and p.query == "forwarding_ipv4_route"
                         and (p.rc not in (0, None) or re.search(r"(?m)^\s*Cmd exec error\.[ \t]*$", p.cleaned)))
    partial_forwarding = forwarding_failed and not p.refused and re.search(r"(?m)^IPv4 routes for table ", p.cleaned)
    xe_missing_vrf = (p.xe_probe and (p.parameters or {}).get("vrf") and re.search(
        r"(?m)^vrf " + re.escape(p.parameters["vrf"]) + r" does not exist(?:[ \t]+\^)?[ \t]*$", p.cleaned,
    ))
    xe_invalid_source = p.xe_source_privileged and not xe_missing_vrf
    management_failed = (
        p.nxos_management and (p.rc not in (0, None) or p.management_state in {"permission_denied", "unsupported"})
    ) or (p.ios_management and not p.empty_output and p.rc not in (0, None))
    if (management_failed or forwarding_failed or exos_250_error or traceroute_failed
            or (p.refused and not p.fortinet and not unavailable)):
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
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
            **plugin_host.ar_page()._page_refusal(p, output_status=normalization.output_status),
            **({"complete": False} if p.xe_probe or p.ios_qos_nat_vpn or p.xe_logs_or_details or p.nxos_overlay or p.ios_management or p.nxos_operational else {}),
            **p.labels,
            "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"],
        }
    if (step := _family_step(p.normalized, "probe_result")) and (answer := step(p)) is not None:
        return answer
    if p.empty_output and p.stderr_failure is not None:
        return p.stderr_failure
    if p.empty_output and p.rc not in (0, None) and not p.exos_empty_250 and plugin_host.ju_page().failed_empty(p):
        # empty_allowed means an empty successful read; a failed command without output is not an empty log.
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error_code": "device_cli_error",
            "error": "The device command failed without output; no result was read", **p.labels,
            **({"complete": False} if p.nxos_overlay else {}),
        }
    fortinet_refused = p.normalized in _engine._IDENTITY_PLATFORMS and p.rc == 1
    # Let the overlay adapter report incomplete coverage for blank captures.
    if p.empty_output and not p.empty_allowed and not fortinet_refused and not (p.nxos_overlay or p.c9800_read):
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error_code": "empty",
            "error": "The device returned no output for this query; no result was read", **p.labels,
            **({"complete": False} if p.adc_interface_read or p.xe_probe or p.xe_logs_or_details or p.nxos_overlay or p.nxos_operational else {}),
        }
    if step := _family_step(p.normalized, "identity"):
        step(p)
    if not p.offset and p.normalized in normalization.IDENTITY_PROFILES and p.query == "version":
        p.identity_response = _normalized_identity(p.auth, p.normalized, p.rc, p.cleaned)


def _page_capture_state(p):
    p.page = _page_text(p.cleaned, p.offset, p.max_bytes, whole_lines=True, record_lines=bool(p.fortios_monitor))
    p.capture_state = (normalization.output_status(p.cleaned, rc=0 if p.exos_empty_250 else p.rc,
                                                   profile=p.normalized, command=p.command)
                       if p.normalized in normalization.IDENTITY_PROFILES else None)
    if step := _family_step(p.normalized, "text_state"):
        step(p)
    if (p.ios_management or p.exos_management) and p.capture_state == "ok" and not p.management_complete:
        p.capture_state = "unparsed"
    if p.capture_state == "truncated" or ((p.ios_management or p.exos_management) and p.capture_state == "unparsed"):
        p.page["complete"] = False
    p.nxos_health_details = {}
    p.xe_summary = {}
    if step := _family_step(p.normalized, "capture_state"):
        step(p)


def _page_structured(p):
    p.diagnostics = {}
    p.firmware = {}
    p.nxos_diagnostics = {}
    p.ios_diagnostics = {}
    p.c9800_payload = {}
    p.qfp_payload = {}
    if step := _family_step(p.normalized, "structured"):
        step(p)
    from . import tables
    exos_stack = plugin_host.xt_layer("read.exos_stack")
    # The stack parsers of the read layer scan with the Helper's line scanner and MAC normalization.
    exos_parsers = {
        name: partial(parser, scan=tables.scan,
                      **({"normalize_mac": normalization.normalize_mac} if parser is not exos_stack.slots else {}))
        for name, parser in exos_stack.PARSERS.items()}
    chassis_parsers = {
        **plugin_host.ar_page()._page_structured(tables.scan), "exos": exos_parsers,
        **plugin_host.ju_page()._page_structured(tables.scan),
    }
    p.chassis_payload = {}
    if chassis_parser := chassis_parsers.get(p.normalized, {}).get(p.query):
        p.chassis_payload = _chassis_page(chassis_parser, p.cleaned, p.capture_state, p.page)
    p.ft_payload = {}
    if (step := _family_step(p.normalized, "payload")) and (answer := step(p)) is not None:
        return answer


def _page_response(p):
    overlay_failed = p.nxos_overlay and p.rc not in (0, None)
    result = {
        "ok": not overlay_failed, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
        "transport": p.transport, "rc": p.rc, **p.labels, **p.junos_labels,
        "pagination_source": p.pagination_source, **p.page, **p.ft_payload, **p.c9800_payload,
        **({"redaction_version": plugin_host.ru_layer("read.logs_ruckus").ruckus_profile().REDACTION_VERSION} if p.ruckus_settings else {}),
        **p.qfp_payload, **p.chassis_payload,
        **({"status": p.capture_state} if p.ios_management else {}),
        **({"error_code": "device_cli_error", "error": "The device command exited unsuccessfully",
            "complete": False} if overlay_failed else {}),
        **({"normalized": p.identity_response}
           if p.identity_response is not None and p.query == "version" and plugin_host.ju_page().include_identity(p) else {}),
        **({"_warnings": (["exit_status_250"] if p.exos_success_250 else [])
                          + (["snmp_community_table_unrecognized"] if p.snmp_table_masked else [])}
           if p.exos_success_250 or p.snmp_table_masked else {}),
        **({"status": p.management_state} if p.nxos_management else {}),
        **({"_capture_state": p.capture_state} if p.normalized in normalization.IDENTITY_PROFILES else {}),
        **({"vpc": vpc_summarize(p.cleaned, p.capture_state)} if p.normalized == "cisco_nxos" and p.query == "vpc_status" else {}),
        **({"traceroute": p.trace_summary} if p.trace_summary is not None else {}),
        **plugin_host.ar_page()._page_response(p),
        **plugin_host.xt_layer("read.switch_mlag_exos").payload(p.normalized, p.query, p.cleaned, p.capture_state),
        **(_engine._ruckus_ssh()._ruckus_wifi_payload(p.auth, p.query, p.cleaned, services=_engine._RUCKUS)
           if p.ruckus_wifi is None and p.normalized == "ruckus_unleashed" and p.query in _engine._ruckus_parse().RUCKUS_PARSERS else {}),
        **_engine._nxos_ports_read(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state, p.rc, p.verified_device),
        **_optics_payload(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state),
        **plugin_host.ju_page()._page_response(p, _number=optics._number),
        **(_engine._ios_routing_read(p.query, p.cleaned, p.parameters, p.capture_state, p.normalized)
           if p.normalized in {"cisco_ios", "cisco_xe"} and not p.xe_probe else {}),
        **(_engine._ios_xe_probe_result(p.query, p.cleaned, p.parameters, p.capture_state) if p.xe_probe else {}),
        **(_engine._ios_ports_read(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state, (p.identity_response or {}).get("os_version"))
           if p.normalized in ("cisco_ios", "cisco_xe") else {}),
        **p.diagnostics,
        **p.nxos_diagnostics,
        **p.nxos_health_details,
        **p.ios_diagnostics,
        **p.xe_summary,
        **p.firmware,
    }
    if step := _family_step(p.normalized, "response"):
        step(p, result)
    if (p.stderr_failure is not None
            and result.get("normalized", {}).get("status", p.chassis_payload.get("status", p.capture_state)) == "empty"):
        return p.stderr_failure
    if p.page["next_offset"] is not None:
        if p.offset == 0:
            cache_labels = {**p.labels, **p.junos_labels}
            if p.ios_management or p.exos_management:
                cache_labels["_management_complete"] = p.management_complete
            if step := _family_step(p.normalized, "cache_labels"):
                step(p, cache_labels)
            _engine._store_cached_ssh_output(p.cache_key, p.rc, p.cleaned, p.auth.redaction_secrets, normalized=p.identity_response,
                                             labels=cache_labels, eos_log_metadata=p.eos_log_metadata)
    else:
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
    return result


_FRESH_STEPS = (_page_read, _page_vendor_text, _page_mask, _page_masked_text)
_PAGE_STEPS = (_page_refusal, _page_capture_state, _page_structured)


def _optics_payload(platform, query, text, parameters, capture_state):
    from . import optics
    return optics_payload(optics.payload(platform, query, text, parameters), capture_state)


def _normalized_identity(auth, profile, rc, output):
    command = _engine.READ_QUERIES[profile]["version"].command
    warnings = ["exit_status_250"] if normalization.exos_exit_250(profile, rc, output, command=command) else []
    sources = [normalization.source_record("version", output, normalization.output_status(output, rc=rc, profile=profile, command=command))]
    try:
        record = normalization.parse_identity(profile, output, warnings)
    except normalization.IdentityError as exc:
        return normalization.response_envelope(profile, "unparsed", sources, warnings=[exc.reason])
    for query in normalization.identity_supplements(profile):
        if query not in auth.enabled_queries:
            # Only queries the operator enabled for this target are ever run.
            warnings.append("identity_source_" + query + "_not_enabled")
            continue
        try:
            code, raw = _engine.read_from_device(auth, profile, _engine.READ_QUERIES[profile][query].command)
            clean = _engine._redact_output(raw, auth)
            source_state = normalization.output_status(clean, rc=code, truncated=len(clean.encode("utf-8")) > _engine._SSH_CAPTURE_MAX_BYTES, profile=profile, command=_engine.READ_QUERIES[profile][query].command)
            sources.append(normalization.source_record(query, clean, source_state))
            if source_state == "ok":
                normalization.supplement_identity(record, query, clean)
            else:
                warnings.append("identity_source_" + query + "_" + source_state)
        except normalization.IdentityError:
            warnings.append("identity_source_" + query + "_ambiguous")
        except Exception as exc:
            source_state = _engine._transport_status(exc)
            sources.append(normalization.source_record(query, "", source_state))
            warnings.append("identity_source_" + query + "_" + source_state)
    missing = [field for field in normalization.IDENTITY_FIELDS if record[field] is None]
    warnings.extend("identity_missing_" + field for field in missing)
    # A failed supplement is reported in sources[].status and warnings; it never
    # overwrites the state of the successful version read.
    return normalization.response_envelope(profile, "unparsed" if missing else "ok", sources, identity=record, warnings=warnings)


@_audit_device_call
def ssh_read(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None,
    offset: int, max_bytes: int, content_sha256: str | None = None,
) -> dict[str, Any]:
    from .read_policy import is_private_table_query
    profile = _engine.normalize_platform(platform)
    if profile in _page_standalone_reads():
        token = _engine._SSH_READ_DEADLINE.set(_engine.time.monotonic() + _engine._SSH_READ_CALL_SECONDS)
        try:
            return _page_standalone_reads()[profile](auth, query, parameters, offset, max_bytes, content_sha256)
        finally:
            _engine._SSH_READ_DEADLINE.reset(token)
    if is_private_table_query(_engine.normalize_platform(platform), query):
        raise _engine.PolicyScopeError("the query is reserved for its qualified normalized table")
    if (step := _family_step(profile, "composed_read")) and (
            answer := step(auth, platform, query, parameters, offset, max_bytes, content_sha256)) is not None:
        return answer
    token = _engine._SSH_READ_DEADLINE.set(_engine.time.monotonic() + _engine._SSH_READ_CALL_SECONDS)
    try:
        result = _engine._ssh_read(auth, platform, query, parameters, offset, max_bytes, content_sha256)
    finally:
        _engine._SSH_READ_DEADLINE.reset(token)
    if step := _family_step(profile, "statistics"):
        result = step(platform, query, parameters, offset, result)
    capture_state = result.pop("_capture_state", None)
    exit_warnings = result.pop("_warnings", [])
    if result["platform"] not in normalization.IDENTITY_PROFILES:
        return result
    if "normalized" not in result:
        body = result.get("untrusted_device_output", "")
        if result.get("status") in normalization.RESULT_STATES:
            state = result["status"]
        elif result.get("reason", "").startswith("identity_"):
            reason = result["reason"].removeprefix("identity_")
            state = reason if reason in normalization.RESULT_STATES else "unparsed"
        elif "error_code" not in result and not result["ok"]:
            state = "timeout" if "timed out" in result.get("error", "").lower() or "timeout" in result.get("error", "").lower() else "truncated" if "safety cap" in result.get("error", "") else "transport_error"
        else:
            # The state describes the whole capture, not the returned page.
            state = capture_state or normalization.output_status(body, rc=result.get("rc"), profile=result["platform"],
                                                                  command=_engine.READ_QUERIES[result["platform"]][query].command.format_map(parameters or {}))
            if result.get("error_code") == "empty":
                state = "empty"
            elif (step := _family_step(result["platform"], "answered")) and step(result, state, body):
                state = "unparsed"
            elif not result["ok"] and state == "ok":
                state = "unparsed"
            elif result["ok"] and state == "ok":
                state = "unparsed"  # Raw catalogue output has no structured adapter yet.
        result["normalized"] = normalization.response_envelope(
            result["platform"], state,
            [normalization.source_record(query, body, state)] if body else [],
            warnings=([result["reason"]] if result.get("reason") else []) + exit_warnings,
            identity_coverage=query == "version",
        )
        if result["ok"] and state == "empty" and result["platform"] in _page_empty_records():
            result["normalized"]["records"] = []
    elif exit_warnings:
        result["normalized"]["warnings"].extend(exit_warnings)
    if result.get("content_sha256") and result["normalized"]["identity"] is None and result["normalized"]["sources"]:
        result["normalized"]["sources"][0]["content_sha256"] = result["content_sha256"]
    result["status"] = result["normalized"]["status"]
    if step := _family_step(result["platform"], "reply_state"):
        step(query, offset, result)
    return result


def ssh_read_capture(
    auth: TargetAuth, platform: str, query: str, parameters: dict[str, str] | None, content_sha256: str,
) -> str | None:
    """The whole stored text of a paged ssh_read result, rechecked as for a continuation page; None when expired."""
    if not _named_snapshot(content_sha256):
        return None
    key = (*_engine._ssh_read_state(auth, platform, query, parameters)[2], content_sha256)
    cached = _engine._load_continuation(key, auth, device_log=is_log_query(_engine.normalize_platform(platform), query),
                                known_secrets_only=_engine._label_preserving_ssh_read(platform, query))
    return None if cached is None else cached[1]


__getattr__ = deferred.attributes(
    __name__, _FAMILIES=_page_families, _EMPTY_RECORDS=_page_empty_records, _STANDALONE_READS=_page_standalone_reads)
