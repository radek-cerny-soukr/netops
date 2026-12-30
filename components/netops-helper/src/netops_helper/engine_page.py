"""The SSH read pages of the Helper engine: ssh_read and ssh_read_capture.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from functools import partial, wraps
import hashlib
from types import SimpleNamespace
from typing import Any, Callable

from netops_core.pages import named_snapshot as _named_snapshot, page_text as _page_text
from netops_core.read.capture import chassis_page as _chassis_page, optics_payload
from netops_core.transport_read import EMPTY_READ_STDERR_ERROR as _EMPTY_READ_STDERR_ERROR

from . import engine as _engine
from . import deferred, optics, plugin_host
from . import derived_visibility
from .auth import TargetAuth
from . import login_pseudonyms, normalization
from .device_logs import is_log_query
from .sanitize import _mask_log_values, redact_device_log
from . import wifi_parse

_audit_device_call = _engine._audit_device_call
_cs_page = plugin_host.cs_page
_page_xt = deferred.once(lambda: plugin_host.xt_layer("read.page_exos"))
_page_ft = deferred.once(lambda: plugin_host.family_layer("fortinet", "read.page_fortinet"))
_page_lx = deferred.once(lambda: plugin_host.lx_layer("read.page_linux"))
_page_ru = deferred.once(lambda: plugin_host.ru_layer("read.page_ruckus"))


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
    return (*_cs_page().engine_page___page_families(), *plugin_host.ar_page()._FAMILIES, _page_xt(), _page_ft(),
            *plugin_host.ju_page()._FAMILIES, _page_lx(), _page_ru())


# What only Cisco or Junos sets in its `query_flags`; the common steps ask about it for every platform.
@deferred.once
def _page_flags():
    return (*_cs_page().engine_page___FAMILY_FLAGS, "junos_security", "junos_platform", "junos_els_redundancy")


# The platforms whose empty answer is an empty list of records.
@deferred.once
def _page_empty_records():
    return frozenset().union(_cs_page().engine_page___page_empty_records(),
                             *(getattr(family, "EMPTY_RECORDS_PLATFORMS", ()) for family in _page_families()[1:]))


# The platforms whose family reads a page by itself, without the common steps.
@deferred.once
def _page_standalone_reads():
    fabric = plugin_host.xt_layer("read.page_fabric_engine")
    wireless = _page_ru()

    def zoneflex(*args):
        return _engine._ruckus_ssh()._zoneflex_ssh_read(*args, services=_engine._RUCKUS)

    def acli(*args):
        return _engine._fabric_engine_ssh_read(*args)

    def bind(step, reader):
        @wraps(step)
        def run(*args):
            return step(partial(reader, *args))
        return run

    return {
        **dict.fromkeys(fabric.STANDALONE_PLATFORMS, bind(fabric.standalone_read, acli)),
        **dict.fromkeys(wireless.STANDALONE_PLATFORMS, bind(wireless.standalone_read, zoneflex)),
    }


def _page_route(p):
    from . import tables
    return tables.parse(p.normalized, "route", p.query, p.cleaned, rc=p.rc, command=p.command)


def _page_ft_step(step, name):
    """Bind only the operation needed at this point of the read."""
    if name == "query_flags":
        return lambda p: step(p, queries=lambda: plugin_host.capability("ssh_page.queries", p.normalized))
    if name == "prepare":
        return lambda p: step(p,
                              capture_flags=lambda **fields: _engine._ft_call("ssh_page.capture_flags", p.auth, p.normalized, **fields))
    if name == "read_command":
        return lambda p: step(p, summary=lambda: _engine._verified_fortiadc_interface_summary(p.auth, p.commands))
    if name == "after_command":
        return lambda p: step(p, services=plugin_host.page_services(p), capture=_engine._scope_capture,
                              samples=lambda: _engine._fortigate_interface_samples(p.auth))
    if name == "firmware":
        return lambda p: step(p,
                              labels=lambda **fields: _engine._ft_call("ssh_page.labels", p.auth, p.normalized, **fields))
    if name == "vendor_text":
        return lambda p: step(p, services=plugin_host.page_services(p),
                              page=lambda **fields: _engine._ft_call("ssh_page.page", p.auth, p.normalized, **fields))
    if name == "refusal":
        return lambda p: step(p, services=plugin_host.page_services(p),
                              check=lambda **fields: _engine._ft_call("ssh_page.refusal", p.auth, p.normalized, **fields))
    if name == "payload":
        return lambda p: step(
            p, services=plugin_host.page_services(p), has_wifi=lambda: p.query in wifi_parse.PARSERS,
            wifi_payload=lambda: _engine._wifi_payload(p.auth, p.query, p.cleaned, p.mac_filter, p.output_filter.get("mac_literal")),
            table_parser=lambda: _engine._ft_page_parsers().get(p.query),
            project=lambda **fields: _engine._ft_call("ssh_page.payload", p.auth, p.normalized, **fields))
    if name == "composed_read":
        return lambda auth, platform, query, *args: step(
            platform, query, inventory=lambda: _engine._adc_certificate_inventory(auth, platform, query, *args))
    if name == "statistics":
        return partial(step, parse=lambda request: plugin_host.plugin_call(
            "fortiadc_catalogue.ssh_statistics", "fortiadc", request))
    return step


def _page_ru_wifi(p):
    return _engine._ruckus_ssh()._ruckus_wifi_payload(p.auth, p.query, p.cleaned, services=_engine._RUCKUS)


def _page_ru_step(step, name):
    if name == "vendor_text":
        from .sanitize import ruckus_config_allowlist
        return lambda p: step(p, services=plugin_host.page_services(p),
                              allowlist=lambda text: ruckus_config_allowlist(text, _engine._redaction_secret_forms(p.auth)),
                              redact_read=lambda text: _engine._redact_ruckus_read(p.auth, p.query, text))
    if name == "mask":
        return lambda p: step(p, services=plugin_host.page_services(p))
    if name == "masked_text":
        return lambda p: step(p, wifi_payload=lambda: _page_ru_wifi(p))
    if name == "refused_text":
        return lambda p: step(p, missing=lambda text: _engine._ruckus_parse().RUCKUS_NOT_FOUND.search(text))
    if name == "identity":
        return lambda p: step(
            p, parse_identity=lambda text: _engine._ruckus_parse().ruckus_identity(text),
            firmware_identity=lambda: _engine._ruckus_ssh().firmware_identity(p.auth, services=_engine._RUCKUS),
            firmware_fields=lambda *found: _engine._ruckus_ssh()._ruckus_firmware_fields(p.auth, *found, services=_engine._RUCKUS))
    if name == "response":
        from .proxy_sanitize import sanitize_object
        return lambda p, result: step(
            p, result, sanitize_object=lambda obj: sanitize_object(obj, _engine._redaction_secret_forms(p.auth)))
    return step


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
    if family in _cs_page().engine_page___page_families():
        return _cs_page().engine_page___family_step(
            platform, name, services=plugin_host.cs_bindings, host=plugin_host.host)
    step = getattr(family, name, None)
    if step is None:
        return None
    if family is _page_ft():
        return _page_ft_step(step, name)
    if family is _page_ru():
        return _page_ru_step(step, name)
    if family is _page_xt():
        if name == "vendor_text":
            return lambda p: step(p, services=plugin_host.page_services(p), mask_log_values=_mask_log_values)
        if name == "response":
            return lambda p, result: step(p, result, parse_route=lambda: _page_route(p))
    return step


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
    vars(p).update(dict.fromkeys(_page_flags(), False))
    if step := _family_step(p.normalized, "query_flags"):
        step(p)
    p.empty_allowed = _page_ft()._monitor(p) or p.entry is not None and p.entry.empty_allowed
    p.sequence = is_read_sequence(p.normalized, p.query)
    p.prompt = p.entry is not None and p.entry.pty
    use_pty = p.prompt or (p.sequence and not _page_ft()._summary(p))
    p.transport = _engine._TRANSPORT_PTY if use_pty else _engine._SSH_TRANSPORTS[p.normalized]
    p.output_filter = {}
    if p.sequence:
        _, p.commands, p.output_filter = render_read_sequence(p.normalized, p.query, p.parameters, _engine._read_inventory(p.auth))
    p.pagination_source = "fresh"
    p.identity_response = None
    _cs_page().engine_page___page_query(auth, platform, query, parameters, offset, max_bytes, content_sha256, p=p)
    _page_xt()._query_flags(p)
    p.management_complete = False
    _cs_page().initialize_query(p)
    p.labels = {}
    p.junos_labels = {}
    p.eos_log_metadata = None
    p.stderr_failure = None
    p.ruckus_config_refused = False
    p.ruckus_wifi = None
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


def _page_incomplete(p):
    return _page_ft()._interface(p) or _cs_page().engine_page___page_read(p) or _page_xt()._log(p)


def _page_read(p):
    try:
        membership = _engine._membership_commands(p.auth, p.normalized, p.query, None) if p.query == "lldp_details" else ()
        with _engine._scope_capture(membership) as p.holder:
            if step := _family_step(p.normalized, "prepare"):
                step(p)
            try:
                step = _family_step(p.normalized, "read_command")
                if step is None or not step(p):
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
            **_page_ft()._scope_failure(exc.code),
        }
    except _engine._ProductIdentityError as exc:
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": exc.rc,
            "error_code": "product_identity", "error": str(exc),
            **({"complete": False} if _page_incomplete(p) else {}),
            **({"reason": exc.reason} if p.normalized in normalization.IDENTITY_PROFILES
               or exc.reason == "identity_refused" else {}),
        }
    except _engine._NxosTraceTimeout as exc:
        return _cs_page().trace_failure(p, exc, _redact_output=_engine._redact_output,
                                        _transport_failure=_engine._transport_failure)
    except Exception as exc:
        return _page_read_failed(p, exc)


def _page_firmware(p):
    """What the read proved about the device. It runs even when the read failed."""
    if step := _family_step(p.normalized, "firmware"):
        _cs_page().engine_page___page_firmware(p, step=step)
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
        **({"complete": False} if _page_incomplete(p) else {}),
        **_cs_page().engine_page___page_read_failed(p, exc),
        **({"status": status} if status else {}),
        **_page_ft()._transport_failure(p),
    }


def _page_vendor_text(p):
    """The vendor's own repair and masking of the text, before the common masking."""
    if (answer := _page_lx()._journal_failure(p)) is not None:
        return answer
    if p.empty_allowed and p.holder.get("unexpected_stderr") and _cs_page().engine_page___page_vendor_text(p):
        p.stderr_failure = {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc, "status": "unparsed",
            "error_code": "device_cli_error", "error": _EMPTY_READ_STDERR_ERROR,
            **_cs_page().stderr_labels(p),
            **({"complete": False} if _cs_page().engine_page___page_masked_text(p) or _page_xt()._log(p) else {}),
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
        p.cleaned = _cs_page().engine_page___page_mask(p, rule=rule)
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
            **({"complete": False} if _page_ft()._interface(p) or _cs_page().engine_page___page_masked_text(p) or _page_xt()._log(p) else {}),
            **_page_xt()._limit_status(p),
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
    page = _cs_page()
    page.pop_management(p)
    p.empty_output = not p.cleaned.strip()
    p.empty_allowed = plugin_host.ju_page().empty_allowed(p)
    p.mac_filter = None
    p.refused = (_page_ru()._config_refused(p) or page.management_refused(p) or _page_xt()._log_refused(p)
                 or _engine._cli_refused(p.normalized, p.cleaned, command=None if p.sequence else p.command))
    traceroute_failed = plugin_host.ju_page()._page_refusal(p)
    _page_ft()._filter_events(p, by_mac=lambda text, mac: plugin_host.family_layer(
        "fortinet", "read.wifi_parsers").filter_events_by_mac(text, mac))
    p.cache_key = (*p.cache_key, hashlib.sha256(p.cleaned.encode("utf-8")).hexdigest())
    if (step := _family_step(p.normalized, "refusal")) and (answer := step(p)) is not None:
        return answer
    refused = plugin_host.ju_page().refused(p)
    exit_failed = _page_xt()._exit_failed(p, exit_250=normalization.exos_exit_250)
    failures = page.engine_page___page_refusal(p)
    management_failed, forwarding_failed = failures[:2]
    if (management_failed or forwarding_failed or exit_failed or traceroute_failed
            or (refused and not _page_ft()._handles_refusal(p))):
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            **page.refusal_fields(p, *failures, traceroute_failed, _family_step=_family_step),
            **plugin_host.ar_page()._page_refusal(p, output_status=normalization.output_status),
            **({"complete": False} if page.incomplete_refusal(p) else {}),
            **p.labels,
            "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"],
        }
    if (step := _family_step(p.normalized, "probe_result")) and (answer := step(p)) is not None:
        return answer
    if p.empty_output and p.stderr_failure is not None:
        return p.stderr_failure
    if p.empty_output and _page_xt()._capture_rc(p) not in (0, None) and plugin_host.ju_page().failed_empty(p):
        # empty_allowed means an empty successful read; a failed command without output is not an empty log.
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error_code": "device_cli_error",
            "error": "The device command failed without output; no result was read", **p.labels,
            **({"complete": False} if page.overlay(p) else {}),
        }
    # Let the overlay adapter report incomplete coverage for blank captures.
    if p.empty_output and not p.empty_allowed and not _page_ft()._refused_empty(p) and not page.classify_empty(p):
        with _engine._SSH_CACHE_LOCK:
            _engine._SSH_PAGE_CACHE.pop(p.cache_key, None)
        return {
            "ok": False, "target": p.auth.alias, "platform": p.normalized,
            "query": p.query, "transport": p.transport, "rc": p.rc,
            "error_code": "empty",
            "error": "The device returned no output for this query; no result was read", **p.labels,
            **({"complete": False} if _page_ft()._interface(p) or page.incomplete_empty(p) else {}),
        }
    if step := _family_step(p.normalized, "identity"):
        step(p)
    if not p.offset and p.normalized in normalization.IDENTITY_PROFILES and p.query == "version":
        p.identity_response = _normalized_identity(p.auth, p.normalized, p.rc, p.cleaned)


def _page_capture_state(p):
    p.page = _page_text(p.cleaned, p.offset, p.max_bytes, whole_lines=True, record_lines=bool(_page_ft()._monitor(p)))
    p.capture_state = (normalization.output_status(p.cleaned, rc=_page_xt()._capture_rc(p),
                                                   profile=p.normalized, command=p.command)
                       if p.normalized in normalization.IDENTITY_PROFILES else None)
    if step := _family_step(p.normalized, "text_state"):
        step(p)
    _cs_page().management_state(p)
    _page_xt()._management_state(p)
    if p.capture_state == "truncated":
        p.page["complete"] = False
    _cs_page().engine_page___page_capture_state(p)
    if step := _family_step(p.normalized, "capture_state"):
        step(p)


def _page_structured(p):
    p.diagnostics = {}
    p.firmware = {}
    _cs_page().engine_page___page_structured(p)
    if step := _family_step(p.normalized, "structured"):
        step(p)
    from . import tables
    chassis_parsers = {
        **plugin_host.ar_page()._page_structured(tables.scan),
        **_page_xt()._page_structured(tables.scan, normalization.normalize_mac),
        **plugin_host.ju_page()._page_structured(tables.scan),
    }
    p.chassis_payload = {}
    if chassis_parser := chassis_parsers.get(p.normalized, {}).get(p.query):
        p.chassis_payload = _chassis_page(chassis_parser, p.cleaned, p.capture_state, p.page)
    p.ft_payload = {}
    if (step := _family_step(p.normalized, "payload")) and (answer := step(p)) is not None:
        return answer


def _page_response(p):
    page = _cs_page()
    overlay_failed = page.engine_page___page_response(p)
    result = {
        "ok": not overlay_failed, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
        "transport": p.transport, "rc": p.rc, **p.labels, **p.junos_labels,
        "pagination_source": p.pagination_source, **p.page, **p.ft_payload, **page.controller_payload(p),
        **_page_ru()._settings_fields(p),
        **page.processor_payload(p), **p.chassis_payload,
        **page.response_status(p, overlay_failed),
        **({"normalized": p.identity_response}
           if p.identity_response is not None and p.query == "version" and plugin_host.ju_page().include_identity(p) else {}),
        **page.response_warnings(p, _page_xt()._exit_warnings(p)),
        **({"_capture_state": p.capture_state} if p.normalized in normalization.IDENTITY_PROFILES else {}),
        **page.response_vpc(p),
        **({"traceroute": p.trace_summary} if p.trace_summary is not None else {}),
        **plugin_host.ar_page()._page_response(p),
        **plugin_host.xt_layer("read.switch_mlag_exos").payload(p.normalized, p.query, p.cleaned, p.capture_state),
        **_page_ru()._wifi_fields(p, parsers=lambda: _engine._ruckus_parse().RUCKUS_PARSERS,
                                wifi_payload=lambda: _page_ru_wifi(p)),
        **page.response_ports(p, ports=_engine._nxos_ports_read),
        **_optics_payload(p.normalized, p.query, p.cleaned, p.parameters, p.capture_state),
        **plugin_host.ju_page()._page_response(p, _number=optics._number),
        **page.response_routing(p, routing=lambda *args: _engine._ios_routing_read(*args),
                                probe=lambda *args: _engine._ios_xe_probe_result(*args)),
        **page.response_interfaces(p, ports=lambda *args: _engine._ios_ports_read(*args)),
        **p.diagnostics,
        **page.response_diagnostics(p),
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
            page.management_labels(p, cache_labels)
            _page_xt()._management_labels(p, cache_labels)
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
        _cs_page().engine_page__ssh_read(
            auth, platform, query, parameters, offset, max_bytes, content_sha256, result=result, step=step)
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
    __name__, _FAMILY_FLAGS=_page_flags,
    _FAMILIES=_page_families, _EMPTY_RECORDS=_page_empty_records, _STANDALONE_READS=_page_standalone_reads)
