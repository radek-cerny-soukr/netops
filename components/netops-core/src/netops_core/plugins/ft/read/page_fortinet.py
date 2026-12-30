"""FortiOS and FortiADC SSH page rules. The role binds each operation to the current request."""

from __future__ import annotations

from contextvars import ContextVar
import json

from netops_core.pages import page_text as _page_text

from . import dhcp_capacity
from .commands import _DHCP_SOURCES, _DHCP_USAGE
from .query_catalog.fortinet import QUERIES

CALL_SECONDS = 55
CLEANUP_SECONDS = 3
CAPACITY_READER = ContextVar("fortios_capacity_reader", default=None)
PLATFORMS = frozenset({"fortinet", "fortiadc"})


def query_flags(p, *, queries):
    if p.normalized == "fortinet" and p.query == _DHCP_USAGE:
        for name in _DHCP_SOURCES:
            p.auth.require_ssh_query(p.normalized, name)
    p.queries = queries()
    p.extender = p.normalized == "fortinet" and p.query in p.queries.extenders
    p.fortios_monitor = p.normalized == "fortinet" and (p.query in p.queries.monitor or p.query == _DHCP_USAGE)
    p.adc_interface_read = p.normalized == "fortiadc" and p.query in p.queries.interfaces
    p.adc_summary = p.normalized == "fortiadc" and p.query == "interface_summary"


def _monitor(p):
    return p.normalized in PLATFORMS and p.fortios_monitor


def _summary(p):
    return p.normalized in PLATFORMS and p.adc_summary


def _interface(p):
    return p.normalized in PLATFORMS and p.adc_interface_read


def _scope_failure(code):
    return {"status": "incomplete", "complete": False} if code == "vdom_operational_scope_unverified" else {}


def _transport_failure(p):
    return {"status": "incomplete", "complete": False} if p.normalized in PLATFORMS and p.extender else {}


def _filter_events(p, *, by_mac):
    if p.output_filter.get("mac_literal") and not p.offset and not p.empty_output and not p.refused:
        p.cleaned, p.mac_filter = by_mac(p.cleaned, p.output_filter["mac_literal"])


def _handles_refusal(p):
    return p.normalized in PLATFORMS


def _refused_empty(p):
    return _handles_refusal(p) and p.rc == 1


def prepare(p, *, capture_flags):
    if p.normalized == "fortinet":
        p.holder.update(capture_flags(query=p.query))


def _capacity_timeout(target):
    return {"ok": False, "target": target, "platform": "fortinet", "query": _DHCP_USAGE,
            "status": "incomplete", "complete": False, "error_code": "timeout",
            "error": "DHCP range usage deadline elapsed"}


def _capture_capacity(p, *, services, remaining, operation, verified):
    """Run only the two catalogue commands. The audited operation owns one pinned connection."""
    bodies = []
    first = None
    with operation():
        for name in _DHCP_SOURCES:
            remaining()
            command = QUERIES[name].command
            p.rc, text, device_time = verified(command, dhcp_capacity.device_time)
            remaining()
            body = services.strip_controls(text)
            state = services.output_status(body, rc=p.rc, profile=p.normalized, command=command)
            if (p.rc not in (0, None) or p.holder.get("unexpected_stderr") or state not in ("ok", "empty")
                    or services.cli_refused(p.normalized, body, command=command)):
                p.capacity_error = "permission_denied" if state == "permission_denied" else "device_cli_error"
                return
            scope = p.holder.get("scope")
            if not scope or not scope.get("vdom"):
                p.capacity_error = "vdom_unverified"
                return
            location = (scope["vdom"], scope["vdom_mode"], p.holder.get("index"))
            if first is not None and location != first:
                p.capacity_error = "vdom_unverified"
                return
            if device_time is None:
                p.capacity_error = "device_time_unverified"
                return
            first = location
            bodies.append(services.redact(body))
    remaining()
    # The last status probe immediately precedes the lease list in the same session.
    rows, complete = dhcp_capacity._project(*bodies, first[0], device_time)
    p.output = "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
    if services.redact(p.output) != p.output:
        p.capacity_error = "redaction_required"
    p.capacity_complete = complete
    remaining()


def read_command(p, *, summary):
    if p.query == _DHCP_USAGE:
        reader = CAPACITY_READER.get()
        p.rc, p.output, p.capacity_error = None, "", None
        if reader is None:
            p.capacity_error = "reader_unavailable"
        else:
            reader(p)
        return True
    if not _summary(p):
        return False
    p.rc, p.output, failed_command = summary()
    if failed_command is not None:
        p.command = failed_command
    return True


def after_command(p, *, services, capture, samples):
    if p.normalized == "fortinet" and p.query == p.queries.interface_list and p.output.strip() and (
            services.output_status(p.output, rc=p.rc, profile=p.normalized, command=p.command) == "ok"):
        with capture():
            p.output += samples()


def firmware(p, *, labels):
    p.labels = labels(query=p.query, identity=p.holder.get("device_identity"),
                      scope=p.holder.get("scope"), index=p.holder.get("index"))


def vendor_text(p, *, services, page):
    if p.query == _DHCP_USAGE:
        if p.capacity_error:
            error = ("System time is missing, unreadable or conflicting in the FortiGate status"
                     if p.capacity_error == "device_time_unverified" else "Could not verify both DHCP sources")
            return {"ok": False, "target": p.auth.alias, "platform": p.normalized, "query": p.query,
                    "transport": p.transport, "rc": p.rc, "status": "incomplete", "complete": False,
                    "error_code": p.capacity_error, "error": error}
        status = "incomplete" if not p.capacity_complete else "ok" if p.output else "empty"
        p.labels.update(status=status, coverage={"complete": p.capacity_complete})
        return
    # FEX is structured only. Never let a raw capture reach the parser or page cache.
    if p.extender:
        p.output = services.redact_log(services.strip_controls(p.output))
    p.output, fields = page(
        platform=p.normalized, query=p.query, text=p.output,
        identity=p.holder.get("fortios_form_identity"), scope=p.holder.get("scope"), index=p.holder.get("index"),
        extras=p.holder.get("extras", ()), unexpected_stderr=p.holder.get("unexpected_stderr", False),
        command=p.command, rc=p.rc, parameters=p.parameters,
        requires_device_permission=p.entry.requires_device_permission if p.entry else None,
        strip_controls=services.strip_controls, cli_refused=services.cli_refused,
        output_status=services.output_status, redact=services.redact, redact_log=services.redact_log)
    if "ok" in fields:
        return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                "rc": p.rc, **p.labels, **(_page_text("", 0, p.max_bytes) if p.extender else {}), **fields}
    p.labels.update(fields)


def masked_text(p):
    if "other_vdom_records" in p.read_scope:
        # Multi-VDOM VLAN projection: only the VLAN interfaces whose own `set vdom` names this VDOM.
        p.labels.update(data_scope="vdom", other_vdom_records=p.read_scope["other_vdom_records"])


def refusal(p, *, services, check):
    failure = check(
        platform=p.normalized, query=p.query, text=p.cleaned,
        command=p.command, rc=p.rc, refused=p.refused, sequence=p.sequence, vdom_mode=p.labels.get("vdom_mode"),
        requires_device_permission=p.entry.requires_device_permission if p.entry else None,
        account_role=p.auth.account_role)
    if failure is not None:
        services.discard()
        return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                "rc": p.rc, **failure, **p.labels,
                "untrusted_device_output": _page_text(p.cleaned, 0, p.max_bytes)["untrusted_device_output"]}


def payload(p, *, services, has_wifi, wifi_payload, table_parser, project):
    if p.query == _DHCP_USAGE:
        rows = [json.loads(line) for line in p.page["untrusted_device_output"].splitlines()]
        p.ft_payload = {_DHCP_USAGE: rows, "complete": p.page["complete"] and p.labels["coverage"]["complete"]}
        return
    wifi = wifi_payload() if p.normalized == "fortinet" and has_wifi() else None
    p.ft_payload = project(
        platform=p.normalized, query=p.query, text=p.cleaned,
        window=p.page, labels=p.labels, parameters=p.parameters, rc=p.rc,
        capture_state=services.output_status(p.cleaned, rc=p.rc, profile=p.normalized, command=p.command),
        table_parser=table_parser(), wifi_payload=wifi)
    if "ok" in p.ft_payload:
        return {"target": p.auth.alias, "platform": p.normalized, "query": p.query, "transport": p.transport,
                "rc": p.rc, **p.ft_payload}


def composed_read(platform, query, *, inventory):
    if platform == "fortiadc" and query == "certificate_inventory":
        return inventory()
    return None


def statistics(platform, query, parameters, offset, result, *, parse):
    if platform == "fortiadc" and query in ("slb_vs_overview", "slb_rs_stat"):
        result = parse(dict(platform=platform, query=query, parameters=parameters, offset=offset, result=result))
    return result
