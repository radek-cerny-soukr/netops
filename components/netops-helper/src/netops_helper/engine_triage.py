"""The diagnostics of the Helper engine: the triage tools and their vantage point.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from contextlib import ExitStack
from contextvars import ContextVar
from datetime import timezone
from types import SimpleNamespace
from typing import Any

from netops_core import api

from . import engine as _engine
from . import deferred, plugin_host
from . import derived_visibility, progress
from .plugin_host import cs_diagnostics as _hdiag
from .auth import TargetAuth
from . import normalization, triage_wifi as _wifi_triage

_audit_device_call = _engine._audit_device_call

# Families declare their own platforms. A diagnostic without a step of its name runs the common course below.
_ft_steps = deferred.once(lambda: plugin_host.family_layer("fortinet", "read.triage_steps"))
_adc_steps = deferred.once(lambda: _ft_steps().FORTIADC)
_role_steps = deferred.once(lambda: {
    **_hdiag().engine_triage___role_steps(),
    **{platform: family for family in (
        plugin_host.ar_page()._TRIAGE_STEPS, _ft_steps(), _adc_steps(),
        plugin_host.ju_page()._TRIAGE_STEPS) for platform in family.PLATFORMS},
})
_PLUGIN_STEPS = {"exos": "read.triage_run_exos", "fabric_engine": "read.triage_run_fabric_engine",
                 "ruckus_unleashed": "read.triage_run_ruckus"}
# Lambdas, because every function defined in a part is a name that engine.py hands out.
_family = lambda platform: (  # noqa: E731
    plugin_host.family_layer(platform, _PLUGIN_STEPS[platform]) if platform in _PLUGIN_STEPS else _role_steps().get(platform))
# The family that serves the diagnostic on this platform, None when the diagnostic refuses the platform.
_serving = lambda platform, tool: (  # noqa: E731
    family if (family := _family(platform)) is not None and platform in family.DIAGNOSTICS.get(tool, ()) else None)


@_audit_device_call
def triage_health_read(auth: TargetAuth, platform: str, query: str,
                       parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _triage_read(auth, platform, query, parameters)


@_audit_device_call
def triage_flow_read(auth: TargetAuth, platform: str, query: str,
                     parameters: dict[str, str] | None = None) -> dict[str, Any]:
    # triage_flow checks its own flow values; the slot kinds are still validated by render_read_query, and the
    # values are added to the inventory for this one read only
    inventory = {name: tuple(values) for name, values in auth.read_inventory.items()}
    for name, slot in _engine.READ_QUERIES[platform][query].slots.items():
        inventory[slot.inventory] = (*inventory.get(slot.inventory, ()), (parameters or {}).get(name, ""))
    return _triage_read(auth, platform, query, parameters, inventory)


@_audit_device_call
def triage_wifi_read(auth: TargetAuth, platform: str, query: str,
                     parameters: dict[str, str] | None = None) -> dict[str, Any]:
    return _triage_read(auth, platform, query, parameters)


# The VDOM scope a FortiOS triage verified from its own system_status read (a holder per triage run).
_TRIAGE_SCOPE = ContextVar("helper_triage_scope", default=None)


def _triage_read(auth: TargetAuth, platform: str, query: str,
                 parameters: dict[str, str] | None = None, inventory: Any = None) -> dict[str, Any]:
    from .read_policy import is_read_sequence, render_read_sequence

    normalized, command, _ = _engine._ssh_read_state(auth, platform, query, parameters, inventory)
    family, sequence = _family(normalized), is_read_sequence(normalized, query)
    # Wi-Fi uses the bounded resolver and shell without changing overview-only output or WTP enrollment.
    budget = _engine._OVERVIEW_BUDGET.get()
    overview = budget is not None and not isinstance(budget, _wifi_triage.ReadBudget)

    def commands():
        return render_read_sequence(normalized, query, parameters, _engine._read_inventory(auth))[1]

    # The state of this read, handed to the steps of the family.
    p = SimpleNamespace(auth=auth, normalized=normalized, query=query, parameters=parameters, command=command,
                        commands=commands, sequence=sequence, holder=_TRIAGE_SCOPE.get())

    def advice():
        messages = plugin_host.capability("fortios_vdom.ADVICE", "fortinet", services=())
        code = plugin_host.capability("fortios_vdom.VDOM_ADMIN_GLOBAL", "fortinet", services=())
        return messages[code]

    def interface_refusal():
        with plugin_host.converting():
            return plugin_host.read_catalogue().adc_interface_exec_refusal(p.command, p.cleaned)

    def diagnostic_step(name, run, *args):
        if name == "prepare":
            return run(
                p, scope_found=lambda **fields: _engine._triage_plan("scope_found", **fields),
                global_context_read=lambda **fields: _engine._triage_plan("global_context_read", **fields),
                membership=lambda: _engine._membership_commands(auth, normalized, query, None),
                admin_refused=lambda **fields: _engine._triage_plan("admin_refused", **fields),
                refused_commands=_engine._vdom_admin_refused_commands,
                vdom_admin_refusal=lambda **fields: _engine._triage_plan("vdom_admin_refusal", **fields), advice=advice)
        if name == "scoped_read":
            return run(p, context_read=lambda **fields: _engine._triage_plan("context_read", **fields),
                       readers=plugin_host.diagnostic_readers(p))
        if name == "refused_result":
            return run(p, *args, result=lambda **fields: _engine._triage_plan("refused_result", **fields))
        if name == "raw_text":
            return run(p, redact_ipsec=lambda **fields: _engine._triage_plan("redact_ipsec", **fields))
        if name == "cli_refusal":
            return run(p, diagnose_refusal=lambda **fields: _engine._triage_plan("diagnose_refusal", **fields))
        if name == "cleaned_text":
            from . import wifi_parse
            return run(p, has_wifi=lambda: query in wifi_parse.PARSERS,
                       filters=lambda: render_read_sequence(normalized, query, parameters, _engine._read_inventory(auth))[2],
                       filter_events_by_mac=lambda text, mac: plugin_host.family_layer(
                           "fortinet", "read.wifi_parsers").filter_events_by_mac(text, mac),
                       outside_overview=lambda: not overview,
                       summarize=lambda text: wifi_parse.summarize(query, text),
                       remember_wtp_ids=lambda serials: _engine._remember_wtp_ids(auth, serials))
        if name == "result_fields":
            return run(p, vdom_owners=lambda **fields: _engine._triage_plan("vdom_owners", **fields),
                       redact=lambda text: _engine._redact_output(text, auth),
                       refused_text=lambda text: _engine._cli_refused(normalized, text),
                       vdom_result_fields=lambda **fields: _engine._triage_plan("vdom_result_fields", **fields))
        raise KeyError(name)

    def step(name, *args):
        run = getattr(family, name, None)
        if run is None:
            return None
        if normalized not in _PLUGIN_STEPS:
            if family is _ft_steps():
                return diagnostic_step(name, run, *args)
            if family is _adc_steps():
                return run(p, diagnose_refused=lambda: _engine._fortiadc_diagnose_refused(p.command, p.cleaned),
                           adc_interface_exec_refusal=interface_refusal)
        return run(_engine, p, *args)

    def refusals():
        if normalized not in _PLUGIN_STEPS and family is _ft_steps():
            return plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
        return family.refusals() if hasattr(family, "refusals") else ()

    refusal = step("prepare")
    if refusal is not None:
        return refusal
    try:
        scoped = step("scoped_read")
        if scoped is not None:
            rc, output = scoped
        elif sequence:
            rc, output = _engine._sequence_read(auth, normalized, commands())
        else:
            rc, output = _engine.read_from_device(auth, normalized, command)
    except refusals() as refused:
        return step("refused_result", refused)
    except Exception as exc:
        code = _engine._transport_cause(exc)
        if code is None:
            return {"ok": False, "platform": normalized, "query": query, "reason": "device_cli_error",
                    "error_code": "ssh_unavailable"}
        return {"ok": False, "platform": normalized, "query": query,
                "reason": "timeout" if code == "timeout" else "transport_error", **_engine._transport_failure(code, auth)}
    p.rc, p.output = rc, output
    if hasattr(family, "raw_text"):
        output = step("raw_text")
    p.cleaned = cleaned = _engine._redact_output(output, auth)
    if len(cleaned.encode("utf-8")) > _engine._SSH_CAPTURE_MAX_BYTES:
        return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "truncated"}
    # The overview adapter may recognize an exact, measured device answer (feature absent or not
    # configured) in a refused capture; other triage results keep reporting only the reason.
    answer_text = {"text": cleaned} if overview else {}
    if getattr(family, "CLASSIFIED_OUTPUT", False):
        state = normalization.output_status(cleaned, rc=rc, profile=normalized, command=command)
        if state in {"permission_denied", "truncated", "unsupported"}:
            return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": state,
                    "error_code": state, **(answer_text if state == "unsupported" else {})}
    absent = step("absent_object")
    if absent is not None:
        return absent
    if (rc not in (0, None) and not step("accepted_exit")) or (
            _engine._cli_refused(normalized, cleaned) if is_read_sequence(normalized, query)
            else _engine._cli_refused(normalized, cleaned, command=command)):
        refusal = step("cli_refusal")
        if refusal is not None:
            return refusal
        return {"ok": False, "platform": normalized, "query": query, "rc": rc, "reason": "device_cli_error",
                **answer_text}
    if hasattr(family, "cleaned_text"):
        cleaned = step("cleaned_text")
    derived_visibility.record(normalized, query, cleaned, parameters=parameters)
    fields = step("result_fields") or {}
    return {"ok": True, "platform": normalized, "query": query, "rc": rc, **fields,
            "content_sha256": _engine.digest_text(cleaned), "total_bytes": len(cleaned.encode("utf-8")), "text": cleaned}


def _scoped_triage(auth: TargetAuth, tool: str, read, execute) -> dict[str, Any]:
    return _engine._triage_plan("scoped_triage", alias=auth.alias, inventory=auth.read_inventory, tool=tool,
                        read=read, execute=execute, bind=lambda holder: _engine._bind_read_context(_TRIAGE_SCOPE, holder),
                        vantage=lambda name: _triage_vantage(auth, name))


def _triage_services(auth):
    return dict(alias=auth.alias, scope_error=_engine.PolicyScopeError, steps=progress.Steps,
                scoped=lambda tool, read, execute: _scoped_triage(auth, tool, read, execute),
                run_triage=lambda run, read, tool: _engine._run_triage(auth, run, read, tool),
                clock=lambda: _engine.datetime.now(timezone.utc))


# Where a triage observes from: the CLI of the target itself. It sends no probe packet, so its facts are what
# the device reports; a client-side test (traffic through a virtual server, a tunnel or a route) is separate.
_vantage = deferred.once(lambda: {
    "triage_health": ("device_cli_read", "the status, resources, sessions, HA and routing summaries the FortiGate reports",
                      "traffic of a client and the path beyond the firewall"),
    **_hdiag().engine_triage___TRIAGE_VANTAGE,
    "triage_health_exos": ("device_cli_read", "Switch Engine switch state, CPU, memory, hardware, stacking, MLAG and NTP",
                           "client traffic and the path beyond the switch"),
    "triage_health_fabric_engine": ("device_cli_read", "Fabric Engine CPU, memory, table usage, power supplies, fans, "
                                    "temperatures, PoE, port error counters and log",
                                    "time synchronization (not readable with a read-only account), client traffic and "
                                    "the path beyond the switch"),
    "triage_port_fabric_engine": ("device_cli_read", "Fabric Engine state, speed, VLANs, error counters, optics, LLDP "
                                  "neighbours, MAC addresses, MLT and LACP membership and PoE of the port",
                                  "spanning tree state of the port and optical power (not evaluated), the cable, the "
                                  "connected device and client traffic"),
    "triage_health_ruckus": ("device_cli_read", "Unleashed controller memory, AP roles, radios, wired links and mesh topology",
                             "traffic from clients and the path beyond the AP"),
    "triage_routing": ("device_cli_read", "the route lookup, routing table and neighbour state of the FortiGate",
                       "packets on the path; ping and traceroute are separate fortios_diagnostics calls"),
    "triage_routing_exos": ("device_cli_read", "the VR-Default routes, IP interfaces, ARP entries and OSPF and BGP "
                            "neighbour state that Switch Engine reports",
                            "other virtual routers, policy-based forwarding, access lists and packets on the path"),
    "triage_routing_fabric_engine": ("device_cli_read", "the GlobalRouter routes, IP interfaces, ARP entries and OSPF "
                                     "and BGP neighbour state that Fabric Engine reports",
                                     "other VRFs, filters and packets on the path"),
    "triage_vpn": ("device_cli_read", "the IPsec tunnel state, its routes and IKE error counters of the FortiGate",
                   "data flow through the tunnel; an established SA is not proof of traffic"),
    "triage_flow": ("device_cli_lookup", "the routes, the policy lookup and the sessions of the FortiGate",
                    "the packet itself; the lookup sends none"),
    "wifi_triage": ("device_cli_read", "wireless events, access point and radio state reported by the FortiGate",
                    "the switch port behind the access point"),
    "wifi_triage_ruckus": ("device_cli_read", "client, access point, WLAN and performance data reported by Ruckus Unleashed",
                           "the switch port behind the access point"),
    "triage_slb": ("device_cli_read", "the configuration and runtime state the FortiADC reports for the virtual server, "
                   "its pool, members, health checks and profiles",
                   "whether new client connections pass through the virtual server; test that from a client"),
})
__getattr__ = deferred.attributes(__name__, _TRIAGE_VANTAGE=_vantage)


def _triage_vantage(auth: TargetAuth, tool: str) -> dict[str, Any]:
    family = _family(auth.ssh_platform)
    if hasattr(family, "vantage_name"):
        tool = family.vantage_name(auth.ssh_platform, tool)
    kind, sees, does_not_see = _engine._TRIAGE_VANTAGE[tool]
    if hasattr(family, "vantage_scope"):
        sees, does_not_see = family.vantage_scope(tool, sees, does_not_see)
    return {"kind": kind, "device": auth.alias, "packets_sent": False, "sees": sees, "does_not_see": does_not_see}


def _run_triage(auth, run, read, tool, *, identity_query="system_status"):
    """Keep transport failures distinct from an unreadable identity or scope, without losing partial facts."""
    from .triage_health import UnsupportedPlatform
    failures = []

    def checked(query, *args):
        answer = read(query, *args)
        transport = answer.get("error_code") in _engine._TRANSPORT_ERROR_CODES
        if not answer.get("ok") and (query == identity_query or transport or answer.get("error_code") == "ssh_unavailable"):
            failures.append({"step": query, "reason": answer.get("reason", "device_cli_error"),
                             "error_code": answer.get("error_code", answer.get("reason", "device_cli_error")),
                             **({"error": answer["error"]} if transport else {})})
        return answer

    try:
        result = run(checked)
    except (UnsupportedPlatform, api.UnsupportedPlatform) as refused:
        if not failures:
            # A model or build outside the tested ones is not refused (firmware_support); what remains
            # is an unreadable identity, another product or a scope limit, named by the triage itself.
            reason = str(refused).split(": ", 1)[-1]
            return {"ok": False, "target": auth.alias, "error_code": "config_platform_not_supported",
                    "failed_step": identity_query,
                    "error": "The triage was not run: " + reason + "; nothing past the identity read was read",
                    "missing": [{"step": identity_query, "reason": "unsupported"}], "verdict": "incomplete",
                    "vantage": _triage_vantage(auth, tool)}
        result = {"missing": failures, "verdict": "incomplete"}
    if failures:
        result.update(error_code=failures[0]["error_code"], failed_step=failures[0]["step"])
        if failures[0]["step"] == identity_query:
            result.update(ok=False, error=failures[0].get(
                "error", "Triage read failed; inspect missing steps and check SSH access, account permissions and target scope"))
    result.setdefault("vantage", _triage_vantage(auth, tool))
    return {"target": auth.alias, **result}


@_audit_device_call
def triage_health(auth: TargetAuth) -> dict[str, Any]:
    from datetime import datetime, timezone
    from . import triage_health as triage
    clock = lambda: datetime.now(timezone.utc)
    family = _serving(auth.ssh_platform, "triage_health")
    if family is plugin_host.ju_page()._TRIAGE_STEPS:
        return plugin_host.ju_page().triage_health(plugin_host.junos_diagnostic_services(), auth, clock)
    if hasattr(family, "triage_health"):
        return family.triage_health(_engine, auth, triage, clock)
    if hasattr(family, "health_profile"):
        profile = auth.ssh_platform
        total, run = family.health_profile(auth, triage, clock)
        steps = progress.Steps("triage_health", total=total)

        def read_profile(query):
            try:
                return _engine.triage_health_read(auth, profile, query)
            except _engine.PolicyScopeError:
                return {"ok": False, "reason": "permission_denied"}
            finally:
                steps.read(query)

        with ExitStack() as stack:
            if hasattr(family, "one_login"):
                family.one_login(_engine, auth, stack)
            return _engine._run_triage(auth, run, read_profile, "triage_health", identity_query="version")
    if family is None:
        raise ValueError("unsupported_platform: triage_health supports FortiOS, IOS, IOS XE, NX-OS, Extreme Switch Engine (EXOS) and Fabric Engine, Junos and Ruckus Unleashed targets")

    return _engine._triage_plan("triage_health", **_triage_services(auth), run=triage.run,
                        device_read=lambda q: _engine.triage_health_read(auth, auth.ssh_platform, q))


@_audit_device_call
def triage_routing(auth: TargetAuth, address: str, vrf: str | None = None,
                   sla_id: int | None = None) -> dict[str, Any]:
    import ipaddress
    from datetime import datetime, timezone
    from . import triage_routing as triage
    family = _serving(auth.ssh_platform, "triage_routing")
    if hasattr(family, "routing_runbook"):
        return family.routing_runbook(_engine, auth, address, vrf, sla_id)
    if vrf is not None or sla_id is not None:
        raise ValueError("vrf and sla_id apply to Cisco triage_routing")
    if family is None:
        raise ValueError("unsupported_platform: triage_routing supports FortiOS, IOS/IOS XE, Junos, Extreme Switch Engine (EXOS) and Fabric Engine targets")
    try:
        enrolled = (isinstance(address, str) and str(ipaddress.IPv4Address(address)) == address
                    and address in auth.read_inventory.get("addresses", ()))
    except ValueError:
        enrolled = False
    if not enrolled:
        raise ValueError("address must be one enrolled IPv4 address")
    if family is plugin_host.ju_page()._TRIAGE_STEPS:
        return plugin_host.ju_page().triage_routing(plugin_host.junos_diagnostic_services(), auth, lambda: datetime.now(timezone.utc), address)
    if hasattr(family, "triage_routing"):
        return family.triage_routing(_engine, auth, triage, lambda: datetime.now(timezone.utc), address)

    return _engine._triage_plan("triage_routing", **_triage_services(auth), address=address, run=triage.run,
                        device_read=lambda q, p: _engine.triage_health_read(auth, auth.ssh_platform, q, p))


@_audit_device_call
def triage_flow(auth: TargetAuth, src: str, dst: str, port: int, proto: str,
                source_port: int | None = None, *, interface: str | None = None) -> dict[str, Any]:
    from datetime import datetime, timezone
    from . import triage_flow as triage
    family = _serving(auth.ssh_platform, "triage_flow")
    if family is None:
        raise ValueError("unsupported_platform: triage_flow supports FortiOS and IOS/IOS XE targets")
    flow = triage.validate(src, dst, port, proto, source_port)
    if "unsupported" in flow:
        return {"ok": False, "target": auth.alias, "verdict": "unsupported", "reason": flow["unsupported"],
                "detail": "triage_flow reads IPv4 flows only; no device was contacted"}
    if hasattr(family, "triage_flow"):
        return family.triage_flow(_engine, auth, interface, flow)
    return _engine._triage_plan(
        "triage_flow", alias=auth.alias, interface=interface, enabled_queries=auth.enabled_queries,
        device_read=lambda q, p: _engine.triage_flow_read(auth, auth.ssh_platform, q, p), scope_error=_engine.PolicyScopeError,
        run_triage=lambda run, read, tool: _engine._run_triage(auth, run, read, tool), run=triage.run,
        clock=lambda: datetime.now(timezone.utc), flow=flow,
        read_sessions=lambda port: _engine._flow_session_text(auth, flow, port))


@_wifi_triage.timed_audit(_audit_device_call)
def triage_wifi(auth: TargetAuth, mac: str | None = None, ip: str | None = None, summary: bool = False, name: str | None = None,
                history_limit: int = 100, history_offset: int = 0) -> dict[str, Any]:
    triage = _wifi_triage
    family = _serving(auth.ssh_platform, "wifi_triage")
    if hasattr(family, "triage_wifi"):
        return family.triage_wifi(_engine, auth, triage, mac, ip, summary, name, history_limit, history_offset)
    if family is None:
        raise ValueError("unsupported_platform: wifi_triage supports FortiOS, Ruckus Unleashed and Catalyst 9800 targets")
    from . import plugin_host
    budget = triage.read_budget()

    def sample(checked, before_read):
        if before_read(checked, None) is None:
            return _engine._wifi_station_sample(checked)
        return _engine._live()._wifi_station_sample(plugin_host.rest_services(checked, before_read))

    with ExitStack() as stack:
        stack.callback(_engine._bind_read_context(_engine._OVERVIEW_BUDGET, budget))
        return plugin_host.plugin_call("wifi_reads.triage_wifi_fortios", "fortinet", dict(
            auth=auth, mac=mac, ip=ip, summary=summary, name=name, history_limit=history_limit,
            history_offset=history_offset, triage=triage, remaining=budget.remaining,
            read_query=lambda query, parameters: _engine.triage_wifi_read(auth, auth.ssh_platform, query, parameters),
            policy_scope_error=_engine.PolicyScopeError, run_triage=_engine._run_triage,
            rest_result=lambda checked, reads, before: _engine._wifi_rest_result(checked, reads, before),
            clients_result=lambda checked, **filters: _engine._wifi_clients_result(checked, **filters),
            station_sample=sample))


def _triage_now() -> str:
    return _engine.time.strftime("%Y-%m-%dT%H:%M:%SZ", _engine.time.gmtime())


def _triage_failure(error: object) -> str:
    text = str(error).casefold()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "refused" in text or "device_cli_error" in text:
        return "device_cli_error"
    if "not enabled" in text or "outside target policy" in text or "not_supported" in text:
        return "unsupported"
    return "device_cli_error"


@_audit_device_call
def triage_port(auth: TargetAuth, interface: str, domain: str = 's0') -> dict[str, Any]:
    """Correlate authorized EXOS or EOS port reads; the EXOS domain is enrolled in services."""
    from . import triage_port as triage
    family = _serving(auth.ssh_platform, "triage_port")
    if family is plugin_host.ar_page()._TRIAGE_STEPS:
        from . import tables
        return plugin_host.ar_page().triage_port(
            auth, interface, domain, ssh_read_state=_engine._ssh_read_state, request=tables.request, parse=tables.parse,
            record_table=derived_visibility.record_table, switch_read=_engine.switch_read, ssh_read=_engine.ssh_read)
    if family is plugin_host.ju_page()._TRIAGE_STEPS:
        from .read_policy import _validate_slot
        services = SimpleNamespace(_validate_slot=_validate_slot, _ssh_read_state=_engine._ssh_read_state,
                                   ssh_read=_engine.ssh_read)
        return plugin_host.ju_page().triage_port(services, auth, interface, domain)
    if hasattr(family, "triage_port"):
        return family.triage_port(_engine, auth, triage, interface, domain)
    if family is None:
        raise ValueError('unsupported_platform: triage_port supports Extreme Switch Engine (EXOS) and Fabric Engine, EOS, Junos ELS and IOS/IOS XE')
    # Validate both selectors and inventory before the first transport call.
    _engine._ssh_read_state(auth, auth.ssh_platform, 'stp_port_detail', {'interface': interface, 'domain': domain})
    from . import tables

    def read_table(table):
        query = 'lldp_interface_details' if table == 'lldp_neighbor' else tables.BINDINGS[auth.ssh_platform].get(table)
        if query not in auth.enabled_queries:
            return tables.parse(auth.ssh_platform, table, query, '', status='permission_denied')
        if table == 'lldp_neighbor':
            return derived_visibility.record_table(auth.ssh_platform, _engine.normalized_query(
                auth, auth.ssh_platform, query, table, {'interface': interface}), query)
        return derived_visibility.record_table(
            auth.ssh_platform, _engine.switch_read(auth, table, interface=interface, limit=500, max_bytes=48000))

    def read_raw(query, params):
        if query not in auth.enabled_queries:
            return {'ok': False, 'status': 'permission_denied', 'query': query}
        return _engine.ssh_read(auth, auth.ssh_platform, query, params, 0, 16000)

    with ExitStack() as stack:
        if hasattr(family, "one_login"):
            family.one_login(_engine, auth, stack)
        result = triage.run(interface, domain, read_table, read_raw)
    return {'target': auth.alias, 'platform': auth.ssh_platform, **result}
