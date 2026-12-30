"""The normalized tables of the Helper engine: switch_read, its hooks and check_intent.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

from netops_core import api
from netops_core.read import sources as core_sources
from netops_core.transport_read import (
    EMPTY_READ_STDERR_ERROR as _EMPTY_READ_STDERR_ERROR, NOT_CONFIGURED_STDERR_ERROR as _NOT_CONFIGURED_STDERR_ERROR,
)

from . import engine as _engine
from . import deferred, plugin_host
from . import progress
from .auth import TargetAuth
from . import normalization

_audit_device_call = _engine._audit_device_call

# STEPS of each layer lists the platforms served at each point. The role keeps the order.
_ft_steps = deferred.once(lambda: plugin_host.family_layer("fortinet", "read.tables_fortinet"))
_cs_steps = deferred.once(lambda: plugin_host.cs_table_steps(
    family=_family, family_step=_family_step, table_step=_table_step, query_source=_engine,
    join_early=_table_join_early, join_late=_table_join_late, narrow=_table_narrow))
_role_steps = deferred.once(lambda: {platform: family for family in (
    _cs_steps(), plugin_host.ar_page()._TABLE_STEPS, _ft_steps(), plugin_host.ju_page()._TABLE_STEPS)
    for platform in family.PLATFORMS})
_PLUGIN_STEPS = {"exos": "read.table_read_extreme", "fabric_engine": "read.table_read_extreme"}
# Lambdas, because every function defined in a part is a name that engine.py hands out.
_family = lambda platform: (  # noqa: E731
    plugin_host.family_layer(platform, _PLUGIN_STEPS[platform]) if platform in _PLUGIN_STEPS else _role_steps().get(platform))
# What the family of the platform does at this point of the read, or None.
_family_step = lambda platform, name: (  # noqa: E731
    getattr(family, name) if (family := _family(platform)) is not None and platform in family.STEPS.get(name, ()) else None)
# The answer of a table hook of the family, or None.
def _table_step(name, s, ask, *args):
    run = _family_step(ask.profile, name)
    if run is None:
        return None
    if run is plugin_host.ar_page()._TABLE_STEPS.preflight:
        return plugin_host.ar_page().preflight(ask, policy_scope_error=_engine.PolicyScopeError)
    if run is plugin_host.ju_page()._TABLE_STEPS.join_late:
        return run(None, None, ask, *args)
    return run(_engine, s, ask, *args)


@_audit_device_call
def normalized_query(auth: TargetAuth, platform: str, query: str, table: str, parameters=None) -> dict[str, Any]:
    """One authorized, identity-checked catalogue read, redacted before parsing."""
    from . import tables
    profile, command, _ = _engine._ssh_read_state(auth, platform, query, parameters)

    def read_companion(command):
        with _engine._scope_capture():
            rc, output = _engine._verified_read(auth, profile, command)
        return rc, _engine._redact_output(output, auth)

    services = plugin_host.junos_table_services() if profile in plugin_host.ju_page().PLATFORMS else None
    if profile in _ft_steps().PLATFORMS:
        # The host is cached, but the parser of this read must be the same as the final parse below.
        services = SimpleNamespace(
            tables=replace(plugin_host.table_parsers(), parse=tables.parse),
            refusal_type=lambda: plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=()),
            refused_table=_engine._vdom_refused_table, diagnose_refused=_engine._fortiadc_diagnose_refused,
            diagnose_advice=_engine._fortiadc_diagnose_advice, planned=_engine._planned_ft,
            planned_active=lambda: _engine._PLANNED_SOURCES.get() is not None,
            catalogue=plugin_host.read_catalogue, read_companion=read_companion,
            output_status=normalization.output_status, capture_limit=lambda: _engine._SSH_CAPTURE_MAX_BYTES)
    p = SimpleNamespace(auth=auth, profile=profile, table=table, query=query, command=command, parameters=parameters,
                        tables=services.tables if services else tables)

    def step(name, *args):
        run = _family_step(profile, name)
        if run is None:
            return None
        return run(services or _engine, p, *args)

    if (answer := step("session_table")) is not None:
        return answer
    p.entry = _engine.READ_QUERIES[profile].get(query)
    step("prepare")
    try:
        with _engine._scope_capture(_engine._membership_commands(auth, profile, query, table)) as p.holder:
            step("mark_scope")
            try:
                p.rc, p.output = _engine._verified_read(auth, profile, command)
            except (step("refusals") or ()) as exc:
                return step("refused_result", exc)
        if (text := step("raw_text")) is not None:
            p.output = text
        p.cleaned = _engine._redact_output(p.output, auth)
        if len(p.cleaned.encode('utf-8')) > _engine._SSH_CAPTURE_MAX_BYTES:
            return tables.parse(profile, table, query, '', status='truncated')
        try:
            p.cleaned = _engine._fortiswitch_configuration_output(profile, query, parameters, p.cleaned, p.holder, table=table)
        except (step("refusals") or ()) as exc:
            return step("refused_result", exc)
        if (answer := step("cli_refusal")) is not None:
            return answer
        p.state = normalization.output_status(p.cleaned, rc=p.rc, profile=profile, command=command)
        if (answer := step("managed_identity")) is not None:
            return answer
        refused = _engine._cli_refused(profile, p.cleaned)
        if (state := step("read_state")) is not None:
            p.state = state
        if refused and p.state == 'ok':
            p.state = 'permission_denied'
        if (answer := step("companion_read")) is not None:
            return answer
        result = tables.parse(profile, table, query, p.cleaned, rc=p.rc, status=p.state, command=command,
                              refused=refused, filters=step("row_filters"), identity=p.holder.get("device_identity"))
        if (answer := step("limited_result", result)) is not None:
            return answer
        unexpected_stderr = p.holder.get('unexpected_stderr') and p.entry is not None and p.entry.empty_allowed
        if unexpected_stderr and (not p.cleaned.strip() or result['status'] == 'empty'):
            result = tables.parse(profile, table, query, p.cleaned, rc=p.rc, status='unparsed', command=command)
            return dict(result, error_code='device_cli_error', error=_EMPTY_READ_STDERR_ERROR)
        if (p.holder.get('not_configured_stderr') and result['status'] == 'not_applicable'
                and result['coverage']['complete']):
            # "Not configured" is a complete answer only without an error next to it.
            result = tables.parse(profile, table, query, p.cleaned, rc=p.rc, status='unparsed', command=command)
            return dict(result, error_code='device_cli_error', error=_NOT_CONFIGURED_STDERR_ERROR)
        if unexpected_stderr and refused and not result['ok']:
            result['error_code'] = 'device_cli_error'
        firmware = step("firmware")
        if firmware:
            result['warnings'].extend(firmware.pop('warnings', []))
            result.update(firmware)
        if p.state == 'transport_error':
            result.update(_engine._transport_failure('exit_status', auth))
        if step("accepted_exit"):
            result['warnings'].append('exit_status_250')
        return _engine._vdom_scoped_table(auth, result, p.holder, profile, table, query, command, p.cleaned)
    except _engine._ProductIdentityError as exc:
        if (answer := step("identity_refused", exc)) is not None:
            return answer
        result = tables.parse(profile, table, query, '', status='unparsed')
        result['warnings'].append(exc.reason)
        return result
    except Exception as exc:
        return _engine._transport_result(profile, table, query, exc, auth)


@_audit_device_call
def switch_read(auth: TargetAuth, table: str, vlan_id: str | None = None,
                mac: str | None = None, ip: str | None = None, limit: int = 100,
                offset: int = 0, max_bytes: int = 16_000, interface: str | None = None,
                managed_switch: str | None = None, baseline: str | None = None,
                summary: str | None = None, vr: str | None = None, vrf: str | None = None,
                address_family: str | None = None) -> dict[str, Any]:
    from . import switch_pages
    switch_pages.validate(limit, offset, max_bytes)
    return switch_pages.page(_engine._switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary,
                                           vr, vrf, address_family),
                             ('records', 'unparsed'), limit=limit, offset=offset, max_bytes=max_bytes)


@_audit_device_call
def _switch_table(auth: TargetAuth, table: str, vlan_id: str | None = None, mac: str | None = None,
                  ip: str | None = None, interface: str | None = None, managed_switch: str | None = None,
                  baseline: str | None = None, summary: str | None = None, vr: str | None = None,
                  vrf: str | None = None, address_family: str | None = None) -> dict[str, Any]:
    """The complete normalized result with the mandatory device audit."""
    return _engine._switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary,
                              vr, vrf, address_family)


def _switch_table_data(auth: TargetAuth, table: str, vlan_id: str | None = None, mac: str | None = None,
                  ip: str | None = None, interface: str | None = None, managed_switch: str | None = None,
                  baseline: str | None = None, summary: str | None = None, vr: str | None = None,
                  vrf: str | None = None, address_family: str | None = None) -> dict[str, Any]:
    """The complete normalized result of one switch_read table before paging.

    It follows every special branch of switch_read (route_all, neighbor_l3_v6, dhcp_binding, FortiGate read_mac,
    FortiLink port_vlan, joins, VDOM scope), so a caller that stores or compares whole tables (history, topology)
    reads exactly what switch_read pages. The caller authorizes the read like switch_read.
    """
    from . import ip_interfaces, tables, port_vlan
    if (whole := _family_step(auth.ssh_platform, "switch_table")) is not None:
        return whole(_engine, tables, auth, table, vlan_id, mac, ip, interface, managed_switch, baseline, summary,
                     vr, vrf, address_family)
    from . import port_errors
    from .clients.capture import read_leases

    services = SimpleNamespace(
        families=(plugin_host.capability("planned.tables", "fortinet"), _ROLE_TABLE_FAMILY),
        tables=tables, port_vlan=port_vlan, ip_interfaces=ip_interfaces, normalized_query=_engine.normalized_query,
        port_errors=SimpleNamespace(SUMMARY_MODES=port_errors.SUMMARY_MODES, key=port_errors._key,
                                    decode_baseline=port_errors.decode_baseline, shape=port_errors.shape,
                                    read=port_errors.read),
        read_queries=_engine.READ_QUERIES, read_leases=read_leases,
        read_mac=lambda auth, read: plugin_host.plugin_call("table.gate.read_mac", "fortinet", dict(auth=auth, read=read)),
        read_vlan=lambda auth, parameters, read: plugin_host.plugin_call(
            "fortiswitch_ports.read_vlan", "fortinet", dict(auth=auth, parameters=parameters, read=read)),
        supported_tables=lambda: plugin_host.plugin_call("table.supported", "fortinet", {}))
    try:
        return core_sources.switch_table_data(auth, table, vlan_id, mac, ip, interface, managed_switch,
                                              baseline, summary, vr, vrf, address_family, s=services)
    except api.PolicyScopeError as exc:
        error = _engine.PolicyScopeError(str(exc))
        for spent in ("planned_commands", "planned_sessions"):
            if hasattr(exc, spent):
                setattr(error, spent, getattr(exc, spent))
        raise error from None


def _table_preflight(s, ask):
    return _table_step("preflight", s, ask)


def _table_claim(s, ask, read):
    return _table_step("table_claim", s, ask, read)


def _table_join_early(s, ask, result, read):
    return _table_step("join_early", s, ask, result, read)


def _table_join_late(s, ask, result, read):
    return _table_step("join_late", s, ask, result, read)


def _table_narrow(s, ask, result):
    return _table_step("narrow", s, ask, result)


_ROLE_TABLE_FAMILY = SimpleNamespace(
    cs_steps=_cs_steps, table_claim=_table_claim, preflight=_table_preflight,
    join_early=_table_join_early, join_late=_table_join_late, narrow=_table_narrow)


def check_intent(plan_name, plans, read_switch):
    """Compare declared checks against normalized switch_read results for one invocation."""
    from contextlib import suppress

    from . import port_vlan, switch_pages, tables
    from .history.lag_members import lacp_only

    def port_selector(platform, name):
        if platform in port_vlan._ju().port_vlan_BINDINGS:
            # Keep the original filter for names the port grammar refuses.
            with suppress(ValueError):
                port = normalization.normalize_port(name)
                if port["kind"] in ("physical", "aggregate") and port["unit"] is None:
                    return None
        return name

    return _engine._planned_ft("check_intent", plan_name=plan_name, plans=plans, read_switch=read_switch,
                       steps=lambda total: progress.Steps("check_intent", total=total),
                       normalize_port=normalization.normalize_port, membership=port_vlan.membership,
                       lag_flags=tables.LAG_FLAGS, max_bytes=switch_pages.MAX_BYTES, max_limit=switch_pages.MAX_LIMIT,
                       port_selector=port_selector, lacp_only=lacp_only)
