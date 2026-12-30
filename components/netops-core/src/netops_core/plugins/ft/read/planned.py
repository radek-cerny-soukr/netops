"""Fortinet branches of the planned reads: the Fortinet decisions of the intent check over normalized switch tables
and the firmware verdict of the endpoint location.

Pure functions. The role keeps the audit, the budgets, the connection lanes and the context variables; it hands the
helpers of its normalization, its progress reporter and its port VLAN record to `check_intent` as parameters. The
evaluation of the checks is the generic `netops_core.read.intent.check_intent`; `check_intent` here binds the two
Fortinet decisions (the selector of a LAG read, the completeness of a switch VLAN read).
The FortiOS decisions inside the role's normalized read, planned SSH read, REST client read, switch table read and
endpoint location are the functions below `check_intent`; the role calls them where its function made the decision.
They raise `VdomRefused` of `fortios_vdom` and the errors of `netops_core.api`.
"""
from __future__ import annotations

import re

from netops_core import api, platforms, tested
from netops_core.read import intent
from netops_core.transport_read import erase_backspaces

from . import fortigate_tables, fortios_vdom, wifi_rest

LOCATE_TESTED_FORTIOS = ("8.0.2 build0251",)


def locate_firmware(status):
    """The FortiOS support verdict of the endpoint location for the `get system status` text."""
    try:
        _, version, build = platforms.version_record(status)
        version = version + " build" + build
    except platforms.VersionRecordError:
        version = None
    return tested.support("FortiOS", version, LOCATE_TESTED_FORTIOS, function="endpoint location")


def _lag_selector(platform, name):
    """A FortiOS LAG read names the aggregate; the tables of the other platforms are read whole."""
    return name if platform == "fortinet" else None


def _complete_vlan(payload, coverage, complete):
    """FortiSwitch membership is configuration and has no operational link state."""
    if payload.get("source") == "configuration":
        return complete or coverage.get("missing_fields") == ["oper_status"]
    return complete


def check_intent(plan_name, plans, read_switch, *, steps, normalize_port, membership, lag_flags, max_bytes, max_limit,
                 port_selector, lacp_only):
    """The intent check of the generic reader with the decisions of the Fortinet read of a managed switch.

    steps(total) returns the progress reporter, normalize_port(value) the port record (ValueError for a name it
    refuses), membership(record, vlan_id) the VLAN membership of a port record, lag_flags the (letter, state)
    pairs of the aggregate member states, port_selector(platform, name) the VLAN read filter and
    lacp_only(platform) whether the LAG table omits static aggregates."""
    return intent.check_intent(plan_name, plans, read_switch, steps=steps, normalize_port=normalize_port,
                               membership=membership, lag_flags=lag_flags, max_bytes=max_bytes, max_limit=max_limit,
                               lag_selector=_lag_selector, port_selector=port_selector, lacp_only=lacp_only,
                               complete_vlan=_complete_vlan)


# ---- planned SSH read (the Fortinet part of the role's `_read_planned_ssh`)

def planned_scope(status, inventory, query):
    """The verified VDOM scope of a planned FortiOS SSH read, and a refusal result when the query needs more.

    `status` is the `get system status` text of the identity check. Returns (scope, refusal); the refusal is None
    unless the query is `user_devices` of a device that has VDOMs enabled (the output scope is not qualified).
    """
    found = fortios_vdom.require(fortios_vdom.scope(status), inventory, status)
    if query == "user_devices" and found["vdom_mode"] != "disable":
        return found, {"ok": False, "status": "vdom_unverified"}
    return found, None


def disabled_vdom_result(result, found):
    """A successful read of a device without VDOMs is a read of the whole device (the VDOM is `root`)."""
    if result.get("ok") and (found or {}).get("vdom_mode") == "disable":
        result.update(vdom_mode="disable", vdom="root", data_scope="device")
    return result


def membership_record(result):
    """The scope record of the interface membership a read carried along, or None when it carried none."""
    if result.get("interface_vdoms") is None:
        return None
    return {**result, "data_scope": "all_vdoms", "projection": "interface_membership"}


# ---- planned REST client read (the Fortinet branch of the role's `_execute_planned_read`)

REST_CLIENT_ENDPOINTS = (wifi_rest.MONITOR + "client", wifi_rest.MONITOR + "managed_ap", wifi_rest.DEVICES)


def rest_clients(auth, rest_queries, *, clients_result, remaining, charge_command, add_session, check_source,
                 record_scope):
    """The FortiGate REST client read of a planned step: every GET is checked, charged and recorded.

    rest_queries  the catalogue names of the endpoints, in the order of `REST_CLIENT_ENDPOINTS`
    clients_result(auth, before_read=...)   the REST reader of the plugin
    remaining()   seconds left of the step (raises when it is over); charge_command() charges one command;
                  add_session() counts the session; check_source(platform, name, parameters, transport) refuses a
                  source outside the plan; record_scope(profile, name, parameters, scope, transport=...) records it
    """
    names = dict(zip(REST_CLIENT_ENDPOINTS, rest_queries, strict=True))

    def before_read(target, endpoint):
        check_source(target.ssh_platform, names[endpoint], {}, "https")
        seconds = remaining()
        charge_command()
        add_session()
        return seconds

    result = clients_result(auth, before_read=before_read)
    for source in result.get("sources", ()):
        record_scope("fortinet", names[source["endpoint"]], {}, {"vdom": "root", "data_scope": "vdom"},
                     transport="https")
    return result


# ---- normalized read (the Fortinet decisions of the role's `normalized_query`)

MANAGED_IDENTITY_READS = frozenset({("lldp_neighbor", "managed_switch_lldp"), ("interface", "managed_switch_port_stats")})


def managed_identity(table, query, serial, found, cleaned):
    """Does a FortiLink answer name the requested switch and the VDOM of the session in its headings?

    Returns None when it does (or the read is not one of `MANAGED_IDENTITY_READS`), `identity_unverified` when the
    serial is missing or the headings name another switch, `vdom_membership_unverified` when the VDOM heading does
    not match the verified scope `found`. The requested serial and the session VDOM alone prove neither.
    """
    if (table, query) not in MANAGED_IDENTITY_READS:
        return None
    header = (r"Managed Switch\s*:[ \t]*(S[A-Z0-9]{11,15})[ \t]+[0-9]+"
              if table == "lldp_neighbor" else r"(S[A-Z0-9]{11,15}):")
    switches = re.findall(r"(?m)^[ \t]*" + header + r"[ \t]*\r?$", cleaned)
    vdoms = re.findall(r"(?m)^[ \t]*Vdom:[ \t]*(\S+)[ \t]*\r?$", cleaned)
    if serial is None or switches != [serial]:
        return "identity_unverified"
    if not (found or {}).get("vdom") or vdoms != [found["vdom"]]:
        return "vdom_membership_unverified"
    return None


def local_stp_state(query, state, rc):
    """An STP table with no state of its own is empty when the command succeeded and unsupported otherwise."""
    if query == "local_stp_ports" and state == "not_applicable":
        return "empty" if rc in (0, None) else "unsupported"
    return state


def local_switch_text(cleaned, interface_output, interface_ok, max_bytes):
    """The local switch VLAN text with the interface listing of the companion read appended, or None when the
    two together exceed `max_bytes` (the capture is truncated). The listing is appended only when it was read:
    `interface_ok()` classifies the companion read and is called only after the size check passed."""
    if len(interface_output.encode("utf-8")) + len(cleaned.encode("utf-8")) > max_bytes:
        return None
    if interface_ok():
        cleaned += fortigate_tables.LOCAL_SWITCH_INTERFACES + interface_output
    return cleaned


# ---- endpoint location (the Fortinet decisions of the role's `_locate_endpoint_correlate`)

def locate_scope(table, status, inventory):
    """The VDOM scope a location read of the table must run in; `identity` supplements are read unscoped."""
    if table == "identity":
        return None
    return fortios_vdom.require(fortios_vdom.scope(status), inventory)


def strip_redrawn_echo(output, command):
    """FortiOS redraws long FortiLink commands before echoing them: drop a leading line that reconstructs
    exactly `command` once the backspaces are applied."""
    echo, _, body = output.lstrip("\r\n").partition("\n")
    if "\b" in echo and erase_backspaces(echo).strip() == command:
        return body
    return output


# ---- switch table read (the family hooks of `netops_core.read.sources.switch_table_data`)

def _fortinet(ask):
    return ask.profile == "fortinet"


def table_counters(s, profile):
    return profile == "fortinet"


def table_claim(s, ask, read):
    """The whole-FortiGate MAC table and the DHCP leases, both before the unsupported-table check."""
    if not _fortinet(ask):
        return None
    if ask.table == "mac_entry" and ask.managed_switch is None:
        return s.read_mac(ask.auth, read)
    if ask.table == "dhcp_binding":
        return s.read_leases(ask.auth, ask.interface, lambda slots: read(ask.query, ask.table, slots))
    return None


def unsupported_exempt(s, ask):
    return _fortinet(ask) and ask.managed_switch is not None and ask.table in s.tables.MANAGED_READERS


def unsupported_detail(s, ask, result):
    if _fortinet(ask):
        result.update(reason="table_not_supported_for_profile", data={
            "field": "table", "supported_tables": s.supported_tables()})


def table_claim_late(s, ask, read):
    """The FortiLink readers bounded by the enrolled serial and trunks, the managed port VLAN read and the plain
    FortiOS table read."""
    if not _fortinet(ask):
        return None
    if ask.managed_switch is not None and ask.table in s.tables.MANAGED_READERS:
        try:
            allowed = s.tables.managed_sources(ask.table, ask.managed_switch, ask.auth.read_inventory)
        except ValueError as exc:
            raise api.PolicyScopeError(str(exc)) from None

        def read_managed(name, output_table, slots=None):
            if not any(source["query"] == name and source["parameters"] == (slots or {}) for source in allowed):
                raise api.PolicyScopeError("FortiLink read is outside the table's enrolled serial and trunk plan")
            return read(name, output_table, slots)

        return s.tables.MANAGED_READERS[ask.table](ask.auth, ask.parameters, read_managed)
    if ask.table == "port_vlan":
        if ask.managed_switch is not None:
            return s.read_vlan(ask.auth, ask.parameters, read)
        return read(ask.query, ask.table, ask.parameters)
    return None


class OverviewSteps:
    """Steps of a planned read. The role owns the active plan and checks every additional source."""

    PLATFORMS = frozenset({"fortinet", "fortios", "fortiadc"})
    _FORTIOS = frozenset({"fortinet"})
    STEPS = {
        "record_planned_scope": _FORTIOS, "overview_ssh": PLATFORMS, "planned_scope": _FORTIOS,
        "planned_result": _FORTIOS, "planned_membership": _FORTIOS,
    }

    @staticmethod
    def record_planned_scope(triage, active, profile, query, parameters, result, transport):
        triage("record_planned_scope", active=active, profile=profile, query=query,
               parameters=parameters, result=result, transport=transport)

    @staticmethod
    def overview_ssh(triage, auth, spec, scope, host):
        return triage("overview_ssh", auth=auth, spec=spec, scope=scope, host=host)

    @staticmethod
    def planned_scope(planned, auth, query, status):
        return planned("planned_scope", status=status, inventory=auth.read_inventory, query=query)

    @staticmethod
    def planned_result(planned, result, found):
        return planned("disabled_vdom_result", result=result, found=found)

    @staticmethod
    def planned_membership(planned, profile, result, *, membership_query, check_source, record_scope):
        if (membership := planned("membership_record", result=result)) is not None:
            query = membership_query()
            check_source(profile, query, {})
            record_scope(profile, query, {}, membership)
