"""Concrete catalogue inputs shared by planned reads and stored snapshots."""
from __future__ import annotations

from netops_core.api import Family
from netops_core.registry import layer

from . import normalization, plugin_host
from .overview import model as overview
from .read_policy import is_read_sequence, render_read_query, render_read_sequence

REST_CLIENTS = "wifi_clients"
REST_QUERIES = ("client", "managed_ap", "device_identity")


def _fortinet():
    return plugin_host.family_layer("fortinet", "read.sources_fortinet")


def _extreme():
    return plugin_host.family_layer("exos", "read.sources_extreme")


def source(profile, query, parameters=None, *, transport="ssh", required=True):
    return {"profile": profile, "query": query, "parameters": dict(parameters or {}),
            "transport": transport, "required": required}


def switch_sources(scope, args):
    """Describe the exact selectors for the table and the joins its reader can run."""
    from . import ip_interfaces, port_errors, port_vlan, tables

    profile = scope.platform
    enabled = scope.enabled_queries
    inventory = scope.read_inventory
    table = args["table"]
    interface, serial = args.get("interface"), args.get("managed_switch")
    query, parameters, _ = tables.request(profile, table, args.get("vlan_id"), args.get("mac"), args.get("ip"),
                                          scope.device_types, interface, serial, vr=args.get("vr"),
                                          vrf=args.get("vrf"), address_family=args.get("address_family"),
                                          enabled_queries=enabled)
    fortinet, extreme = _fortinet(), _extreme()
    managed = fortinet.managed_sources(profile, table, serial, inventory, tables=tables)
    if managed is not None:
        return managed

    result = []

    def add(name, values=None, *, required=True, optional_query=False):
        if name is not None and (not optional_query or name in enabled):
            result.append(source(profile, name, values, required=required))

    if table == "dhcp_binding" and profile in fortinet.LEASE_PLATFORMS | extreme.LEASE_PLATFORMS:
        from .clients.capture import lease_selectors
        return [source(profile, query, selector) for selector in lease_selectors(profile, inventory, interface)]
    if fortinet.add_local_mac(profile, table, serial, inventory, add):
        return result
    if table == "interface_errors":
        if profile == "cisco_nxos" and interface is not None:
            if (detail := port_errors.nxos_detail_scope(interface, enabled, inventory)) is not None:
                query, parameters = "interface_details", detail
        if profile in ("cisco_ios", "cisco_xe") and interface is not None:
            bounded = port_errors.bounded_queries(profile, interface, enabled, inventory)
            if bounded:
                for name, slots in bounded.items():
                    add(name, slots, required=len(bounded) == 1)
                return result
        if profile in ("cisco_ios", "cisco_xe"):
            add("interfaces_details", required=False, optional_query=True)
        else:
            layer(Family.ARISTA, "read.htab").switch_sources(profile, add)
        extreme.add_error_joins(profile, add)

    add(query, parameters)
    if table == "port_vlan":
        fortinet.add_vlan_joins(profile, serial, add)
        if profile in port_vlan.CAMPUS:
            add("interfaces", optional_query=True)
            if profile in port_vlan.IOS_VOICE_PROFILES and interface is not None:
                add(port_vlan.SWITCHPORT, {"interface": interface}, required=False, optional_query=True)
    elif table == "vlan" and profile in ("cisco_ios", "cisco_xe"):
        add("interfaces_trunk", required=False, optional_query=True)
    elif table == "route" and profile in ("cisco_ios", "cisco_xe") and query == "route_lookup":
        add("route_table", required=False, optional_query=True)
    elif table == "ip_interface":
        if profile == "cisco_nxos" and args.get("vrf") is not None:
            add("route_table_vrf", {"vrf": args["vrf"]}, optional_query=True)
        else:
            for join in ip_interfaces.join_queries(profile, enabled):
                add(join, required=False)
    elif table == "mac_entry":
        layer(Family.JUNIPER, "read.htab").switch_sources(profile, add)

    extreme.add_table_joins(profile, table, add)
    fortinet.add_membership(profile, table, query, add)
    return result


def step_sources(scope, tool, arguments):
    if tool == "switch_read":
        return switch_sources(scope, arguments)
    if tool == "ssh_read":
        return [source(arguments["platform"], arguments["query"], arguments.get("parameters"))]
    if tool == REST_CLIENTS and not set(arguments) - {"target"}:
        return [source(_fortinet().REST_PROFILE, query, transport="https") for query in REST_QUERIES]
    raise ValueError("unsupported planned source")


def commands(item, inventory):
    profile, query, parameters = item["profile"], item["query"], item["parameters"]
    if is_read_sequence(profile, query):
        return len(render_read_sequence(profile, query, parameters, inventory)[1])
    render_read_query(profile, query, parameters, inventory)
    return _extreme().command_count(profile, query) or 1


def identity_included(platform):
    return _extreme().identity_included(platform)


def session_scope(item):
    return {field: item[field] for field in ("profile", "query", "parameters", "transport")}


def scope_for(auth):
    return overview.Scope(auth.ssh_platform, auth.enabled_queries, auth.read_inventory, auth.device_types,
                          bool(auth.fortios_rest_token and
                               (auth.fortios_rest_certificate_sha256 or auth.tls_ca_certificate)))



def identity_query(profile):
    if (profile in normalization.IDENTITY_PROFILES or profile in _fortinet().IDENTITY_PLATFORMS
            or profile in plugin_host.ru_layer("read.history_ruckus").IDENTITY_PLATFORMS):
        return overview.IDENTITY_QUERIES.get(profile)
    return None
