"""Junos ELS port administration and closely scoped access features."""

import re

from netops_core.port_protection import port_protected

from .junos_profile_leaves import IFL, NAME, PORT, Leaf, Object, refuse, require_impact

POE = "poe-settings"
ANALYZER = "analyzer"
STORM_PROFILE = "storm-control-profile"
STORM_PORT = "storm-control-port"
QOS = "port-qos"
DOT1X = "dot1x-port"
DHCP = "dhcp-security-group"
UPLINK = "uplink-admin-state"

AGGREGATE = r"ae[0-9]+"


class WholeWatts(Leaf):
    def read(self, tail):
        raw = super().read(tail)
        return None if raw is None else raw.split(".", 1)[0]


OBJECTS = {
    POE: Object("poe interface %s", {
        "priority": Leaf("priority", r"(?:high|low)"),
        "maximum-power": WholeWatts("maximum-power", r"[0-9]+(?:\.0+)?"),
    }, preserve=("disable", "telemetries", "legacy-pd"), implicit=True),
    ANALYZER: Object("forwarding-options analyzer %s", {
        "input": Leaf("input ingress interface", IFL), "output": Leaf("output interface", IFL),
    }),
    STORM_PROFILE: Object("forwarding-options storm-control-profiles %s", {
        "bandwidth-percentage": Leaf("all bandwidth-percentage", r"[0-9]+"),
        "ignore-multicast": Leaf("all no-multicast", flag="yes"),
        "ignore-unknown-unicast": Leaf("all no-unknown-unicast", flag="yes"),
    }),
    STORM_PORT: Object("interfaces %s unit 0 family ethernet-switching", {
        "profile": Leaf("storm-control", NAME),
    }, preserve=("interface-mode", "vlan", "filter", "recovery-timeout"), implicit=True),
    QOS: Object("class-of-service interfaces %s", {
        "shaping-rate": Leaf("shaping-rate", r"[0-9]+[kmg]?"),
    }, preserve=("scheduler-map", "unit", "interface-shaper"), implicit=True),
    DOT1X: Object("protocols dot1x authenticator interface %s", {
        "supplicant": Leaf("supplicant", r"(?:single|single-secure|multiple)"),
        "reauthentication-interval": Leaf("reauthentication interval", r"[0-9]+"),
    }),
    DHCP: Object("vlans %s forwarding-options dhcp-security group %s", {
        "interface": Leaf("interface", IFL), "trusted": Leaf("overrides trusted", flag="yes"),
    }, prune=("vlans %s forwarding-options dhcp-security", "vlans %s forwarding-options")),
    UPLINK: Object("interfaces %s", {
        "admin-state": Leaf("disable", flag="disabled"),
    }, preserve=("description", "unit", "native-vlan-id", "aggregated-ether-options", "ether-options",
                 "mtu", "speed", "link-mode", "gigether-options", "encapsulation"), implicit=True),
}


def ports(table, key, before, after):
    fields = {ANALYZER: ("input", "output"), DHCP: ("interface",)}.get(table)
    if fields:
        active = [state for state in (before, after) if state is not None]
        if any(set(fields) - state.keys() for state in active):
            refuse("an affected interface is missing from the configured object")
        return {state[field] for state in active for field in fields}
    if table in (POE, STORM_PORT, QOS, DOT1X, UPLINK):
        return {key}
    return set()


def _interface(snapshot, port):
    from . import junos

    physical = port.split(".")[0]
    sources, unsupported = snapshot.sources(physical)
    if unsupported or any(source.kind != "interface" for source in sources):
        refuse("the affected interface has unresolved or inherited configuration")
    if physical in snapshot.deactivated:
        refuse("the affected interface is inactive")
    lines = snapshot.interface_lines(physical)
    if any(junos.LAG.match(line) for line in lines):
        refuse("the selected port is an aggregate member", "port_lag_member")
    if any((match := junos.MCLAG_ICL.fullmatch(line)) and physical == match[1] for line in snapshot.lines):
        refuse("the selected interface is an MC-LAG interchassis link", "port_uplink")
    return lines


def prechecks(snapshot, table, key, before, after, protected, impact, undo):
    from . import junos
    from .junos_platform_profiles import protected_vlan

    obj = OBJECTS[table]
    obj.guard_scope(snapshot, key, creating=before is None and after is not None)
    # Legacy switching hierarchies cannot be mixed into these ELS statements.
    if any(row.startswith("set ethernet-switching-options ") or "family ethernet-switching port-mode " in row
           for row in snapshot.lines):
        refuse("the configuration uses non-ELS switching syntax", "junos_non_els")
    if not any("family ethernet-switching interface-mode " in row
               or row.startswith("set forwarding-options storm-control-profiles ") for row in snapshot.lines):
        refuse("the configuration lacks a positive ELS switching marker", "junos_non_els")
    guarded = tuple((protected or {}).get("interface", ()))
    guarded += tuple((protected or {}).get("ports", ()))
    for port in ports(table, key, before, after):
        if port_protected("junos", port, guarded):
            refuse("an affected interface is protected: " + port, "port_protected")
        lines = _interface(snapshot, port)
        if table == UPLINK and not (re.fullmatch(AGGREGATE, port) or any(
                statement == junos.MODE + " trunk" for statement in lines)):
            refuse("the uplink profile requires an explicit trunk or aggregate", "port_not_access")
        if table == UPLINK and any(
                re.match(r"unit (?!0 )\d+ family ethernet-switching(?: |$)", line) or "vlan-tags " in line
                for line in lines):
            refuse("the uplink has switching outside unit zero")
        if table in (STORM_PORT, DOT1X, DHCP):
            if not any(statement.startswith(junos.SWITCHING + " ") for statement in lines):
                refuse("the selected interface must already be an ELS switchport", "port_not_access")
        if table in (DOT1X, DHCP) and any(junos.TRUNK.match(line) for line in lines):
            refuse("the selected interface must be an access port", "port_uplink")
    if table == UPLINK:
        for member in aggregate_members(snapshot, key):
            if port_protected("junos", member, guarded):
                refuse("an aggregate member is protected: " + member, "port_protected")
    require_impact(key.partition("@")[0] if table == DHCP else key, impact, undo,
                   required=table in (ANALYZER, DOT1X, DHCP, UPLINK))
    if table == POE:
        if any(name in snapshot.poe for name in junos.POE_ALL):
            refuse("the PoE controller has a global interface policy")
    if table == ANALYZER:
        if after and after["input"].split(".")[0] == after["output"].split(".")[0]:
            refuse("analyzer input and output must use different physical ports")
    if table == STORM_PROFILE:
        if any(re.search(r" storm-control " + re.escape(key) + "$", row) for row in snapshot.lines):
            refuse("the storm-control profile is bound to an interface")
    if table == STORM_PORT and after:
        profile = after.get("profile")
        if profile:
            entry = OBJECTS[STORM_PROFILE].entries(snapshot.lines).get(profile)
            if entry is None or entry.unsupported:
                refuse("the storm-control profile must already exist and be readable")
    if table == QOS:
        if any(line.startswith("set class-of-service interfaces " + key + " unit ") and " shaping-rate " in line
               for line in snapshot.lines):
            refuse("the interface has a logical-unit shaping rate")
    if table == DOT1X and after and not any(
            row.startswith("set protocols dot1x authenticator authentication-profile-name ") for row in snapshot.lines):
        refuse("an 802.1X RADIUS access profile must already be configured")
    if table == DHCP:
        vlan, _group = key.split("@")
        if vlan not in snapshot.vlans or protected_vlan(snapshot, vlan, (protected or {}).get("vlan", ())):
            refuse("the DHCP security VLAN is missing or protected", "port_protected")
        for port in ports(table, key, before, after):
            if not any(line == junos.MEMBERS + " " + vlan for line in _interface(snapshot, port)):
                refuse("the interface is not an explicit member of the DHCP security VLAN")

    return []


def aggregate_members(snapshot, key):
    from . import junos

    if not re.fullmatch(AGGREGATE, key):
        return set()
    if any(row.endswith(" 802.3ad " + key) and row.startswith(("set groups ", "set interfaces interface-range "))
           for row in snapshot.lines):
        refuse("aggregate members must use explicit local configuration")
    members = set()
    for port in snapshot.interfaces:
        if not re.fullmatch(PORT, port):
            continue
        sources, unreadable = snapshot.sources(port)
        for source in sources:
            if any(junos.LAG.match(line) and line.endswith(" " + key) for line in source.lines):
                if unreadable or source.kind != "interface":
                    refuse("aggregate members must use explicit local configuration")
                members.add(port)
    if not members:
        refuse("the selected aggregate has no explicitly configured members")
    return members


def preflight(access, device, plan, snapshot):
    from ..adapter import exec_junos
    from . import junos
    from .junos_platform_profiles import protected_vlan

    table, key = plan["table"], plan["key"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    interfaces = ports(table, key, before, after)
    if not interfaces:
        return []
    terse = exec_junos._require_dedicated_management(exec_junos._management_endpoints(access, device, snapshot))
    impact_scope = key
    if table == DHCP:
        impact_scope = key.partition("@")[0]
        irbs = exec_junos._vlan_irbs(snapshot, impact_scope)
        management_vlans = (device.audit_policy or {}).get("management_vlans", ())
        if (protected_vlan(snapshot, impact_scope, management_vlans)
                or irbs and exec_junos._uses_management_irb(access, device, snapshot, terse, irbs)):
            refuse("DHCP security would affect a management VLAN", "port_management_interface")
    affected = interfaces | (aggregate_members(snapshot, key) if table == UPLINK else set())
    for port in sorted(affected):
        physical = port.split(".")[0]
        if port_protected("junos", port, (device.audit_policy or {}).get("protected_ports", ())):
            refuse("an affected interface is protected by audit policy: " + port, "port_protected")
        row = junos.interface_row(terse, port)
        if row is None:
            refuse("the affected interface is absent: " + port, "port_missing")
        if row["admin"] == "up" and row["link"] == "up" and plan.get("endpoint_impact") != impact_scope:
            refuse("endpoint_impact must name " + impact_scope, "endpoint_impact_required")
        if table == ANALYZER and after and port == after["output"]:
            lines = snapshot.interface_lines(physical)
            if set(lines) - {"unit 0 family ethernet-switching", "unit 0 family ethernet-switching interface-mode access",
                             "unit 0 family ethernet-switching vlan members default"}:
                refuse("analyzer output must be a dedicated port without service configuration")
            if any(row.startswith("set forwarding-options analyzer ") and f" interface {port}" in row
                   and not row.startswith(f"set forwarding-options analyzer {key} ") for row in snapshot.lines):
                refuse("another analyzer already uses the selected output")
        if table in (ANALYZER, STORM_PORT, QOS, DOT1X, DHCP, UPLINK) and exec_junos._carries_management_vlan(
                access, device, snapshot, physical, snapshot.interface_lines(physical), terse,
                configured_only=True, inventory=True):
            refuse("the affected interface carries a management or protected VLAN", "port_management_interface")
    if table == POE:
        if "maximum-power" in (after or {}) and "set poe management static" not in snapshot.lines:
            refuse("a manual maximum-power requires the controller to use static PoE management")
        state = exec_junos._poe_capability(access, plan, key)
        if state["state"] == "powered" and plan.get("endpoint_impact") != key:
            refuse("the port is delivering PoE and requires endpoint_impact naming the port",
                   "endpoint_impact_required")
    return ["The affected interfaces exist and the management sessions are out of band."]


def check_poe(text, key, attributes):
    from . import junos

    state = junos.poe_state(text, key)
    if state is None or junos.refused_answer(text) or "(more" in text.lower():
        raise ValueError("unreadable PoE state")
    for field, regex in (("priority", r"Priority\s*:\s*(High|Low)"),
                         ("maximum-power", r"Power limit on the interface\s*:\s*([0-9]+)(?:\.0+)?W")):
        if field not in attributes:
            continue
        observed = [row[1].lower() for line in junos.answer_rows(text)
                    if (row := re.fullmatch(regex, line.strip(), re.IGNORECASE))]
        if observed != [attributes[field]]:
            raise ValueError("PoE operational settings differ")
