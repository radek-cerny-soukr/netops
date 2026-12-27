"""Junos routing-instance profile and read-only software maintenance checks."""

import ipaddress
import re

from netops_core.port_protection import port_protected, vlan_identifier

from .junos_profile_leaves import Leaf, Object, refuse, require_impact

INSTANCE = "routing-instance"
ROUTED = r"(?:irb|lo[0-9]+|ae[0-9]+|(?:ge|xe|et|mge)-[0-9]+/[0-9]+/[0-9]+)\.[0-9]+"
OBJECTS = {
    INSTANCE: Object("routing-instances %s", {
        "instance-type": Leaf("instance-type", "virtual-router"), "interface": Leaf("interface", ROUTED),
    }),
}

VERSION = "show version | no-more"
STORAGE = "show system storage | no-more"


def prechecks(snapshot, table, key, before, after, protected, impact, undo):
    from . import junos

    OBJECTS[table].guard_scope(snapshot, key)
    require_impact(key, impact, undo, required=True)
    protected = protected or {}
    guard = (*protected.get("interface", ()), *protected.get("ports", ()))
    for state in (before, after):
        if state is None:
            continue
        if state.get("instance-type") != "virtual-router" or "interface" not in state:
            refuse("the isolated routing instance needs type virtual-router and one L3 interface")
        interface = state["interface"]
        physical, unit = interface.rsplit(".", 1)
        if (port_protected("junos", interface, guard)
                or interface == "lo0.0" and (after or {}).get("interface") == interface):
            refuse("the routed interface is protected", "port_protected")
        if interface.startswith("irb.") and any(protected_vlan(snapshot, vlan, protected.get("vlan", ()))
                                                for vlan in _bound_vlans(snapshot, interface)):
            refuse("the IRB belongs to a protected VLAN", "port_management_interface")
        sources, unsupported = snapshot.sources(physical)
        if unsupported or any(source.kind != "interface" for source in sources) or physical in snapshot.deactivated:
            refuse("the routed interface is inactive or its configuration is inherited")
        lines = snapshot.interface_lines(physical)
        if not any(re.match(r"unit " + unit + r" family inet6?(?: |$)", row) for row in lines):
            refuse("the interface must already have an explicit IPv4 or IPv6 family")
        networks = []
        for line in lines:
            address = re.match(r"unit " + unit + r" family inet6? address (\S+)", line)
            if address:
                try:
                    networks.append(ipaddress.ip_interface(address[1]).network)
                except ValueError:
                    refuse("configured L3 interface address cannot be read")
        for row in snapshot.lines:
            if (row.startswith("set routing-instances ") and row.endswith(" interface " + interface)
                    and not row.startswith("set routing-instances " + key + " ")):
                refuse("the interface already belongs to a different routing instance")
            if row.startswith(("set protocols ", "set routing-options ")) and interface in row.split():
                refuse("the interface is referenced by global routing configuration")
            if re.match(r"set protocols (?:ospf3?|isis|rip|pim) ", row) and " interface all" in row:
                refuse("a global routing protocol selects all interfaces")
            if row.startswith(("set routing-options ", "set protocols bgp ")):
                endpoint = re.search(r" (?:next-hop|neighbor) (\S+)", row)
                if endpoint:
                    try:
                        address = ipaddress.ip_address(endpoint[1])
                    except ValueError:
                        continue
                    if any(address in network for network in networks):
                        refuse("a global route or peer depends on the interface subnet")
        if any(re.match(r"set (?:routing-options |routing-instances \S+ routing-options ).*"
                        r"(?:instance-import|instance-export|rib-group|next-table|auto-export)(?: |$)", row)
               for row in snapshot.lines):
            refuse("route leaking is configured and the instance isolation cannot be guaranteed")
    return []


def preflight(access, device, plan, snapshot):
    from ..adapter import exec_junos
    from . import junos

    terse = exec_junos._require_dedicated_management(exec_junos._management_endpoints(access, device, snapshot))
    for state in plan["predicted"].values():
        if state is not None:
            interface = state["interface"]
            if junos.interface_row(terse, interface) is None:
                refuse("the L3 interface does not exist on the device", "port_missing")
            if port_protected("junos", interface, (device.audit_policy or {}).get("protected_ports", ())):
                refuse("the L3 interface is protected by audit policy", "port_protected")
            if interface.startswith("irb."):
                management = (device.audit_policy or {}).get("management_vlans", ())
                if (any(protected_vlan(snapshot, vlan, management) for vlan in _bound_vlans(snapshot, interface))
                        or exec_junos._uses_management_irb(access, device, snapshot, terse, {interface})):
                    refuse("the IRB belongs to a management or protected VLAN", "port_management_interface")
    return ["Management connections are out of band and the routing instance uses a dedicated routing table."]


def _bound_vlans(snapshot, interface):
    from . import junos

    for row in snapshot.lines:
        if row.endswith(" " + interface) and junos.IRB_BINDING.fullmatch(row):
            binding = junos.IRB_VLAN.fullmatch(row)
            if binding is None:
                refuse("the IRB VLAN binding is unreadable", "junos_profile_readback_unreadable")
            yield binding[1]


def protected_vlan(snapshot, vlan, guarded):
    if not guarded:
        return False
    identifiers = {vlan_identifier(vlan)}
    vlan_id = re.compile(r"set (?:groups \S+ )?(?:routing-instances \S+ )?vlans "
                         + re.escape(vlan) + r" vlan-id ([0-9]+)")
    identifiers.update(vlan_identifier(match[1]) for row in snapshot.lines if (match := vlan_id.fullmatch(row)))
    if vlan == "default":
        identifiers.add("1")
    return any(vlan_identifier(name) in identifiers for name in guarded)


def running_model(version):
    from . import junos

    models = re.findall(r"^Model: ([a-zA-Z0-9_-]+)\s*$", version, re.MULTILINE)
    if len(models) != 1 or junos.refused_answer(version) or "(more" in version.lower() or not version.endswith("\n"):
        refuse("Junos software inventory is incomplete", "junos_profile_readback_unreadable")
    return models[0]


def firmware_preflight(query, minimum_available_kib=0, *, version=None):
    """Report the running release and locally available space for software staging."""
    from . import junos

    version = query(VERSION) if version is None else version
    model = running_model(version)
    try:
        running = junos.running_version(version)
    except ValueError:
        refuse("Junos software release is unreadable", "junos_profile_readback_unreadable")
    storage = query(STORAGE)
    if junos.refused_answer(storage) or "(more" in storage.lower() or not storage.endswith("\n"):
        refuse("Junos storage inventory is incomplete", "junos_profile_readback_unreadable")
    rows = junos.answer_rows(storage)
    if not rows or not re.fullmatch(r"Filesystem\s+Size\s+Used\s+Avail\s+Capacity\s+Mounted on", rows[0]):
        refuse("Junos storage inventory header is unrecognised", "junos_profile_readback_unreadable")
    filesystems = {}
    for row in rows[1:]:
        match = re.fullmatch(r"\s*\S+\s+\S+\s+\S+\s+(-?[0-9]+(?:\.[0-9]+)?)([KMGT]?)B?\s+-?\d+%\s+(/\S*)",
                             row, re.IGNORECASE)
        if match:
            value, suffix, path = match.groups()
            if path in filesystems:
                refuse("Junos storage inventory has duplicate mount points", "junos_profile_readback_unreadable")
            filesystems[path] = int(float(value) * {"": 1 / 1024, "K": 1, "M": 1024, "G": 1048576,
                                                     "T": 1073741824}[suffix.upper()])
    if not filesystems:
        refuse("Junos storage inventory has no readable filesystems", "junos_profile_readback_unreadable")
    staging_mounts = ("/var/tmp", "/.mount/tmp", "/.mount/var/tmp", "/var", "/.mount/var", "/.mount", "/")
    mount = next((path for path in staging_mounts if path in filesystems), None)
    available = filesystems.get(mount)
    if available is None:
        status = "unverified"
    elif minimum_available_kib:
        status = "sufficient" if available >= minimum_available_kib else "insufficient"
    else:
        status = "unchecked"
    return {"model": model, "version": running, "staging_mount": mount,
            "available_kib_approximate": available, "minimum_available_kib": minimum_available_kib,
            "space_check": status}
