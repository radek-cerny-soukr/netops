"""Fabric Engine service bindings and isolated fabric changes."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, replace
from typing import Literal

from ..identity.fabric_engine_config import Context, Snapshot
from .fabric_engine_l2 import (
    PORT, VLAN_SELECTOR, Confirmation, Observation, Plan, Protection, Refused, change, checked_vlan, clean_word,
    config_key, decimal, exact_values, management_vlan_ids, object_rows, observe, read_output, standard_vlan,
)
from .fabric_engine_l3 import ip_interface, ipv4, require_outside_management

ADMIN_LIVE_OPERATIONS = {
    "isis": ("update",),
    "smlt": ("update",),
    "spbm": ("update",),
    "virtual-ist": ("create", "update", "delete"),
}
PAIR_PROFILES = frozenset({"virtual-ist", "smlt"})
ADMIN_PROFILES = frozenset(ADMIN_LIVE_OPERATIONS) | {"vlan-i-sid"}


def supports_pair(os, table):
    return os == "fabric_engine" and table in PAIR_PROFILES


ISIS_ENABLE = "router isis enable"
ISIS_DISABLE = "no router isis enable"
ISIS_CONFIRMATION = Confirmation(ISIS_DISABLE, "Do you want to continue (y/n) ?")
ISIS_DISABLE_WARNING = b"WARNING:Disable ISIS will cause traffic disruption"
ISIS_STATUS_QUERY = "show isis | no-more"
ISIS_ADJACENCY_QUERY = "show isis adjacencies | no-more"
ISIS_ADJACENCY_HEADER = "INTERFACE L STATE UPTIME PRI HOLDTIME SYSID HOST-NAME STATUS AREA AREA-NAME"
ISIS_ADJACENCY_ROW = re.compile(
    r"(\S+)\s+([12])\s+UP\s+\d+:\d{2}:\d{2}\s+\d+\s+\d+\s+"
    r"([a-fA-F0-9]{4}(?:\.[a-fA-F0-9]{4}){2})\s+\S+\s+(?:ACTIVE|BACKUP)\s+(HOME|REMOTE)"
    r"(?:\s+\S+)?",
    re.ASCII,
)
ISIS_ADJACENCY_COUNT = re.compile(r"(Home|Remote):\s+(\d+) out of (\d+) interfaces have formed an adjacency")
SPBM_QUERY = "show isis spbm | no-more"
SPBM_INSTANCE = re.compile(
    r"(?m)^[ \t]*1[ \t]+[0-9,-]+[ \t]+[0-9]+[ \t]+"
    r"(?:[a-fA-F0-9]\.[a-fA-F0-9]{2}\.[a-fA-F0-9]{2}[ \t]+)?(enable|disable)[ \t]+"
    r"(?:enable|disable)(?:[ \t]+\S+)+[ \t\r]*$",
    re.ASCII,
)
ISIS_PATH = (Context("router", "isis"),)
VIST_QUERY = "show virtual-ist | no-more"
VIST_ATTRIBUTES = ("peer-ip", "vlan", "peer-system-id", "virtual-bmac")
VIST_UPDATE_ATTRIBUTES = frozenset({"peer-ip", "vlan"})
SMLT_PEER_PRECONDITION = "Keep static member ports administratively shut down on both peers."
SYSTEM_ID = re.compile(r"[a-f0-9]{4}(?:\.[a-f0-9]{4}){2}", re.ASCII)
BMAC = re.compile(r"[a-f0-9]{2}(?::[a-f0-9]{2}){5}", re.ASCII)
VIST_STATUS = re.compile(
    r"(?m)^PEER-IP[ \t]+VLAN[ \t]+ENABLE[ \t]+IST[ \t\r]*\n"
    r"ADDRESS[ \t]+ID[ \t]+IST[ \t]+STATUS[ \t\r]*\n"
    r"-+[ \t\r]*\n(?P<rows>[\s\S]*?)^NEGOTIATED[ \t]+MASTER/[ \t\r]*\n"
    r"DIALECT[ \t]+IST STATE[ \t]+SLAVE[ \t\r]*\n-+[ \t\r]*$(?P<session>[\s\S]*)\Z",
)
VIST_ESTABLISHED = re.compile(r"v[0-9]+\.[0-9]+[ \t]+Up[ \t]+(?:Master|Slave)", re.ASCII)
VIST_DISCONNECTED = re.compile(r"NONE[ \t]+Down[ \t]+(?:Master|Slave)", re.ASCII)


@dataclass(frozen=True)
class PairReadback:
    status: Literal["verified", "peer_pending"]
    observation: Observation


def _management_interface_matches(read_management, query, row):
    output = read_output(read_management(query), "fabric_engine_management_unverified")
    lines = [" ".join(line.split()) for line in output.splitlines() if line.strip()
             and not re.fullmatch(r"[=*-]{3,}", line.strip()) and not line.strip().startswith("Command Execution Time:")]
    return (len(lines) == 4 and lines[:2] == ["Mgmt Interface Information",
            "INST DESCR TYPE ADMIN VLAN ISID PORT VRF PHYSICAL"]
            and re.fullmatch(row, lines[2], re.I) is not None
            and re.fullmatch(r"1 out of [1-9][0-9]* Total Num of mgmt interfaces displayed", lines[3]) is not None)


def _management_is_out_of_band(config, read_management, management_addresses):
    if read_management is None or not management_addresses:
        return False
    oob = (Context("management", "oob"),)
    networks = []
    in_band = []
    try:
        addresses = tuple(ipaddress.IPv4Address(address) for address in management_addresses)
        for row in config.entries:
            if row.verb != "ip address":
                continue
            address, *operands = row.arguments
            interface = ipaddress.IPv4Interface(address if "/" in address else f"{address}/{operands[0]}")
            (networks if row.path == oob else in_band).append(interface.network)
    except (ValueError, IndexError):
        return False
    return (all(any(address in network for network in networks) for address in addresses)
            and not any(address in network for address in addresses for network in in_band)
            and _management_interface_matches(read_management, "show mgmt interface oob",
                                              rf"\d+ Mgmt-oob1 OOB enable - - oob - {BMAC.pattern}"))


def _management_vlan_unrouted(config, vlan, read_management):
    commands = {row.verb for row in config.section((Context("management", vlan),)).entries
                if row.kind == "command"}
    return commands <= {"enable", "disable", "mac-offset"} and _management_interface_matches(
        read_management, "show mgmt interface vlan",
        rf"\d+ Mgmt-vlan VLAN-L2 (?:enable|disable) {vlan} - - - {BMAC.pattern}")


def require_isis_isolation(config, protection, read_management=None, management_addresses=(), *, require_oob=True):
    protection.require(("isis", "global"))
    config_key(config)
    vlans, unspecified = management_vlan_ids(config)
    management_paths = {(Context("vlan", vlan),) for vlan in vlans}
    management_contexts = {row.path for row in config.entries if row.kind == "context" and row.verb == "mgmt vlan"}
    binding = False
    for row in config.entries:
        if row.kind == "command" and row.path[:1] == (Context("management", "clip"),):
            raise Refused("protected_resource")
        if (row.verb == "i-sid" and row.path in management_contexts
                or row.verb == "vlan i-sid" and (
                    unspecified or row.path in management_paths
                    or (not row.path and row.arguments[:1] and row.arguments[0] in vlans)
                )):
            binding = True
    if binding and (unspecified or len(vlans) != 1 or read_management is None
                    or not _management_vlan_unrouted(config, next(iter(vlans)), read_management)):
        raise Refused("protected_resource")
    if binding or (require_oob and management_addresses):
        if not _management_is_out_of_band(config, read_management, management_addresses):
            raise Refused("fabric_engine_management_unverified")


def isis_adjacencies(operational):
    reason = "isis_adjacencies_unverified"
    lines = read_output(operational, reason).splitlines()
    headers = [i for i, line in enumerate(lines) if " ".join(line.split()) == ISIS_ADJACENCY_HEADER]
    if len(headers) != 1:
        raise Refused(reason)
    neighbors = set()
    counts = {}
    for line in lines[headers[0] + 1:]:
        line = line.strip()
        if not line or re.fullmatch(r"[=-]{3,}", line):
            continue
        if count := ISIS_ADJACENCY_COUNT.fullmatch(line):
            area, up, total = count.groups()
            area = area.upper()
            if area in counts or up != total:
                raise Refused(reason)
            counts[area] = up
            continue
        row = ISIS_ADJACENCY_ROW.fullmatch(line)
        if not row or counts or row.groups() in neighbors:
            raise Refused(reason)
        neighbors.add(row.groups())
    by_area = Counter(row[-1] for row in neighbors)
    if counts != {area: str(by_area[area]) for area in ("HOME", "REMOTE")}:
        raise Refused(reason)
    return tuple(sorted(neighbors))


def isis_config_snapshot(config, key):
    if key != "global":
        raise Refused("invalid_key")
    config_key(config)
    owned = [not row.path and row.verb in {"router isis", "no router isis", "default router isis"}
             for row in config.entries]
    lines = [(row.verb, row.arguments) for row, selected in zip(config.entries, owned, strict=True) if selected]
    if lines not in ([], [("router isis", ("enable",))]):
        raise Refused("unsupported_isis")
    return observe(config, owned, {"configured": "yes" if lines else "no"})


def isis_snapshot(config, key, operational):
    observed = isis_config_snapshot(config, key)
    neighbors = isis_adjacencies(operational)
    if observed.values == (("configured", "no"),) and neighbors:
        raise Refused("isis_adjacencies_unverified")
    return replace(observed, adjacencies=neighbors)


def isis_plan(config, key, op, values, protection, impact, operational,
              read_management=None, management_addresses=()):
    if op != "update":
        raise Refused("unsupported_operation")
    exact_values(values, "configured")
    desired = values["configured"]
    if desired not in ("yes", "no"):
        raise Refused("invalid_value")
    require_isis_isolation(config, protection, read_management, management_addresses, require_oob=desired == "no")
    if impact is not True:
        raise Refused("endpoint_impact_required")
    before = isis_snapshot(config, key, operational)
    commands = (ISIS_ENABLE, ISIS_DISABLE) if desired == "yes" else (ISIS_DISABLE, ISIS_ENABLE)
    return change("isis", key, before, values, (commands[0],), (commands[1],),
                  confirmation=ISIS_CONFIRMATION, operational_readback=ISIS_ADJACENCY_QUERY,
                  recovery_command=ISIS_ENABLE, adjacencies_after=() if desired == "no" else None)


def spbm_snapshot(config, key, operational, adjacency):
    if key != "global":
        raise Refused("invalid_key")
    if isis_config_snapshot(config, key).values != (("configured", "yes"),):
        raise Refused("unsupported_spbm")
    owned = [row.path == (Context("router", "isis"),)
             and row.verb in {"spbm", "no spbm", "default spbm"} and row.arguments[:2] == ("1", "lsdb-trap")
             for row in config.entries]
    lines = [(row.verb, row.arguments) for row, selected in zip(config.entries, owned, strict=True) if selected]
    if lines not in ([], [("spbm", ("1", "lsdb-trap", "enable"))]):
        raise Refused("unsupported_spbm")
    output = read_output(operational, "spbm_unverified")
    matches = SPBM_INSTANCE.findall(output)
    instances = re.findall(r"(?m)^[ \t]*Total Num of SPBM instances: ([0-9]+)[ \t\r]*$", output)
    if instances != ["1"] or matches != (["enable"] if lines else ["disable"]):
        raise Refused("spbm_unverified")
    observed = observe(config, owned, {"lsdb-trap": "yes" if lines else "no"})
    return replace(observed, adjacencies=isis_adjacencies(adjacency))


def spbm_plan(config, key, op, values, protection, impact, operational, adjacency,
              read_management=None, management_addresses=()):
    if op != "update":
        raise Refused("unsupported_operation")
    exact_values(values, "lsdb-trap")
    desired = values["lsdb-trap"]
    if desired not in ("yes", "no"):
        raise Refused("invalid_value")
    protection.require(("spbm", key))
    require_isis_isolation(config, protection, read_management, management_addresses)
    if impact is not True:
        raise Refused("endpoint_impact_required")
    before = spbm_snapshot(config, key, operational, adjacency)
    add, drop = "spbm 1 lsdb-trap enable", "no spbm 1 lsdb-trap enable"
    command, inverse = (add, drop) if desired == "yes" else (drop, add)
    prefix = (ISIS_DISABLE, "router isis")
    return change("spbm", key, before, values, (*prefix, command, "exit"), (*prefix, inverse, "exit"),
                  confirmation=ISIS_CONFIRMATION, operational_readback=SPBM_QUERY,
                  recovery_command=ISIS_ENABLE, adjacency_readback=ISIS_ADJACENCY_QUERY,
                  adjacencies_after=before.adjacencies)


def binding_snapshot(config, key):
    decimal(key, 2, 4059)
    path = (Context("vlan", key),)
    _, rows = object_rows(config, *path)
    create = [row for row in rows if row.verb == "vlan create"]
    if len(create) != 1:
        raise Refused("unsupported_vlan")
    standard_vlan(create[0], key)
    bindings = [row for row in rows if row.verb == "vlan i-sid"]
    if len(rows) != 1 + len(bindings) or len(bindings) > 1:
        raise Refused("unsupported_vlan_binding")
    values = None
    if bindings:
        args = bindings[0].arguments
        if len(args) != 2 or args[0] != key:
            raise Refused("unsupported_vlan_binding")
        values = {"i-sid": decimal(args[1], 1, 16777215)}
    return observe(config, [entry in bindings for entry in config.entries], values)


def require_unused(config, vlan, service, protection):
    protection.require(("i-sid", service))
    for entry in config.entries:
        if entry.path == (Context("vlan", vlan),) and entry.verb == "vlan i-sid":
            continue
        if (Context("i-sid", service) in entry.path
                or service in entry.arguments and (entry.verb in {"i-sid", "vlan i-sid", "auto-sense", "vnid"}
                                                     or "i-sid" in entry.arguments)):
            raise Refused("service_referenced")


def vist_config(config, key):
    if key != "global":
        raise Refused("invalid_key")
    config_key(config)
    prefixes = {
        "smlt-peer-system-id": ("peer-system-id", SYSTEM_ID),
        "smlt-virtual-bmac": ("virtual-bmac", BMAC),
    }
    mask = []
    values = {}
    for row in config.entries:
        family = row.verb.removeprefix("no ").removeprefix("default ")
        args = row.arguments
        is_vist = family == "virtual-ist"
        is_spbm = family == "spbm" and len(args) >= 2 and args[1] in prefixes
        mask.append(is_vist or is_spbm)
        if is_vist:
            if (row.path or row.verb != "virtual-ist" or len(args) != 4
                    or args[::2] != ("peer-ip", "vlan") or "peer-ip" in values):
                raise Refused("unsupported_virtual_ist")
            values.update({"peer-ip": ipv4(args[1]), "vlan": decimal(args[3], 2, 4059)})
        if is_spbm:
            attribute, pattern = prefixes[args[1]]
            if row.path != ISIS_PATH or row.verb != "spbm" or len(args) != 3 or args[0] != "1" or attribute in values:
                raise Refused("unsupported_virtual_ist")
            values[attribute] = clean_word(args[2].lower(), pattern)
    if values and values.keys() != set(VIST_ATTRIBUTES):
        raise Refused("unsupported_virtual_ist")
    return observe(config, mask, values or None)


def vist_snapshot(config, key, operational):
    before = vist_config(config, key)
    check_vist_status(before, operational)
    return before


def check_vist_status(observation, operational, *, allow_peer_pending=False):
    output = read_output(operational, "virtual_ist_unverified")
    tables = VIST_STATUS.findall(output)
    if len(tables) != 1:
        raise Refused("virtual_ist_unverified")
    peer_rows, session = tables[0]
    rows = [line.split() for line in peer_rows.splitlines() if line.strip()]
    session = session.strip()
    if observation.values is None:
        if not rows and not session:
            return "verified"
    else:
        values = dict(observation.values)
        local = [values["peer-ip"], values["vlan"], "true"]
        if rows == [[*local, "up"]] and VIST_ESTABLISHED.fullmatch(session):
            return "verified"
        if (allow_peer_pending and rows == [[*local, "down"]]
                and (not session or VIST_DISCONNECTED.fullmatch(session))):
            return "peer_pending"
    raise Refused("virtual_ist_unverified")


def local_system_id(config, read_status=None):
    local_ids = [row.arguments for row in config.entries if row.path == ISIS_PATH and row.verb == "system-id"]
    if not local_ids and read_status is not None:
        reason = "fabric_engine_system_id_unverified"
        output = read_output(read_status(ISIS_STATUS_QUERY), reason)
        automatic = re.findall(r"(?mi)^[ \t]*System ID[ \t]*:[ \t]*([^\s]+)[ \t\r]*$", output)
        if len(automatic) != 1 or not SYSTEM_ID.fullmatch(automatic[0].lower()):
            raise Refused(reason)
        return automatic[0].lower()
    if len(local_ids) != 1 or len(local_ids[0]) != 1:
        raise Refused("manual_system_id_required")
    return clean_word(local_ids[0][0].lower(), SYSTEM_ID)


def check_vist_dependencies(config, values, protection, spbm_operational, system_id=None):
    vlan = values["vlan"]
    checked_vlan(vlan, protection)
    management_vlans, unspecified = management_vlan_ids(config)
    if unspecified or vlan in management_vlans:
        raise Refused("protected_resource")
    if isis_config_snapshot(config, "global").values != (("configured", "yes"),):
        raise Refused("unsupported_spbm")
    spbm = read_output(spbm_operational, "spbm_unverified")
    if (len(SPBM_INSTANCE.findall(spbm)) != 1
            or re.findall(r"(?m)^[ \t]*Total Num of SPBM instances: ([0-9]+)[ \t\r]*$", spbm) != ["1"]):
        raise Refused("unsupported_spbm")
    peer_id = clean_word(values["peer-system-id"], SYSTEM_ID).replace(".", "")
    local_id = (system_id or local_system_id(config)).replace(".", "")
    bmac = clean_word(values["virtual-bmac"], BMAC).replace(":", "")
    for address in (local_id, peer_id, bmac):
        if not int(address, 16) or int(address[:2], 16) & 1:
            raise Refused("invalid_value")
    if len({peer_id, local_id, bmac}) != 3:
        raise Refused("invalid_value")
    _, rows = object_rows(config, Context("vlan", vlan))
    creates = [row for row in rows if row.verb == "vlan create"]
    bindings = [row.arguments for row in rows if row.verb == "vlan i-sid"]
    addresses = [row.arguments for row in rows if row.verb == "ip address" and row.path == (Context("vlan", vlan),)]
    if (len(rows) != 4 or len(creates) != 1 or len(bindings) != 1 or len(bindings[0]) != 2 or bindings[0][0] != vlan
            or len(addresses) != 1 or len(addresses[0]) != 3
            or sum(row.kind == "context" and row.verb == "interface vlan" for row in rows) != 1):
        raise Refused("virtual_ist_vlan_unverified")
    standard_vlan(creates[0], vlan)
    service = decimal(bindings[0][1], 1, 16777215)
    require_unused(config, vlan, service, protection)
    address, netmask, _ = addresses[0]
    try:
        local_ip = ip_interface(str(ipaddress.IPv4Interface(f"{address}/{netmask}")))
    except ValueError:
        raise Refused("virtual_ist_vlan_unverified") from None
    peer = ipaddress.IPv4Address(ipv4(values["peer-ip"]))
    if peer not in local_ip.network or peer in {local_ip.ip, local_ip.network.network_address,
                                               local_ip.network.broadcast_address}:
        raise Refused("peer_subnet_mismatch")
    require_outside_management(local_ip.network, protection)


def vist_commands(source, target):
    commands = [ISIS_DISABLE]
    if source is not None:
        commands.append("no virtual-ist peer-ip")
    if target is None:
        commands.extend(("router isis", "no spbm 1 smlt-peer-system-id", "no spbm 1 smlt-virtual-bmac", "exit"))
    else:
        if source is None:
            commands.extend(("router isis", f"spbm 1 smlt-peer-system-id {target['peer-system-id']}",
                             f"spbm 1 smlt-virtual-bmac {target['virtual-bmac']}", "exit"))
        commands.append(f"virtual-ist peer-ip {target['peer-ip']} vlan {target['vlan']}")
    return (*commands, ISIS_ENABLE)


def vist_plan(config, key, op, values, protection, impact, operational, spbm_operational, system_id=None,
              read_management=None, management_addresses=()):
    protection.require(("virtual-ist", key), ("spbm", "global"))
    require_isis_isolation(config, protection, read_management, management_addresses)
    if impact is not True:
        raise Refused("endpoint_impact_required")
    before = vist_snapshot(config, key, operational)
    source = None if before.values is None else dict(before.values)
    if op == "create" and source is None:
        exact_values(values, *VIST_ATTRIBUTES)
        target = {"peer-ip": ipv4(values["peer-ip"]), "vlan": decimal(values["vlan"], 2, 4059),
                  "peer-system-id": clean_word(values["peer-system-id"], SYSTEM_ID),
                  "virtual-bmac": clean_word(values["virtual-bmac"], BMAC)}
    elif op == "update" and source is not None:
        if not values or not values.keys() <= VIST_UPDATE_ATTRIBUTES:
            raise Refused("unsupported_attributes")
        target = source | values
        target.update({"peer-ip": ipv4(target["peer-ip"]), "vlan": decimal(target["vlan"], 2, 4059)})
        if target == source:
            raise Refused("no_change")
    elif op == "delete" and source is not None:
        exact_values(values)
        target = None
    else:
        raise Refused("unsupported_operation")
    if any(row.verb == "smlt" for row in config.entries):
        raise Refused("resource_referenced")
    for state in (source, target):
        if state is not None:
            check_vist_dependencies(config, state, protection, spbm_operational, system_id)
    return change("virtual-ist", key, before, target, vist_commands(source, target), vist_commands(target, source),
                  confirmation=ISIS_CONFIRMATION, recovery_command=ISIS_ENABLE, operational_readback=VIST_QUERY)


def smlt_query(key):
    return f"show mlt {decimal(key, 1, 512)} | no-more"


def smlt_config(config, key):
    decimal(key, 1, 512)
    _, rows = object_rows(config, Context("mlt", key))
    mode = [row for row in rows if row.verb == "smlt"]
    members = [row.arguments for row in rows if row.verb == "mlt" and row.arguments[:2] == (key, "member")]
    if (len(mode) > 1 or len(rows) != 2 + len(mode) + len(members)
            or sum(row.verb == "mlt" and row.arguments == (key, "enable") for row in rows) != 1
            or sum(row.kind == "context" and row.verb == "interface mlt" for row in rows) != 1):
        raise Refused("unsupported_smlt")
    ports = [port for args in members if len(args) == 3 for port in args[2].split(",")]
    if (any(len(args) != 3 for args in members) or len(ports) != len(set(ports))
            or any(not PORT.fullmatch(port) for port in ports)):
        raise Refused("unsupported_smlt_members")
    observation = observe(config, [entry in mode for entry in config.entries], {"configured": "yes" if mode else "no"})
    return observation, ports


def check_smlt_status(observation, key, operational, *, empty=False, allow_peer_pending=False):
    output = read_output(operational, "smlt_unverified")
    for header in (
        r"MLTID\s+IFINDEX\s+NAME\s+TYPE\s+ADMIN\s+CURRENT\s+MEMBERS\s+ORIGIN\s+IDS",
        r"MLTID\s+NAME\s+CREATED\s+PORT MEMBERS\s+PORT MEMBERS\s+IN DATA PATH",
    ):
        if len(re.findall(rf"(?m)^[ \t]*{header}[ \t\r]*$", output)) != 1:
            raise Refused("smlt_unverified")
    types = re.findall(
        rf"(?m)^[ \t]*{key}[ \t]+\d+[ \t]+\S+[ \t]+(?:access|trunk)[ \t]+(\S+)[ \t]+(\S+)"
        r"[ \t]+(?:[0-9/,-]+[ \t]+)?CONFIG(?:[ \t]+[0-9,-]+)?[ \t\r]*$",
        output,
    )
    partners = re.findall(rf"(?m)^[ \t]*{key}[ \t]+\S+[ \t]+(LOC & REM|LOCAL|REMOTE)[ \t]+", output)
    empty_paired = empty and partners == ["LOC & REM"] and bool(re.search(
        rf"(?m)^[ \t]*{key}[ \t]+\S+[ \t]+LOC & REM[ \t]+NONE[ \t\r]*$", output
    ))
    if observation.values == (("configured", "yes"),):
        if types == [("smlt", "smlt")] and partners == ["LOC & REM"]:
            return "verified"
        if types == [("smlt", "norm")]:
            # A memberless virtual MLT can be paired without a programmed data path.
            if empty_paired:
                return "verified"
            if allow_peer_pending and partners in (["LOCAL"], ["LOC & REM"]):
                return "peer_pending"
    elif types == [("norm", "norm")]:
        # With vIST up, a memberless normal MLT can be visible on both peers too.
        if partners == ["LOCAL"] or empty_paired:
            return "verified"
        if allow_peer_pending and partners == ["LOC & REM"]:
            return "peer_pending"
    raise Refused("smlt_unverified")


def require_vist_up(config, operational):
    vist = vist_snapshot(config, "global", operational).values
    if vist is None:
        raise Refused("virtual_ist_required")
    return dict(vist)["vlan"]


def smlt_snapshot(config, key, operational, vist_operational):
    before, ports = smlt_config(config, key)
    require_vist_up(config, vist_operational)
    check_smlt_status(before, key, operational, empty=not ports)
    return before


def check_smlt_dependencies(config, key, ports, ist_vlan, protection):
    for port in ports:
        protection.require(("interface", port))
        _, rows = object_rows(config, Context("gigabitethernet", port))
        shutdown = [row.verb for row in rows if row.verb in {"shutdown", "no shutdown", "default shutdown"}]
        if shutdown != ["shutdown"] or any(row.verb in {"lacp", "isis", "auto-sense", "flex-uni"} for row in rows):
            raise Refused("smlt_member_not_isolated")
    management_vlans, unspecified = management_vlan_ids(config)
    for row in config.entries:
        if row.verb != "vlan mlt":
            continue
        selectors = [selector for arg in row.arguments[1:] for selector in arg.split(",")]
        if not selectors or any(not VLAN_SELECTOR.fullmatch(selector) for selector in selectors):
            raise Refused("unsupported_smlt_members")
        if not any(min(bounds) <= int(key) <= max(bounds)
                   for bounds in ([int(value) for value in selector.split("-")] for selector in selectors)):
            continue
        if len(row.arguments) != 2 or row.arguments[1] != key:
            raise Refused("unsupported_smlt_members")
        vlan = row.arguments[0]
        if vlan == ist_vlan:
            raise Refused("virtual_ist_vlan_in_use")
        checked_vlan(vlan, protection)
        if unspecified or vlan in management_vlans:
            raise Refused("protected_resource")
        bindings = [entry.arguments for entry in config.entries
                    if entry.path == (Context("vlan", vlan),) and entry.verb == "vlan i-sid"]
        if len(bindings) != 1 or len(bindings[0]) != 2 or bindings[0][0] != vlan:
            raise Refused("smlt_vlan_unverified")
        protection.require(("i-sid", decimal(bindings[0][1], 1, 16777215)))


def smlt_plan(config, key, op, values, protection, impact, operational, vist_operational):
    if op != "update":
        raise Refused("unsupported_operation")
    exact_values(values, "configured")
    desired = values["configured"]
    if desired not in ("yes", "no"):
        raise Refused("invalid_value")
    query = smlt_query(key)
    protection.require(("smlt", key), ("mlt", key), ("interface", f"mlt {key}"))
    if impact is not True:
        raise Refused("endpoint_impact_required")
    before, ports = smlt_config(config, key)
    if before.values == (("configured", desired),):
        raise Refused("no_change")
    ist_vlan = require_vist_up(config, vist_operational)
    check_smlt_dependencies(config, key, ports, ist_vlan, protection)
    check_smlt_status(before, key, operational, empty=not ports)
    command, inverse = ("smlt", "no smlt") if desired == "yes" else ("no smlt", "smlt")
    context = f"interface mlt {key}"
    return change("smlt", key, before, values, (context, command, "exit"), (context, inverse, "exit"),
                  operational_readback=query, vist_readback=VIST_QUERY, peer_precondition=SMLT_PEER_PRECONDITION)


def verify_pair(config: Snapshot, plan: Plan, *, operational, vist_operational=None, undo: bool = False,
                allow_peer_pending: bool = False) -> PairReadback:
    """Verify one staged peer against the plan, with strict operational checks by default."""
    expected = plan.before if undo else plan.after
    if plan.table == "virtual-ist":
        observed = vist_config(config, plan.key)
    elif plan.table == "smlt":
        observed, ports = smlt_config(config, plan.key)
    else:
        raise Refused("unsupported_profile")
    if observed != expected:
        raise Refused("readback_mismatch")
    if plan.table == "virtual-ist":
        status = check_vist_status(observed, operational, allow_peer_pending=allow_peer_pending)
    else:
        require_vist_up(config, vist_operational)
        status = check_smlt_status(observed, plan.key, operational, empty=not ports,
                                   allow_peer_pending=allow_peer_pending)
    return PairReadback(status, observed)


def snapshot(config: Snapshot, table: str, key: str, *, operational=None, vist_operational=None, adjacency=None) -> Observation:
    if table == "vlan-i-sid":
        return binding_snapshot(config, key)
    if table == "isis":
        return isis_snapshot(config, key, operational)
    if table == "spbm":
        return spbm_snapshot(config, key, operational, adjacency)
    if table == "virtual-ist":
        return vist_snapshot(config, key, operational)
    if table == "smlt":
        return smlt_snapshot(config, key, operational, vist_operational)
    raise Refused("unsupported_profile")


def plan(config: Snapshot, table: str, key: str, op: str, values: dict[str, str | None],
         *, protection: Protection, endpoint_impact: bool = False, operational=None, spbm_operational=None,
         vist_operational=None, adjacency=None, system_id=None, read_management=None, management_addresses=()) -> Plan:
    if table == "isis":
        return isis_plan(config, key, op, values, protection, endpoint_impact, operational,
                         read_management, management_addresses)
    if table == "spbm":
        return spbm_plan(config, key, op, values, protection, endpoint_impact, operational, adjacency,
                         read_management, management_addresses)
    if table == "virtual-ist":
        return vist_plan(config, key, op, values, protection, endpoint_impact, operational, spbm_operational,
                         system_id, read_management, management_addresses)
    if table == "smlt":
        return smlt_plan(config, key, op, values, protection, endpoint_impact, operational, vist_operational)
    if table != "vlan-i-sid":
        raise Refused("profile_closed")
    checked_vlan(key, protection)
    before = binding_snapshot(config, key)
    if op == "create" and before.values is None:
        exact_values(values, "i-sid")
        service = decimal(values["i-sid"], 1, 16777215)
        require_unused(config, key, service, protection)
        return change(table, key, before, values, (f"vlan i-sid {key} {service}",), (f"no vlan i-sid {key}",))
    if op == "delete" and before.values is not None:
        exact_values(values)
        service = dict(before.values)["i-sid"]
        require_unused(config, key, service, protection)
        return change(table, key, before, None, (f"no vlan i-sid {key}",), (f"vlan i-sid {key} {service}",))
    raise Refused("unsupported_operation")
