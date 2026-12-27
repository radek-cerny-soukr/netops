"""Junos SRX preflight (platform capability, management path) and readback for the junos srx security profiles."""

from __future__ import annotations

import ipaddress
import re

from netops_core.api import AccessError, Rejected

from ..plan import junos

CAPABILITY = "show security zones | no-more"
ZONE_ROW = re.compile(r"(Security zone|Functional zone): (\S+)")


def _unreadable(what):
    return Rejected(["Junos SRX %s readback is incomplete or unrecognised" % what],
                    reason_codes=["junos_srx_readback_unreadable"])


def _read_failure(exc, what):
    if isinstance(exc, TimeoutError) or any(word in str(exc).lower() for word in ("timeout", "timed out")):
        raise Rejected(["Junos SRX %s timed out" % what], reason_codes=["junos_srx_read_timeout"]) from None
    raise _unreadable(what) from None


def scoped_path(table, key):
    from ..plan import junos_srx as srx

    parts = key.split("@")
    if table == srx.VPN:
        return srx.VPN_OBJECT.path(key)
    if table == srx.ZONE:
        return "security zones security-zone " + key
    if table == srx.ADDRESS:
        return "security address-book global address " + key
    if table == srx.ADDRESS_SET:
        return "security address-book global address-set " + key
    if table == srx.POLICY:
        return "security policies from-zone %s to-zone %s policy %s" % tuple(parts)
    if table == srx.NAT_POOL:
        return "security nat destination pool " + key
    return srx.NAT[table] + parts[0]


def capability(access):
    """The device must know the `security` hierarchy: SRX answers `show security zones`, a switch refuses it."""
    text = access.query(CAPABILITY)
    if junos.refused_answer(text) is not None:
        raise Rejected(["the device has no security zones (show security zones is refused); the SRX profiles apply "
                        "to Junos SRX only"], reason_codes=["junos_srx_unsupported"])
    if "---(more" in text.lower():
        raise _unreadable("capability")
    return text


def _flow_ingress(access, peer, address, port):
    from ..plan import junos_srx as srx

    query = (f"show security flow session source-prefix {peer}/{peer.max_prefixlen} "
             f"destination-prefix {address}/{address.max_prefixlen} destination-port {port} protocol tcp | no-more")
    answer = access.query(query)
    if junos.refused_answer(answer) is not None or "(more" in answer.lower():
        raise ValueError("unreadable SSH flows")
    blocks = [block for block in re.split(r"(?m)^[ \t]+(?=(?:In|Out):)", answer) if block.startswith("In:")]
    totals = re.findall(r"(?m)^[ \t]*Total sessions: ([0-9]+)[ \t]*\r?$", answer)
    if not blocks or totals != [str(len(blocks))]:
        raise ValueError("missing or incomplete SSH flows")
    interfaces = set()
    for block in blocks:
        row = re.match(r"In: (\S+)/[0-9]+ --> (\S+)/([0-9]+);tcp,.*?\bIf: ([^,\s]+)", block, re.S)
        if (row is None or ipaddress.ip_address(row[1]) != peer or ipaddress.ip_address(row[2]) != address
                or row[3] != port or not srx.IFL.fullmatch(row[4])):
            raise ValueError("SSH flow does not identify its ingress interface")
        interfaces.add(row[4])
    return interfaces


def _interface_zones(snapshot):
    zones = {}
    for line in snapshot.lines:
        row = re.match(r"set security zones security-zone (\S+) interfaces (\S+)(?: |$)", line)
        if row:
            zones.setdefault(row[2], set()).add(row[1])
    return zones


def _management(access, device, plan, snapshot):
    from ..plan import junos_srx as srx
    from .exec_junos import SSH_CONNECTIONS, _interface_addresses, _ssh_connections

    table, key = plan["table"], plan["key"]
    if table == srx.POLICY:
        source, destination, _name = key.split("@")
        if "junos-host" not in (source, destination):
            return
    ports = {line.split()[-1] for line in snapshot.lines if re.fullmatch(r"set system services ssh port [0-9]+", line)}
    if len(ports) > 1:
        raise ValueError("ambiguous SSH port")
    port = next(iter(ports), "22")
    sockets = _ssh_connections(access.query(SSH_CONNECTIONS), port)
    if device.check_address and device.check_address != device.address:
        sockets.update(_ssh_connections(access.check_query(SSH_CONNECTIONS), port))
    if not sockets:
        raise ValueError("no management connection")
    terse = access.query("show interfaces terse | no-more")
    if not terse.startswith("Interface ") or "(more" in terse.lower():
        raise ValueError("invalid local interface addresses")
    local = _interface_addresses(terse)
    zones = _interface_zones(snapshot)
    ingress, endpoints = set(), set()
    for address, peer in sorted(sockets, key=lambda pair: (str(pair[0]), str(pair[1]))):
        if address not in local:
            raise ValueError("missing local SSH address")
        if all(srx.MANAGEMENT.fullmatch(ifl) for ifl in local[address]):
            continue
        endpoints.update(local[address])
        ingress.update(_flow_ingress(access, peer, address, port))
    if any(len(zones.get(ifl, ())) != 1 for ifl in ingress):
        raise ValueError("missing or ambiguous SSH ingress zone")
    if table == srx.POLICY:
        if any(zones[ifl] & {source, destination} for ifl in ingress):
            raise Rejected(["the self-traffic policy intersects an SSH management zone"],
                           reason_codes=["junos_srx_management"])
        return
    after = plan["predicted"]["after"] or {}
    kept = set(after.get("interfaces", "").split())
    services = set(after.get("host-inbound-services", "").split())
    for ifl in sorted(ingress | endpoints):
        if key in zones.get(ifl, ()) and (ifl not in kept or not services & {"ssh", "all"}):
            raise Rejected(["the change would cut the management connection through %s in zone %s" % (ifl, key)],
                           reason_codes=["junos_srx_management"])


def prechecks(access, device, plan, snapshot_text):
    from ..plan import junos_srx as srx

    table = plan["table"]
    try:
        capability(access)
        if table == srx.VPN:
            from .exec_junos import _management_endpoints, _require_dedicated_management

            snapshot = junos.load(snapshot_text, plan["firmware"])
            _require_dedicated_management(_management_endpoints(access, device, snapshot))
            from netops_core.port_protection import port_protected

            interface = srx.tunnel_interface(snapshot, plan["key"])
            if port_protected("junos", interface, (device.audit_policy or {}).get("protected_ports", ())):
                srx.reject("the tunnel interface is protected by audit policy", "port_protected")
            path = scoped_path(table, plan["key"])
            prefix = "set " + path + " bind-interface "
            if prefix + interface not in snapshot.lines:
                answer = access.query(f"show configuration {path} | display inheritance | display set | no-more")
                bindings = [row for row in junos.answer_rows(answer) if row.startswith(prefix)]
                if (bindings != [prefix + interface] or not answer.endswith("\n") or "(more" in answer.lower()
                        or junos.refused_answer(answer)):
                    raise _unreadable("inherited VPN binding")
        if table in (srx.ZONE, srx.POLICY):
            _management(access, device, plan, junos.load(snapshot_text, plan["firmware"]))
    except (AccessError, TimeoutError) as exc:
        _read_failure(exc, "preflight")
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Rejected(["the Junos management path could not be established"],
                       reason_codes=["junos_srx_readback_unreadable"]) from None
    plan["prechecks"].append("the device has the security hierarchy; the management connection stays in its zone"
                             if table == srx.ZONE else "the device has the security hierarchy")
    return []


def _zone_interfaces(text, key):
    from ..plan import junos_srx as srx

    rows = [row.rstrip() for row in junos.answer_rows(text)]
    if not rows or ZONE_ROW.fullmatch(rows[0].strip()) is None or ZONE_ROW.fullmatch(rows[0].strip())[2] != key:
        raise ValueError("zone identity")
    bound = [row.split(":", 1)[1].strip() for row in rows if row.strip().startswith("Interfaces bound:")]
    marker = [index for index, row in enumerate(rows) if row.strip() == "Interfaces:"]
    if len(bound) != 1 or len(marker) != 1 or not bound[0].isdigit():
        raise ValueError("zone interface summary")
    names = [row.strip() for row in rows[marker[0] + 1:]]
    if len(names) != int(bound[0]) or not all(srx.IFL.fullmatch(name) for name in names):
        raise ValueError("zone interface list")
    return " ".join(sorted(names))


def observe(access, plan, operational):
    from ..plan import junos_srx as srx
    from .exec_junos import _check_identity, _read

    table, key = plan["table"], plan["key"]
    try:
        rows = [row for row in junos.answer_rows(_read(
            access, "show configuration %s | display set | no-more" % scoped_path(table, key))) if row.strip()]
        if any(not row.startswith("set security ") for row in rows):
            raise _unreadable("configuration")
        names = [row for row in junos.answer_rows(_read(access, "show configuration system host-name | display set"))
                 if row.strip()]
        _check_identity(access, names)
        scoped = junos.load("set version %s\n" % plan["firmware"] + "".join(row + "\n" for row in rows), None)
        entry = srx.entries(scoped, table).get(key)
        if entry is None:
            # a NAT rule-set read also holds the other rules of the set
            rule = " rule %s " % key.split("@")[-1]
            if any(rule in row + " " for row in rows) if table in srx.NAT else rows:
                raise _unreadable("configuration")
            return None
        if entry.unsupported:
            raise _unreadable("configuration of the object")
        if table == srx.ZONE:
            # The check account confirms the interfaces the zone really holds (show security zones <zone>).
            seen = _zone_interfaces(access.check_query("show security zones %s" % key), key)
            if seen != entry.attributes.get("interfaces", ""):
                raise _unreadable("zone interfaces")
        return dict(entry.attributes)
    except (AccessError, TimeoutError) as exc:
        _read_failure(exc, "readback")
    except (KeyError, TypeError, ValueError, AttributeError):
        raise _unreadable("operational") from None


CLUSTER_LINKS = "show chassis cluster interfaces | no-more"
GROUP_HEADER = r"Redundancy[- ]group:"
GROUP_STATUS = re.compile(GROUP_HEADER + r"\s*(\d+)\s*,\s*Failover count:\s*(\d+)", re.IGNORECASE)
STATUS_ROW = re.compile(r"(?:node[01]\b|" + GROUP_HEADER + ")", re.IGNORECASE)
NODE_STATUS = re.compile(r"(node[01])\s+([0-9]+)\s+(primary|secondary)\s+(yes|no)\s+(yes|no)(?:\s+(?:None|-))?",
                         re.IGNORECASE)


def _cluster_rows(answer):
    if not answer.endswith("\n") or "(more" in answer.lower() or junos.refused_answer(answer) is not None:
        raise _unreadable("chassis-cluster")
    return [row.strip() for row in junos.answer_rows(answer)]


def cluster_status(text, key):
    rows = _cluster_rows(text)
    cluster = [match[1] for row in rows if (match := re.fullmatch(r"Cluster ID:\s*([0-9]+)", row))]
    group = [match.groups() for row in rows if (match := GROUP_STATUS.fullmatch(row))]
    nodes = [match.groups() for row in rows if (match := NODE_STATUS.fullmatch(row.lower()))]
    if (len(cluster) != 1 or not 1 <= int(cluster[0]) <= 255 or len(group) != 1 or group[0][0] != key
            or sorted(node[0] for node in nodes) != ["node0", "node1"]
            or sorted(node[2].lower() for node in nodes) != ["primary", "secondary"]
            or any(not 1 <= int(node[1]) <= 255 for node in nodes)):
        raise _unreadable("redundancy-group status")
    if sum(bool(STATUS_ROW.match(row)) for row in rows) != 3:
        raise _unreadable("redundancy-group status")
    return {"cluster": cluster[0], "group": key, "failover_count": int(group[0][1]),
            "primary": next(node[0] for node in nodes if node[2].lower() == "primary"),
            "manual": any(node[4].lower() == "yes" for node in nodes)}


def _links(answer, key, reths):
    rows = _cluster_rows(answer)
    for link in ("Control", "Fabric"):
        status = [match[1].lower() for row in rows
                  if (match := re.fullmatch(rf"{link} link status:\s*(\w+)", row, re.IGNORECASE))]
        if status != ["up"]:
            raise _unreadable("control or fabric link health")
    grouped = [match.groups() for row in rows
               if (match := re.fullmatch(r"(reth[0-9]+)\s+(\w+)\s+" + re.escape(key) + r"(?:\s+.*)?", row))]
    if {name for name, _ in grouped} != reths or len(grouped) != len(reths) or any(
            state.lower() != "up" for _, state in grouped):
        raise _unreadable("redundancy-group interface health")


def _cluster_members(snapshot, key):
    return {match[1] for row in snapshot.lines if (match := re.fullmatch(
        r"set interfaces (reth[0-9]+) redundant-ether-options redundancy-group " + re.escape(key), row))}


def observe_failover(access, target):
    try:
        return cluster_status(access.check_query(target.read), target.key)
    except (AccessError, TimeoutError) as exc:
        _read_failure(exc, "redundancy-group status")


def _cluster_management_paths(access, device, snapshot):
    from .exec_junos import SSH_CONNECTIONS, _interface_addresses, _require_dedicated_management, _ssh_connections

    expected = []
    for address in (device.address, device.check_address):
        names = {ipaddress.ip_address(name) for name in access.resolve_addresses(address)}
        if not names:
            raise ValueError("unresolved management endpoint")
        expected.append(names)
    if expected[0] & expected[1]:
        raise ValueError("management endpoints overlap")
    ports = [match[1] for row in snapshot.lines
             if (match := re.fullmatch(r"set system services ssh port ([0-9]+)", row))]
    if len(ports) > 1:
        raise ValueError("ambiguous SSH port")
    for query, names in zip((access.query, access.check_query), expected, strict=True):
        terse = query("show interfaces terse | no-more")
        rows = junos.answer_rows(terse)
        if not rows or not rows[0].startswith("Interface ") or "(more" in terse.lower():
            raise ValueError("invalid interface inventory")
        sockets = {pair for pair in _ssh_connections(query(SSH_CONNECTIONS), next(iter(ports), "22"))
                   if pair[0] in names}
        if not sockets:
            raise ValueError("management socket could not be located")
        _require_dedicated_management((names, sockets, _interface_addresses(terse), terse))


def failover_prechecks(access, device, target, baseline, snapshot_text):
    from ..plan import junos_srx as srx
    from netops_core.port_protection import port_protected
    try:
        if not device.check_address or device.check_address == device.address:
            srx.reject("cluster failover needs separate management addresses for the two accounts",
                       "port_management_interface")
        if target.key in device.protected.get(srx.FAILOVER, ()):
            srx.reject("the redundancy group is protected", "port_protected")
        snapshot = junos.load(snapshot_text, device.firmware)
        if any(row.startswith("set groups ") and " chassis cluster " in row for row in snapshot.lines):
            srx.reject("cluster group membership is inherited")
        reths = _cluster_members(snapshot, target.key)
        if not reths:
            srx.reject("the data redundancy group must have a redundant Ethernet interface")
        guarded = (*device.protected.get("interface", ()), *(device.audit_policy or {}).get("protected_ports", ()))
        children = {match[1] for row in snapshot.lines
                    if (match := re.fullmatch(r"set interfaces (\S+) (?:gigether|ether)-options "
                                             r"redundant-parent (reth[0-9]+)", row)) and match[2] in reths}
        if any(port_protected("junos", name, guarded) for name in reths | children):
            srx.reject("a redundancy-group interface or member is protected", "port_protected")
        _cluster_management_paths(access, device, snapshot)
        capability(access)
        if cluster_status(access.query(target.read), target.key) != baseline:
            raise _unreadable("redundancy-group state disagrees between accounts")
        for query in (access.query, access.check_query):
            _links(query(CLUSTER_LINKS), target.key, reths)
        return ["Both management accounts see the same primary, healthy control and fabric links and redundant ports."]
    except (AccessError, TimeoutError) as exc:
        _read_failure(exc, "chassis-cluster preflight")
    except (ValueError, KeyError, OSError):
        raise _unreadable("management path") from None


def send_failover(access, target, before):
    if observe_failover(access, target) != before or cluster_status(access.query(target.read), target.key) != before:
        raise Rejected(["The cluster state changed after the approved plan."], reason_codes=["plan_changed"])
    rc, answer = access.query_status(target.write)
    return rc == 0 and not junos.refused_answer(answer) and "(more" not in answer.lower()


def read_failover(access, plan, target, sleep):
    snapshot = junos.load(access.snapshot(), plan["firmware"])
    reths = _cluster_members(snapshot, target.key)
    consecutive = 0
    observed = None
    for attempt in range(8):
        if attempt:
            sleep(3)
        try:
            observed = observe_failover(access, target)
            write_side = cluster_status(access.query(target.read), target.key)
            _links(access.check_query(CLUSTER_LINKS), target.key, reths)
            _links(access.query(CLUSTER_LINKS), target.key, reths)
            agrees = observed == write_side == plan["predicted"]["after"] and bool(reths)
        except (AccessError, TimeoutError, Rejected):
            agrees = False
        consecutive = consecutive + 1 if agrees else 0
        if consecutive == 3:
            return True, observed
    return False, observed or {}
