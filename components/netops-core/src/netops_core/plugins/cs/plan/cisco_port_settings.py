"""Shared configuration scope and readback for the Cisco physical-port profiles."""
from dataclasses import dataclass
import hashlib
import re

from netops_core.api import Rejected, without_own_code
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.port_protection import port_protected

from . import cisco_l2_access as access_cfg, cisco_l2_guard as guard, cisco_link_profile as link
import netops_core.plugins.cs.plan.cisco_port_auth as cisco_port_auth

PLATFORMS = ("ios", "iosxe", "nxos")
PORT_TABLES = (*link.TABLES, guard.GUARD, access_cfg.DISCOVERY, access_cfg.TRUST, cisco_port_auth.TABLE)
VLAN_TABLES = (guard.PRIORITY, access_cfg.VLAN)
TABLES = PORT_TABLES + VLAN_TABLES
VLAN_ID = re.compile(r"[1-9][0-9]{0,3}")
GLOBAL_STP = re.compile(r"spanning-tree vlan ([0-9, -]+) priority ([0-9]{1,5})")
GLOBAL_SECURITY = re.compile(r"(ip (?:dhcp snooping|arp inspection) vlan) ([0-9, -]+)")
VLAN_PREFIX = {
    guard.PRIORITY: ("spanning-tree vlan ",),
    access_cfg.VLAN: tuple(command + " " for command in access_cfg.VLAN_COMMANDS.values()),
}
INCOMPLETE = re.compile(r"--\s*More\s*--|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]", re.I)
LINK_SETTLE_SECONDS = 12


def reject(message, code="port_usage_unreadable", *, command=None):
    details = [{"code": code, "command": command}] if command is not None else []
    return Rejected([message], reason_codes=[code], reason_details=details)


@dataclass(frozen=True)
class Setting:
    command: str
    reset: str
    values: dict | None = None
    pattern: re.Pattern | None = None

    def owns(self, line):
        statement = line.removeprefix("no ")
        return statement == self.command or statement.startswith(self.command + " ")

    def read(self, line):
        if self.values is not None:
            for value, command in self.values.items():
                if line == command:
                    return value
        elif line.startswith(self.command + " "):
            value = line[len(self.command) + 1:]
            if self.pattern.fullmatch(value):
                return value
        raise ValueError

    def write(self, value):
        if value is None:
            return self.reset
        if self.values is not None:
            return self.values[value]
        return self.command + " " + value


def toggle(command, *, negative=True):
    reset = "no " + command
    values = {"enabled": command}
    if negative:
        values["disabled"] = reset
    return Setting(command, reset, values)


def choices(command, *values, reset=None):
    return Setting(command, reset or "no " + command, {value: command + " " + value for value in values})


def settings(platform, table):
    nx = platform == "nxos"
    if table == cisco_port_auth.TABLE:
        return cisco_port_auth.settings()
    if table in link.TABLES:
        return {name: Setting(name, "no " + name, pattern=pattern)
                for name, pattern in (("speed", link.SPEED), ("duplex", link.DUPLEX), ("mtu", link.MTU))
                if not (nx and name == "duplex")}
    if table == guard.GUARD:
        stp = "spanning-tree port type" if nx else "spanning-tree portfast"
        edge = ({"enabled": stp + " edge", "disabled": stp + " normal"} if nx else
                {"enabled": stp + (" edge" if platform == "iosxe" else ""), "disabled": stp + " disable"})
        udld = (choices("udld", "enable", "disable") if nx else
                Setting("udld port", "no udld port", {"enable": "udld port", "aggressive": "udld port aggressive",
                                                     "disable": "udld port disable"}))
        return {
            "edge": Setting(stp, "no " + stp, edge),
            "bpdu-guard": choices("spanning-tree bpduguard", "enable", "disable"),
            "stp-guard": choices("spanning-tree guard", "root", "loop"),
            **({"udld-aggressive": toggle("udld aggressive", negative=False)} if nx else {}),
            "udld": udld,
            **{name: Setting("storm-control %s level" % name, "no storm-control %s level" % name,
                             pattern=guard.STORM_LEVEL) for name in guard.STORMS},
        }
    if table == access_cfg.DISCOVERY:
        return {name: toggle(command) for name, command in (
            ("lldp-transmit", "lldp transmit"), ("lldp-receive", "lldp receive"), ("cdp", "cdp enable"))}
    return {name + "-trust": toggle(command.removesuffix(" vlan") + " trust", negative=False)
            for name, command in access_cfg.VLAN_COMMANDS.items()}


def port_state(platform, table, lines):
    state = {}
    config = settings(platform, table)
    for line in lines:
        for name, setting in config.items():
            if not setting.owns(line):
                continue
            try:
                # The older PortFast form and the newer edge form have the same access-port meaning.
                if name == "edge" and platform != "nxos" and line in (
                        "spanning-tree portfast", "spanning-tree portfast edge"):
                    value = "enabled"
                else:
                    value = setting.read(line)
                if name in guard.STORMS:
                    value = guard.storm_level(value, platform)
                if name in state:
                    raise ValueError
            except ValueError:
                raise reject("ambiguous or unsupported configured %s" % name) from None
            state[name] = value
            break
    if table == access_cfg.DISCOVERY:
        return {name: value for name, value in state.items() if value == "disabled"}
    return state


def _configured_vlans(text):
    from .ios import vlan_numbers

    if not re.fullmatch(r"[0-9, -]+", text):
        raise ValueError
    try:
        return vlan_numbers(text.replace(" ", ""))
    except Rejected:
        raise ValueError from None


def vlan_config(table, lines):
    """Expand only owned VLAN statements so splitting a configured range leaves other VLANs bound."""
    members = {}
    rest = []
    for line in lines:
        match = GLOBAL_STP.fullmatch(line) if table == guard.PRIORITY else GLOBAL_SECURITY.fullmatch(line)
        if not match:
            # Other STP VLAN commands (for example timers) belong to the unchanged configuration.
            if (table == access_cfg.VLAN and line.startswith(VLAN_PREFIX[table])
                    or table == guard.PRIORITY and line.startswith(VLAN_PREFIX[table]) and " priority" in line):
                raise reject("unsupported VLAN statement in the running configuration")
            rest.append(line)
            continue
        try:
            if table == guard.PRIORITY:
                scope, raw = match.groups()
                name, value = "priority", guard.priority(raw)
            else:
                command, scope = match.groups()
                name = next(name for name, prefix in access_cfg.VLAN_COMMANDS.items() if prefix == command)
                value = "enabled"
            for vlan in _configured_vlans(scope):
                key = (name, vlan)
                if key in members:
                    raise ValueError
                members[key] = value
        except ValueError:
            raise reject("ambiguous or unsupported VLAN statement in the running configuration") from None
    return members, rest


def _entry(platform, snapshot, table, key, entry_type):
    entry = entry_type(key)
    if table in PORT_TABLES:
        from . import ios, nxos

        parent = snapshot.interfaces.get(key)
        physical = nxos.ETHERNET if platform == "nxos" else ios.ETHERNET
        if not parent or not physical.fullmatch(key):
            raise reject("the physical interface is missing from the running configuration")
        indent = "  " if platform == "nxos" else " "
        entry.attributes.update(port_state(platform, table, direct_lines(parent.children, indent)))
    else:
        if not VLAN_ID.fullmatch(key) or not 1 <= int(key) <= 4094:
            raise reject("invalid VLAN ID", "vlan_missing")
        members, _ = vlan_config(table, snapshot.lines)
        entry.attributes.update({name: value for (name, vlan), value in members.items() if vlan == int(key)})
    return entry


def entries(platform, snapshot, table, key, entry_type):
    return {key: _entry(platform, snapshot, table, key, entry_type)}


def digest_lines(lines, volatile):
    """The lines of a running configuration for a rest digest, without the volatile header.

    After a restart IOS prints one separator "!" above the first statement; the first change adds the comment with its
    time and a second separator. The separators above the first statement always count as these two, so a digest stored
    by an earlier version still matches. Every other "!" stays: it can be the text of a banner. NX-OS has none here."""
    kept = [line for line in lines if not line.startswith(volatile)]
    first = next((index for index, line in enumerate(kept) if not line.startswith("!")), len(kept))
    header = [line for line in kept[:first] if line != "!"]
    return kept if len(header) == first else ["!", "!", *header, *kept[first:]]


def rest_digest(platform, snapshot, table, key, volatile, *, safeguard=None):
    lines = digest_lines(snapshot.lines, volatile)
    if safeguard:
        kept, skipping = [], False
        for line in lines:
            if not line.startswith(" ") and not (skipping and line == "end-job"):
                skipping = line in ("scheduler job name " + safeguard, "scheduler schedule name " + safeguard)
            if not skipping:
                kept.append(line)
        lines = kept
    if table in PORT_TABLES:
        lines = replace_port_lines(platform, table, key, lines, {})
    else:
        members, lines = vlan_config(table, lines)
        lines.extend("%s vlan %d = %s" % (name, vlan, value)
                     for (name, vlan), value in sorted(members.items()) if vlan != int(key))
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def canonical_changes(platform, table, changes):
    changes = dict(changes)
    try:
        if table == guard.GUARD:
            for name in guard.STORMS:
                if changes.get(name) is not None:
                    changes[name] = guard.storm_level(changes[name], platform)
        if table == guard.PRIORITY and changes.get("priority") is not None:
            changes["priority"] = guard.priority(changes["priority"])
    except ValueError:
        raise reject("invalid storm-control percentage or STP priority") from None
    return changes


def render(platform, table, key, before, after):
    if table in PORT_TABLES:
        config = settings(platform, table)
        # Clear an incompatible duplex before changing speed, including on the inverse.
        order = cisco_port_auth.order(before, after) if table == cisco_port_auth.TABLE else list(config)
        if after.get("duplex") in (None, "auto", "full") and before.get("duplex") == "half":
            order.remove("duplex")
            order.insert(0, "duplex")
        changed = []
        if platform == "nxos" and table == guard.GUARD:
            # Aggressive UDLD and port enablement are separate settings on NX-OS.
            order.remove("udld-aggressive")
            removed = [name for name in ("udld-aggressive", "udld")
                       if name in before and before[name] != after.get(name)]
            changed.extend("no " + config[name].write(before[name]) for name in removed)
            if "udld" in removed and "udld" not in after:
                order.remove("udld")
            if "udld-aggressive" in after:
                order.insert(order.index("udld") + 1 if "udld" in order else 0, "udld-aggressive")
        changed.extend(port_line(platform, table, name, after.get(name)) for name in order
                       if before.get(name) != after.get(name))
        return ["configure terminal", "interface " + key, *changed, "end"]
    if table == guard.PRIORITY:
        if "priority" not in after:
            return ["configure terminal", "no spanning-tree vlan %s priority" % key, "end"]
        return ["configure terminal", "spanning-tree vlan %s priority %s" % (key, after["priority"]), "end"]
    # DHCP snooping supplies DAI's binding database. Disable DAI first on the way back.
    order = ("dhcp-snooping", "arp-inspection") if "dhcp-snooping" in after else ("arp-inspection", "dhcp-snooping")
    commands = [("" if name in after else "no ") + access_cfg.VLAN_COMMANDS[name] + " " + key
                for name in order if before.get(name) != after.get(name)]
    return ["configure terminal", *commands, "end"]


def attributes(platform, table):
    if table in PORT_TABLES:
        return set(settings(platform, table))
    if table == guard.PRIORITY:
        return {"priority"}
    return set(access_cfg.VLAN_COMMANDS)


def validate(platform, snapshot, table, key, before, after, protected):
    lines = snapshot.lines
    if table == cisco_port_auth.TABLE:
        cisco_port_auth.validate(snapshot, key, before, after)
    if table in link.TABLES:
        link.validate(before)
        link.validate(after)
    if table == access_cfg.VLAN:
        if any("arp-inspection" in state and "dhcp-snooping" not in state for state in (before, after)):
            raise reject("DAI without DHCP snooping on the selected VLAN is outside this profile")
        if any(name in after for name in access_cfg.VLAN_COMMANDS):
            prerequisite = "feature dhcp" if platform == "nxos" else "ip dhcp snooping"
            if prerequisite not in lines or "ip dhcp snooping" not in lines:
                raise reject("enable the device's DHCP snooping service before selecting VLANs")
    if table == access_cfg.TRUST and platform == "nxos" and "feature dhcp" not in lines:
        raise reject("the DHCP feature must be enabled for port trust")
    if table == access_cfg.DISCOVERY:
        if any(before.get(name) != after.get(name) for name in ("lldp-transmit", "lldp-receive")):
            prerequisite = "feature lldp" if platform == "nxos" else "lldp run"
            if prerequisite not in lines:
                raise reject("enable LLDP globally before changing port LLDP settings")
        if before.get("cdp") != after.get("cdp") and any(line in lines for line in ("no cdp run", "no feature cdp")):
            raise reject("enable CDP globally before changing port CDP settings")
    if table == guard.GUARD:
        if any(state.get("edge") == "enabled" and "stp-guard" in state for state in (before, after)):
            raise reject("PortFast/edge mode and root/loop guard require separate port roles")
        if platform == "nxos":
            # Normal STP and media-dependent UDLD defaults can disappear from running-config.
            if before.get("edge") != after.get("edge") and any(
                    state.get("edge") == "disabled" for state in (before, after)):
                raise reject("NX-OS normal port type overrides cannot be verified in both directions", "action_unsupported")
            if before.get("udld") != after.get("udld"):
                raise reject("NX-OS per-port UDLD enablement cannot be verified across media defaults", "action_unsupported")
            if before.get("udld-aggressive") != after.get("udld-aggressive"):
                if "feature udld" not in lines:
                    raise reject("the UDLD feature must be enabled for per-port UDLD settings")
                if before.get("udld") == "disable":
                    raise reject("aggressive UDLD needs UDLD enabled on the port")
    if table == guard.PRIORITY:
        if "spanning-tree mode mst" in lines:
            raise reject("per-VLAN STP priority requires a per-VLAN spanning-tree mode")
        for line in lines:
            if line.startswith("no spanning-tree vlan "):
                try:
                    disabled = _configured_vlans(line.removeprefix("no spanning-tree vlan "))
                except ValueError:
                    raise reject("cannot interpret disabled STP VLANs") from None
                if int(key) in disabled:
                    raise reject("spanning tree is disabled on the selected VLAN")
    if table in PORT_TABLES:
        protect_port(platform, snapshot, table, key, protected or {})
    elif key in {str(value) for value in (protected or {}).get("vlan", ())}:
        raise reject("the target is a protected VLAN", "port_management_vlan")


def direct_lines(lines, indent):
    return [line[len(indent):] for line in lines
            if line.startswith(indent) and not line.startswith(indent + " ")]


def port_line(platform, table, name, value):
    setting = settings(platform, table)[name]
    if table == access_cfg.DISCOVERY and value is None:
        return setting.write("enabled")
    return setting.write(value)


def replace_port_lines(platform, table, key, lines, state):
    indent = "  " if platform == "nxos" else " "
    config = settings(platform, table)
    inside = False
    kept = []
    for line in lines:
        if not line.startswith(" "):
            inside = line == "interface " + key
            kept.append(line)
            if inside:
                kept.extend(indent + config[name].write(value) for name, value in state.items())
        elif not (inside and direct_lines([line], indent) and
                  any(item.owns(line[len(indent):]) for item in config.values())):
            kept.append(line)
    return kept


def snapshot_after(text, plan):
    platform, table, key = plan["platform"], plan["table"], plan["key"]
    state = plan["predicted"]["after"]
    if table in PORT_TABLES:
        lines = replace_port_lines(platform, table, key, text.splitlines(), state)
    else:
        members, lines = vlan_config(table, text.splitlines())
        members = {(name, vlan): value for (name, vlan), value in members.items() if vlan != int(key)}
        members.update({(name, int(key)): value for name, value in state.items()})
        grouped = {}
        for (name, vlan), value in members.items():
            grouped.setdefault((name, value), []).append(vlan)
        position = lines.index("end") if "end" in lines else len(lines)
        from .ios import vlan_text
        added = []
        for (name, value), vlans in sorted(grouped.items()):
            scope = vlan_text(vlans) if len(vlans) < 4094 else "1-4094"
            if name == "priority":
                added.append("spanning-tree vlan %s priority %s" % (scope, value))
            else:
                added.append(access_cfg.VLAN_COMMANDS[name] + " " + scope)
        lines[position:position] = added
    return "\n".join(lines) + "\n"


def protect_port(platform, snapshot, table, key, protected):
    names = [name for kind in ("interface", "ports", "vlan-membership", "l3-interface",
                               "port-channel-member", "etherchannel-member", *PORT_TABLES)
             for name in protected.get(kind, ())]
    if port_protected(platform, key, names) or key.casefold() in {name.casefold() for name in names}:
        raise reject("the interface is protected by inventory", "port_protected")
    lines = snapshot.interface_lines(key)
    if any(line.startswith(("channel-group ", "vpc ", "stackwise-virtual ")) for line in lines):
        raise reject("aggregate members and stack links are protected", "port_lag_member")
    if any(line.startswith(("switchport monitor", "switchport private-vlan", "service instance ",
                            "spanning-tree port type network", "spanning-tree portfast network")) for line in lines):
        raise reject("the interface has a monitor or specialized switching role", "port_uplink")
    if any(name.startswith(key + ".") for name in snapshot.interfaces):
        raise reject("the physical link serves a subinterface", "port_uplink")
    if platform != "nxos" and snapshot.management_vrf(key):
        raise reject("the interface is in a management VRF", "port_management_interface")
    if platform == "nxos":
        if re.fullmatch(r"Ethernet[1-9][0-9]{2}/1/\d+", key):
            raise reject("the interface is a FEX host port", "port_uplink")
        if "vrf member management" in lines:
            raise reject("the interface is in the management VRF", "port_management_interface")
    if table != link.ROUTED_LINK and any(line.startswith(("no switchport", "ip address ", "ipv6 address ",
                                                          "ip unnumbered ")) for line in lines):
        raise reject("the interface is routed", "port_routed")


def _read(read, platform, command, *, allow_disabled=False):
    from . import ios, nxos

    AccessError = current_host(Role.ADMIN).access.AccessError
    try:
        text = read(command)
    except (AccessError, TimeoutError) as exc:
        raise _read_error(platform, exc, command=command) from None
    if not text.strip() or INCOMPLETE.search(text):
        raise reject("a Cisco port or VLAN answer is incomplete", command=command)
    if allow_disabled and _discovery_disabled(text):
        return text
    refused = nxos.cli_error("\n" + text) if platform == "nxos" else ios.refused(text)
    if refused:
        raise reject("the device refused a Cisco port or VLAN read", command=command)
    return text


def _read_error(platform, exc, *, command=None):
    if isinstance(exc, TimeoutError) or re.search(r"timeout|timed out|within", str(exc), re.I):
        code = "nxos_l2_read_timeout" if platform == "nxos" else "ios_port_read_timeout"
        return reject("a Cisco port or VLAN read timed out", code, command=command)
    return reject("a Cisco port or VLAN read failed", command=command)


def _discovery_disabled(text):
    return bool(re.fullmatch(r"(?:% |Feature )?(?:lldp|cdp) is not enabled[.]?", text.strip(), re.I))


def _management_vlans(device, snapshot, management=()):
    policy = getattr(device, "audit_policy", None) or {}
    protected = device.protected or {}
    vlans = {str(value) for value in (*policy.get("management_vlans", ()), *protected.get("vlan", ()))}
    for name in snapshot.interfaces:
        if not re.fullmatch(r"Vlan[1-9][0-9]{0,3}", name, re.I):
            continue
        if name in management or any(line.startswith(("ip address ", "ipv6 address ", "ip unnumbered ",
                                                       "ipv6 enable")) for line in snapshot.interface_lines(name)):
            vlans.add(name[4:])
    return vlans


def _vlan_port_protection(platform, snapshot, device, key):
    """Refuse a protected interface that could carry the VLAN, including dynamic ports and trunks."""
    protected = device.protected or {}
    policy = getattr(device, "audit_policy", None) or {}
    selectors = tuple(name for kind in ("interface", "ports", "vlan-membership", *PORT_TABLES)
                      for name in protected.get(kind, ())) + tuple(policy.get("protected_ports", ()))
    names = {selector.casefold() for selector in selectors}
    for name in snapshot.interfaces:
        if not (port_protected(platform, name, selectors) or name.casefold() in names):
            continue
        lines = snapshot.interface_lines(name)
        if name.lower().startswith("mgmt") or "no switchport" in lines or re.fullmatch(r"Loopback\d+", name, re.I):
            continue
        if re.fullmatch(r"Vlan\d+", name, re.I) and name[4:] != key:
            continue
        if "switchport mode access" in lines:
            vlans = [line.split()[-1] for line in lines if line.startswith(
                ("switchport access vlan ", "switchport voice vlan "))]
            if not any(line.startswith("switchport access vlan ") for line in lines):
                vlans.append("1")
            if all(value == "none" or value.isdecimal() for value in vlans) and key not in vlans:
                continue
        raise reject("a protected interface may carry the selected VLAN", "port_protected")


def _vlan_prechecks(access, read, device, snapshot, plan, management_vlans, model):
    platform, key, table = plan["platform"], plan["key"], plan["table"]
    reserved = (int(key) in model.RESERVED_VLANS if platform == "nxos" else key in model.RESERVED_VLANS)
    if key == "1" or reserved:
        raise reject("the default or reserved VLAN is protected", "vlan_reserved")
    if key in management_vlans or key in (device.protected or {}).get("vlan", ()):
        raise reject("the target is a management or protected VLAN", "port_management_vlan")
    _vlan_port_protection(platform, snapshot, device, key)
    if platform == "iosxe":
        from ..adapter import cisco_forwarding_guard as forwarding

        management = forwarding.management(access, device, platform, snapshot)
        forwarding.vlan(access, platform, snapshot, key, management)
    elif platform == "nxos":
        from . import nxos_vlan_usage

        nxos_vlan_usage.access_members(read, snapshot, key)
        if table == guard.PRIORITY:
            nxos_vlan_usage.verify_stp(read, key)
    elif not model.vlan_exists(read("show vlan id " + key), key):
        raise reject("the VLAN does not exist", "vlan_missing")
    # These commands affect a whole VLAN. A present VLAN can carry traffic without listing any access port.
    _require_impact(plan)
    if platform != "nxos" and table == guard.PRIORITY:
        text = read("show spanning-tree vlan " + key)
        inactive = platform == "iosxe" and text.strip() == f"Spanning tree instance(s) for vlan {key} does not exist."
        if not inactive and not re.search(r"^VLAN0*" + key + r"\s*$", text, re.M | re.I):
            raise reject("per-VLAN spanning tree is not operational on the selected VLAN")
    plan["prechecks"].append("VLAN exists and is outside the management and protected interface scope")


def _require_impact(plan):
    if plan.get("endpoint_impact") != plan["key"]:
        raise reject("endpoint_impact must name the active port or VLAN", "endpoint_impact_required")


def _neighbors(read, platform, key):
    from . import ios, nxos

    lldp = read("show lldp neighbors", allow_disabled=True)
    cdp = read("show cdp neighbors", allow_disabled=True)
    if platform == "nxos":
        short = nxos.short_name(key)
        lldp_ports = set() if _discovery_disabled(lldp) else nxos.lldp_ports(lldp)
        cdp_ports = set() if _discovery_disabled(cdp) else nxos.cdp_ports(cdp)
        return short in lldp_ports or short in cdp_ports
    lldp_ports = set() if _discovery_disabled(lldp) else ios.lldp_ports(lldp, require_complete=True)
    cdp_ports = set() if _discovery_disabled(cdp) else ios.cdp_ports(cdp, require_complete=True)
    return ios.short_name(key) in lldp_ports or ios.cdp_name(key) in cdp_ports


def _nxos_port_neighbors(access, key):
    from . import nxos

    AccessError = current_host(Role.ADMIN).access.AccessError
    for protocol, ports in (("cdp", nxos.cdp_ports), ("lldp", nxos.lldp_ports)):
        command = f"show {protocol} neighbors interface {key}"
        try:
            status, text = access.query_status(command)
        except (AccessError, TimeoutError) as exc:
            raise _read_error("nxos", exc, command=command) from None
        if INCOMPLETE.search(text):
            raise reject("the NX-OS neighbor answer is incomplete", command=command)
        answer = text.strip()
        if (protocol == "cdp" and status == 0 and answer == "Note: CDP Neighbor entry not found"
                or protocol == "lldp" and status == 244 and re.fullmatch(
                    r"ERROR: No neighbour information(?:\s+Cmd exec error\.)?", answer)):
            continue
        if _discovery_disabled(text) and status in (0, 244):
            continue
        if status != 0 or nxos.cli_error("\n" + text):
            raise reject("the device refused the NX-OS neighbor read", command=command)
        found = ports(text)
        if nxos.short_name(key) in found:
            return True
        if found:
            raise reject("the NX-OS neighbor answer names another interface", command=command)
    return False


def _ios_mode(read, key, *, routed, snapshot):
    from . import ios

    # IOS routers without a switch ASIC can refuse the switchport command. A positive IP interface
    # read and a configured L3 address distinguish those from a missing switchport response on a switch.
    try:
        text = read("show interfaces %s switchport" % key)
    except Rejected as exc:
        if not routed or exc.reasons != ["the device refused a Cisco port or VLAN read"] or not any(
                line.startswith(("ip address ", "ipv6 address ", "ip unnumbered "))
                for line in snapshot.interface_lines(key)):
            raise
        description = read("show ip interface " + key)
        if not re.search(r"^" + re.escape(key) + r" is (?:administratively )?(?:up|down), line protocol is ", description, re.M):
            raise reject("cannot verify the routed interface") from None
        return "routed", set()
    switchport = ios.switchport(text, key)
    if switchport is None:
        raise reject("cannot verify switchport state")
    if switchport["mode"] == "routed":
        return "routed", set()
    membership = ios.switchport_membership(text, key)
    operational = ios.switchport_operational_mode(text, key, xe=True)
    if switchport["mode"] not in ("static access", "trunk"):
        raise reject("a negotiating port may be an uplink", "port_uplink")
    mode = "trunk" if switchport["mode"] == "trunk" or operational == "trunk" else "access"
    return mode, _membership_vlans(membership, mode, ios.vlan_numbers)


def _nxos_mode(read, snapshot, key, status):
    from . import nxos

    if status["vlan"] == "routed" and "switchport" not in snapshot.interface_lines(key):
        return "routed", set()
    text = read("show interface %s switchport" % key)
    membership = nxos.membership_status(text, key)
    mode = "trunk" if membership["mode"] == "trunk" or status["vlan"] == "trunk" else "access"
    voice = [line.split()[-1] for line in snapshot.interface_lines(key) if line.startswith("switchport voice vlan ")]
    if voice and not all(re.fullmatch(r"[1-9][0-9]{0,3}", value) for value in voice):
        raise reject("cannot verify the voice VLAN")
    return mode, _membership_vlans(membership, mode, nxos.trunk_vlans) | set(voice)


def _membership_vlans(membership, mode, allowed):
    vlans = {membership["access-vlan"], membership.get("voice-vlan")}
    if mode == "trunk":
        vlans.update(str(number) for number in allowed(membership["allowed-vlans"]))
        vlans.add(membership["native-vlan"])
    return vlans


def _link_capability(read, platform, plan, key):
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    mtu = after.get("mtu")
    if platform == "nxos" and plan["table"] == link.LINK and mtu not in (None, "1500", before.get("mtu")):
        command = 'show running-config all | include "^hostname |^system jumbomtu "'
        text = read(command)
        hosts = re.findall(r"^hostname \S+[ \t]*$", text, re.M)
        values = re.findall(r"^system jumbomtu ([1-9][0-9]{3,4})[ \t]*$", text, re.M)
        if len(hosts) != 1 or len(values) != 1:
            raise reject("cannot verify the configured system jumbo MTU", command=command)
        if mtu != values[0]:
            raise reject("an NX-OS Layer 2 port requires the default or system jumbo MTU",
                         "mtu_value_unsupported", command=command)
    needed = {name: after[name] for name in ("speed", "duplex") if name in after and before.get(name) != after[name]}
    if not needed:
        return
    command = ("show interface" if platform == "nxos" else "show interfaces") + " %s capabilities" % key
    text = read(command)
    if not re.search(r"^\s*" + re.escape(key) + r"\s*$", text, re.M | re.I):
        raise reject("the port capability answer does not identify the selected interface")
    for name, value in needed.items():
        fields = re.findall(r"^\s*" + name + r":[ \t]*([A-Za-z0-9, /-]+)\s*$", text, re.M | re.I)
        if len(fields) != 1 or value not in re.split(r"[,/\s]+", fields[0].lower()):
            raise reject("the port does not report support for the requested %s" % name)


def _iosxe_capability(access, read, table, key, before, after):
    from . import ios

    AccessError = current_host(Role.ADMIN).access.AccessError
    fields = ("mtu",) if table == link.LINK else guard.STORMS
    if not any(before.get(name) != after.get(name) for name in fields):
        return
    if not ios.is_iol_l2(ios.version(read("show version"))):
        return
    if table == link.LINK:
        command = f"show interfaces {key} capabilities"
        if read(command).strip() == key:
            raise reject("IOS XE IOL-L2 does not support a user-settable Ethernet switchport MTU",
                         "iosxe_iol_l2_mtu_unsupported", command=command)
        return
    command = "show storm-control " + key
    try:
        status, text = access.check_query_status(command)
    except (AccessError, TimeoutError) as exc:
        raise _read_error("iosxe", exc, command=command) from None
    if status == 0 and text.strip() == f'Line has invalid autocommand "{command}"':
        raise reject("IOS XE IOL-L2 does not support storm control on Ethernet switchports",
                     "iosxe_iol_l2_storm_unsupported", command=command)
    if status or not text.strip() or INCOMPLETE.search(text) or ios.refused(text):
        raise reject("the IOS XE storm-control capability read could not be verified", command=command)


def live_prechecks(access, device, plan, snapshot_text, *, require_connected=False):
    try:
        _live_prechecks(access, device, plan, snapshot_text, require_connected=require_connected)
    except Rejected as exc:
        if not without_own_code(exc):
            raise
        raise reject("a Cisco port or VLAN preflight answer could not be verified") from None
    return []


def _live_prechecks(access, device, plan, snapshot_text, *, require_connected):
    from . import ios, nxos
    from ..adapter import exec_ios, exec_nxos

    AccessError = current_host(Role.ADMIN).access.AccessError
    platform, table, key = plan["platform"], plan["table"], plan["key"]
    model = nxos if platform == "nxos" else ios
    snapshot = model.load(snapshot_text, plan["firmware"])
    if platform == "iosxe" and table == cisco_port_auth.TABLE and not require_connected:
        before, after = (plan["predicted"][side] for side in ("before", "after"))
        if any(before.get(name) != after.get(name) for name in cisco_port_auth.AUTH_ATTRIBUTES):
            cisco_port_auth.verify_legacy(access)

    def read(command, **options):
        return _read(access.query, platform, command, **options)

    management = {"mgmt0"}
    if platform == "nxos":
        # Require the live SSH socket to use the management VRF through mgmt0 on this device.
        try:
            exec_nxos._require_oob_management(access, snapshot)
        except (AccessError, TimeoutError) as exc:
            raise _read_error(platform, exc) from None
    else:
        class ReadAccess:
            query = staticmethod(read)

        management, _ = exec_ios._management(ReadAccess(), snapshot, require_all=True)

    management_vlans = _management_vlans(device, snapshot, management)
    if table in VLAN_TABLES:
        _vlan_prechecks(access, read, device, snapshot, plan, management_vlans, model)
        return
    if key in management or any(name.startswith(key + ".") for name in management):
        raise reject("the interface carries SSH management", "port_management_interface")
    if port_protected(platform, key, (getattr(device, "audit_policy", None) or {}).get("protected_ports", ())):
        raise reject("the interface is protected by policy", "port_protected")
    routed = table == link.ROUTED_LINK
    if platform == "nxos":
        status = nxos.status_row(read("show interface %s status" % key), key)
        if status is None:
            raise reject("cannot identify the port in the status answer")
        mode, vlans = _nxos_mode(read, snapshot, key, status)
        status = status["status"]
    else:
        mode, vlans = _ios_mode(read, key, routed=routed, snapshot=snapshot)
        if routed:
            detail = read("show interfaces " + key)
            status = _interface_status(detail, key)
        else:
            status = ios.status_row(read("show interfaces %s status" % key), key)

    if mode == "routed" and not routed or mode != "routed" and routed:
        raise reject("use the profile matching the port's verified Layer 2 or routed mode", "port_routed")
    if mode == "trunk":
        raise reject("the interface is an uplink", "port_uplink")
    if vlans & management_vlans:
        raise reject("the port carries a management or protected VLAN", "port_management_vlan")
    if status not in ("connected", "notconnect", "notconnec", "disabled"):
        raise reject("cannot establish the port's usage from its operational state")
    if require_connected and status != "connected":
        raise reject("reauthentication requires a connected access endpoint", "port_usage_unreadable")
    has_neighbor = (_nxos_port_neighbors(access, key) if (platform, table) == ("nxos", access_cfg.DISCOVERY)
                    else _neighbors(read, platform, key))
    if has_neighbor:
        raise reject("the port has a discovery neighbor and could be an uplink", "port_lldp_neighbor")
    if status == "connected":
        _require_impact(plan)
    if mode == "routed":
        if platform != "nxos" and status == "connected":
            raise reject("the active routed interface may carry management traffic", "port_uplink")
    else:
        mac_command = "show mac address-table interface " + key
        macs = (nxos.learned_macs(read(mac_command)) if platform == "nxos"
                else ios.learned_macs(read(mac_command), key, require_complete=True))
        if macs > 1 or status == "connected" and macs != 1:
            raise reject("the port is up without a single identifiable access endpoint", "port_uplink")
        if status != "connected" and macs:
            _require_impact(plan)
    if table == cisco_port_auth.TABLE and mode != "access":
        raise reject("authentication changes require verified static access mode", "port_uplink")
    if platform == "iosxe" and table in (link.LINK, guard.GUARD):
        before, after = (plan["predicted"][side] for side in ("before", "after"))
        _iosxe_capability(access, read, table, key, before, after)
    if table in link.TABLES:
        _link_capability(read, platform, plan, key)
        plan["cisco_link_was_up"] = status == "connected"
    plan["prechecks"].append("verified port mode %s, link state %s and management VLAN separation" % (mode, status))


def _interface_status(text, key):
    matches = re.findall(r"^" + re.escape(key) +
                         r" is (administratively down|up|down)(?:, line protocol is (up|down))?"
                         r"(?: \((?i:(administratively down))\))?(?=[, (]|$)", text, re.M)
    if len(matches) != 1:
        raise reject("cannot identify the physical interface status")
    status, protocol, reason = matches[0]
    if reason:
        return "disabled"
    if status == "up" and protocol == "down":
        return "notconnect"
    return {"up": "connected", "down": "notconnect", "administratively down": "disabled"}[status]


def _check_query(access, platform, command):
    def checked(command):
        status, text = access.check_query_status(command)
        if status:
            raise reject("the check account could not read the scope of the Cisco change", command=command)
        return text

    return _read(checked, platform, command)


def _scoped_port_config(text, platform, key):
    lines = text.splitlines()
    headers = [i for i, line in enumerate(lines) if line.startswith("interface ")]
    if len(headers) != 1 or lines[headers[0]] != "interface " + key:
        raise reject("the check account did not read the selected physical interface")
    if platform != "nxos" and lines[-1].strip() != "end":
        raise reject("the scoped IOS interface configuration has no end marker")
    if platform == "nxos" and not any(line.startswith("!Command: show running-config interface ") for line in lines):
        raise reject("the scoped NX-OS interface configuration has no command header")
    children = lines[headers[0] + 1:]
    if any(line.strip() and line != "end" and not line.startswith((" ", "!")) for line in children):
        raise reject("the scoped interface answer contains another configuration block")
    return direct_lines(children, "  " if platform == "nxos" else " ")


def waits_for_link(plan):
    if plan["table"] not in link.TABLES or not plan.get("cisco_link_was_up"):
        return False
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    return any(before.get(name) != after.get(name) for name in ("speed", "duplex"))


def _check_link(read_detail, plan, state, poll):
    key = plan["key"]
    while True:
        detail = read_detail()
        status = _interface_status(detail, key)
        if status != "notconnect" or poll is None or not poll():
            break
    if plan.get("cisco_link_was_up") and status != "connected":
        raise reject("the link did not return after changing the interface parameters")
    mtus = re.findall(r"(?m)^[ \t]*MTU (\d+) bytes(?:,|\s*$)", detail)
    if state.get("mtu") and mtus != [state["mtu"]]:
        raise reject("the operational MTU differs from the configured MTU")
    if status != "connected":
        return
    speed = state.get("speed")
    if speed and speed != "auto":
        actual = re.findall(r",\s*(\d+)\s*([MG])(?:b/s|bps)(?:,|\s*$)", detail, re.I | re.M)
        if len(actual) != 1 or int(actual[0][0]) * (1000 if actual[0][1].lower() == "g" else 1) != int(speed):
            raise reject("the operational speed differs from the configured speed")
    duplex = state.get("duplex")
    if duplex in ("full", "half"):
        actual = re.findall(r"(?im)^[ \t]*(Full|Half)[ -]duplex,", detail)
        if len(actual) != 1 or actual[0].lower() != duplex:
            raise reject("the operational duplex differs from the configured duplex")


def observe(access, plan, *, start_link_poll=None):
    platform, table, key = plan["platform"], plan["table"], plan["key"]
    verb = "show interface" if platform == "nxos" else "show interfaces"
    if table in PORT_TABLES:
        command = "show running-config interface " + key
        answer = _check_query(access, platform, command)
        state = port_state(platform, table, _scoped_port_config(answer, platform, key))
        if table in link.TABLES:
            poll = start_link_poll() if start_link_poll is not None else None
            _check_link(lambda: _check_query(access, platform, verb + " " + key), plan, state, poll)
        return state
    # The hostname is a positive read marker even when there are no configured VLANs in scope.
    patterns = ("hostname ", *VLAN_PREFIX[table])
    expression = "|".join("^" + prefix for prefix in patterns)
    if platform == "nxos":
        expression = '"' + expression + '"'
    command = "show running-config | include " + expression
    text = _check_query(access, platform, command)
    lines = [line.rstrip() for line in text.splitlines() if line.strip() and not line.startswith("!")]
    if (len([line for line in lines if re.fullmatch(r"hostname \S+", line)]) != 1
            or any(not line.startswith(patterns) for line in lines)):
        raise reject("the scoped VLAN configuration answer is incomplete")
    members, _ = vlan_config(table, lines)
    return {name: value for (name, vlan), value in members.items() if vlan == int(key)}
