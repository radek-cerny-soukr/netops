"""Temporary, local Cisco SPAN sessions and their operational evidence."""
from dataclasses import dataclass
import hashlib
import ipaddress
import re

from netops_admin import cisco_routing as routing

SPAN = "span-session"
TABLES = {SPAN: routing.PLATFORMS}
SHOW_SPAN = "show monitor session all"
SPAN_COMPLETE = "temporary SPAN session verified"
EMPTY_SPAN = {"No SPAN sessions configured", "No monitor sessions configured",
              "No SPAN configuration is present in the system."}
DIRECTION = r"rx|tx"


@dataclass(frozen=True, kw_only=True)
class IOSXESpanPortRow(routing.Row):
    aliases: dict

    def read(self, line):
        state = super().read(line)
        if "source" in state:
            name = self.aliases.get(state["source"])
            if name is None:
                raise _span_unreadable()
            state["source"] = name
        return state

    def same_line(self, configured, rendered):
        return self.read(configured) == self.read(rendered)


def scope(platform, snapshot, table, key):
    session, destination = key.split(":")
    root = ("monitor session " + session,)
    nx = platform == "nxos"
    prefix = "" if nx else root[0] + " "
    context = root if nx else ()
    source = prefix + "source interface"
    dest = prefix + "destination interface " + destination
    names = re.escape(destination)
    source_pattern = re.escape(source) + r" (" + routing.INTERFACE + r") (" + DIRECTION + r")"
    source_template = source + " {source} {direction}"
    if platform == "iosxe":
        from netops_admin import ios

        aliases = {alias: name for name in snapshot.interfaces for alias in (name, ios.short_name(name))}
        names = "(?:" + names + "|" + re.escape(ios.short_name(destination)) + ")"
        dest_pattern = re.escape(prefix + "destination interface ") + names
        rows = (IOSXESpanPortRow(context, re.escape(source), source_pattern, source_template,
                               ("source", "direction"), aliases=aliases),
                IOSXESpanPortRow(context, dest_pattern, dest_pattern, dest, ("destination-configured",),
                               enabled=True, aliases=aliases))
    else:
        rows = (routing.Row(context, re.escape(source), source_pattern, source_template, ("source", "direction")),
                routing.flag(context, dest, "destination-configured"))
    claims = () if nx else (((), re.escape(root[0]) + r"(?=\s|$)(?! (?:source interface|destination interface " +
                             names + r")(?:\s|$)).*"),)
    if nx:
        rows += (routing.flag(root, "no shut", "active", remove="shut"),
                 routing.flag(("interface " + destination,), "switchport monitor", "monitor-mode"))
    return routing.Scope(rows, (), root if nx else (), "no " + root[0] if nx else "", extra_claims=claims,
                         interfaces=(destination,))


def affected(platform, snapshot, table, key, before, after):
    return {state["source"] for state in (before, after) if state and "source" in state}


def validate(platform, snapshot, table, key, before, after):
    from netops_admin import cisco_forwarding_guard as guard

    session, destination = key.split(":")
    max_session = 1023 if platform == "nxos" else 66
    if not 1 <= int(session) <= max_session:
        raise routing.refuse("the SPAN ID is outside the profile's supported range")
    nx = platform == "nxos"
    guard.config_port(platform, snapshot, destination, access_only=True, monitor=bool(nx and before))
    for state in (before, after):
        if state is None:
            continue
        required = {"source", "direction", "destination-configured"}
        if nx:
            required |= {"active", "monitor-mode"}
        if set(state) != required:
            raise routing.refuse("the SPAN session is missing required local source or destination settings")
        if state["source"] == destination:
            raise routing.refuse("the SPAN source and destination must be distinct")
        guard.config_port(platform, snapshot, state["source"], access_only=True)


def render(platform, scope, before, after):
    # The NX-OS destination must enter monitor mode before the session is created.
    # Removal has the opposite dependency. IOS removes both statements by session ID.
    if platform != "nxos" and after is None:
        source = scope.rows[0].template.split(" source ", 1)[0]
        return ["configure terminal", "no " + source, "end"]
    if platform != "nxos":
        return routing.render(platform, scope, before, after)
    core = routing.Scope(scope.rows[:-1], (), scope.root, scope.drop)
    commands = routing.render(platform, core, before, after)
    monitor = scope.rows[-1]
    if before is None:
        return ["configure terminal", *monitor.context, "switchport monitor", "exit", *commands[1:]]
    return [*commands[:-1], *monitor.context, "no switchport monitor", "end"]


def _port_names(platform, snapshot, values):
    from netops_admin import ios, nxos

    short = nxos.short_name if platform == "nxos" else ios.short_name
    names = {alias.lower(): name for name in snapshot.interfaces for alias in (name, short(name))}
    result = set()
    for value in re.split(r"[,\s]+", values.strip()):
        if not value:
            continue
        if value.lower() in names:
            result.add(names[value.lower()])
            continue
        interval = re.fullmatch(r"([A-Za-z-]+[0-9/]*?/)(\d+)-(\d+)", value)
        if interval:
            prefix, first, last = interval.groups()
            count = int(last) - int(first) + 1
            members = {names.get((prefix + str(n)).lower()) for n in range(int(first), int(last) + 1)} if 0 < count <= len(names) else {None}
            if None not in members:
                result.update(members)
                continue
        raise routing.refuse("a SPAN port or range could not be resolved", "span_scope_unreadable")
    return result


def _span_unreadable():
    return routing.refuse("the full local SPAN source and destination list could not be verified",
                          "span_scope_unreadable")


def parse_sessions(platform, snapshot, text):
    # Consume the E03 IOS/XE/NX-OS layouts. Refuse non-local and unrecognized layouts
    # because the role of their ports cannot be ruled out.
    if text.strip() in EMPTY_SPAN:
        return {}
    sessions = {}
    row = None
    section = None
    direction = None
    fields = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"-+", line):
            continue
        if match := re.fullmatch(r"Session\s+(\d+)", line, re.I):
            identity = str(int(match[1]))
            if identity in sessions:
                raise _span_unreadable()
            row = sessions[identity] = {"ports": {}, "destination": set(), "type": None, "state": None}
            section, direction, fields = None, None, set()
            continue
        if row is None:
            raise _span_unreadable()
        direction_row = re.fullmatch(r"(rx|rx only|tx|tx only|both)\s*:\s*(.*)", line, re.I)
        if direction_row and section in {"ports", "vlan", "vsan"}:
            direction, body = direction_row[1].lower().split()[0], direction_row[2]
            if section != "ports":
                if body:
                    raise _span_unreadable()
                direction = None
            elif direction in row["ports"]:
                raise _span_unreadable()
            else:
                row["ports"][direction] = _port_names(platform, snapshot, body)
            continue
        label, separator, body = line.partition(":")
        label, body = label.strip().lower(), body.strip()
        if not separator and raw[:1].isspace() and direction in row["ports"] and section == "ports":
            row["ports"][direction].update(_port_names(platform, snapshot, line))
            continue
        if not separator or label in fields:
            raise _span_unreadable()
        fields.add(label)
        section, direction = None, None
        if label == "type" and body.lower() in {"local", "local session"}:
            row["type"] = body
        elif label in {"source intf", "source ports", "source vlans", "source vsans"} and not body:
            section = {"source intf": "ports", "source ports": "ports", "source vlans": "vlan",
                       "source vsans": "vsan"}[label]
        elif label == "destination ports":
            row["destination"] = _port_names(platform, snapshot, body)
        elif label == "state" and re.match(r"(?:up|down)\b", body, re.I):
            row["state"] = body
        elif label not in {"description", "encapsulation", "ingress", "ingress encap"}:
            raise _span_unreadable()
    if not sessions or any(not row["type"] or not row["destination"] or not any(row["ports"].values())
                           for row in sessions.values()):
        raise _span_unreadable()
    return sessions


def _read_sessions(query, platform, snapshot):
    from netops_admin import cisco_port_settings as ports

    return parse_sessions(platform, snapshot, ports._read(query, platform, SHOW_SPAN))


def _assert_session(rows, key, state):
    session, destination = key.split(":")
    row = rows.get(session)
    if state is None and row is None:
        return
    if (state is None or row is None or row["destination"] != {destination}
            or row["ports"].get(state["direction"]) != {state["source"]}
            or any(names for direction, names in row["ports"].items() if direction != state["direction"])):
        raise _span_unreadable()


def _configured_ports(platform, snapshot):
    configured = {}
    statement = re.compile(r"(source|destination) (?:port|interface) (.+)")
    for path in routing.paths(snapshot):
        header = re.fullmatch(r"monitor session (\d+)(?: (.+))?", path[0])
        if not header:
            continue
        session = configured.setdefault(header[1], {"source": set(), "destination": set()})
        if len(path) > 2:
            raise _span_unreadable()
        line = header[2] if len(path) == 1 else path[-1]
        if line is None or re.fullmatch(r"(?:no )?shut(?:down)?|description .+", line):
            continue
        match = statement.fullmatch(line)
        if not match:
            raise _span_unreadable()
        role, values = match.groups()
        values = re.sub(r"\s+(?:rx|tx|both)$", "", values)
        values = re.sub(r"\b([A-Za-z-]+)\s+(?=[0-9])", r"\1", values)
        session[role].update(_port_names(platform, snapshot, values))
    return configured


def _verify_session_inventory(platform, snapshot, rows):
    configured = _configured_ports(platform, snapshot)
    if configured.keys() != rows.keys() or any(
            configured[key] != {"source": set().union(*row["ports"].values()), "destination": row["destination"]}
            for key, row in rows.items()):
        raise _span_unreadable()


def live(access, platform, snapshot, plan, management):
    from netops_admin import cisco_forwarding_guard as guard

    session, destination = plan["key"].split(":")
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    rows = _read_sessions(access.query, platform, snapshot)
    _verify_session_inventory(platform, snapshot, rows)
    _assert_session(rows, plan["key"], before)
    for identity, row in rows.items():
        if identity != session:
            used = set().union(row["destination"], *row["ports"].values())
            if destination in used or (before or after)["source"] in row["destination"]:
                raise routing.refuse("a SPAN port is already in use by another session", "port_in_use")
    if not {destination, (before or after)["source"]} <= management[-1]:
        raise routing.refuse("device inventory must designate both isolated SPAN ports", "span_scope_unreadable")
    mode, _ = guard.port(access, platform, snapshot, destination, management, exclusive=True,
                         monitor=bool(before))
    if mode != "access":
        raise routing.refuse("the SPAN destination must be a dedicated access port", "port_uplink")
    mode, _ = guard.port(access, platform, snapshot, (before or after)["source"], management)
    if mode != "access":
        raise routing.refuse("the SPAN source must be a single access endpoint", "port_uplink")


def observe(access, platform, snapshot, plan, current):
    def checked(command):
        status, text = access.check_query_status(command)
        if status != 0:
            raise _span_unreadable()
        return text

    rows = _read_sessions(checked, platform, snapshot)
    _verify_session_inventory(platform, snapshot, rows)
    _assert_session(rows, plan["key"], current)


EPC = "packet-capture"
FLOW_FIELDS = {"source", "destination", "protocol", "source-port", "destination-port"}
CAPTURE_SECONDS = 10
PACKETS = 64
PACKET_LENGTH = 128
MAX_PCAP_BYTES = 24 + PACKETS * (PACKET_LENGTH + 16)
# RFC 1918 private-use networks and RFC 5737 documentation networks.
PRIVATE = tuple(map(ipaddress.IPv4Network, ((0x0A000000, 8), (0xAC100000, 12), (0xC0A80000, 16),
                                            "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))


@dataclass(frozen=True)
class CaptureTarget:
    key: str
    name: str
    source: str
    destination: str
    protocol: str
    source_port: str
    destination_port: str

    @property
    def idle_state(self):
        return {"capture": "absent", "file": "absent", "source": self.source, "destination": self.destination,
                "protocol": self.protocol, "source-port": self.source_port, "destination-port": self.destination_port}

    @property
    def file(self):
        return "bootflash:/" + self.name + ".pcap"

    @property
    def setup(self):
        capture = "monitor capture " + self.name
        return [f"{capture} interface {self.key} in",
                f"{capture} match ipv4 protocol {self.protocol} host {self.source} eq {self.source_port} "
                f"host {self.destination} eq {self.destination_port}",
                f"{capture} buffer size 1",
                f"{capture} limit duration {CAPTURE_SECONDS} packet-length {PACKET_LENGTH} packets {PACKETS}"]

    @property
    def commands(self):
        capture = "monitor capture " + self.name
        return [*self.setup, capture + " start", capture + " export " + self.file,
                "no " + capture, "delete /force " + self.file]


def capture_target(platform, request):
    from netops_admin import ios

    if (platform != "iosxe" or request.op != "clear" or not ios.ETHERNET.fullmatch(request.key)
            or set(request.changes) != FLOW_FIELDS):
        raise routing.refuse("packet-capture requires IOS XE, a physical interface and one exact IPv4 flow",
                             "capture_scope")
    if request.endpoint_impact != request.key:
        raise routing.refuse("endpoint_impact must name the capture interface", "endpoint_impact_required")
    source, destination = (routing.ipv4(request.changes[side]) for side in ("source", "destination"))
    if source == destination or not any(
            source in network and destination in network
            and not {source, destination} & {network.network_address, network.broadcast_address}
            for network in PRIVATE):
        raise routing.refuse("capture requires two distinct addresses in the same private or test range", "capture_scope")
    protocol = request.changes["protocol"]
    ports = tuple(str(request.changes[field]) for field in ("source-port", "destination-port"))
    if protocol not in ("tcp", "udp") or any(not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535
                                             for port in ports):
        raise routing.refuse("capture requires TCP or UDP and one exact source and destination port", "capture_scope")
    name = "Netops" + hashlib.sha256(request.request_id.encode()).hexdigest()[:10]
    return CaptureTarget(request.key, name, str(source), str(destination), protocol, *ports)


def capture_from_plan(plan):
    from netops_admin.request import Request

    before = plan["predicted"]["before"]
    if (not isinstance(before, dict) or set(before) != {"capture", "file", *FLOW_FIELDS}
            or before["capture"] != "absent" or before["file"] != "absent" or before != plan["predicted"]["after"]):
        raise routing.refuse("the stored capture plan has an invalid scope", "capture_scope")
    request = Request(None, EPC, plan["op"], plan["key"], {field: before[field] for field in FLOW_FIELDS},
                      "", "", plan["request_id"], plan.get("endpoint_impact"))
    target = capture_target(plan["platform"], request)
    if target.commands != plan["commands"]:
        raise routing.refuse("the stored capture plan has different commands", "capture_scope")
    return target


def _capture_read(query, command):
    status, text = query(command)
    from netops_admin import cisco_port_settings as ports

    if not text.strip() or ports.INCOMPLETE.search(text):
        raise routing.refuse("the capture readback is incomplete", "capture_scope")
    return status, text.strip()


def _capture_absent(query, target):
    command = "show monitor capture " + target.name + " parameter"
    _, text = _capture_read(query, command)
    if text == f'Line has invalid autocommand "{command}"':
        raise routing.refuse("the device does not offer the IOS XE packet capture command", "platform_unsupported",
                             command=command)
    if re.fullmatch(r"%?\s*(?:Capture (?:point )?" + re.escape(target.name) +
                    r" (?:does not exist|not found|is not configured)|No Capture Point configured)\.?", text, re.I):
        return True
    if re.search(r"^\s*monitor capture " + re.escape(target.name) + r" interface ", text, re.M | re.I):
        return False
    raise routing.refuse("the device did not identify the capture point", "capture_scope")


def _file_size(query, target):
    _, text = _capture_read(query, "dir " + target.file)
    path = re.escape(target.file)
    if re.fullmatch(r"%?\s*Error opening " + path + r" \(No such file or directory\)", text, re.I):
        return None
    if not re.search(r"^Directory of " + path + r"/?\s*$", text, re.M | re.I):
        raise routing.refuse("capture export file evidence is unreadable", "capture_scope")
    size = re.findall(r"^\s*\d+\s+-\S*\s+(\d+)\s+.+\s+" + re.escape(target.name) + r"\.pcap\s*$",
                      text, re.M)
    if len(size) != 1:
        raise routing.refuse("capture export file size is unreadable", "capture_scope")
    return int(size[0])


def capture_prechecks(access, device, target, snapshot_text):
    from netops_admin import cisco_forwarding_guard as guard, exec_ios, ios

    if device.protected_device or target.key not in device.isolated_diagnostic_ports:
        raise routing.refuse("the device inventory must designate the isolated capture port", "capture_scope")
    problems, _ = exec_ios._identity_prechecks(access, device)
    if problems:
        raise routing.refuse(problems[0], "capture_scope")
    snapshot = ios.load(snapshot_text, device.firmware)
    state = guard.management(access, device, "iosxe", snapshot)
    mode, vlans = guard.port(access, "iosxe", snapshot, target.key, state)
    if mode != "access" or len(vlans) != 1 or "1" in vlans:
        raise routing.refuse("the capture interface must be in a dedicated access VLAN", "capture_scope")
    guard.vlan(access, "iosxe", snapshot, next(iter(vlans)), state)
    endpoints = {target.source, target.destination}
    if endpoints & state[2] or any(ipaddress.IPv4Address(endpoint) in network for endpoint in endpoints
                                  for name, _, network in ios.interface_networks(snapshot)
                                  if name in state[0] and network.version == 4):
        raise routing.refuse("a capture endpoint overlaps the SSH management scope", "port_management_interface")
    for query in (access.query_status, access.check_query_status):
        if not _capture_absent(query, target) or _file_size(query, target) is not None:
            raise routing.refuse("the capture point or local export name is already in use", "capture_scope")
    return target.idle_state


def _verify_setup(query, target, *, partial=False):
    command = "show monitor capture " + target.name + " parameter"
    status, text = _capture_read(query, command)
    rows = [" ".join(line.split()).replace(" packet-len ", " packet-length ") for line in text.splitlines()
            if line.strip()]
    rows = [re.sub(r"( interface [A-Za-z-]+) (\d+/)", r"\1\2", row) for row in rows]
    rows = [row.replace(" match ipv4 proto ", " match ipv4 protocol ") for row in rows]
    expected = frozenset(target.setup)
    verified = len(rows) == len(set(rows)) and (
        target.setup[0] in rows and set(rows) <= expected if partial else set(rows) == expected)
    if status or not verified:
        raise routing.refuse("the capture filter and all bounds could not be verified", "capture_scope")


def _send(access, spec, commands):
    if access.apply(commands, spec) != len(commands):
        raise routing.refuse("the device did not acknowledge the capture commands", "capture_scope")


def cleanup_capture(access, spec, target, *, file_attempted, verify_owner=False):
    query = access.query_status
    remove_capture, remove_file = target.commands[-2:]
    try:
        if not _capture_absent(query, target):
            if verify_owner:
                _verify_setup(query, target, partial=True)
            _send(access, spec, [remove_capture])
    finally:
        if file_attempted and _file_size(query, target) is not None:
            _send(access, spec, [remove_file])
    for checked in (query, access.check_query_status):
        if not _capture_absent(checked, target) or _file_size(checked, target) is not None:
            raise routing.refuse("automatic cleanup of the capture point and local file could not be verified",
                                 "capture_scope")


def run_capture(access, spec, target, sleep, *, export_started=None):
    query = access.query_status
    file_attempted = may_be_running = False
    try:
        _send(access, spec, target.setup)
        _verify_setup(query, target)
        may_be_running = True
        _send(access, spec, [target.commands[-4]])
        sleep(CAPTURE_SECONDS + 1)
        may_be_running = False
        status, text = _capture_read(query, "show monitor capture " + target.name + " buffer")
        counts = re.findall(r"^packets in buf\s*:\s*(\d+)\s*$", text, re.M | re.I)
        if status or len(counts) != 1 or not 1 <= int(counts[0]) <= PACKETS:
            raise routing.refuse("a positive bounded packet count was not observed", "capture_scope")
        if _file_size(query, target) is not None:
            raise routing.refuse("the local export name is already in use", "capture_scope")
        if export_started is not None:
            export_started()
        file_attempted = True
        _send(access, spec, [target.commands[-3]])
        size = _file_size(query, target)
        if size is None or not 24 < size <= MAX_PCAP_BYTES:
            raise routing.refuse("the exported PCAP was missing, empty or outside its bound", "capture_scope")
    finally:
        if may_be_running:
            sleep(CAPTURE_SECONDS + 1)
        cleanup_capture(access, spec, target, file_attempted=file_attempted)
    return {"packets": int(counts[0]), "export_bytes": size, "capture": "absent", "file": "absent"}
