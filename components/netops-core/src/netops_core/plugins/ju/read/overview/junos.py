"""Junos and Junos ELS evidence for the Helper network overview."""

from collections import Counter
import re

from netops_core import tested
from netops_core.domain_schema import DeviceFacts, ReadSpec, missing, refused_lines

from .. import junos_poe, junos_redundancy
from ..query_catalog.junos import TESTED_JUNOS_PLATFORM

_ELS = "juniper_junos_els"
_DOWN = "interfaces.admin_up_down"
_ERRORS = "interfaces.with_errors"
_MEMBER_HEADING = re.compile(r"(?m)^(fpc|re)([0-9]+):[ \t]*$")
_PORT = re.compile(r"(?:ge|xe|et|fe|mge)-[0-9]+/[0-9]+/[0-9]+(?::[0-9]+)?")
# `show system uptime` ages: `22:54:06` below one day, `1d 06:31`, and `1w6d 10:00` from one week
# (Junos command reference, sample output of `show system uptime`).
_AGE = re.compile(r"(?:(?:(\d+)w)?(\d+)d )?(\d{1,2}):([0-5]\d)(?::([0-5]\d))?")
_RE_STATUS = re.compile(r"(?m)^Routing Engine status:[ \t]*$")
_RE_SLOT = re.compile(r"(?m)^[ \t]+Slot ([0-9]+):[ \t]*$")
_SRX_STANDALONE = "error: Chassis cluster is not enabled."
_CLUSTER_ROLES = {"primary", "secondary", "hold", "disabled", "lost", "unavailable", "ineligible"}
_VC_MEMBER = re.compile(
    r"(\d+) \(FPC (\d+)\)\s+(Prsnt|NotPrsnt|Unprvsnd)\s+\S+"
    r"(?:\s+\S+\s+\d+\s+(Master|Primary|Backup|Linecard|Inactive)\*?)?"
    r"(?:\s+(?:[NY]|NA)\s+(?:VC|VCF))?(?:\s+(\d+)\s+(\S+))?"
)
_VC_PORT = re.compile(
    r"(\S+)\s+(Dedicated|Configured|Auto-Configured)\s+(?:(?:[-–—]?\d+)\s+)?"
    r"(Up \(Resync-not-set\)|Up|Down|Absent)\s*(?:(\d+|[-–—])(?:\s+(\d+)\s+(\S+))?)?"
)
_ERROR_COUNTERS = ("rx_errors", "tx_errors", "crc")
_NO_POE = "warning: satellite-platform-management-process subsystem not running - not needed by configuration."


def plan(scope):
    specs = [
        ReadSpec("version", "version", ("version", "model")),
        ReadSpec("routing_engine", "routing_engine", ("cpu", "memory")),
        ReadSpec("interfaces", "interfaces", (_DOWN,)),
    ]
    if scope.platform == _ELS:
        specs += [ReadSpec("virtual_chassis", "virtual_chassis", ("redundancy",)),
                  ReadSpec("virtual_chassis_ports", "virtual_chassis_ports", ("redundancy",),
                           requires=("virtual_chassis",))]
    elif "firewall" in scope.device_types:
        specs.append(ReadSpec("chassis_cluster_status", "chassis_cluster_status", ("redundancy",)))
    return (*specs,
            ReadSpec("environment", "environment", ("temperatures", "fans", "power")),
            *((ReadSpec("poe_controller", "poe_controller", ("poe",)),) if scope.platform == _ELS else ()),
            ReadSpec("licenses", "licenses", ("licenses",)),
            ReadSpec("uptime", "uptime", ("uptime_seconds",)),
            *(ReadSpec(f"interface_details:{index}", "interface_details", (_ERRORS,), {"interface": interface})
              for index, interface in enumerate(scope.read_inventory.get("interfaces", ()), 1)
              if _PORT.fullmatch(interface)))


def _blocks(text, pattern):
    matches = list(pattern.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        yield match, text[match.end():end]


def _active_re(text, vc_member=None):
    """Name the reported active RE, keeping the slot and member namespaces distinct."""
    engines = []
    sections = list(_blocks(text, _MEMBER_HEADING)) or [(None, text)]
    for member, section in sections:
        if vc_member is not None and member and member[1] != vc_member and member[0] == "fpc":
            continue
        for _, heading in _blocks(section, _RE_STATUS):
            for slot, block in list(_blocks(heading, _RE_SLOT)) or [(None, heading)]:
                states = re.findall(r"(?m)^[ \t]+Current state[ \t]+(\S+)[ \t]*$", block)
                if states in (["Master"], ["Primary"]):
                    selection = member.groups() if member else ("re", slot[1]) if slot else None
                    engines.append((selection, f"Routing Engine status:\n{block}"))
    return engines[0] if len(engines) == 1 else (None, None)


def _local(text, active_member, vc_member):
    sections = list(_blocks(text, _MEMBER_HEADING))
    if not sections:
        return text
    if vc_member is not None and any(member[0] == "fpc" for member, _ in sections):
        active_member = ("fpc", vc_member)
    matches = [block for member, block in sections if member.groups() == active_member]
    return matches[0] if len(matches) == 1 else None


def _identity(facts, text, platform, *, normalization):
    if text is None:
        return False
    try:
        ident = normalization.parse_identity(platform, text)
    except normalization.IdentityError:
        return False
    version, model = ident["os_version"], ident["model"]
    facts.fields.update(version=version, model=model)
    facts.fields["firmware_support"] = tested.support(
        "Junos", version, TESTED_JUNOS_PLATFORM, model=model, function="network_overview",
    )
    return model is not None


def _uptime(facts, text, *, normalization):
    if text is None:
        return False
    try:
        record = {"uptime": None}
        normalization.supplement_identity(record, "uptime", text)
    except normalization.IdentityError:
        return False
    age = _AGE.fullmatch(record["uptime"] or "")
    if age is None:
        return False
    weeks, days, hours, minutes, seconds = (int(value or 0) for value in age.groups())
    facts.fields["uptime_seconds"] = (weeks * 7 + days) * 86400 + hours * 3600 + minutes * 60 + seconds
    return True


def _resources(facts, active, *, triage_health):
    if active is None:
        return False
    try:
        resource, = triage_health._junos_routing_engine(active)
    except triage_health.Unparsed:
        return False
    sample = 300 if resource["cpu_sample"] == "5_minutes" else None
    facts.fields["cpu"] = {"used_pct": resource["cpu_used_percent"], "sample_seconds": sample}
    facts.fields["memory"] = {"used_pct": resource["memory_used_percent"], "used_bytes": None, "total_bytes": None}
    return True


def _interfaces(facts, text, *, tables):
    rows, unknown = tables.junos_interfaces(text)
    physical = [row for row in rows if _PORT.fullmatch(row["name"])]
    names = Counter(row["name"] for row in physical)
    down = [{"name": row["name"], "read_ids": ["interfaces"]} for row in physical
            if row["admin_status"] == "up" and row["oper_status"] == "down" and names[row["name"]] == 1]
    complete = bool(rows) and not unknown and all(count == 1 for count in names.values())
    if down or complete:
        facts.fields["interfaces"]["admin_up_down"] = down
    return complete


def _port_errors(facts, text, interface, read_id, *, port_errors):
    # A logical section may repeat a label from the physical block. Keep only
    # the unique enrolled physical interface and its own input/output totals.
    block = re.split(r"(?m)^[ \t]*Logical interface ", text, maxsplit=1)[0]
    headers = re.findall(r"(?m)^Physical interface: ([^,]+),", block)
    if headers != [interface]:
        return False
    rows, _ = port_errors.junos(block)
    row, = rows
    if row["admin_status"] is None:
        return False
    counters = {key: row[key] for key in _ERROR_COUNTERS if row[key] is not None}
    if any(counters.values()):
        facts.fields["interfaces"]["with_errors"].append(
            {"name": row["port"], "counters": counters, "counter_kind": "cumulative", "read_ids": [read_id]},
        )
    return {"rx_errors", "tx_errors"} <= counters.keys()


def _environment(facts, text, *, triage_health):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != ["Class", "Item", "Status", "Measurement"]:
        return False
    categories = {"Temp": "temperatures", "Fans": "fans", "Power": "power"}
    states = {"ok": "ok", "testing": "warning", "check": "warning", "abnormal": "warning",
              "alarm": "failed", "failed": "failed", "offline": "failed", "online": "ok"}
    field = None
    complete = True
    for line in lines[1:]:
        if not line[0].isspace():
            category, _, line = line.partition(" ")
            field = categories.get(category)
        if field is None:
            complete = False
            continue
        try:
            row, = triage_health._junos_environment(f"{lines[0]}\n{line}")
        except triage_health.Unparsed:
            complete = False
            continue
        state = states.get(row["status"], "unknown")
        item = {"name": row["item"], "state": state}
        if field == "temperatures":
            measurement = re.fullmatch(r"(-?\d+) degrees C(?: / -?\d+ degrees F)?", row["measurement"] or "")
            if measurement:
                item["celsius"] = int(measurement[1])
        facts.fields.setdefault(field, []).append(item)
    return complete and all(field in facts.fields for field in categories.values())


def _poe(facts, text, *, _number):
    if text.strip() == _NO_POE:
        facts.missing.append(missing("poe", "not_applicable", read_id="poe_controller"))
        return True
    data = junos_poe.parse("poe_controller", text, "ok", _number=_number)
    rows = data["records"]
    if (data["state"] != "measured" or len({row["controller"] for row in rows}) != len(rows)
            or any(row["power_w"] > row["max_power_w"] for row in rows)):
        return False
    budget = sum(row["max_power_w"] for row in rows)
    used = sum(row["power_w"] for row in rows)
    facts.fields["poe"] = {"budget_w": round(budget, 3), "used_w": round(used, 3),
                           "available_w": round(budget - used, 3)}
    return True


def _cluster(facts, text, *, tables):
    data = tables.junos_cluster_status(text)
    if not data["records"]:
        return False
    groups = Counter(group["group"] for group in data["records"])
    complete = data["complete"] and all(count == 1 for count in groups.values())
    items = []
    for group in data["records"]:
        if groups[group["group"]] != 1:
            continue
        nodes = group["nodes"]
        roles = Counter(node["status"] for node in nodes)
        known_roles = roles.keys() <= _CLUSTER_ROLES
        if len(nodes) != 2 or len({node["node"] for node in nodes}) != 2 or not known_roles:
            state = "unknown"
            complete = False
        else:
            healthy = roles == {"primary": 1, "secondary": 1} and all(
                node["priority"] > 0 and not node["monitor_failures"] for node in nodes
            )
            state = "ok" if healthy else "degraded"
        items.append({"kind": "ha", "group": group["group"], "state": state,
                      "members": [{"name": node["node"], "role": node["status"] if known_roles else None}
                                  for node in nodes],
                      "read_ids": ["chassis_cluster_status"]})
    if items:
        facts.fields["redundancy"] = items
    return complete


def _vc_members(text):
    members, header, current, bad = {}, False, None, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Virtual Chassis ID:", "Virtual Chassis Mode:",
                                        "Preprovisioned Virtual Chassis", "Mstr ", "Mastership ")):
            continue
        if line.startswith("Member ID ") and "Status" in line and "Role" in line:
            header = True
        elif header and (match := _VC_MEMBER.fullmatch(line)) and match[1] == match[2] and match[1] not in members:
            current, _, status, role, neighbor, _ = match.groups()
            if status == "Prsnt" and role is None:
                bad = True
            members[current] = {"name": current, "role": role.lower() if role else None,
                                "state": status.lower(), "neighbors": [neighbor] if neighbor else []}
        elif current is not None and (match := re.fullmatch(r"(\d+)\s+vcp-\S+", line)):
            members[current]["neighbors"].append(match[1])
        else:
            bad = True
    complete = bool(members) and not bad and all(set(row["neighbors"]) <= members.keys() for row in members.values())
    return members, complete


def _vc_ports(text, members):
    ports, seen_sections, headings = [], set(), set()
    member = None
    bad = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or re.fullmatch(r"[-–—]+", line):
            continue
        if match := re.fullmatch(r"fpc(\d+):", line):
            member = match[1]
            bad |= member in seen_sections or member not in members
            seen_sections.add(member)
        elif member is not None and line.startswith("Interface ") and "Type" in line and "Status" in line:
            headings.add(member)
        elif member in headings and (line.startswith("or ") or line == "PIC / Port"):
            continue
        elif member in headings and (match := _VC_PORT.fullmatch(line)):
            port, _, state, _, peer, peer_port = match.groups()
            ports.append({"member": member, "name": port, "state": state.lower(),
                          "peer_member": peer, "peer_port": peer_port})
        else:
            bad = True
    counts = Counter(port["member"] for port in ports)
    complete = (bool(ports) and not bad and members.keys() <= counts.keys() and
                all(counts[name] >= len(row["neighbors"]) for name, row in members.items()))
    return ports, complete


def _virtual_chassis(facts, reads):
    read = reads.get("virtual_chassis")
    if read is None or read.status != "ok":
        return None
    member_id, ports_id = read.spec.id, "virtual_chassis_ports"
    members, complete = _vc_members(read.text)
    present = {name: row for name, row in members.items() if row["state"] == "prsnt"}
    masters = [name for name, row in present.items() if row["role"] in {"master", "primary"}]
    backups = [name for name, row in present.items() if row["role"] == "backup"]
    complete &= len(masters) == 1
    if not complete:
        facts.incomplete_reads += (member_id,)
    if not members:
        return None
    port_read = reads[ports_id]
    ports, ports_complete = _vc_ports(port_read.text, present) if port_read.status == "ok" else ([], False)
    if port_read.status == "ok" and not ports_complete:
        facts.incomplete_reads += (ports_id,)
    reads_used = [member_id, *([ports_id] if ports else [])]
    state = "unknown"
    if complete:
        if len(members) == len(present) == 1:
            state = "standalone"
        elif len(members) != len(present) or len(backups) != 1 or any(port["state"] != "up" for port in ports):
            state = "degraded"
        elif ports_complete:
            state = "ok"
    facts.fields["redundancy"] = [{"kind": "virtual_chassis", "state": state, "members": list(members.values()),
                                   "ports": ports if ports else None, "read_ids": reads_used}]
    return masters[0] if complete else None


def assemble(scope, reads, *, normalization, triage_health, tables, port_errors, _number):
    facts = DeviceFacts(
        {"interfaces": {"scope": "enrolled_interfaces", "admin_up_down": None, "with_errors": None}},
        [missing("fortiguard", "not_applicable"), missing("managed", "not_applicable"),
         missing(_ERRORS, "source_limit")],
    )
    vc_member = _virtual_chassis(facts, reads)
    routing_engine = reads["routing_engine"]
    member, active = _active_re(routing_engine.text or "", vc_member) if routing_engine.status == "ok" else (None, None)
    errors = facts.fields["interfaces"]
    complete_port = False
    for read_id, read in reads.items():
        if read.status != "ok":
            continue
        text = read.text or ""
        if read_id == "version":
            complete = _identity(facts, _local(text, member, vc_member), scope.platform, normalization=normalization)
        elif read_id == "uptime":
            complete = _uptime(facts, _local(text, member, vc_member), normalization=normalization)
        elif read_id == "routing_engine":
            complete = _resources(facts, active, triage_health=triage_health)
        elif read_id == "interfaces":
            complete = _interfaces(facts, text, tables=tables)
        elif read_id == "environment":
            complete = _environment(facts, text, triage_health=triage_health)
        elif read_id == "poe_controller":
            complete = _poe(facts, text, _number=_number)
        elif read_id == "licenses":
            complete = [line.strip() for line in text.splitlines() if line.strip()] == [
                "License usage: none", "Licenses installed: none",
            ]
            if complete:
                facts.fields["licenses"] = []
        elif read_id == "chassis_cluster_status":
            complete = text.strip() == _SRX_STANDALONE or _cluster(facts, text, tables=tables)
        elif read.spec.query == "interface_details":
            if errors["with_errors"] is None:
                errors["with_errors"] = []
            complete = _port_errors(facts, text, read.spec.parameters["interface"], read_id, port_errors=port_errors)
            complete_port |= complete
        else:
            continue
        if not complete:
            facts.incomplete_reads += (read_id,)
    if not complete_port and not errors["with_errors"]:
        errors["with_errors"] = None
    if "poe_controller" not in reads:
        known_router = facts.fields.get("model") == "mx480"
        facts.missing.append(missing("poe", "not_applicable" if known_router else "source_limit"))
    if not {"virtual_chassis", "chassis_cluster_status"} & reads.keys():
        facts.missing.append(missing("redundancy", "source_limit"))
    answered = {}
    cluster = reads.get("chassis_cluster_status")
    if cluster is not None and ((cluster.status == "ok" and (cluster.text or "").strip() == _SRX_STANDALONE)
                                or refused_lines(cluster) == [_SRX_STANDALONE]):
        facts.fields["redundancy"] = [{"kind": "ha", "state": "standalone", "read_ids": [cluster.spec.id]}]
        if cluster.reason == "unparsed":
            answered[cluster.spec.id] = "empty"
    version = reads["version"]
    simulated = version.status == "ok" and junos_redundancy.is_simulated(version.text or "")
    virtual_chassis = reads.get("virtual_chassis")
    if (simulated and virtual_chassis is not None and virtual_chassis.rc == 0
            and refused_lines(virtual_chassis) == [junos_redundancy.NO_VIRTUAL_CHASSIS]):
        # On a physical switch the same message can mean a stopped process of a configured stack.
        answered["virtual_chassis"] = "not_applicable"
        # Live topology also sends the port query. Validate its own answer when present.
        ports = reads.get("virtual_chassis_ports")
        if ports is not None and ports.rc == 0 and refused_lines(ports) == [junos_redundancy.NO_VIRTUAL_CHASSIS]:
            answered["virtual_chassis_ports"] = "not_applicable"
    environment = reads.get("environment")
    if simulated and environment is not None and environment.rc == 0 and refused_lines(environment) == []:
        # The vJunos-switch image prints no chassis environment at all (measured on 26.2R1.7, exit status 0).
        # A failed read with empty stdout (its refusal on stderr is not kept) is not that answer.
        answered["environment"] = "not_applicable"
    facts.answered_reads = answered
    return facts
