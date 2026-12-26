"""Fixed read-only steps of the FortiSwitch audit and the completeness class of each answer.

Contract shared by the collector, the projection (``l1_fortiswitch``) and the checks:

* A FortiSwitch is audited through its FortiLink controller (FortiGate) in one SSH session. The
  steps are fixed: ``get system status``, ``get system ha status``, targeted ``show
  full-configuration`` of the tables the catalog reads and exactly five ``diagnose
  switch-controller switch-info`` variants for one validated serial. There are no free arguments,
  no ``execute`` (``get-conn-status`` needs ``super_admin``), no ``system ntp`` and no ``poe summary``.
* Every step is classified on its own by :func:`classify`. The input is the terminal transcript
  of the step: the optional echoed command line (FortiOS inserts ``" \\b"`` where the echo wraps),
  the answer and the closing prompt (``host $ ``, ``host # ``, optionally ``host(Primary)`` or
  ``host(Secondary)``). Refusal text must be kept (the session option that keeps it), because
  ``Unknown action 0``, ``-61`` and ``-160`` lead to different classes.
* Completeness is proven by the closing prompt and the format of the answer: for ``show``
  exactly one ``config <path>`` ... ``end`` frame; for the ``diagnose`` steps the documented
  table of the requested switch, every row parsed (see :func:`classify`). Never by the
  disappearance of a pager marker. FortiSwitch relays ``--More--`` followed by an erase
  (``\\r   \\r``) inside ``diagnose`` answers on FortiOS 8.0.3; the erase may arrive in a later
  read, so a marker at the end of the bytes read so far is undecided. The collector never answers
  it (``relayed_pager``); only the idle limit with the marker still last proves a pager
  (:func:`failed` with ``pager``). A transcript that ends without the prompt is ``truncated``,
  also when it ends at a marker.
* Classes: complete (``VISIBLE content``; ``empty`` marks a complete frame without any entry or
  field, for the managed-switch step a switch the controller does not manage),
  ``permission-denied`` (``HIDDEN``; only ``Unknown action 0`` or ``Return code -61`` for a path
  that :data:`PROVEN_PATHS` lists for the controller's model, version and build),
  ``command-rejected`` (every other refusal, including ``-160`` from a node without a sub-table and
  any refusal on an unproven build), ``truncated`` (no closing prompt, no frame, an unterminated
  block, or an answer about another serial), ``unrecognized-output`` (an answer whose format is
  not the documented one, including a ``diagnose`` table with a row that does not parse) and the
  session reasons of :func:`failed` (``pager``, ``timeout``, ``output-limit``,
  ``transport-error``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..identity import fortios as l1_fortios
from netops_core.domain_schema import HIDDEN, INCOMPLETE, VISIBLE, SectionVisibility, SSHStep

# Serial numbers of FortiSwitch units: `S`, then 11 to 15 upper-case letters or digits.
SERIAL = re.compile(r"S[0-9A-Z]{11,15}")

STATUS = "system status"
HA_STATUS = "system ha status"
MANAGED_SWITCH = "switch-controller managed-switch"
INTERFACE = "system interface"
CUSTOM_COMMAND = "switch-controller custom-command"
LOCAL_ACCESS = "switch-controller security-policy local-access"
SWITCH_PROFILE = "switch-controller switch-profile"
SNMP_COMMUNITY = "switch-controller snmp-community"
SNMP_USER = "switch-controller snmp-user"
SWITCH_LOG = "switch-controller switch-log"
REMOTE_LOG = "switch-controller remote-log"
STORM_CONTROL_POLICY = "switch-controller storm-control-policy"
STORM_CONTROL = "switch-controller storm-control"
LLDP_PROFILE = "switch-controller lldp-profile"
DOT1X_POLICY = "switch-controller security-policy 802-1X"
CONTROLLER_GLOBALS = (
    CUSTOM_COMMAND, LOCAL_ACCESS, SWITCH_PROFILE, SNMP_COMMUNITY, SNMP_USER, SWITCH_LOG, REMOTE_LOG,
    STORM_CONTROL_POLICY, STORM_CONTROL, LLDP_PROFILE, DOT1X_POLICY,
)
D_STATUS = "switch-info status"
D_STP = "switch-info stp"
D_PORT_STATS = "switch-info port-stats"
D_LLDP = "switch-info lldp neighbors-summary"
# The summary has no management address column; the detail keeps name, port ID and management addresses.
D_LLDP_DETAIL = "switch-info lldp neighbors-detail"
OPERATIONAL = (D_STATUS, D_STP, D_PORT_STATS, D_LLDP, D_LLDP_DETAIL)
SHOW_SECTIONS = (MANAGED_SWITCH, *CONTROLLER_GLOBALS, INTERFACE)

FAMILIES = {
    "identity": (STATUS, HA_STATUS),
    "switch-config": (MANAGED_SWITCH,),
    "controller-globals": CONTROLLER_GLOBALS,
    "fortilink-vlans": (INTERFACE,),
    "operational": OPERATIONAL,
}
FAMILY = {section: family for family, sections in FAMILIES.items() for section in sections}


def ssh_steps(serial):
    """The complete, ordered step list for one switch: identity, configuration, operational state."""
    if not isinstance(serial, str) or SERIAL.fullmatch(serial) is None:
        raise ValueError("invalid FortiSwitch serial number")
    return (
        SSHStep("get system status", section=STATUS, identity=True),
        SSHStep("get system ha status", section=HA_STATUS),
        SSHStep(f"show full-configuration {MANAGED_SWITCH} {serial}", section=MANAGED_SWITCH),
        *(SSHStep(f"show full-configuration {name}", section=name) for name in (*CONTROLLER_GLOBALS, INTERFACE)),
        SSHStep(f"diagnose switch-controller switch-info status {serial}", section=D_STATUS),
        SSHStep(f"diagnose switch-controller switch-info stp {serial} 0", section=D_STP),
        SSHStep(f"diagnose switch-controller switch-info port-stats {serial}", section=D_PORT_STATS),
        SSHStep(f"diagnose switch-controller switch-info lldp neighbors-summary {serial}", section=D_LLDP),
        SSHStep(f"diagnose switch-controller switch-info lldp neighbors-detail {serial}", section=D_LLDP_DETAIL),
    )


# Controller release from `get system status`; switch release from `diagnose ... switch-info status`.
CONTROLLER_RELEASE = re.compile(
    r"^Version: (FortiGate-[0-9A-Za-z-]{1,40}) v([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}),build([0-9]{1,6})\b", re.M)
SWITCH_RELEASE = re.compile(
    r"^Version: (FortiSwitch-[0-9A-Za-z-]{1,40}) v([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}),build([0-9]{1,6})\b", re.M)

# Paths a super_admin session read completely on the same controller model, version and build, each
# with a `config ... end` frame (an empty table as `config X` / `end`). Only for these paths may a
# refusal be attributed to the access profile. Both builds answered the same set; the switch units
# behind them are listed in PROVEN_SWITCHES. `lldp neighbors-detail` was read completely on both builds
# by the read-only account with CLI diagnose (live collection of 2026-12-06).
_PROVEN = frozenset({STATUS, HA_STATUS, *SHOW_SECTIONS, *OPERATIONAL})
PROVEN_PATHS = {
    ("FortiGate-60F", "7.6.9", "3752"): _PROVEN,
    ("FortiGate-80F", "8.0.3", "0253"): _PROVEN,
}
# FortiSwitch model, FortiSwitchOS version and build read behind each proven controller build.
PROVEN_SWITCHES = {
    ("FortiGate-60F", "7.6.9", "3752"): frozenset({("FortiSwitch-108E", "7.4.9", "0946")}),
    ("FortiGate-80F", "8.0.3", "0253"): frozenset({("FortiSwitch-224E-POE", "8.0.2", "0107"),
                                                 ("FortiSwitch-324G", "8.0.2", "0107")}),
}
# FortiSwitch builds the Auditor was tested on (model, "<version> build<build>"), the replayed lab captures
# behind the proven controller builds. release/tests/test_verified_firmware.py keeps them equal to the
# FortiSwitch Auditor evidence of release/support-evidence.json. A switch outside this list is audited
# like a tested one; the collection only reports a firmware warning.
TESTED_SWITCH_FIRMWARE = (("FortiSwitch-108E", "7.4.9 build0946"), ("FortiSwitch-224E-POE", "8.0.2 build0107"),
                          ("FortiSwitch-324G", "8.0.2 build0107"))
# Port fields that a complete managed-switch record of the model does not print. The lab could not
# separate model from release for `ip-source-guard` on the 108E (it only ran FortiSwitchOS 7.4.9); the
# 324G omits it on the release on which the 224E-POE prints it. The PoE fields are absent because the
# 108E and the 324G have no PoE hardware (`poe-capable 0`).
ABSENT_PORT_FIELDS = {
    "FortiSwitch-108E": frozenset({"ip-source-guard", "poe-status", "poe-pre-standard-detection"}),
    "FortiSwitch-224E-POE": frozenset(),
    "FortiSwitch-324G": frozenset({"ip-source-guard", "poe-status", "poe-pre-standard-detection"}),
}

COMPLETE = SectionVisibility(VISIBLE, "content")
DENIED = SectionVisibility(HIDDEN, "permission-denied")
REJECTED = SectionVisibility(INCOMPLETE, "command-rejected")
TRUNCATED = SectionVisibility(INCOMPLETE, "truncated")
UNRECOGNIZED = SectionVisibility(INCOMPLETE, "unrecognized-output")
INVALID_UTF8 = SectionVisibility(INCOMPLETE, "invalid-utf8")
# Reasons with which the session ends a step before its prompt.
SESSION_REASONS = ("pager", "timeout", "output-limit", "transport-error")

PROMPT = re.compile(r"(?P<host>[A-Za-z0-9_.+-]{1,128})(?:\((?P<role>Primary|Secondary)\))? (?P<marker>[#$]) ?")
# The relay of the switch's own pager inside a `diagnose` answer: marker, carriage return, blanks, carriage return.
RELAY = re.compile(r"^--More--[ \t]{0,8}\r[ \t]{1,256}\r", re.M)
REFUSAL = re.compile(r"^(?:Unknown action [0-9]{1,6}|Command fail\. Return code -?[0-9]{1,8}|command parse error\b.*"
                     r"|no object in the end)$")
ACCESS_REFUSAL = re.compile(r"^(?:Unknown action 0|Command fail\. Return code -61)$")
# Lines by which a `diagnose` answer names the switch it describes. Neighbour, trunk and controller
# names in the tables are not identities of the answer.
HEADER_SERIAL = re.compile(r"^(?:Managed Switch : (\S+)(?:[ \t]+[0-9]+)?|Serial-Number: (\S+)"
                           r"|(S[0-9A-Z]{11,15}):|(S[0-9A-Z]{11,15}) is currently offline\.)$")
VDOM = re.compile(r"Vdom: \S+")

# `diagnose ... status`: header line, then `Key: value` lines (FortiSwitchOS pads some keys).
STATUS_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9 ()/_.-]{0,48}: ?.*")
# `diagnose ... stp <sn> 0`: the CST table, rows until the three-line flag legend.
STP_HEADER = re.compile(r"[ \t]*Port[ \t]+Speed[ \t]+Cost[ \t]+Priority[ \t]+Role[ \t]+State[ \t]+HelloTime[ \t]+Flags[ \t]*")
STP_LEGEND = ("Flags: EN(STP enable), ED(Edge), LP(Loop Protection Triggered)",
              "RG(Root Guard Triggered), BG(BPDU Guard Triggered), IC(PVST Port Inconsistent)",
              "MV(PVST Port Vlan Mismatch)")
STP_FLAGS = ("EN", "ED", "LP", "RG", "BG", "IC", "MV")
STP_WORD = re.compile(r"[A-Z][A-Z-]{0,31}")
# `diagnose ... port-stats`: per port a header, nine fixed lines and on some models a note.
PORT_HEADER = re.compile(r"Port\(([^,()\s]{1,64})(?:, hwport [0-9]{1,4})?\) is HW Admin (?:up|down), "
                         r"SW Admin (up|down), line protocol is (up|down)")
PORT_LINES = tuple(map(re.compile, (
    r"Interface Type is .+",
    r"Address is ([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}),.*",
    r"MTU [0-9]+ bytes, .+",
    r"(?:half|full)-duplex, .+",
    r"input  : [0-9]+ bytes, .+",
    r"[ \t]+[0-9]+ unicasts, [0-9]+ multicasts, [0-9]+ broadcasts, [0-9]+ unknowns",
    r"output : [0-9]+ bytes, .+",
    r"[ \t]+[0-9]+ unicasts, [0-9]+ multicasts, [0-9]+ broadcasts",
    r"[0-9]+ fragments, [0-9]+ undersizes, (?:[0-9]+|(n/a)) collisions, [0-9]+ jabbers",
)))
# The 324G prints `n/a collisions`, and this note may follow directly below that line (and only there).
PORT_COLLISIONS_NOTE = re.compile(r"[ \t]+\(collisions are not counted by this switch ASIC\)")
# `diagnose ... lldp neighbors-summary`: fixed-width columns under an underscore line.
LLDP_HEADER = re.compile(r"[ \t]*Portname[ \t]+Status[ \t]+Device-name[ \t]+TTL[ \t]+Capability[ \t]+MED-type[ \t]+Port-ID[ \t]*")
LLDP_RULE = re.compile(r"[ \t]*_+(?:[ \t]+_+){6}[ \t]*")
LLDP_CAPABILITY = re.compile(r"[A-Z]{1,16}")
# `diagnose ... lldp neighbors-detail`: the code legend, then one block per neighbour, each opened by an
# underscore line and the line naming the local port, with `Key: value` lines (a description continues on
# the next line, the lines of a TLV are indented under it).
DETAIL_RULE = re.compile(r"_{20,}")
DETAIL_NEIGHBOR = re.compile(r"Neighbor learned on port (\S+) by LLDP protocol")
DETAIL_ADDRESS = "Management IP Address"


@dataclass(frozen=True)
class StepAnswer:
    """Completeness of one step. ``body`` is the answer without echo, prompt, CR and pager relay.

    ``tree`` is the parsed answer of a complete step: the ``config`` frame of a ``show`` step, the
    table of a ``diagnose`` step (:func:`classify`).
    """
    section: str
    visibility: SectionVisibility
    body: str = ""
    empty: bool = False
    prompt: str = ""
    role: str = ""
    tree: object | None = None

    @property
    def complete(self):
        return self.visibility == COMPLETE


def release(status_body):
    """(model, version, build) of the controller, or None."""
    match = CONTROLLER_RELEASE.search(status_body or "")
    return match.groups() if match else None


def proven(controller_release, section):
    return section in PROVEN_PATHS.get(controller_release, frozenset())


def failed(section, reason):
    """A step that the session ended before its prompt (:data:`SESSION_REASONS`)."""
    if section not in FAMILY or reason not in SESSION_REASONS:
        raise ValueError("unknown FortiSwitch step or session reason")
    return StepAnswer(section, SectionVisibility(INCOMPLETE, reason))


def _command(section, serial):
    return next(step.command for step in ssh_steps(serial) if step.section == section)


def _split(text, command):
    """Echo, body and closing prompt of a transcript; None prompt when the closing prompt is missing."""
    text = text.replace("\r\r\n", "\n").replace("\r\n", "\n")
    head, separator, last = text.rpartition("\n")
    prompt = PROMPT.fullmatch(last)
    if prompt is None:
        return text, None
    lines = head.split("\n") if separator else []
    if lines and lines[0].replace(" \x08", "").rstrip() == command:
        lines = lines[1:]
    return "\n".join(lines), prompt


def _frame(section, body):
    """The single `config <section>` frame of a show answer, or a reason why it is not one."""
    try:
        for _number, line in l1_fortios.logical_lines(body):
            word = line.strip().split(" ", 1)[0]
            if word and word not in ("config", "edit", "set", "unset", "next", "end"):
                return None, UNRECOGNIZED
        tree = l1_fortios.parse(body)
    except l1_fortios.TruncatedError:
        return None, TRUNCATED
    except l1_fortios.ParseError:
        return None, UNRECOGNIZED
    if set(tree.sub) != {section} or tree.attrs or tree.entries:
        return None, TRUNCATED
    return tree.section(section), None


def _blank_tail(lines):
    """The lines without the trailing blank ones."""
    end = len(lines)
    while end and not lines[end - 1].strip():
        end -= 1
    return lines[:end]


def _offline(lines, serial):
    return [line for line in lines[1:] if line.strip()] == [f"{serial} is currently offline."]


def _status(lines, serial):
    if _offline(lines, serial):
        return {"offline": True}
    if len(lines) < 2 or not HEADER_SERIAL.fullmatch(lines[1]) or not lines[1].startswith("Managed Switch : "):
        return None
    fields = {}
    for line in lines[2:]:
        if not STATUS_FIELD.fullmatch(line):
            return None
        key, _colon, value = line.partition(":")
        fields[key.strip()] = value.strip()
    found = SWITCH_RELEASE.search("\n".join(lines))
    return {"offline": False, "release": found.groups() if found else None, "fields": fields}


def _stp(lines, serial):
    if _offline(lines, serial):
        return {"offline": True}
    header = next((index for index, line in enumerate(lines) if STP_HEADER.fullmatch(line)), None)
    if (header is None or header + 1 >= len(lines) or f"{serial}:" not in lines[:header]
            or "Instance ID 0 (CST)" not in (line.strip() for line in lines[:header])
            or not re.fullmatch(r"[ \t]*_+(?:[ \t]+_+){7}[ \t]*", lines[header + 1])):
        return None
    ports, notes = {}, []
    index = header + 2
    while index < len(lines) and not lines[index].strip().startswith("Flags: "):
        text = lines[index].strip()
        index += 1
        if not text:
            continue
        if text.startswith(">>> "):
            notes.append(text[4:])
            continue
        tokens = text.split()
        if (len(tokens) < 7 or tokens[0] in ports or not all(token.isdigit() for token in tokens[2:4] + tokens[6:7])
                or not STP_WORD.fullmatch(tokens[4]) or not STP_WORD.fullmatch(tokens[5])
                or not all(flag in STP_FLAGS for flag in tokens[7:])):
            return None
        ports[tokens[0]] = {"role": tokens[4], "state": tokens[5], "flags": tokens[7:]}
    # The legend after the table proves its end; nothing but blank lines may follow it.
    if [line.strip() for line in lines[index:]] != list(STP_LEGEND) or not ports:
        return None
    return {"offline": False, "ports": ports, "notes": notes}


def _port_stats(lines, serial):
    if _offline(lines, serial):
        return {"offline": True}
    if lines[1:3] != ["", f"{serial}:"]:
        return None
    ports, current, position, note_allowed = {}, None, 0, False
    for line in lines[3:]:
        if current is None:
            if note_allowed and PORT_COLLISIONS_NOTE.fullmatch(line):
                note_allowed = False
                continue
            note_allowed = False
            if not line.strip():
                continue
            match = PORT_HEADER.fullmatch(line)
            if match is None or match[1] in ports:
                return None
            current = ports[match[1]] = {"admin_up": match[2] == "up", "link_up": match[3] == "up"}
            position = 0
            continue
        match = PORT_LINES[position].fullmatch(line)
        if match is None:
            return None
        if position == 1:
            current["mac"] = match[1]
        position += 1
        if position == len(PORT_LINES):
            current, note_allowed = None, match[1] is not None
    # Every port block ends with its last fixed line; a block cut short is not a complete answer.
    if current is not None or not ports:
        return None
    return {"offline": False, "ports": ports}


def _lldp(lines, serial):
    if _offline(lines, serial):
        return {"offline": True}
    header = next((index for index, line in enumerate(lines) if LLDP_HEADER.fullmatch(line)), None)
    if header is None or header + 1 >= len(lines) or not LLDP_RULE.fullmatch(lines[header + 1]):
        return None
    starts = [match.start() for match in re.finditer(r"_+", lines[header + 1])]
    rows = {}
    index = header + 2
    while index < len(lines) and lines[index].strip():
        line = lines[index]
        index += 1
        cells = [line[start:end].strip() for start, end in zip(starts, starts[1:] + [len(line)])]
        port, status, device, ttl, capability, med, port_id = cells
        if (not port or " " in port or status not in ("Up", "Down") or not device
                or not (ttl == "-" or ttl.isdigit()) or not (capability == "-" or LLDP_CAPABILITY.fullmatch(capability))
                or not med or " " in med or not port_id):
            return None
        # A port prints one row per LLDP neighbour (a host with virtual machines behind one port lists two). The
        # rows of one port print the same port status, and a row without a neighbour ("-") is the only row of its
        # port; anything else is not the documented table.
        neighbors = rows.setdefault(port, [])
        if neighbors and (neighbors[0]["up"] != (status == "Up") or device == "-" or neighbors[0]["device"] == "-"):
            return None
        neighbors.append({"up": status == "Up", "device": device, "ttl": ttl, "capability": capability,
                          "med": med, "port_id": port_id})
    # The table ends at its first blank line; a row after it would be silently lost.
    if any(line.strip() for line in lines[index:]) or not rows:
        return None
    return {"offline": False, "rows": rows}


def _lldp_detail(lines, serial):
    """Neighbours per local port: chassis ID, port ID, system name and every management address.

    A block without exactly one chassis ID and one port ID (mandatory LLDP TLVs) is not a complete
    neighbour record; a neighbour line before the first block is not the documented layout.
    """
    if _offline(lines, serial):
        return {"offline": True}
    if len(lines) < 2 or not HEADER_SERIAL.fullmatch(lines[1]) or not lines[1].startswith("Managed Switch : "):
        return None
    starts = [index for index, line in enumerate(lines) if DETAIL_RULE.fullmatch(line.strip())]
    if any(DETAIL_NEIGHBOR.search(line) for line in lines[:starts[0] if starts else len(lines)]):
        return None
    neighbors = {}
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        block = lines[start + 1:end]
        port = DETAIL_NEIGHBOR.fullmatch(block[0].strip()) if block else None
        if port is None:
            return None
        fields = {}
        for line in block[1:]:
            # Indented lines belong to a TLV above them (VLAN names, PoE, hex dumps), never to the neighbour.
            key, colon, value = line.partition(":")
            if colon and line[:1] not in (" ", "\t"):
                fields.setdefault(key.strip(), []).append(value.strip())
        if len(fields.get("Chassis ID", ())) != 1 or len(fields.get("Port ID", ())) != 1:
            return None
        record = {"chassis_id": fields["Chassis ID"][0], "port_id": fields["Port ID"][0],
                  "management_addresses": fields.get(DETAIL_ADDRESS, [])}
        if len(fields.get("System Name", ())) == 1:
            record["system_name"] = fields["System Name"][0]
        neighbors.setdefault(port[1], []).append(record)
    return {"offline": False, "neighbors": neighbors}


OPERATIONAL_PARSERS = {D_STATUS: _status, D_STP: _stp, D_PORT_STATS: _port_stats, D_LLDP: _lldp,
                       D_LLDP_DETAIL: _lldp_detail}


def classify(section, transcript, *, serial, controller_release=None):
    """Classify one step answer. ``controller_release`` is :func:`release` of the status step."""
    if section not in FAMILY:
        raise ValueError("step outside the FortiSwitch allowlist")
    if isinstance(transcript, bytes):
        try:
            transcript = transcript.decode("utf-8")
        except UnicodeDecodeError:
            return StepAnswer(section, INVALID_UTF8)
    body, prompt = _split(transcript, _command(section, serial))
    if prompt is None:
        # Without the closing prompt the answer is cut, also when it stops at `--More--`: that
        # marker alone may be a relay whose erase had not arrived yet.
        return StepAnswer(section, TRUNCATED)
    marker, role = prompt["marker"], prompt["role"] or ""
    if section in OPERATIONAL:
        body = RELAY.sub("", body)
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", body) or re.search(r"(?m)^[ \t]*--More--", body):
        return StepAnswer(section, UNRECOGNIZED, prompt=marker, role=role)
    body = body.strip("\n")
    lines = [line.strip() for line in body.split("\n") if line.strip()]
    refusals = [line for line in lines if REFUSAL.match(line)]
    if refusals:
        if any(ACCESS_REFUSAL.match(line) for line in refusals) and proven(controller_release, section):
            return StepAnswer(section, DENIED, prompt=marker, role=role)
        return StepAnswer(section, REJECTED, prompt=marker, role=role)
    if section in SHOW_SECTIONS:
        node, reason = _frame(section, body)
        if reason is not None:
            return StepAnswer(section, reason, prompt=marker, role=role)
        empty = not (node.attrs or node.entries or node.sub)
        if section == MANAGED_SWITCH and not empty:
            # A complete record of the requested serial only. A complete empty frame is a table
            # without the switch (not managed); a record without `set sn` lacks that field.
            sn = node.entries[serial].value("sn", serial) if set(node.entries) == {serial} else None
            if sn != serial or node.attrs or node.sub:
                return StepAnswer(section, TRUNCATED, prompt=marker, role=role)
        return StepAnswer(section, COMPLETE, body, empty, marker, role, node)
    if section in OPERATIONAL:
        # The answer must name the requested switch and no other one: a record of another
        # serial belongs to a different switch and cannot complete this step.
        named = {next(group for group in match.groups() if group)
                 for match in map(HEADER_SERIAL.match, lines) if match}
        if not lines or not VDOM.fullmatch(lines[0]) or not named:
            return StepAnswer(section, UNRECOGNIZED, prompt=marker, role=role)
        if named != {serial}:
            return StepAnswer(section, TRUNCATED, prompt=marker, role=role)
        table = OPERATIONAL_PARSERS[section](_blank_tail([line.rstrip() for line in body.split("\n")]), serial)
        if table is None:
            return StepAnswer(section, UNRECOGNIZED, prompt=marker, role=role)
        return StepAnswer(section, COMPLETE, body, False, marker, role, table)
    if not lines:
        return StepAnswer(section, TRUNCATED, prompt=marker, role=role)
    return StepAnswer(section, COMPLETE, body, False, marker, role)
