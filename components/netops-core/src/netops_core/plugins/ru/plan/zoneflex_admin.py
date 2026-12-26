"""Admin profile of Ruckus ZoneFlex standalone (platform ruckus_zoneflex): families, refusals and the plan.

ZoneFlex standalone has no timed return, no save and no configuration backup or restore. Admin guards every write
with the compensating return of zoneflex_compensation. A family is one kind of setting that Admin reads with one
``get`` command and writes with one ``set`` command. Each changed attribute has its own step.

The management IP and VLAN, SSH, remote management, accounts (set login), the country code, the factory reset,
firmware and reboot are never written; a request for them is refused in the preview.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cached_property

from netops_core.api import Rejected

from ..adapter import zoneflex_compensation as compensation

PLATFORM = "ruckus_zoneflex"
PROFILE_PREFIX = "ruckus-zoneflex-"
KIND = "zoneflex-compensated"
ENROLLMENT_PROTOCOL = "netops-zoneflex-enrollment/1"
WRITE_ACCOUNT = "super"
RETURN_MECHANISM = ("compensating return by Admin: snapshot and journal before the first write, the inverse in "
                    "reverse order on failure or a missed confirmation")
MAX_STEPS = 8
# the longest command the Core ZoneFlex session sends (ruckus_zoneflex_ssh); a longer write or inverse is refused in
# the preview, so a return never depends on a command that the session would not send
MAX_COMMAND = 1024

# settings Admin never writes on ZoneFlex (request tables, operations and attribute names)
FORBIDDEN = {
    "ipaddr": "the management IP address",
    "management-ip": "the management IP address",
    "management-vlan": "the management VLAN",
    "mgmt": "the management interface",
    "ssh": "SSH access",
    "https": "HTTPS access",
    "remote-mgmt": "remote management",
    "login": "the administrator account",
    "account": "the administrator account",
    "password": "the administrator account",
    "countrycode": "the country code",
    "country-code": "the country code",
    "factory": "the factory reset",
    "firmware": "the firmware",
    "fw": "the firmware",
    "upgrade": "the firmware",
    "reboot": "a reboot",
}
FORBIDDEN_OPS = ("reboot", "save", "clear", "execute", "failover", "checkpoint", "upgrade")
# tables that are not enabled (refused before any device access)
UNSUPPORTED_FAMILIES = ("interface",)
FORBIDDEN_WRITE = re.compile(
    r"set (?:ipaddr|ssh|remote-mgmt|login|countrycode|factory|fw|firmware|upgrade|https|tr069|snmp-acl)\b"
    r"|reboot\b|set interface eth")

REASON_FORBIDDEN = "zoneflex_change_forbidden"
REASON_FAMILY_UNSUPPORTED = "zoneflex_family_unsupported"
REASON_UNSUPPORTED = "zoneflex_table_unsupported"
REASON_VALUE = "zoneflex_value_invalid"
REASON_INVERSE = "zoneflex_inverse_unrenderable"
REASON_NO_CHANGE = "zoneflex_no_change"
REASON_IDENTITY = "zoneflex_identity_unverified"
REASON_ACCOUNT = "zoneflex_write_account"
REASON_WLAN = "zoneflex_wlan_not_client"
REASON_CHANNEL = "zoneflex_channel_unavailable"
REASON_COMMAND_LENGTH = "zoneflex_command_too_long"
REASON_IMPACT = "endpoint_impact_required"


class Refused(Rejected):
    def __init__(self, reason, code):
        super().__init__([reason], reason_codes=[code])


CLIENT_WLAN = r"wlan(?:[0-9]|1[0-5])"
RADIO = r"wifi[01]"
WLAN_LIST = "get wlanlist"
SNMP_READ = "get snmp"
IPV4_OCTET = r"(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])"
IPV4 = rf"{IPV4_OCTET}(?:\.{IPV4_OCTET}){{3}}"
# the AP resolves a server name when it writes it and refuses it without DNS, so only an address has an exact return
NTP_SERVER = r"(?!0\.0\.0\.0\b)" + IPV4
PORT = r"(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
VLAN = r"(?:[1-9][0-9]{0,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])"
CHANNEL_NUMBER = r"(?:[1-9][0-9]?|1[0-9]{2})"
POWER_DB = r"(?:0|-[1-9]|-1[0-9]|-2[0-4])"
POWER = rf"(?:max|half|quarter|eighth|min|{POWER_DB})"
SSID = r"[A-Za-z0-9._-]{1,32}"
SNMP_TEXT = r"[A-Za-z0-9._:/@+-]{1,255}"
# the syslog destination: the AP shows "<not specified>" after `set syslog ip 0.0.0.0`
SYSLOG_UNSET = "<not specified>"
SYSLOG_CLEAR = "0.0.0.0"

_WLAN_ROW = re.compile(
    r"(\S+)\s+(up|down)\s+(AP|MON|STA|WDS)\s+(wlan[0-9]{1,3})\s+([01])\s+"
    r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?:[ \t]+.*)?"
)
_CHANNEL_ROW = re.compile(
    rf"({CHANNEL_NUMBER}):\s+(?:NON_DFS|DFS:CAC (?:clear|pendg))\s+(AVBLE|BLOCK)"
)
_SYSLOG = re.compile(
    rf"Syslog is (?:enabled|disabled)\nSyslog Info:\n"
    rf"Server IP[ \t]*:[ \t]*({IPV4}|<not specified>)\nServer Port[ \t]*:[ \t]*({PORT})\n"
    r"Server Protocol[ \t]*:[ \t]*(?:UDP|TCP)\nNetwork Log Level[ \t]*:[ \t]*[0-7]\nLocal Log Level[ \t]*:[ \t]*[0-7]\n"
    r"Busybox syslog daemon is (?:running|not running)(?: \[[0-9]+\])?"
)
_NTP_FIELDS = {
    "active": re.compile(r"Active NTP Server[ \t]*:[ \t]*(\S+)[ \t]*"),
    "backup": re.compile(r"Backup NTP Server[ \t]*:[ \t]*(\S+)[ \t]*"),
    "interval": re.compile(r"NTP Sync Interval[ \t]*:[ \t]*([0-9]+) minutes[ \t]*"),
    "enabled": re.compile(r"NTP enabled[ \t]*:[ \t]*(yes|no)[ \t]*"),
}
_NTP_TIME = re.compile(r"Device GMT time[ \t]*:.*")
_SNMP_FIELDS = re.compile(r"SNMPv2 sys (contact|location)[ \t]*:[ \t]?(.*)")


def _lines(stdout):
    try:
        text = stdout.decode("ascii") if isinstance(stdout, bytes) else stdout
    except UnicodeDecodeError:
        return []
    return [line.rstrip("\r") for line in text.split("\n") if line.strip(" \t\r")]


def client_wlans(stdout):
    lines = _lines(stdout)
    if (len(lines) < 3 or " ".join(lines[0].lower().split()) != "name status type wlanid radioid bssid ssid"
            or re.fullmatch(r"-+", lines[1].strip()) is None):
        return None
    seen = set()
    clients = {}
    for line in lines[2:]:
        match = _WLAN_ROW.fullmatch(line.strip())
        if match is None or match[4] in seen:
            return None
        name, state, role, key, radio = match.groups()
        seen.add(key)
        if key == name and role == "AP" and re.fullmatch(CLIENT_WLAN, key):
            clients[key] = (state, "wifi" + radio)
    return clients


def available_channels(stdout):
    rows = {}
    for line in _lines(stdout):
        match = _CHANNEL_ROW.fullmatch(line.strip())
        if match is None or match[1] in rows:
            return None
        rows[match[1]] = match[2]
    return {key for key, status in rows.items() if status == "AVBLE"} if rows else None


def snmp_output(stdout):
    """Discard every unrelated line before the read result leaves the Admin transport."""
    return b"\n".join(line for line in stdout.splitlines()
                      if re.match(rb"SNMPv2 sys (?:contact|location)[ \t]*:", line))


def _single(pattern):
    def parse(lines, key):
        if len(lines) == 1:
            match = re.fullmatch(pattern.format(key=re.escape(key)), lines[0])
            if match:
                return match[1]
        return None
    return parse


def _device_name(stdout, _key):
    """The value of the one line ``device name : VALUE`` or ``device name : 'VALUE'`` (Core output: the line and its
    LF; the AP quotes the name).

    The answer separates the label from the value by one space and ends the value at the line end or at the closing
    quote. Whitespace or a quote at the start or end of an unquoted value, a quote inside a quoted value, a CR, a tab
    or a second line cannot be told apart from the layout of the answer, so such a read is ambiguous: None (unreadable,
    nothing is planned or written on it)."""
    try:
        text = stdout.decode("ascii") if isinstance(stdout, bytes) else str(stdout)
    except UnicodeDecodeError:
        return None
    if text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\t" in text or "\r" in text:
        return None
    match = re.fullmatch(r"device name : (?:'([^']*)'|([^\s'](?:.*[^\s'])?))", text)
    if match is None:
        return None
    return match[1] if match[1] is not None else match[2]


def _access_vlan(lines, key):
    if (len(lines) != 3 or " ".join(lines[0].lower().split()) != "name forwarding port-type untag vlans"
            or re.fullmatch(r"-+", lines[1].strip()) is None):
        return None
    match = re.fullmatch(rf"{key}\s+WAN\s+ACCESS\s+({VLAN})\s+\1", lines[2].strip())
    return match[1] if match else None


def _channel(lines, key):
    if len(lines) != 1:
        return None
    match = re.fullmatch(rf"{key} Channel: ({CHANNEL_NUMBER}) \([0-9]+ MHz\)"
                         r" \((Smart Auto Select|Manual Channel Select)\)",
                         lines[0].strip(), re.I)
    if match:
        return "auto" if match[2].lower() == "smart auto select" else match[1]
    return None


def _power(lines, key):
    if len(lines) != 1:
        return None
    match = re.fullmatch(rf"{key} transmit power set to (max|half|quarter|eighth|min|{POWER_DB}(?: ?dB)?)",
                         lines[0].strip())
    if match:
        return re.sub(r" ?dB$", "", match[1])
    return None


def _syslog(field):
    def parse(lines, _key):
        match = _SYSLOG.fullmatch("\n".join(line.strip() for line in lines))
        if match:
            # "<not specified>" and a literal 0.0.0.0 stay two values (Setting.unset)
            return match[field]
        return None
    return parse


def _snmp(field):
    def parse(lines, _key):
        if len(lines) != 2:
            return None
        matches = [_SNMP_FIELDS.fullmatch(line) for line in lines]
        if all(matches) and {match[1] for match in matches} == {"contact", "location"}:
            return next(match[2] for match in matches if match[1] == field)
        return None
    return parse


def _ntp_server(lines, _key):
    """The one server of ``get ntp``, or ``ACTIVE / BACKUP`` when the two differ (``set ntp server`` writes both, so
    such a state has no exact write). The four settings must each be there once; only the clock line is ignored."""
    fields = {}
    for line in lines:
        if _NTP_TIME.fullmatch(line):
            continue
        found = [(name, match[1]) for name, pattern in _NTP_FIELDS.items() if (match := pattern.fullmatch(line))]
        if not found or found[0][0] in fields:
            return None
        fields.update(found)
    if fields.keys() != _NTP_FIELDS.keys():
        return None
    active, backup = fields["active"], fields["backup"]
    return active if active == backup else "%s / %s" % (active, backup)


@dataclass(frozen=True)
class Setting:
    name: str
    attribute: str
    read_command: str
    write_prefix: str
    value_pattern: str
    parser: object
    settle: tuple[int, float] | None = None
    numeric: bool = False
    raw: bool = False  # the parser gets the whole Core output, not the non-empty lines
    # (the value the AP shows for an unset setting, the request value that writes it); None: no unset form
    unset: tuple[str, str] | None = None
    # the values a new request may ask for, when narrower than value_pattern (which a return and a stored plan follow)
    request_pattern: str | None = None
    pause_after: float = 0  # seconds to wait after every sent write, before the state is read again

    def read(self, key) -> str:
        return self.read_command.format(key=key)

    def parse(self, stdout, key="") -> str | None:
        return self.parser(stdout if self.raw else _lines(stdout), key)

    def render(self, value, key="") -> str:
        if self.unset is not None and value == self.unset[0]:
            value = self.unset[1]
        return self.write_prefix.format(key=key) + " " + value

    def valid(self, value) -> bool:
        return isinstance(value, str) and re.fullmatch(self.value_pattern, value) is not None

    def requestable(self, value) -> bool:
        """Whether a new request may ask for this value."""
        return self.valid(value) and (self.request_pattern is None
                                      or re.fullmatch(self.request_pattern, value) is not None)

    def holds(self, value) -> bool:
        """Whether a value read from the AP or stored in a plan has an exact write."""
        return self.valid(value) or (self.unset is not None and value == self.unset[0])

    def state(self, value) -> str:
        """The value the AP shows after the write of a request value (the unset form for the unset value)."""
        return self.unset[0] if self.unset is not None and value == self.unset[1] else value

    def request_value(self, value) -> str:
        """The request value that writes a value of a plan."""
        return self.unset[1] if self.unset is not None and value == self.unset[0] else value

    def command_pattern(self, key_pattern) -> str:
        return re.escape(self.write_prefix).replace(r"\{key\}", key_pattern) + " " + self.value_pattern


@dataclass(frozen=True)
class Family:
    table: str
    key: str
    settings: tuple[Setting, ...]

    @cached_property
    def write_command(self):
        return re.compile("|".join(setting.command_pattern(self.key) for setting in self.settings))

    def valid_key(self, key):
        return isinstance(key, str) and re.fullmatch(self.key, key) is not None

    def requested(self, changes, *, undo=False):
        """The wanted values; undo: the values of the original change, which a new request may not always ask for."""
        if not changes or changes.keys() - {setting.attribute for setting in self.settings}:
            raise Refused("ZoneFlex %s changes only %s" %
                          (self.table, ", ".join(setting.attribute for setting in self.settings)), REASON_VALUE)
        values = {}
        for setting in self.settings:
            if setting.attribute not in changes:
                continue
            value = changes[setting.attribute]
            if setting.numeric and type(value) is int:
                value = str(value)
            if not (setting.valid(value) if undo else setting.requestable(value)):
                raise Refused("invalid ZoneFlex %s value" % setting.attribute, REASON_VALUE)
            values[setting.name] = setting.state(value)
        return values

    def steps(self, key, changes, current, *, undo=False) -> list:
        wanted = self.requested(changes, undo=undo)
        steps = []
        for setting in self.settings:
            if setting.name not in wanted:
                continue
            before, after = current[setting.name], wanted[setting.name]
            if not setting.holds(before):
                raise Refused("the current ZoneFlex %s cannot be written back exactly" % setting.attribute,
                              REASON_INVERSE)
            write, inverse = setting.render(after, key), setting.render(before, key)
            if before == after or write == inverse:
                # the AP already holds what the write would set (for example a literal 0.0.0.0 syslog destination)
                continue
            if len(write) > MAX_COMMAND or len(inverse) > MAX_COMMAND:
                raise Refused("the ZoneFlex %s command or its inverse exceeds %d characters"
                              % (setting.attribute, MAX_COMMAND), REASON_COMMAND_LENGTH)
            steps.append(compensation.Step(setting.name, key, setting.read(key), write, inverse, before, after))
        if not steps:
            raise Refused("the ZoneFlex settings already have the requested values", REASON_NO_CHANGE)
        return steps


class DeviceName(Family):
    """Keep the original family parser available for a device-name read."""

    def parse(self, stdout):
        return self.settings[0].parse(stdout)


_SET_DEVICE_NAME = Setting("device-name", "device-name", "get device-name", "set device-name",
                           r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", _device_name, raw=True)
_SET_RADIO_CHANNEL = Setting("channel", "channel", "get channel {key}", "set channel {key}",
                             rf"(?:auto|{CHANNEL_NUMBER})", _channel, settle=(8, 2), numeric=True)
_WLAN_STATE = Setting("state", "state", "get state {key}", "set state {key}",
                      r"(?:up|down)", _single(r"{key} State: (up|down)[ \t]*"))

FAMILIES = {
    "device-name": DeviceName("device-name", "device-name", (_SET_DEVICE_NAME,)),
    "wlan": Family("wlan", CLIENT_WLAN, (
        Setting("ssid", "ssid", "get ssid {key}", "set ssid {key}", SSID, _single(r"{key} SSID: (.*)")),
        _WLAN_STATE,
    )),
    "wlan-vlan": Family("wlan-vlan", CLIENT_WLAN, (
        Setting("wlan-vlan", "vlan", "get interface {key}", "set interface {key} forward wan type access untag",
                VLAN, _access_vlan, numeric=True),
    )),
    "radio": Family("radio", RADIO, (
        _SET_RADIO_CHANNEL,
        Setting("txpower", "txpower", "get txpower {key}", "set txpower {key}", POWER,
                _power, settle=(8, 2), numeric=True),
    )),
    "syslog": Family("syslog", "syslog", (
        Setting("syslog-port", "port", "get syslog info", "set syslog port", PORT, _syslog(2), numeric=True),
        Setting("syslog-ip", "ip", "get syslog info", "set syslog ip", IPV4, _syslog(1),
                unset=(SYSLOG_UNSET, SYSLOG_CLEAR)),
    )),
    "snmp": Family("snmp", "snmp", (
        Setting("snmp-contact", "contact", SNMP_READ, "set snmp system contact", SNMP_TEXT, _snmp("contact")),
        Setting("snmp-location", "location", SNMP_READ, "set snmp system location", SNMP_TEXT, _snmp("location")),
    )),
    "ntp": Family("ntp", "ntp", (
        Setting("ntp-server", "server", "get ntp", "set ntp server", NTP_SERVER, _ntp_server),
    )),
    # a new request only turns these services off; the return and the undo may turn them on again
    "management-access": Family("management-access", "management-access", (
        Setting("telnet", "telnet", "get telnet", "set telnet", r"(?:enable|disable)",
                _single(r"Telnet Service is (enable|disable)d[ \t]*"), request_pattern="disable"),
        # the AP restarts its web server for about 2 s after either write, HTTPS included
        Setting("http", "http", "get http", "set http", r"(?:enable|disable)",
                _single(r"HTTP access is (enable|disable)d[ \t]*"), settle=(4, 2), pause_after=5,
                request_pattern="disable"),
    )),
}

SETTINGS = {setting.name: setting for family in FAMILIES.values() for setting in family.settings}
WLAN_TABLES = frozenset(("wlan", "wlan-vlan"))
IMPACT_TABLES = WLAN_TABLES | {"radio", "syslog"}

def writable(command) -> bool:
    """Whether the access may send this write: a registered family command and never a forbidden setting."""
    return (isinstance(command, str) and len(command) <= MAX_COMMAND and FORBIDDEN_WRITE.match(command) is None
            and any(family.write_command.fullmatch(command) for family in FAMILIES.values()))


def pause_after(command) -> float:
    """The seconds to wait after this write was sent."""
    return next((setting.pause_after for family in FAMILIES.values() for setting in family.settings
                 if re.fullmatch(setting.command_pattern(family.key), command)), 0)


def check_request(request, *, undo=False):
    """Refuse a request outside the enabled families before the device is read (undo: the return of a change)."""
    table, op = getattr(request, "table", None), getattr(request, "op", None)
    names = {str(table), *(getattr(request, "changes", None) or {})}
    for name in sorted(names):
        if name in FORBIDDEN:
            raise Refused("Admin never changes %s on ZoneFlex" % FORBIDDEN[name], REASON_FORBIDDEN)
    if op in FORBIDDEN_OPS:
        raise Refused("Admin never runs %s on ZoneFlex" % op, REASON_FORBIDDEN)
    if table in UNSUPPORTED_FAMILIES:
        raise Refused("ZoneFlex Admin does not change the %s family" % table, REASON_FAMILY_UNSUPPORTED)
    family = FAMILIES.get(table)
    if family is None or op != "update":
        raise Refused("ZoneFlex Admin supports update of: %s" % ", ".join(sorted(FAMILIES)), REASON_UNSUPPORTED)
    if not family.valid_key(request.key):
        raise Refused("ZoneFlex %s requires a key matching %s" % (table, family.key), REASON_VALUE)
    if getattr(request, "endpoint_impact", None) is not None and table not in IMPACT_TABLES:
        raise Refused("this ZoneFlex table has no endpoint impact", REASON_VALUE)
    family.requested(request.changes, undo=undo)
    return family


@dataclass(frozen=True)
class Identity:
    model: str
    version: str
    serial: str | None

    def document(self) -> dict:
        return {"model": self.model, "version": self.version, "serial": self.serial}


def require_identity(found, login) -> Identity:
    # the model and the serial number name the AP of a plan; every write and check session proves both again
    if found is None or not found.model or not found.version or not found.serial:
        raise Refused("the ZoneFlex identity cannot be read", REASON_IDENTITY)
    if login != WRITE_ACCOUNT:
        raise Refused("ZoneFlex writes need the built-in super account", REASON_ACCOUNT)
    return Identity(found.model, found.version, found.serial)


def same_ap(document, session_identity, session_fingerprint) -> bool:
    """Whether a session reached the AP of the plan: its pinned host key and the model and serial number the AP
    announced at login are those of the plan."""
    identity = document.get("identity") or {}
    return (session_identity is not None and session_fingerprint == document.get("host_key_fingerprint")
            and tuple(session_identity) == (identity.get("model"), identity.get("serial")))


def digest(document) -> str:
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(data).hexdigest()


def rollback_evidence(profile_text) -> str:
    """The way back named in the preview: the text of the profile, without a profile the general mechanism."""
    return RETURN_MECHANISM if profile_text is None else json.loads(profile_text)["rollback_evidence"]


def plan(device, request, identity, support, steps, *, admin_version, undo_of=None, profile_text=None) -> dict:
    """The approved document: identity of the AP, the objects, values before and after, the exact commands and
    their inverses; plan_sha256 binds all of it."""
    if not 1 <= len(steps) <= MAX_STEPS:
        raise Refused("a ZoneFlex change holds 1 to %d steps" % MAX_STEPS, "plan_commands")
    document = {
        "format": "netops-admin-plan/1",
        "admin_version": admin_version,
        "kind": KIND,
        "platform": PLATFORM,
        "device": device.name,
        "identity": identity.document(),
        "host_key_fingerprint": device.host_key_fingerprint,
        "firmware": identity.version,
        "firmware_support": support,
        "table": request.table,
        "op": request.op,
        "key": request.key,
        "targets": [{"family": step.family, "target": step.target} for step in steps],
        "predicted": {"before": {step.family: step.before for step in steps},
                      "after": {step.family: step.after for step in steps}},
        "steps": [{"family": step.family, "target": step.target, "read": step.read, "write": step.write,
                   "inverse": step.inverse, "before": step.before, "after": step.after} for step in steps],
        "commands": [step.write for step in steps],
        "inverse": [step.inverse for step in reversed(steps)],
        "prechecks": ["identity %s %s serial %s" % (identity.model, identity.version, identity.serial),
                      "host key " + device.host_key_fingerprint, "account " + WRITE_ACCOUNT,
                      *("%s == %s" % (step.read, step.before) for step in steps)],
        "rollback_evidence": rollback_evidence(profile_text),
        "return_mechanism": RETURN_MECHANISM,
        "confirm_seconds": device.safeguard_seconds,
        **({"endpoint_impact": request.endpoint_impact} if request.endpoint_impact is not None else {}),
        # the approval of an undo belongs to one attempt: the next attempt has another ID, so another hash
        **({"undo_of": undo_of, "request_id": request.request_id} if undo_of is not None else {}),
        **({"profile_sha256": hashlib.sha256(profile_text).hexdigest()} if profile_text is not None else {}),
    }
    document["plan_sha256"] = digest(document)
    return document


def plan_steps(document) -> list:
    """The steps of a stored plan (the approved commands, never rebuilt from the request)."""
    try:
        return [compensation.Step(item["family"], item["target"], item["read"], item["write"], item["inverse"],
                                  item["before"], item["after"]) for item in document["steps"]]
    except (KeyError, TypeError):
        raise Refused("the stored ZoneFlex plan is unreadable", "state_unreadable") from None


def check_plan(document):
    """A stored plan is used only with its own hash and registered family commands."""
    if not isinstance(document, dict) or document.get("platform") != PLATFORM or document.get("kind") != KIND:
        raise Refused("the stored ZoneFlex plan is unreadable", "state_unreadable")
    body = {name: value for name, value in document.items() if name != "plan_sha256"}
    if digest(body) != document.get("plan_sha256"):
        raise Refused("the stored ZoneFlex plan does not match its hash", "state_unreadable")
    identity = document.get("identity")
    if (not isinstance(identity, dict) or not all(isinstance(identity.get(name), str) and identity[name]
                                                   for name in ("model", "serial"))
            or not isinstance(document.get("host_key_fingerprint"), str) or not document["host_key_fingerprint"]):
        raise Refused("the stored ZoneFlex plan names no AP identity", "state_unreadable")
    steps = plan_steps(document)
    table = document.get("table")
    family = FAMILIES.get(table) if isinstance(table, str) else None
    if family is None or not family.valid_key(document.get("key")) or not 1 <= len(steps) <= len(family.settings):
        raise Refused("the stored ZoneFlex plan names an unregistered table or target", "state_unreadable")
    settings = {setting.name: setting for setting in family.settings}
    for step in steps:
        setting = settings.pop(step.family, None) if isinstance(step.family, str) else None
        if (setting is None or step.target != document["key"] or step.read != setting.read(step.target)
                or not setting.holds(step.before) or not setting.holds(step.after)
                or step.write != setting.render(step.after, step.target)
                or step.inverse != setting.render(step.before, step.target)
                or not writable(step.write) or not writable(step.inverse)):
            raise Refused("the stored ZoneFlex plan names an unregistered command", "state_unreadable")
    return steps


def preview_result(document, *, safeguard_seconds) -> dict:
    return {
        "result": "ready",
        "device": document["device"],
        "platform": PLATFORM,
        "firmware": document["firmware"],
        "firmware_support": document["firmware_support"],
        # why the Admin gate allowed the change; the gateway replaces security_modes with the modes of the call, so
        # the basis has its own field (an undo is not gated and has neither)
        **({"security_modes": document["security_modes"], "gate_basis": document["security_modes"]["gate_basis"]}
           if "security_modes" in document else {}),
        "identity": document["identity"],
        "host_key_fingerprint": document["host_key_fingerprint"],
        "table": document["table"],
        "op": document["op"],
        "key": document["key"],
        "targets": document["targets"],
        "predicted": document["predicted"],
        "commands": list(document["commands"]),
        "inverse": list(document["inverse"]),
        "inverse_commands": len(document["inverse"]),
        **({"endpoint_impact": document["endpoint_impact"]} if "endpoint_impact" in document else {}),
        "prechecks": list(document["prechecks"]),
        "rollback_evidence": document["rollback_evidence"],
        "return_mechanism": document["return_mechanism"],
        "safeguard_seconds": safeguard_seconds,
        **({"undo_of": document["undo_of"]} if "undo_of" in document else {}),
        "plan_sha256": document["plan_sha256"],
    }
