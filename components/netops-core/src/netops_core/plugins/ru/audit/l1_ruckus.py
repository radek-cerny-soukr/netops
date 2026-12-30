"""Project Ruckus Unleashed replies into a typed Auditor snapshot."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass

from netops_core import jsontext
from netops_core.formats import ParseError

from .policy_fields import RUCKUS_VERSION

SYSINFO = "show sysinfo"
WLANS = "show wlan all"
CONFIG = "show config"
MGMT_ACL = "show mgmt-acl all"
COMMANDS = (SYSINFO, WLANS, CONFIG, MGMT_ACL)
SOURCES = {
    SYSINFO: ("identity",),
    WLANS: ("wlan",),
    CONFIG: ("management", "admin", "snmp", "ntp", "syslog"),
    MGMT_ACL: ("acl",),
}
# CLI headings associated with the typed sections. Some sections merge evidence from two commands or agents.
_EVIDENCE_HEADINGS = {
    "identity": "Identity", "admin": "Administrator Name/Password", "snmp": "SNMP Agent",
    "ntp": "NTP", "syslog": "Log", "acl": "Management ACL", "wlan": "WLAN Service",
    "management": "Management",
}
_RULE_HEADINGS = {
    "ruckus.mgmt.telnet-enabled": "Telnet Server",
    "ruckus.snmp.v3-authpriv-unavailable": "SNMPV3 Agent",
}
VERSION = RUCKUS_VERSION  # five numeric components; one pattern with the audit policy check
MODEL = re.compile(r"(?:[rthmcep][0-9]{3,4}[a-z]{0,2}(?:-jp)?|[0-9]{4})", re.I)
WLAN_ID = re.compile(r" {4}([1-9][0-9]{0,4}):[ \t]*")
DEVICE_ERROR = re.compile(
    r"(?im)^\s*(?:%\s*)?(?:unrecognized command|unknown command|invalid (?:command|input)|"
    r"incomplete command|ambiguous command|permission denied|access denied|not authorized)\b"
)
PAGER = re.compile(r"--\s*more\s*--|press (?:any key|space|<space>)|<--- more --->", re.I)
SWITCH = {"Enabled": True, "Disabled": False}
ENCRYPTION = {"none": "open", "wep": "wep", "wep-64": "wep", "wep-128": "wep",
              "wpa": "wpa", "wpa-mixed": "wpa-mixed", "wpa2": "wpa2", "wpa3": "wpa3",
              "wpa2/wpa3": "wpa2-wpa3", "wpa23-mixed": "wpa2-wpa3", "owe": "owe"}
UNKNOWN_ENCRYPTION = "unknown"
CIPHER = {"aes": "aes", "ccmp": "aes", "tkip": "tkip",
          "aes+tkip": "tkip-capable", "tkip+aes": "tkip-capable", "gcmp": "gcmp"}
PMF = {"disabled": "disabled", "enabled": "enabled", "optional": "optional", "required": "required"}
USAGE = {"Standard Usage": False, "Guest Access": True}
AUTH = {"md5", "sha", "sha1", "sha256", "sha384", "sha512"}
PRIVACY = {"des", "aes", "aes128", "aes192", "aes256"}
ACTIONS = ("allow", "deny")
INCOMPLETE_REASONS = ("pager", "timeout", "output-limit", "truncated", "invalid-utf8",
                      "authentication-failed", "transport-error", "command-rejected",
                      "permission-denied", "unrecognized-output", "visibility-unproven")
FORMAT = "ruckus-audit-v2"
# Exact Ruckus labels for the credential classes in docs/security/secret-classes.md.
SECRET_LABELS = frozenset({
    "password", "admin password", "ro community", "rw community", "trap server community",
    "authentication pass phrase", "privacy phrase", "token", "passphrase", "guest friendly key",
    "key", "wep key", "psk", "dynamic psk", "radius key", "radius secret", "shared secret",
})


@dataclass(frozen=True)
class Snapshot:
    sections: dict
    gaps: dict
    format: str = FORMAT

    def section(self, name):
        return self.sections.get(name)

    def text(self):
        return json.dumps({"format": self.format, "sections": self.sections, "gaps": self.gaps},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def _version(value):
    return isinstance(value, str) and VERSION.fullmatch(value) is not None


def _model(value):
    return isinstance(value, str) and MODEL.fullmatch(value) is not None


def _boolean(value):
    return type(value) is bool


def _public_text(value):
    return isinstance(value, str) and all(char.isprintable() or char == "\t" for char in value)


def _vlan_id(value):
    return type(value) is int and 1 <= value <= 4094


def _target_value(value):
    return isinstance(value, str) and _target(value) is True


def prefix(value, family=None):
    if not isinstance(value, str) or "/" not in value:
        return None
    try:
        network = ipaddress.ip_network(value)
    except ValueError:
        return None
    if str(network) != value or family is not None and network.version != family:
        return None
    return network


def _record(value, validators):
    return isinstance(value, dict) and value.keys() <= validators.keys() and all(
        validators[key](field) for key, field in value.items()
    )


def _acl(value):
    if not isinstance(value, dict) or set(value) != {"ipv4", "ipv6"}:
        return False
    for family, name in ((4, "ipv4"), (6, "ipv6")):
        policy = value[name]
        if policy is False:  # Independently verified that management is unavailable in this family.
            continue
        if not isinstance(policy, dict) or set(policy) != {"default", "ordered_rules"}:
            return False
        rules = policy["ordered_rules"]
        if policy["default"] not in ACTIONS or not isinstance(rules, list) or len(rules) > 256:
            return False
        if not all(isinstance(row, list) and len(row) == 2 and row[0] in ACTIONS
                   and prefix(row[1], family) is not None for row in rules):
            return False
    return True


def _wlan_rows(value, validate):
    if not isinstance(value, dict) or len(value) > 1024:
        return False
    return all(re.fullmatch(r"0|[1-9][0-9]{0,4}", identifier) and validate(row)
               for identifier, row in value.items())


WLAN_FIELDS = {
    "active": _boolean, "guest": _boolean, "isolation_per_ap": _boolean,
    "isolation_across_ap": _boolean, "internal_isolated": _boolean,
    "encryption": lambda value: value == UNKNOWN_ENCRYPTION or value in tuple(ENCRYPTION.values()),
    "cipher": lambda value: value in tuple(CIPHER.values()),
    "pmf": lambda value: value in tuple(PMF.values()),
    "vlan_id": _vlan_id,
}
MANAGEMENT_FIELDS = dict.fromkeys(("telnet", "http", "ssh", "https"), _boolean)
SNMP_FIELDS = dict.fromkeys(("legacy_enabled", "ro_present", "rw_present", "v3_enabled", "v3_auth_priv"), _boolean)
TARGET_FIELDS = dict.fromkeys(("enabled", "target_present"), _boolean)
WLAN_FIELDS_V2 = {**WLAN_FIELDS, "ssid": _public_text}
SNMP_FIELDS_V2 = {**SNMP_FIELDS, "contact": _public_text, "location": _public_text}
NTP_FIELDS_V2 = {
    **TARGET_FIELDS, "target": _target_value, "active_server": _target_value, "backup_server": _target_value,
    "timezone": _public_text, "dst": _public_text, "sync_interval": _public_text,
}
SYSLOG_FIELDS_V2 = {
    **TARGET_FIELDS, "target": _target_value,
    **dict.fromkeys(("type", "facility", "priority", "ap_facility", "ap_priority", "event_log_level",
                     "port", "protocol", "network_log_level", "local_log_level"), _public_text),
}
VALIDATE = {
    "identity": lambda value: _record(value, {"model": _model, "version": _version,
                                               "security_maintained": _boolean})
                              and {"model", "version"} <= value.keys(),
    "management": lambda value: _record(value, MANAGEMENT_FIELDS),
    "admin": lambda value: _record(value, dict.fromkeys(
        ("credential_present", "unauthorized_account", "password_policy", "lockout_policy"), _boolean)),
    "snmp": lambda value: _record(value, SNMP_FIELDS),
    "ntp": lambda value: _record(value, TARGET_FIELDS),
    "syslog": lambda value: _record(value, TARGET_FIELDS),
    "wlan": lambda value: _wlan_rows(value, lambda row: _record(row, WLAN_FIELDS)),
    "acl": _acl,
}
SECTIONS = tuple(VALIDATE)
GAP_SCOPES = (*SECTIONS, *(f"management.{field}" for field in MANAGEMENT_FIELDS),
              *(f"snmp.{field}" for field in SNMP_FIELDS), *(f"wlan.{field}" for field in WLAN_FIELDS))
VALIDATE_V2 = {
    **VALIDATE,
    "snmp": lambda value: _record(value, SNMP_FIELDS_V2),
    "ntp": lambda value: _record(value, NTP_FIELDS_V2),
    "syslog": lambda value: _record(value, SYSLOG_FIELDS_V2),
    "wlan": lambda value: _wlan_rows(value, lambda row: _record(row, WLAN_FIELDS_V2)),
    "wlan_ssids": lambda value: _wlan_rows(value, _public_text),
}
GAP_SCOPES_V2 = (*GAP_SCOPES, "wlan.ssid", "snmp.contact", "snmp.location")


IMPORT_ERROR = "Invalid Ruckus audit snapshot"


def accepts_snapshot(platform, text):
    """A Ruckus import requires an explicit platform, regardless of the file contents."""
    return platform == "ruckus"


def canonical(text):
    return parse(text).text()


def parse(text):
    """Import the same typed, secret-free format produced by the collector."""
    try:
        document = jsontext.loads(text)
    except ValueError:
        raise ParseError("invalid Ruckus audit snapshot") from None
    if (not isinstance(document, dict) or set(document) != {"format", "sections", "gaps"}
            or document["format"] != FORMAT):
        raise ParseError("invalid Ruckus audit snapshot")
    if (not _record(document["sections"], VALIDATE_V2)
            or not _record(document["gaps"], dict.fromkeys(GAP_SCOPES_V2, lambda reason: reason in INCOMPLETE_REASONS))
            or document["sections"].keys() & document["gaps"].keys()):
        raise ParseError("invalid Ruckus audit snapshot")
    return Snapshot(document["sections"], document["gaps"], document["format"])


def evidence_heading(section, rule_id):
    return _RULE_HEADINGS.get(rule_id, _EVIDENCE_HEADINGS.get(section))


def _blocks(lines, header):
    blocks, current = [], None
    for line in lines:
        if line and not line[0].isspace():
            current = [] if line.rstrip() == header + ":" else None
            if current is not None:
                blocks.append(current)
        elif current is not None:
            current.append(line)
    return blocks[0] if len(blocks) == 1 else None


def _fields(lines, indent):
    result = {}
    duplicates = set()
    for line in lines:
        label, separator, value = line.partition("=")
        if separator and len(label) - len(label.lstrip(" ")) == indent:
            label = label.strip()
            if label in result:
                duplicates.add(label)
            value = value.strip()
            result[label] = _mask_secret(value) if label.casefold() in SECRET_LABELS else value
    for label in duplicates:
        del result[label]
    return result


def _project(fields, rules):
    result = {}
    for label, (key, convert) in rules.items():
        if label in fields and (value := convert(fields[label])) is not None:
            result[key] = value
    return result


def _identity(lines):
    block = _blocks(lines, "System Overview")
    if block is None:
        return None
    fields = _fields(block, 2)
    model = fields.get("Model", "").lower()
    version = re.fullmatch(r"([0-9.]+) build ([0-9]+)", fields.get("Version", ""))
    version = ".".join(version.groups()) if version else fields.get("Version", "")
    return {"model": model, "version": version} if _model(model) and _version(version) and version.startswith("200.") else None


def _wlans(lines):
    if lines[:2] != ["WLAN Service:", "  ID:"]:
        return {} if lines == ["WLAN Service:"] else None
    rows = {}
    current = None
    for line in lines[2:]:
        if not line.strip():
            continue
        header = WLAN_ID.fullmatch(line)
        if header:
            current = header[1]
            if current in rows or len(rows) >= 1024:
                return None
            rows[current] = []
        elif current is None or not line.startswith("      "):
            return None
        else:
            rows[current].append(line)
    if not rows or any(not row for row in rows.values()):
        return None
    return {identifier: _project(_fields(row, 6), {
        "SSID": ("ssid", str),
        "VLAN-ID": ("vlan_id", _parse_vlan),
        "Service": ("active", SWITCH.get), "Type": ("guest", USAGE.get),
        "Encryption": ("encryption", lambda value: ENCRYPTION.get(value.lower(), UNKNOWN_ENCRYPTION)),
        "Algorithm": ("cipher", lambda value: CIPHER.get(value.lower())),
        "Isolation per AP": ("isolation_per_ap", SWITCH.get),
        "Isolation across AP": ("isolation_across_ap", SWITCH.get),
        "80211w-pmf": ("pmf", lambda value: PMF.get(value.lower())),
    }) for identifier, row in rows.items()}


def _parse_vlan(value):
    if re.fullmatch(r"[0-9]{1,4}", value):
        vlan = int(value)
        if _vlan_id(vlan):
            return vlan
    return None


def _target(value):
    if value in ("", "0.0.0.0", "::"):
        return False
    try:
        return not ipaddress.ip_address(value).is_unspecified
    except ValueError:
        labels = value.removesuffix(".").split(".")
        return (True if len(value) <= 254 and not all(label.isdecimal() for label in labels)
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label, re.I)
                        for label in labels) else None)


def _present(value):
    return value not in ("", '""', "''")


def _mask_secret(value):
    return "<REDACTED>" if _present(value) else value


def _auth_priv(block):
    rows = {}
    current = None
    for line in block:
        if line.startswith("  ") and not line.startswith("   "):
            current = line.strip()
            if current in ("Ro:", "Rw:"):
                if current in rows:
                    return None
                rows[current] = []
        elif current in rows:
            rows[current].append(line)
    users = []
    for role in ("Ro:", "Rw:"):
        if role not in rows:
            return None
        fields = _fields(rows[role], 4)
        user = fields.get("User")
        if user is None:
            return None
        if _present(user):
            auth = fields.get("Authentication Type", "").lower()
            privacy = fields.get("Privacy Type", "").lower()
            keys = ("Authentication Pass Phrase", "Privacy Phrase")
            if "none" in (auth, privacy) or any(key in fields and not _present(fields[key]) for key in keys):
                users.append(False)
            elif auth in AUTH and privacy in PRIVACY and all(key in fields for key in keys):
                users.append(True)
            else:
                users.append(None)
    if False in users:
        return False
    return True if users and None not in users else None


def _configuration(lines):
    sections = {}
    for name, header in (("management", "Telnet Server"), ("ntp", "NTP"), ("syslog", "Log")):
        block = _blocks(lines, header)
        if block is not None:
            fields = _fields(block, 2)
            if name == "management":
                facts = _project(fields, {"Status": ("telnet", SWITCH.get)})
            else:
                details = ({"Timezone": "timezone", "DST": "dst"} if name == "ntp" else {
                    "Type": "type", "Facility": "facility", "Priority": "priority",
                    "AP Facility": "ap_facility", "AP Priority": "ap_priority", "event log level": "event_log_level",
                })
                facts = _project(fields, {"Status": ("enabled", SWITCH.get), "Address": ("target_present", _target)})
                if facts:
                    facts.update(_project(fields, {label: (key, str) for label, key in details.items()}))
                if facts.get("target_present"):
                    facts["target"] = fields["Address"]
            if facts:
                sections[name] = facts
    admin = _blocks(lines, "Administrator Name/Password")
    if admin is not None and (password := _fields(admin, 2).get("Password")) is not None:
        # A printed value or redaction marker proves presence only, never password quality or account inventory.
        sections["admin"] = {"credential_present": _present(password)}
    legacy = _blocks(lines, "SNMP Agent")
    v3 = _blocks(lines, "SNMPV3 Agent")
    snmp = {}
    if legacy is not None:
        snmp.update(_project(_fields(legacy, 2), {
            "Status": ("legacy_enabled", SWITCH.get), "RO Community": ("ro_present", _present),
            "RW Community": ("rw_present", _present), "Contact": ("contact", str), "Location": ("location", str),
        }))
    if v3 is not None:
        snmp.update(_project(_fields(v3, 2), {"Status": ("v3_enabled", SWITCH.get)}))
        if snmp.get("v3_enabled") and (value := _auth_priv(v3)) is not None:
            snmp["v3_auth_priv"] = value
    if snmp:
        sections["snmp"] = snmp
    return sections


def project(command, text):
    """Classify a framed CLI body and retain typed public facts."""
    if PAGER.search(text):
        return {}, "pager"
    if re.search(r"(?m)^[ \t]*(?:Please login:|Password:|ruckus[>#])", text) or any(
        not char.isprintable() and char not in "\r\n\t" for char in text
    ):
        return {}, "unrecognized-output"
    if match := DEVICE_ERROR.search(text):
        reason = "permission-denied" if "denied" in match[0].lower() or "authorized" in match[0].lower() else "command-rejected"
        return {}, reason
    lines = text.splitlines()
    if command == SYSINFO:
        facts = _identity(lines)
        return ({"identity": facts}, "") if facts else ({}, "unrecognized-output")
    if command == WLANS:
        facts = _wlans(lines)
        if facts is None:
            return {}, "unrecognized-output"
        # A map of scalar values lets the collector check SSIDs against the enrolled credential.
        ssids = {identifier: row.pop("ssid") for identifier, row in facts.items() if "ssid" in row}
        return ({"wlan": facts, "wlan_ssids": ssids} if ssids else {"wlan": facts}), ""
    if command == CONFIG:
        facts = _configuration(lines)
        return facts, "" if facts else "unrecognized-output"
    if command == MGMT_ACL and lines and lines[0] == "Management ACL:":
        # Even a complete list provides neither the applied interface/family nor a default action.
        return {}, "visibility-unproven"
    return {}, "unrecognized-output"
