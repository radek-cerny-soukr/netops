"""Allowlisted projection of framed Ruckus ZoneFlex standalone CLI replies."""

from __future__ import annotations

import re

from netops_core import ruckus_zoneflex

from . import l1_ruckus

VERSION = "get version"
MODE = "get ap-mode"
WLANS = "get wlanlist"
SNMP = "get snmp"
SNMPV3 = "get snmpv3"
SYSLOG = "get syslog info"
NTP = "get ntp"

MANAGEMENT = {
    "https": r"HTTPS access is (enabled|disabled)",
    "ssh": r"SSH service is (enabled|disabled)",
    "http": r"HTTP access is (enabled|disabled)",
    "telnet": r"Telnet service is (enabled|disabled)",
}
WLAN_FIELDS = {
    "ssid": ("ssid",), "state": ("active",), "encryption": ("encryption", "cipher"),
    "ci": ("isolation_per_ap",), "pmf": ("pmf",), "interface": ("vlan_id",),
}

_WLAN = re.compile(
    r"\S+\s+(up|down)\s+(AP|MON|STA|WDS)\s+(wlan(?:0|[1-9][0-9]{0,2}))\s+"
    r"[0-9]{1,2}\s+(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?:\s+.*)?", re.I,
)
_SNMP_COMMON = {"snmp enable", "snmp version"}
_SNMP_V2_FIELDS = _SNMP_COMMON | {
    "snmpv2 ro community", "snmpv2 rw community", "snmpv2 sys contact", "snmpv2 sys location",
    "snmpv2 trap enable", "snmpv2 trap server", "snmpv2 trap/inform",
}
_SNMP_V3_FIELDS = _SNMP_COMMON | {
    "snmpv3 trap enable", "snmpv3 trap svr ip", "snmpv3 trap/inform",
    *(f"snmpv3 {role} {field}" for role in ("ro", "rw", "trap")
      for field in ("username", "auth type", "auth key", "privacy type", "privacy key")),
}
# Labels of `get encryption` on the 7055 (Solo 104.0.0.0.1347) for a WPA 802.1X and a WEP WLAN.
_RADIUS_LABELS = {f"{role}(p) {field}" for role in ("auth", "acct") for field in ("ip", "port", "secret")}
_WEP_LABELS = {"key 1", "default transmit key"}
_SECRET_LABELS = {
    "wpa passphrase", "snmpv2 ro community", "snmpv2 rw community", "auth(p) secret", "acct(p) secret", "key 1",
    *(f"snmpv3 {role} {field}" for role in ("ro", "rw", "trap") for field in ("auth key", "privacy key")),
}
_PUBLIC_VALUE_LABELS = {
    "active ntp server", "backup ntp server", "ntp sync interval", "server ip", "server port",
    "server protocol", "network log level", "local log level", "snmpv2 sys contact", "snmpv2 sys location",
}


def text(data, secret):
    """Keep raw data local to the command interpreter. Return a fixed reason on failure."""
    try:
        body = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid-utf8"
    if l1_ruckus.PAGER.search(body):
        return None, "pager"
    for line in body.splitlines():
        if line.strip() == secret:
            return None, "authentication-failed"
        label, colon, value = line.partition(":")
        if colon and value.strip() == secret:
            label = " ".join(label.lower().split())
            if label in _PUBLIC_VALUE_LABELS or re.fullmatch(r"wlan[0-9]+ ssid", label):
                return None, "authentication-failed"
    if any(not char.isprintable() and char not in "\n\t" for char in body) or re.search(
            r"(?mi)^\s*(?:Please login:|Password:|rkscli:)", body):
        return None, "unrecognized-output"
    return body.strip(), ""


def _match(pattern, body):
    return re.fullmatch(pattern, body, re.I)


def _fields(body, allowed):
    fields = {}
    for line in body.splitlines():
        if not line.strip():
            continue
        label, colon, value = line.partition(":")
        label = " ".join(label.lower().split())
        if not colon or label not in allowed or label in fields:
            return None
        value = value.strip()
        fields[label] = l1_ruckus._mask_secret(value) if label in _SECRET_LABELS else value
    return fields


def identity(body, secret):
    found = ruckus_zoneflex.identity(body)
    if found is None or len(body.splitlines()) != 2:
        return None
    model, version = found.model.lower(), found.version
    if not l1_ruckus.MODEL.fullmatch(model) or not l1_ruckus.VERSION.fullmatch(version):
        return None
    if secret in (model, version):
        return None
    return {"model": model, "version": version}


def standalone(body):
    return _match(r"AP is in Stand-Alone mode", body) is not None


def wlans(body):
    lines = body.splitlines()
    if (len(lines) < 3 or " ".join(lines[0].lower().split()) != "name status type wlanid radioid bssid ssid"
            or not re.fullmatch(r"-{3,}", lines[1].strip()) or len(lines) > 66):
        return None
    rows = {}
    seen = set()
    for line in lines[2:]:
        item = _WLAN.fullmatch(line.strip())
        if not item:
            return None
        state, role, wlan = (item[1].lower(), item[2].upper(), item[3].lower())
        if wlan in seen:
            return None
        seen.add(wlan)
        if role == "AP":
            rows[wlan] = state == "up"
    return rows


def _encryption(body):
    fields = _fields(body, {
        "ssid", "net security", "authentication", "encryption", "protocol version",
        "cipher algorithm", "wpa passphrase", "(radius) nas-id", *_RADIUS_LABELS, *_WEP_LABELS,
    })
    if not fields or not {"ssid", "net security", "authentication"} <= fields.keys():
        return None
    security = fields["net security"].lower()
    if (security == "open (plain-text)" and fields["authentication"].lower() == "open"
            and fields.get("encryption", "").lower() == "disabled"
            and set(fields) == {"ssid", "net security", "authentication", "encryption"}):
        return {"encryption": "open"}
    if l1_ruckus.ENCRYPTION.get(security) == "wep":
        return {"encryption": "wep"}
    if security != "wpa":
        return None
    protocol = fields.get("protocol version")
    if not protocol:
        return None
    mode = l1_ruckus.ENCRYPTION.get(protocol.lower())
    if mode not in ("wpa", "wpa2", "wpa-mixed", "wpa3", "wpa2-wpa3"):
        mode = l1_ruckus.UNKNOWN_ENCRYPTION
    cipher = {
        **l1_ruckus.CIPHER, "aes-ccmp": "aes", "auto": "tkip-capable",
    }.get(fields.get("cipher algorithm", "").lower())
    return {"encryption": mode} if cipher is None else {"encryption": mode, "cipher": cipher}


def wlan_fields(family, wlan, body):
    if family == "ssid" and (match := _match(rf"{wlan} SSID:[ \t]*([^\n]*)", body)):
        return {"ssid": match[1]}
    if family == "state" and (match := _match(rf"{wlan} State:\s*(up|down)", body)):
        return {"active": match[1].lower() == "up"}
    if family == "encryption":
        return _encryption(body)
    if family == "ci" and (match := _match(rf"{wlan} Client Isolation Mode\s*:\s*(enabled|disabled)", body)):
        return {"isolation_per_ap": match[1].lower() == "enabled"}
    if family == "pmf" and (match := _match(
        r"PMF mode:\s*([0-2])\n\s*Association Comeback Time:\s*[0-9]+ milliseconds\n"
        r"\s*SA Query Maximum Timeout:\s*[0-9]+ milliseconds", body,
    )):
        return {"pmf": "disabled" if match[1] == "0" else "enabled"}
    if family == "interface" and (match := _match(
        rf"Name\s+Forwarding\s+Port-Type\s+Untag\s+Vlans\n-{{3,}}\n"
        rf"{wlan}\s+(?:WAN|LOCAL|L2TP|LAN|Recovery)\s+(?:ACCESS|Vlan-Trunk|GENERAL)\s+"
        r"([1-9][0-9]{0,3}|-)\s+(?:[0-9,-]+)", body,
    )):
        if match[1] == "-":
            return {}
        vlan = int(match[1])
        return {"vlan_id": vlan} if 1 <= vlan <= 4094 else None
    return None


def management(service, body):
    match = _match(MANAGEMENT[service], body)
    return {service: match[1].lower() == "enabled"} if match else None


def _snmp_status(fields):
    if fields is None or not _SNMP_COMMON <= fields.keys():
        return None
    status = fields["snmp enable"].lower()
    version = fields["snmp version"].lower()
    if status not in ("enable", "disable") or version not in ("v2c", "v3", "both", "v2c and v3"):
        return None
    return {
        "legacy_enabled": status == "enable" and version != "v3",
        "v3_enabled": status == "enable" and version != "v2c",
    }


def _auth_priv(fields):
    users = []
    for role in ("ro", "rw"):
        prefix = f"snmpv3 {role} "
        user, auth, auth_key, privacy, privacy_key = (fields.get(prefix + field) for field in
                                                     ("username", "auth type", "auth key", "privacy type", "privacy key"))
        if user is None:
            users.append(None)
        elif l1_ruckus._present(user):
            if None in (auth, auth_key, privacy, privacy_key):
                users.append(None)
            elif (auth.lower() in ("", "none") or privacy.lower() in ("", "none")
                  or not l1_ruckus._present(auth_key) or not l1_ruckus._present(privacy_key)):
                users.append(False)
            elif auth.lower() in l1_ruckus.AUTH and privacy.lower() in l1_ruckus.PRIVACY:
                users.append(True)
            else:
                users.append(None)
    return False if False in users else True if users and None not in users else None


def snmp(body, *, v3=False):
    fields = _fields(body, _SNMP_V3_FIELDS if v3 else _SNMP_V2_FIELDS)
    facts = _snmp_status(fields)
    if facts is None:
        return None
    if v3:
        if facts["v3_enabled"] and (secure := _auth_priv(fields)) is not None:
            facts["v3_auth_priv"] = secure
    else:
        for mode in ("ro", "rw"):
            if f"snmpv2 {mode} community" in fields:
                facts[f"{mode}_present"] = bool(fields[f"snmpv2 {mode} community"])
        for name in ("contact", "location"):
            if f"snmpv2 sys {name}" in fields:
                facts[name] = fields[f"snmpv2 sys {name}"]
    return facts


def _target(value):
    return False if value.lower() in ("<not specified>", "not specified", "none", "n/a") else l1_ruckus._target(value)


def syslog(body):
    lines = body.splitlines()
    if len(lines) < 4:
        return None
    enabled, header, *settings = lines
    match = _match(r"Syslog is (enabled|disabled)", enabled)
    if not match or header != "Syslog Info:" or len(settings) < 2:
        return None
    if not _match(r"Busybox syslog daemon is (?:not )?running(?: \[[0-9]+\])?", settings[-1].strip()):
        return None
    fields = _fields("\n".join(settings[:-1]), {
        "server ip", "server port", "server protocol", "network log level", "local log level",
    })
    if not fields or "server ip" not in fields or (present := _target(fields["server ip"])) is None:
        return None
    facts = {"enabled": match[1].lower() == "enabled", "target_present": present}
    if present:
        facts["target"] = fields["server ip"]
    for label, key in (("server port", "port"), ("server protocol", "protocol"),
                       ("network log level", "network_log_level"), ("local log level", "local_log_level")):
        if label in fields:
            facts[key] = fields[label]
    return facts


def ntp(body):
    fields = _fields(body, {"device gmt time", "active ntp server", "backup ntp server",
                           "ntp sync interval", "ntp enabled"})
    if not fields or not {"active ntp server", "backup ntp server", "ntp enabled"} <= fields.keys():
        return None
    enabled = fields["ntp enabled"].lower()
    servers = {f"{name}_server": fields[f"{name} ntp server"] for name in ("active", "backup")}
    presence = {name: _target(server) for name, server in servers.items()}
    if enabled not in ("yes", "no") or None in presence.values():
        return None
    facts = {"enabled": enabled == "yes", "target_present": any(presence.values())}
    facts.update({name: server for name, server in servers.items() if presence[name]})
    if "ntp sync interval" in fields:
        facts["sync_interval"] = fields["ntp sync interval"]
    return facts


def auxiliary(command, body):
    # These replies provide neither an effective management ACL nor admin account metadata.
    patterns = {
        "get remote-mgmt": r"Remote Management: (?:NONE|AUTO|TR069|SNMP)\n\s*TR069:\s*(?:enabled|disabled)"
                           r"\n\s*SNMP\s*:\s*(?:enabled|disabled)",
        "get snmp-acl": r"SNMP ACL is (?:enabled|disabled)(?:\n[^\n]+)*",
        "get login": r"Login Name:\s*[^\n]+",
    }
    return {} if _match(patterns[command], body) else None
