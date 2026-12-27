"""Normalize the read responses of the ZoneFlex standalone management CLI.

The parsers of PARSERS share one signature; `host` gives the role's MAC spelling.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime

from .query_catalog import catalog_ruckus_zoneflex as cli

_ETH = re.compile(
    r"(?P<port>[0-9]+)\s+(?P<interface>eth[0-9]+)\s+(?P<dot1x>\S+)\s+"
    r"(?P<logical>Up|Down)\s+(?P<physical>Up|Down)"
    r"(?:\s+(?P<speed>[0-9]+)Mbps\s+(?P<duplex>full|half))?(?:\s+(?P<label>.*))?", re.I,
)
_INTERFACE = re.compile(r"(\S+)\s+(WAN|LOCAL|L2TP|LAN)\s+(ACCESS|Vlan-Trunk|GENERAL)\s+([0-9]+|-)\s+(\S+)", re.I)
_WLAN = re.compile(
    rf"(\S+)\s+(up|down)\s+(AP|MON|STA|WDS)\s+({cli.WLAN_ID})\s+([0-9]{{1,2}})\s+"
    r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2})(?:\s+(.*))?", re.I,
)
_ETH_HEADER = "port interface 802.1x logical link physical link label"
_INTERFACE_HEADER = "name forwarding port-type untag vlans"
_WLAN_HEADER = "name status type wlanid radioid bssid ssid"

TABLES = {
    "ethernet_info": "interface_status",
    "management_ip": "ip_interface",
    "wlans": "wlans",
    "clients": "clients",
    "radios": "radios",
    "syslog": "syslog",
    "snmp": "snmp",
    "ntp": "ntp",
    "management_access": "management_access",
}


def _fullmatch(pattern, text):
    return re.fullmatch(pattern, text.strip(), re.I) if text is not None else None


def _rows(text, header, pattern, issues, command):
    """Require a recognizable table heading and report lines that do not match its layout."""
    if text is None:
        return
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or " ".join(lines[0].lower().split()) != header:
        issues.append(command)
        return
    for line in lines[1:]:
        if re.fullmatch(r"-{3,}", line):
            continue
        row = pattern.fullmatch(line)
        if row:
            yield row
        else:
            issues.append(command)


def _unique(rows, field, issues, command):
    unique = {}
    for row in rows:
        key = row[field]
        if key in unique:
            issues.append(command)
        else:
            unique[key] = row
    return unique


def _vlan(value):
    return int(value) if value.isascii() and value.isdecimal() and 1 <= int(value) <= 4094 else None


def _interface_config(text, issues):
    command = cli.INTERFACES
    rows = []
    for match in _rows(text, _INTERFACE_HEADER, _INTERFACE, issues, command):
        interface, forwarding, port_type, untagged, vlans = match.groups()
        vlan_id = _vlan(untagged)
        ranges = vlans.split(",")
        if (untagged != "-" and vlan_id is None) or (
            vlans != "-" and any(
                any(_vlan(value) is None for value in span.split("-"))
                or len(values := span.split("-")) > 2 or int(values[0]) > int(values[-1])
                for span in ranges
            )
        ):
            issues.append(command)
            continue
        rows.append({"interface": interface, "vlan_id": vlan_id, "forwarding": forwarding.lower(),
                     "port_type": port_type.lower(), "vlans": vlans if vlans != "-" else None})
    return _unique(rows, "interface", issues, command)


def _ethernet(command, read, issues, *, host):
    text = read(command)
    config = _interface_config(read(cli.INTERFACES), issues)
    rows = []
    for match in _rows(text, _ETH_HEADER, _ETH, issues, command):
        interface = match["interface"].lower()
        details = config.get(interface, {})
        if not details:
            issues.append(cli.INTERFACES)
        rows.append({
            "interface": interface, "port": int(match["port"]),
            "oper_status": match["physical"].lower(), "physical_link": match["physical"].lower(),
            "logical_link": match["logical"].lower(),
            "speed": f'{match["speed"]}Mbps' if match["speed"] else None,
            "duplex": match["duplex"].lower() if match["duplex"] else None,
            "vlan_id": details.get("vlan_id"), "admin_status": None,
            "zoneflex": {"dot1x": match["dot1x"], "label": match["label"] or None,
                         "forwarding": details.get("forwarding"), "port_type": details.get("port_type"),
                         "vlans": details.get("vlans")},
        })
    if text is not None and not rows:
        issues.append(command)
    return list(_unique(rows, "interface", issues, command).values())


def _management_ip(command, read, issues, *, host):
    rows = []
    for interface, command in (("wan", command), ("mgmt", cli.MGMT)):
        text = read(command)
        if text is None:
            continue
        row = _fullmatch(
            r"(?:Network mgmt:\s*)?IP Address:\s*\((dynamic|static)(?:,\s*vlan\s+([0-9]+))?\),"
            r"\s*IP:\s*(\S+)\s+Netmask\s+(\S+)\s+Gateway\s+(\S+)", text,
        )
        if row:
            mode, vlan, address, mask, gateway = row.groups()
            try:
                ip = str(ipaddress.IPv4Address(address))
                prefix = ipaddress.IPv4Network(("0.0.0.0", mask)).prefixlen
                gateway = str(ipaddress.IPv4Address(gateway))
                vlan_id = _vlan(vlan) if vlan else None
                if vlan and vlan_id is None:
                    raise ValueError
            except ValueError:
                issues.append(command)
                continue
            rows.append({"interface": interface, "ip": ip, "prefix_length": prefix, "vlan_id": vlan_id,
                         "gateway": gateway, "ip_mode": mode.lower(), "admin_status": None,
                         "oper_status": None, "vrf": None})
        else:
            issues.append(command)
    return rows


_SNMP_VERSION = r"v2c(?: and v3)?|v3|both"
_ON_OFF = r"enable[d]?|disable[d]?"
_SNMP_FIELDS = {
    "snmp enable": _ON_OFF,
    "snmp version": _SNMP_VERSION,
    "snmpv2 trap enable": _ON_OFF,
    "snmpv2 trap/inform": r"trap|inform|",
    "snmpv2 trap server": r"[0-9a-f:.]+|",
}
_SNMP_COMMUNITIES = {"snmpv2 ro community", "snmpv2 rw community"}
_SNMP_TEXT_FIELDS = {"snmpv2 sys contact", "snmpv2 sys location"}


def project_snmp(text):
    """Read the agent and SNMPv2 trap fields, masking community values."""
    fields = {}
    unknown = False
    for line in text.splitlines():
        if not line.strip():
            continue
        label, colon, value = line.partition(":")
        label, value = " ".join(label.lower().split()), value.strip()
        if not colon or label in fields:
            unknown = True
        elif label in _SNMP_COMMUNITIES:
            fields[label] = "<REDACTED>" if value else ""
        elif label in _SNMP_TEXT_FIELDS:
            fields[label] = value
        elif label in _SNMP_FIELDS:
            value = value.lower()
            if value and label == "snmpv2 trap server":
                try:
                    value = str(ipaddress.ip_address(value))
                except ValueError:
                    unknown = True
                    continue
            if re.fullmatch(_SNMP_FIELDS[label], value):
                fields[label] = value
            else:
                unknown = True
        else:
            unknown = True
    return fields, unknown


def _wlan_list(command, read, issues, *, host):
    text = read(command)
    rows = []
    for row in _rows(text, _WLAN_HEADER, _WLAN, issues, command):
        name, status, role, wlan, radio, bssid, ssid = row.groups()
        rows.append({"name": name, "id": wlan.lower(), "ssid": ssid or None, "type": role.upper(),
                     "service_enabled": status.lower() == "up", "radio": int(radio),
                     "bssid": host.normalization.normalize_mac(bssid) if bssid != "00:00:00:00:00:00" else None})
    items = _unique(rows, "id", issues, command)
    if (text is not None and not items) or len(items) > cli.MAX_WLANS:
        issues.append(command)
    return list(items.values())[:cli.MAX_WLANS]


def _labeled_fields(text, labels, issues, command):
    fields = {}
    for line in text.splitlines():
        label, separator, value = line.partition(":")
        label = " ".join(label.lower().split())
        if separator and label in labels:
            if label in fields:
                issues.append(command)
            else:
                fields[label] = value.strip() or None
    return fields


_WLAN_SECURITY_FIELDS = {
    "net security", "authentication", "protocol version", "encryption", "cipher algorithm", "pmf", "pmf mode",
}


def _wlan_security(row, read, issues):
    command = cli.ENCRYPTION.format(wlan=row["id"])
    text = read(command)
    if text is not None:
        fields = _labeled_fields(text, _WLAN_SECURITY_FIELDS, issues, command)
        security, version = fields.get("net security"), fields.get("protocol version")
        row.update(security=security, wpa_version=version, authentication=fields.get("authentication"),
                   encryption=fields.get("encryption") or version or security,
                   cipher=fields.get("cipher algorithm"), pmf_mode=fields.get("pmf mode") or fields.get("pmf"))
        if not security or not row["authentication"] or (security.lower() == "wpa" and not version):
            issues.append(command)

    if row["pmf_mode"] is None:
        command = cli.PMF.format(wlan=row["id"])
        text = read(command)
        if text is not None:
            row["pmf_mode"] = _labeled_fields(text, {"pmf mode"}, issues, command).get("pmf mode")
            if row["pmf_mode"] is None:
                issues.append(command)
    row["pmf"] = {"0": "disabled", "1": "enabled", "2": "enabled"}.get(row["pmf_mode"], row["pmf_mode"])


def _wlans(command, read, issues, *, host):
    rows = _wlan_list(command, read, issues, host=host)
    if not rows:
        return rows
    config = _interface_config(read(cli.INTERFACES), issues)
    for row in rows:
        wlan = row["id"]
        row.update(vlan_id=config.get(wlan, {}).get("vlan_id"), security=None, wpa_version=None,
                   authentication=None, encryption=None, cipher=None, pmf=None, pmf_mode=None)
        if row["type"] != "AP":
            continue
        ssid_command = cli.SSID.format(wlan=wlan)
        ssid = _fullmatch(rf"{wlan}\s+SSID:[ \t]*(.*)", read(ssid_command))
        if ssid is None or (ssid[1] or None) != row["ssid"]:
            issues.append(ssid_command)
        _wlan_security(row, read, issues)
    return rows


_STATION_UNKNOWN = {"-", "n/a", "none"}


def _station_rows(text, wlan, issues, command, *, host):
    if not text or not text.strip():
        return []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    headers = lines[0].upper().split()
    if not headers or headers[0] != "ADDR" or "RSSI" not in headers or "CHAN" not in headers:
        issues.append(command)
        return []
    channel_column, signal_column = headers.index("CHAN"), headers.index("RSSI")
    ip_column = next((headers.index(label) for label in ("IP", "IPADDR", "IP-ADDRESS") if label in headers), None)
    vlan_column = headers.index("VLAN") if "VLAN" in headers else None
    required = max(channel_column, signal_column, ip_column or 0, vlan_column or 0)
    rows = []
    for line in lines[1:]:
        if re.fullmatch(r"-{3,}", line):
            continue
        fields = line.split()
        try:
            if len(fields) <= required:
                raise ValueError
            mac = host.normalization.normalize_mac(fields[0])
            channel = int(fields[channel_column])
            if channel < 0:
                raise ValueError
            signal = int(fields[signal_column])
            ip = (str(ipaddress.ip_address(fields[ip_column]))
                  if ip_column is not None and fields[ip_column].lower() not in _STATION_UNKNOWN else None)
            vlan_id = None
            if vlan_column is not None and fields[vlan_column].lower() not in _STATION_UNKNOWN:
                vlan_id = _vlan(fields[vlan_column])
                if vlan_id is None:
                    raise ValueError
        except ValueError:
            issues.append(command)
            continue
        rows.append({"mac": mac, "ip": ip, "signal": signal, "channel": channel, "vlan_id": vlan_id,
                     "wlan": wlan["id"], "ssid": wlan["ssid"], "radio": wlan["radio"], "bssid": wlan["bssid"]})
    return list(_unique(rows, "mac", issues, command).values())


def _clients(command, read, issues, *, host):
    rows = []
    for wlan in _wlan_list(command, read, issues, host=host):
        if wlan["type"] == "AP" and wlan["service_enabled"]:
            station_command = cli.STATIONS.format(wlan=wlan["id"])
            rows.extend(_station_rows(read(station_command), wlan, issues, station_command,
                                      host=host))
    return rows


def _radios(command, read, issues, *, host):
    country = _fullmatch(r"Country is[ \t]+([a-z]{2})", read(command))
    if country is None:
        issues.append(command)
    radios = []
    for radio, (channel_command, power_command) in enumerate(zip(cli.CHANNEL, cli.POWER, strict=True)):
        name = f"wifi{radio}"
        channel = _fullmatch(rf"{name} Channel:\s*([0-9]+)\s*\(([0-9]+) MHz\)(?:\s*\(([^()]*)\))?",
                             read(channel_command))
        power = _fullmatch(rf"{name} transmit power set to (max|half|quarter|eighth|min|(?:-?[0-9]+)(?: ?dB)?)",
                           read(power_command))
        if channel is None:
            issues.append(channel_command)
        if power is None:
            issues.append(power_command)
        if channel or power:
            frequency = int(channel[2]) if channel else None
            band = "2.4g" if frequency and 2400 <= frequency < 2500 else "5g" if frequency and 4900 <= frequency < 5900 else None
            radios.append({"radio": name, "band": band, "channel": int(channel[1]) if channel else None,
                           "country": country[1].upper() if country else None, "tx_power": power[1].lower() if power else None,
                           "zoneflex": {"frequency_mhz": frequency, "channel_mode": channel[3] if channel else None}})
    return radios


_SYSLOG_FIELDS = {
    "server ip": ("host", r"\S+|<not specified>", lambda value: None if value.lower() == "<not specified>" else value),
    "server port": ("port", r"[0-9]{1,5}", int),
    "server protocol": ("protocol", r"UDP|TCP", str.lower),
    "network log level": ("network_log_level", r"[0-7]", int),
    "local log level": ("local_log_level", r"[0-7]", int),
}


def _syslog(command, read, issues, *, host):
    text = read(command)
    if text is None:
        return []
    row, vendor = {}, {}
    invalid = object()  # None is a valid, explicitly unspecified destination.
    disputed = set()
    has_setting = False

    def store(field, value):
        nonlocal has_setting
        target = vendor if field in {"daemon_running", "network_log_level", "local_log_level"} else row
        if target is row and value is not invalid:
            has_setting = True
        if value is invalid or (field in target and target[field] != value):
            disputed.add(field)
            issues.append(command)
        target[field] = None if field in disputed else value

    for line in text.splitlines():
        line = line.strip()
        if not line or line == "Syslog Info:":
            continue
        if re.match(r"Syslog is\b", line, re.I):
            status = _fullmatch(r"Syslog is (enabled|disabled)", line)
            store("enabled", status[1].lower() == "enabled" if status else invalid)
        elif re.match(r"Busybox syslog daemon is\b", line, re.I):
            daemon = _fullmatch(r"Busybox syslog daemon is (running|not running)(?: \[[0-9]+\])?", line)
            store("daemon_running", daemon[1].lower() == "running" if daemon else invalid)
        else:
            label, _, value = line.partition(":")
            setting = _SYSLOG_FIELDS.get(label.strip().lower())
            if setting is None:
                issues.append(command)
                continue
            field, pattern, convert = setting
            match = _fullmatch(pattern, value)
            parsed = convert(match[0]) if match else invalid
            if field == "port" and match and not 1 <= parsed <= 65535:
                parsed = invalid
            store(field, parsed)
    if "enabled" not in row or (row["enabled"] and not {"host", "port", "protocol"} <= row.keys()):
        issues.append(command)
    return [{**row, "zoneflex": vendor}] if has_setting else []


_SNMPV3_ROLES = ("ro", "rw", "trap")
_SNMPV3_FIELDS = {
    "snmp enable", "snmp version", "snmpv3 trap enable", "snmpv3 trap svr ip", "snmpv3 trap/inform",
    *(f"snmpv3 {role} {field}" for role in _SNMPV3_ROLES for field in ("username", "auth type", "privacy type")),
}


def _snmpv3(text, issues):
    fields = _labeled_fields(text, _SNMPV3_FIELDS, issues, cli.SNMPV3)
    enabled, versions, trap_enabled = (fields.get(label) for label in
                                       ("snmp enable", "snmp version", "snmpv3 trap enable"))
    enabled = enabled.lower() if _fullmatch(_ON_OFF, enabled) else None
    trap_enabled = trap_enabled.lower() if _fullmatch(_ON_OFF, trap_enabled) else None
    if enabled is None or trap_enabled is None or not _fullmatch(_SNMP_VERSION, versions):
        issues.append(cli.SNMPV3)
    users = []
    for role in _SNMPV3_ROLES:
        labels = [f"snmpv3 {role} {key}" for key in ("username", "auth type", "privacy type")]
        username, auth_type, privacy_type = (fields.get(label) for label in labels)
        if username and username not in {"<REDACTED>", "[REDACTED]"}:
            if any(label not in fields for label in labels):
                issues.append(cli.SNMPV3)
            users.append({"username": username, "access": role, "auth_type": auth_type, "privacy_type": privacy_type})
    return {"version": "v3",
            "enabled": enabled.startswith("enable") if enabled else None,
            "trap_enabled": trap_enabled.startswith("enable") if trap_enabled else None,
            "host": fields.get("snmpv3 trap svr ip"),
            "notification_type": fields.get("snmpv3 trap/inform"),
            "users": users, "zoneflex": {"configured_versions": versions}}


def _snmp(command, read, issues, *, host):
    settings = read(command)
    rows = []
    if settings is not None:
        enabled, versions, trap_enabled = (settings.get(label) for label in
                                           ("snmp enable", "snmp version", "snmpv2 trap enable"))
        if any(value is None for value in (enabled, versions, trap_enabled)):
            issues.append(command)
        rows.append({"version": "v2c",
                     "enabled": enabled.startswith("enable") if enabled else None,
                     "trap_enabled": trap_enabled.startswith("enable") if trap_enabled else None,
                     "host": settings.get("snmpv2 trap server") or None,
                     "notification_type": settings.get("snmpv2 trap/inform") or None,
                     "zoneflex": {"configured_versions": versions}})
    if (text := read(cli.SNMPV3)) is not None:
        rows.append(_snmpv3(text, issues))
    return rows


# The last label starts with a letter, so a malformed IPv4 address is no name.
_HOST_NAME = r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.?"


def _ntp_server(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value if _fullmatch(_HOST_NAME, value) else None
    return value


_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")


def _ntp_time(value):
    try:
        day, month, rest = value.split(maxsplit=2)
        weekday = _WEEKDAYS.index(day.lower())
        number = _MONTHS.index(month.lower()) + 1
        stamp = datetime.strptime(f"{number} {rest}", "%m %d %H:%M:%S %Y")
    except ValueError:
        return None
    return value if stamp.weekday() == weekday else None


# A converter returns None for a value it does not recognize.
_NTP_FIELDS = {
    "active ntp server": ("server", r"\S+", _ntp_server),
    "backup ntp server": ("backup_server", r"\S+", _ntp_server),
    "ntp sync interval": ("sync_interval_minutes", r"([0-9]{1,5}) minutes", int),
    "ntp enabled": ("enabled", r"yes|no", lambda value: value.lower() == "yes"),
    "device gmt time": ("device_time", r"\S.*", _ntp_time),
}


def _ntp(command, read, issues, *, host):
    text = read(command)
    if text is None:
        return []
    found = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        label, _, value = line.partition(":")
        setting = _NTP_FIELDS.get(" ".join(label.lower().split()))
        if setting is None:
            issues.append(command)
            continue
        field, pattern, convert = setting
        match = _fullmatch(pattern, value)
        # a repeated field has no single value
        found[field] = convert(match[match.lastindex or 0]) if match and field not in found else None
    values = {field: found.get(field) for field, _, _ in _NTP_FIELDS.values()}
    if None in values.values():
        issues.append(command)
    device_time = values.pop("device_time")
    return [{**values, "zoneflex": {"device_time": device_time}}] if found else []


def _management_access(command, read, issues, *, host):
    rows = []
    for service, cli_command, pattern in (("telnet", command, r"Telnet Service is (enabled|disabled)"),
                                          ("http", cli.HTTP, r"HTTP access is (enabled|disabled)")):
        text = read(cli_command)
        if text is None:
            continue
        if state := _fullmatch(pattern, text):
            rows.append({"service": service, "enabled": state[1].lower() == "enabled"})
        else:
            issues.append(cli_command)
    return rows


def system_info(identity, read, issues):
    uptime = _fullmatch(r"Uptime:[ \t]*(\S[^\r\n]*)", read(cli.UPTIME))
    name = _fullmatch(r"device name[ \t]*:[ \t]*(\S[^\r\n]*)", read(cli.DEVICE_NAME))
    if uptime is None:
        issues.append(cli.UPTIME)
    if name is None:
        issues.append(cli.DEVICE_NAME)
    return {"model": identity.model, "os_version": identity.version, "serial_number": identity.serial,
            "hostname": name[1].strip() if name else None, "uptime": uptime[1].strip() if uptime else None}


PARSERS = {
    "ethernet_info": _ethernet, "management_ip": _management_ip, "wlans": _wlans,
    "clients": _clients, "radios": _radios, "syslog": _syslog, "snmp": _snmp,
    "ntp": _ntp, "management_access": _management_access,
}
