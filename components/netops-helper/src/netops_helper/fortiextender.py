"""FortiExtender modem status reported by FortiGate."""

from __future__ import annotations

import re

from .sanitize_forti import redact_operational_credentials


EXTENDER_MODEM_QUERY = "extender_modem_status"
_MODEM_SIGNAL_FIELDS = frozenset({"signal_strength", "rssi", "signal_rsrq", "signal_rsrp",
                                  "lte_sinr", "lte_rssi", "current_snr", "wireless_signal"})


def fortiextender_modem_status(output):
    """Return all modem fields, with typed connection and signal measurements where available."""
    modems = {}
    started, ended = set(), set()
    current = 0
    incomplete = False
    for line in redact_operational_credentials(output).splitlines():
        line = line.strip()
        if not line:
            continue
        if heading := re.fullmatch(r"Modem ([0-9]+):", line):
            current = int(heading[1])
            incomplete |= current in modems
            modems.setdefault(current, {})
            continue
        label, separator, value = line.partition(":")
        label, value = label.strip().lower(), value.strip()
        if not separator or not label:
            incomplete = True
            continue
        fields = modems.setdefault(current, {})
        # Keep device labels that share a name with response fields.
        destination = fields.setdefault("device_fields", {}) if label in {"index", "device_fields"} else fields
        if label in destination:
            incomplete = True
            continue
        destination[label] = value
        if label == "usb_wan_mac":
            if re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", value):
                ended.add(current)
            else:
                incomplete = True
        elif label == "physical_port":
            incomplete |= not value
            started.add(current)
        elif label in _MODEM_SIGNAL_FIELDS:
            if value == "N/A":
                fields[label] = None
            elif match := re.fullmatch(r"([+-]?[0-9]{1,3}(?:\.[0-9]{1,2})?)(?: (dB[mM]?))?", value):
                fields[label] = {"value": float(match[1]) if "." in match[1] else int(match[1]), "unit": match[2]}
            else:
                incomplete = True
        elif label == "connection_status":
            if value.lower() in {"connected", "disconnected"}:
                fields[label] = value.lower()
            else:
                incomplete = True
        elif label == "band":
            if value == "N/A" or re.fullmatch(r"[BbNn][0-9]{1,3}", value):
                fields[label] = None if value == "N/A" else value.upper()
            else:
                incomplete = True
    complete = (not incomplete and bool(modems) and set(modems) == started == ended
                and all({"connection_status", "signal_strength", "rssi"} <= fields.keys() for fields in modems.values()))
    return {
        "status": "ok" if complete else "incomplete",
        "complete": complete,
        "identifiers_redacted": False,
        "modems": [{**fields, "index": index} for index, fields in sorted(modems.items()) if fields],
    }
