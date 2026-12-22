"""FortiExtender inventory, modem status and unit firmware reported by FortiGate."""

from __future__ import annotations

import re

FORTIOS_EXTENDER_SERIAL = re.compile(r"FX[A-Z0-9]{12,14}")


EXTENDER_LIST_QUERY = "extender_list"
EXTENDER_MODEM_QUERY = "extender_modem_status"
EXTENDER_FIRMWARE_QUERY = "extender_firmware"
_MODEM_SIGNAL_FIELDS = frozenset({"signal_strength", "rssi", "signal_rsrq", "signal_rsrp",
                                  "lte_sinr", "lte_rssi", "current_snr", "wireless_signal"})
# FortiOS 8.0 prints these LTE measurements with the unit in the label (measured on 8.0.3 build0253).
_MODEM_LABELLED_UNITS = {"rsrp (dbm)": "dBm", "rsrq (db)": "dB", "sinr (db)": "dB"}
_SIM_STATUS = re.compile(r"sim([0-9]) status")
_SIM_LAST = re.compile(r"sim([0-9]) next billing date")
_SIM_LABEL = re.compile(r"sim[0-9] .+")
# The FortiOS 8.0 form lists both SIMs, each from `simN status` to `simN next billing date`, after usb_wan_mac; an
# output of that form (SIM or unit-labelled LTE fields) is complete only with both SIMs closed. The older form
# (FortiOS 5.4) prints no SIM fields.
_SIM_SLOTS = frozenset({"1", "2"})
# Fields of `get extender sys-info <serial>` (measured on FortiOS 8.0.3 build0253 with FortiExtender 101F 8.0.1).
_SYS_INFO_FIELDS = ("cpu_usage", "mem_usage", "ip_address", "netmask", "ext_mac", "gateway", "sw_version",
                    "hw_version", "mdmfw_version", "temperature")
# Fields that must carry a value for a complete result.
_SYS_INFO_REQUIRED = ("sw_version", "hw_version")
# Firmware image name such as FXTE11F-v8.0.1-build058: FXT, the model code, the version and the build.
_FIRMWARE_IMAGE = re.compile(r"FXT([A-Z0-9]{4})-v([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})-build([0-9]{1,5})")
_REFUSAL_HINTS = (
    ("modem id not specified", "FortiOS requires the modem ID after the serial number; pass the modem parameter "
                               "(1 or 2)"),
    ("only one modem", "The FortiExtender has only one modem; use modem 1"),
    ("session not created", "The FortiGate has no session with a FortiExtender of this serial number"),
    ("no session created", "The FortiGate has no session with a FortiExtender of this serial number"),
)


def refusal_hint(text):
    """The explanation of a measured FortiOS refusal of an extender read, or None."""
    lowered = text.lower()
    return next((hint for marker, hint in _REFUSAL_HINTS if marker in lowered), None)


def fortiextender_list(output):
    """Project only a closed entry's id. Its edit key can be an unrelated name."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    serials = []
    state = "header"
    serial = None
    complete = True
    for line in lines:
        if state == "header" and line == "config extension-controller extender":
            state = "table"
        elif state == "table" and line == "end":
            state = "closed"
        elif state == "table" and re.fullmatch(r'edit (?:"[^"]+"|[^"\s]+)', line):
            state = "entry"
            serial = None
        elif state == "entry" and line == "next":
            if serial and serial not in serials:
                serials.append(serial)
            else:
                complete = False
            state = "table"
        elif state == "entry" and line == "config wan-extension":
            state = "wan"
        elif state == "wan" and line == "end":
            state = "entry"
        elif state in {"entry", "wan"} and (field := re.fullmatch(r"set ([a-z0-9-]+) (.+)", line)):
            value = field[2]
            # Even fields omitted from the result must have balanced, unescaped quotes.
            if re.sub(r"\\.", "", value).count('"') % 2:
                complete = False
            if field[1] == "id":
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                serial = value if state == "entry" and serial is None and FORTIOS_EXTENDER_SERIAL.fullmatch(value) else ""
        else:
            complete = False
    complete = complete and (not lines or state == "closed")
    return {"status": "ok" if complete else "incomplete", "complete": complete, "serials": serials}


def fortiextender_modem_status(output, requested=None, *, redact_operational_credentials):
    """Return all modem fields, with typed connection and signal measurements where available.

    A field printed without a value is None (FortiOS 8.0 prints many modem fields empty). `requested` is the modem
    number asked for ("1" or "2"); a heading that names another modem makes the result incomplete. An output
    without a heading (index 0) cannot be compared and is kept as before.
    """
    modems = {}
    started, ended = set(), set()
    sims_started, sims_ended = set(), set()
    sim_form = set()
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
        destination[label] = value or None
        if _SIM_LABEL.fullmatch(label) or label in _MODEM_LABELLED_UNITS or label == "connection_status" and (
                value.upper().startswith("CONN_STATE_")):
            sim_form.add(current)
        if sim := _SIM_STATUS.fullmatch(label):
            sims_started.add((current, sim[1]))
        elif sim := _SIM_LAST.fullmatch(label):
            sims_ended.add((current, sim[1]))
        if label == "usb_wan_mac":
            # FortiOS 8.0 prints the label without a value when the modem has no USB WAN MAC.
            if not value or re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", value):
                fields[label] = value or None
                ended.add(current)
            else:
                incomplete = True
        elif label == "physical_port":
            incomplete |= not value
            started.add(current)
        elif label in _MODEM_LABELLED_UNITS:
            if not value:
                fields[label] = None
            elif re.fullmatch(r"[+-]?[0-9]{1,3}", value):
                fields[label] = {"value": int(value), "unit": _MODEM_LABELLED_UNITS[label]}
            else:
                incomplete = True
        elif label in _MODEM_SIGNAL_FIELDS:
            if value in {"N/A", ""}:
                fields[label] = None
            elif match := re.fullmatch(r"([+-]?[0-9]{1,3}(?:\.[0-9]{1,2})?)(?: (dB[mM]?))?", value):
                fields[label] = {"value": float(match[1]) if "." in match[1] else int(match[1]), "unit": match[2]}
            else:
                incomplete = True
        elif label == "connection_status":
            # FortiOS 8.0 prints the state as CONN_STATE_<STATE> (measured: CONN_STATE_CONNECTED).
            state = re.fullmatch(r"(?:CONN_STATE_)?([A-Za-z]+)", value)
            if state and state[1].lower() in {"connected", "disconnected"}:
                fields[label] = state[1].lower()
            else:
                incomplete = True
        elif label == "band":
            if value in {"N/A", ""} or re.fullmatch(r"[BbNn][0-9]{1,3}", value):
                fields[label] = None if value in {"N/A", ""} else value.upper()
            else:
                incomplete = True
    if requested is not None and any(index and str(index) != str(requested) for index in modems):
        incomplete = True
    sims_closed = all({(index, slot) for slot in _SIM_SLOTS} <= sims_started & sims_ended for index in sim_form)
    complete = (not incomplete and bool(modems) and set(modems) == started == ended and sims_started == sims_ended
                and sims_closed
                and all({"connection_status", "signal_strength", "rssi"} <= fields.keys() for fields in modems.values()))
    return {
        "status": "ok" if complete else "incomplete",
        "complete": complete,
        "identifiers_redacted": False,
        "modems": [{**fields, "index": index} for index, fields in sorted(modems.items()) if fields],
    }


def fortiextender_firmware(output, serial, *, redact_operational_credentials):
    """Return the firmware of the FortiExtender that the FortiGate selected by its serial number.

    `get extender sys-info` does not print the serial number, so the output cannot prove which unit answered: the
    FortiGate selects the unit by the requested serial number. The check compares only the model code of the
    firmware image (FXT<model>) with the model code of the requested serial number (FX<model>...) and reports
    `model-matched` or `model-mismatch`; another unit of the same model answers `model-matched` as well.
    """
    fields = {}
    incomplete = False
    for line in redact_operational_credentials(output).splitlines():
        line = line.strip()
        if not line:
            continue
        label, separator, value = line.partition(":")
        label, value = label.strip().lower(), value.strip()
        if not separator or not re.fullmatch(r"[a-z0-9_]+", label) or label in fields:
            incomplete = True
            continue
        fields[label] = value
    image = _FIRMWARE_IMAGE.fullmatch(fields.get("sw_version", ""))
    identity = None if image is None else "model-matched" if image[1] == serial[2:6] else "model-mismatch"
    # sw_version is checked through the image name and must carry a value as hw_version must. The other fields are
    # required to be printed but may be empty (only the 101F 8.0.1 form is measured, with every field filled).
    complete = (not incomplete and set(_SYS_INFO_FIELDS) <= fields.keys() and identity == "model-matched"
                and all(fields[name] for name in _SYS_INFO_REQUIRED))
    return {
        "status": "ok" if complete else "incomplete",
        "complete": complete,
        "identity_check": identity,
        "firmware": {
            "serial": serial,
            "image": fields.get("sw_version"),
            "model_code": image[1] if image else None,
            "version": image[2] if image else None,
            "build": int(image[3]) if image else None,
            "hardware_version": fields.get("hw_version"),
            "modem_firmware": fields.get("mdmfw_version"),
            "mac": fields.get("ext_mac"),
            "ip_address": fields.get("ip_address"),
            "fields": fields,
        },
    }
