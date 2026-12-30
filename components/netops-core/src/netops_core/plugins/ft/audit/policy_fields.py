"""FortiOS and FortiADC policy fields and FortiSwitch audit intent."""

import re

from netops_core.config.policy import _intent_list, _require

POLICY_FIELDS = {
    "fortios": {"address_networks", "dhcp_networks", "protected_groups", "protected_ports"},
}
# FortiSwitch (through its FortiLink controller): ports are named per switch as `SERIAL:portN`, the names
# D1 proved on the 108E and 224E-POE. `dhcp_snooping_vlans` and `syslog_severity` are shared fields.
FORTISWITCH_FLAGS = frozenset({"dot1x_required", "ip_source_guard_required", "loop_guard_required", "lldp_access_tx"})
FORTISWITCH_INTENT = FORTISWITCH_FLAGS | {"fortiswitch_uplink_ports", "unused_ports", "voice_ports", "minimum_firmware"}
FORTISWITCH_PORT = re.compile(r"port[1-9][0-9]{0,2}")
FORTISWITCH_MODEL = re.compile(r"FortiSwitch-[0-9A-Za-z-]{1,40}")
FORTISWITCH_VERSION = re.compile(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
INTENT_SCOPES = (
    ({"fortiswitch"}, FORTISWITCH_INTENT, "FortiSwitch audit_intent fields require FortiSwitch"),
)


def certificate_fields(field):
    return {"fortiadc": {field}}


def _fortiswitch_port(value, pattern):
    """A port of one switch, `SERIAL:portN`."""
    if not isinstance(value, str):
        return False
    serial, _colon, port = value.partition(":")
    return pattern is not None and pattern.fullmatch(serial) is not None and FORTISWITCH_PORT.fullmatch(port) is not None


def validate_intent(intent, serial):
    for field in FORTISWITCH_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    for field in ("unused_ports", "voice_ports"):
        if field in intent:
            _intent_list(intent[field], lambda value: _fortiswitch_port(value, serial), field)
    if "fortiswitch_uplink_ports" in intent:
        # Per switch: the uplink/ISL ports, and whether the list is complete (only then are the other
        # ports of that switch access ports).
        switches = intent["fortiswitch_uplink_ports"]
        _require(isinstance(switches, dict) and len(switches) <= 4096, "invalid audit_intent fortiswitch_uplink_ports")
        for name, declared in switches.items():
            _require(isinstance(name, str) and serial is not None and serial.fullmatch(name) is not None
                     and isinstance(declared, dict) and "ports" in declared and set(declared) <= {"ports", "complete"}
                     and type(declared.get("complete", False)) is bool,
                     "invalid audit_intent fortiswitch_uplink_ports")
            _intent_list(declared["ports"], lambda port: isinstance(port, str)
                         and FORTISWITCH_PORT.fullmatch(port) is not None, "fortiswitch_uplink_ports ports")
    if "minimum_firmware" in intent:
        # Per FortiSwitch model as `diagnose switch-controller switch-info status` prints it.
        minimum = intent["minimum_firmware"]
        _require(isinstance(minimum, dict) and 0 < len(minimum) <= 256, "invalid audit_intent minimum_firmware")
        for model, release in minimum.items():
            _require(isinstance(model, str) and FORTISWITCH_MODEL.fullmatch(model) is not None
                     and isinstance(release, dict) and set(release) == {"version", "build"}
                     and isinstance(release["version"], str)
                     and FORTISWITCH_VERSION.fullmatch(release["version"]) is not None
                     and type(release["build"]) is int and 0 < release["build"] <= 999999,
                     "invalid audit_intent minimum_firmware")
