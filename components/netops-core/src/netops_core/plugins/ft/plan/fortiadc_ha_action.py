"""FortiADC node-local forced standby and its removal in a synchronized pair."""
from dataclasses import dataclass
from hashlib import sha256
import re

from . import fortiadc, fortiadc_plan
from netops_core.config import DEVICE_NAME
from netops_core.api import Rejected

FAILOVER = "ha-failover"
RETURN = "ha-return"
TABLES = frozenset((FAILOVER, RETURN))
PREFIX = "execute ha force failover-standby"
STATUS = PREFIX + " status"
SET = PREFIX + " set"
UNSET = PREFIX + " unset"
SYSTEM = "get system status"
MODES = {"active-passive", "active-active"}


@dataclass(frozen=True)
class HAAction:
    table: str
    key: str
    peer: str

    @property
    def commands(self):
        return [SET if self.table == FAILOVER else UNSET]


def _refuse(reason, code="fortiadc_ha_action_unready"):
    return Rejected([reason], reason_codes=[code])


def target(request, device):
    peer = request.changes.get("peer")
    if (set(request.changes) != {"peer", "maintenance-window"} or not isinstance(peer, str)
            or not DEVICE_NAME.fullmatch(peer) or peer == device.name
            or request.changes["maintenance-window"] != "approved"):
        raise _refuse("FortiADC HA action needs an enrolled peer and an approved maintenance window",
                      "clear_invalid_target")
    if request.key != device.name or request.endpoint_impact != request.key:
        raise _refuse("key and endpoint_impact must name the FortiADC inventory device", "endpoint_impact_required")
    if device.protected_device:
        raise _refuse("FortiADC is protected against HA role changes", "clear_protected_target")
    return HAAction(request.table, request.key, peer)


def require_peer(device, peer):
    if (peer is None or peer.platform != "fortiadc" or peer.protected_device
            or peer.address == device.address or peer.host_key_fingerprint == device.host_key_fingerprint):
        raise _refuse("FortiADC HA requires two independently pinned, writable inventory devices")


def _fields(lines, fields):
    result = {}
    for line in lines:
        key, sep, value = line.partition(":")
        key = key.strip().lower()
        if sep and key in fields:
            if key in result or not value.strip():
                raise ValueError("ambiguous FortiADC HA state")
            result[key] = value.strip().lower()
    if set(result) != fields:
        raise ValueError("incomplete FortiADC HA state")
    return result


def _role(value):
    if value in {"primary", "master"}:
        return "primary"
    if value in fortiadc.HA_SECONDARY:
        return "secondary"
    raise ValueError("unrecognized FortiADC HA role")


def _member(read):
    lines = fortiadc.clear_body(read(fortiadc.HA_STATUS), fortiadc.HA_STATUS)
    if lines.count("Peer Count: 1") != 1:
        raise _refuse("FortiADC HA requires exactly two initialized members")
    split = lines.index("Peer Count: 1")
    own = _fields(lines[:split], {"group id", "mode", "state", "config-sync", "config-sync source", "init done", "serial-number"})
    peer = _fields(lines[split + 1:], {"state", "serial-number", "config-sync source"})
    if own["init done"] != "yes" or own["mode"] not in MODES:
        raise _refuse("FortiADC HA requires initialized active-passive or active-active mode")
    if (re.fullmatch(r"[0-9]{1,3}", own["group id"]) is None
            or re.fullmatch(r"[a-z0-9]{8,32}", peer["serial-number"]) is None):
        raise ValueError("unrecognized FortiADC HA group or peer identity")
    own_role, peer_role = _role(own["state"]), _role(peer["state"])
    if {own["config-sync source"], peer["config-sync source"]} != {"y", "n"}:
        raise _refuse("FortiADC HA must report one configuration source")
    system = "\n".join(fortiadc.clear_body(read(SYSTEM), SYSTEM))
    if re.search(r"(?m)^VM Registration:", system) and not re.search(r"(?m)^VM Registration:[ \t]+Valid:", system):
        raise _refuse("FortiADC HA member reports invalid VM registration")
    status_serial = re.findall(r"(?im)^Serial-Number:[ \t]+([a-z0-9]{8,32})$", system)
    if [value.lower() for value in status_serial] != [own["serial-number"]]:
        raise _refuse("the pinned FortiADC endpoint does not identify its HA member")
    try:
        firmware = fortiadc_plan.firmware_of(system)
    except Rejected:
        raise ValueError("unrecognized FortiADC firmware") from None
    if tuple(map(int, firmware.split()[0].split("."))) < (7, 6, 0):
        raise _refuse("FortiADC forced standby requires firmware 7.6.0 or later")
    standby = fortiadc.clear_body(read(STATUS), STATUS)
    if standby not in (["HA failover-standby is set."], ["HA failover-standby is unset."]):
        raise ValueError("unrecognized FortiADC forced standby state")
    return {"role": own_role, "peer_role": peer_role, "mode": own["mode"], "group": own["group id"],
            "identity_sha256": sha256(own["serial-number"].encode()).hexdigest(),
            "peer_identity_sha256": sha256(peer["serial-number"].encode()).hexdigest(),
            "in_sync": own["config-sync"] == "in sync",
            "config_source": own["config-sync source"] == "y",
            "forced_standby": standby[0] == "HA failover-standby is set.", "firmware": firmware}


def observe(read, peer_read):
    from netops_core.api import AccessError, AuditSessionLost

    try:
        local, peer = _member(read), _member(peer_read)
    except AuditSessionLost:
        raise
    except (AccessError, OSError, ValueError) as exc:
        if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
            raise _refuse("FortiADC HA member read timed out", "fortiadc_action_read_timeout") from None
        raise _refuse("FortiADC HA member state could not be read", "fortiadc_ha_unreadable") from None
    if (local["identity_sha256"] == peer["identity_sha256"]
            or {local["role"], peer["role"]} != {"primary", "secondary"}
            or any(local[field] != peer[field] for field in ("mode", "group", "firmware"))
            or any(left["peer_identity_sha256"] != right["identity_sha256"] or left["peer_role"] != right["role"]
                   for left, right in ((local, peer), (peer, local)))
            or local["config_source"] == peer["config_source"]
            or not (local["in_sync"] and peer["in_sync"])):
        raise _refuse("FortiADC endpoints must agree on synchronized primary and secondary roles")
    return {"local": local, "peer": peer}


def prediction(action, before):
    failover = action.table == FAILOVER
    if (before["local"]["role"] != ("primary" if failover else "secondary")
            or before["local"]["forced_standby"] == failover or before["peer"]["forced_standby"]):
        raise _refuse("the FortiADC pair roles or existing forced standby setting do not permit this action")
    return {"local_role": "secondary", "forced_standby": True} if failover else {"forced_standby": False}


def verified(before, after, expected):
    return (all(before[side][field] == after[side][field] for side in ("local", "peer")
                for field in ("identity_sha256", "firmware", "group", "mode"))
            and ("local_role" not in expected or after["local"]["role"] == expected["local_role"])
            and after["local"]["forced_standby"] == expected["forced_standby"]
            and not after["peer"]["forced_standby"])
