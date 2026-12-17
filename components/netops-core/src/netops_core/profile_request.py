"""Profile request, batch and operation contracts. Adapters supply table-specific rules."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass

from netops_core.profiles import OPS

# Creating a vault-backed object and undoing its creation use dedicated operations outside
# changesets, without a timed safeguard or an inverse command block.
SECRET_CREATE = "secret-create"
SECRET_REMOVE = "secret-remove"
SECRET_KINDS = (SECRET_CREATE, SECRET_REMOVE)

# the results of a secret-remove; removed is the success of the gateway, not_removed a failure
# (netops_core/tools.py:398, tool_failed); the next attempt after not_removed or rejected is undo-<change_id>-<n>
RESULT_REMOVED = "removed"
RESULT_NOT_REMOVED = "not_removed"
SECRET_REMOVE_RESULTS = (RESULT_REMOVED, RESULT_NOT_REMOVED)

# port bounce and PoE cycle are one-shot actions and never a changeset step
ONESHOT_ACTIONS = ("port-bounce", "poe-cycle")

MAX_REQUEST_BYTES = 16384
MAX_KEY_LENGTH = 128
MAX_CHANGES = 16
MAX_BATCH_STEPS = 32
BATCH = "batch"
MAX_REASON = 500
MAX_USER_REQUEST = 4000
REQUEST_FIELDS = frozenset(("device", "table", "op", "key", "changes", "reason", "user_request", "request_id", "endpoint_impact"))
REQUIRED_FIELDS = REQUEST_FIELDS - {"device", "endpoint_impact"}
REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{8,64}$")
DEVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ATTRIBUTE_NAME = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
TEXT_VALUE = re.compile(r'^[\x20-\x21\x23-\x5b\x5d-\x7e]*$')
MAC_ADDRESS = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
MAC_RANGE = re.compile(rf"({MAC_ADDRESS})(?:-({MAC_ADDRESS}))?", re.IGNORECASE)
OBJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,78}")


@dataclass(frozen=True)
class Request:
    device: str | None
    table: str
    op: str
    key: str
    changes: dict
    reason: str
    user_request: str
    request_id: str
    endpoint_impact: str | None = None

    def fingerprint(self) -> str:
        body = json.dumps(
            {"device": self.device, "table": self.table, "op": self.op, "key": self.key,
             "changes": self.changes, "reason": self.reason, "user_request": self.user_request,
             **({"endpoint_impact": self.endpoint_impact} if self.endpoint_impact is not None else {})},
            sort_keys=True, ensure_ascii=True, separators=(",", ":"),
        )
        return hashlib.sha256(body.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class ProfileBatch(Request):
    changes: tuple[Request, ...]

    def fingerprint(self) -> str:
        body = [step.fingerprint() for step in self.changes]
        return hashlib.sha256(json.dumps(body, separators=(",", ":")).encode("ascii")).hexdigest()


def inverse_profile_changes(op, before, after):
    if op == "create":
        return "delete", {}
    if op == "delete":
        return "create", dict(before)
    return "update", {name: before.get(name) for name in sorted(set(before) | set(after))
                      if before.get(name) != after.get(name)}


def _text(value, label, limit, reject):
    if not isinstance(value, str) or not value.strip():
        raise reject(["%s must be a non-empty string" % label])
    if len(value) > limit:
        raise reject(["%s is longer than %d characters" % (label, limit)])
    return value


def parse_request(raw: bytes, *, loads, parse_operations, reject, ops=OPS,
                  max_changes=None, impact_scope=None) -> Request:
    """Use the caller's strict JSON decoder, operation parser and refusal type.

    ops(table, op) may select a table-specific vocabulary. impact_scope(table, key)
    returns the expected value and its description for the refusal message.
    """
    if len(raw) > MAX_REQUEST_BYTES:
        document = None
        if len(raw) <= 131072:
            try:
                document = loads(raw, "request")
            except reject:
                pass
        if isinstance(document, dict) and "operations" in document:
            return parse_operations(raw)
        raise reject(["request is larger than %d bytes" % MAX_REQUEST_BYTES])
    data = loads(raw, "request")
    if isinstance(data, dict) and "operations" in data:
        return parse_operations(raw)
    if not isinstance(data, dict):
        raise reject(["request must be a JSON object"])
    unknown = set(data) - REQUEST_FIELDS
    missing = REQUIRED_FIELDS - set(data)
    if unknown or missing:
        raise reject(["request fields differ: missing %s, unknown %s" % (sorted(missing), sorted(unknown))])
    device = data.get("device")
    if device is not None and (not isinstance(device, str) or not DEVICE.fullmatch(device)):
        raise reject(["device must be an inventory alias"])
    table = _text(data["table"], "table", 64, reject)
    allowed = ops(table, data["op"]) if callable(ops) else ops
    if data["op"] not in allowed:
        raise reject(["op must be one of %s" % ", ".join(allowed)])
    key = _text(data["key"], "key", MAX_KEY_LENGTH, reject)
    changes = data["changes"]
    if table == BATCH:
        if (data["op"] != "update" or key != BATCH or "endpoint_impact" in data
                or not isinstance(changes, list) or not 2 <= len(changes) <= MAX_BATCH_STEPS):
            raise reject(["batch requires op update, key batch and 2 to 32 profile changes"])
        common = {name: value for name, value in data.items() if name not in ("table", "op", "key", "changes")}
        child_fields = {"table", "op", "key", "changes"}
        steps = []
        for item in changes:
            if (not isinstance(item, dict) or not child_fields <= item.keys()
                    or item.keys() - child_fields - {"endpoint_impact"}
                    or item["table"] == BATCH or item["op"] not in OPS):
                raise reject(["each batch step needs table, op, key and changes, with optional endpoint_impact"])
            steps.append(parse_request(json.dumps(common | item).encode("utf-8"), loads=loads,
                                       parse_operations=parse_operations, reject=reject, ops=ops,
                                       max_changes=max_changes, impact_scope=impact_scope))
        return ProfileBatch(device, table, data["op"], key, tuple(steps), steps[0].reason,
                            steps[0].user_request, steps[0].request_id)
    if not isinstance(changes, dict):
        raise reject(["changes must be an object"])
    limit = max_changes(table) if max_changes else MAX_CHANGES
    if len(changes) > limit:
        raise reject(["changes name more than %d attributes" % limit])
    for name, value in changes.items():
        if not ATTRIBUTE_NAME.fullmatch(name):
            raise reject(["attribute name %r is not a CLI attribute name" % name[:64]])
        if value is not None and (isinstance(value, bool) or not isinstance(value, (str, int, list))):
            raise reject(["attribute %s: value must be a string, an integer or null" % name])
    request_id = data["request_id"]
    if not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
        raise reject(["request_id must match %s" % REQUEST_ID.pattern])
    impact = data.get("endpoint_impact")
    if impact is not None:
        expected, target = impact_scope(table, key) if impact_scope else (key, "the affected object (the request key)")
        if not isinstance(impact, str) or impact != expected:
            raise reject(["endpoint_impact must explicitly name " + target])
    return Request(
        device=device, table=table, op=data["op"], key=key, changes=dict(changes),
        reason=_text(data["reason"], "reason", MAX_REASON, reject),
        user_request=_text(data["user_request"], "user_request", MAX_USER_REQUEST, reject),
        request_id=request_id, endpoint_impact=impact,
    )


def canonical_value(attribute, value, *, reject, network_prefix=False, validate_text=None) -> str:
    """Common conversions after the adapter handles its own attribute formats."""
    name = attribute.name
    if attribute.type == "name-list":
        pattern = OBJECT_NAME
        if not isinstance(value, list) or len(value) > 128 or not all(
            isinstance(item, str) and pattern.fullmatch(item) for item in value
        ) or len(value) != len(set(value)):
            raise reject(["attribute %s must be a list of distinct object names" % name])
        return " ".join(sorted(value))
    if attribute.type == "mac-address-list":
        if not isinstance(value, list) or not 1 <= len(value) <= 128:
            raise reject(["attribute %s needs a nonempty list of MAC addresses or ranges" % name])
        addresses = []
        for item in value:
            match = MAC_RANGE.fullmatch(item) if isinstance(item, str) else None
            if match is None or (match[2] and match[1].lower() > match[2].lower()):
                raise reject(["attribute %s needs MAC addresses or ascending MAC ranges" % name])
            addresses.append(item.lower())
        if len(addresses) != len(set(addresses)):
            raise reject(["attribute %s needs distinct MAC addresses or ranges" % name])
        return " ".join(addresses)
    if attribute.type == "ipv4-address":
        try:
            if not isinstance(value, str):
                raise ValueError("type")
            return str(ipaddress.IPv4Address(value))
        except ValueError:
            raise reject(["attribute %s must be an IPv4 address" % name]) from None
    if attribute.type == "mac-address":
        if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
            raise reject(["attribute %s must be a MAC address" % name])
        if int(value[:2], 16) & 1 or int(value.replace(":", ""), 16) == 0:
            raise reject(["attribute %s must be a nonzero unicast MAC address" % name])
        return value.lower()
    if attribute.type == "integer":
        if isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
            value = int(value)
        if not isinstance(value, int) or isinstance(value, bool):
            raise reject(["attribute %s must be an integer" % name])
        if not attribute.minimum <= value <= attribute.maximum:
            raise reject(["attribute %s must lie in %d..%d" % (name, attribute.minimum, attribute.maximum)])
        return str(value)
    if not isinstance(value, str):
        raise reject(["attribute %s must be a string" % name])
    if attribute.type == "ipv6-address":
        # a unicast IPv6 address in the compressed form
        try:
            address = ipaddress.IPv6Address(value.strip())
            if address.is_unspecified or address.is_multicast or address.ipv4_mapped is not None:
                raise ValueError(value)
        except ValueError:
            raise reject(["attribute %s must be a unicast IPv6 address" % name]) from None
        return address.compressed
    if attribute.type == "ipv6-network":
        # an IPv6 prefix without host bits, compressed (2001:db8::/48)
        try:
            network = ipaddress.IPv6Network(value.strip(), strict=True)
            if "/" not in value:
                raise ValueError(value)
        except ValueError:
            raise reject(["attribute %s must be an IPv6 prefix without host bits" % name]) from None
        return network.compressed
    if attribute.type == "ipv4-interface":
        # firewall routing admin: "a.b.c.d/len" or "a.b.c.d m.m.m.m"; a usable host address of a /8../30 subnet
        parts = value.strip().split()
        try:
            if len(parts) == 1 and "/" in parts[0]:
                interface = ipaddress.IPv4Interface(parts[0])
            elif len(parts) == 2:
                interface = ipaddress.IPv4Interface("%s/%s" % tuple(parts))
            else:
                raise ValueError(value)
        except ValueError:
            raise reject(["attribute %s must be an IPv4 interface address with its mask" % name]) from None
        network = interface.network
        if not 8 <= network.prefixlen <= 30 or interface.ip in (network.network_address, network.broadcast_address):
            raise reject(["attribute %s must be a usable host address of a /8 to /30 subnet" % name])
        return "%s %s" % (interface.ip, network.netmask)
    if attribute.type == "ipv4-network":
        text = value.strip()
        try:
            if "/" in text:
                network = ipaddress.IPv4Network(text, strict=True)
            else:
                parts = text.split()
                if len(parts) != 2:
                    raise ValueError(text)
                network = ipaddress.IPv4Network("%s/%s" % tuple(parts), strict=True)
        except ValueError:
            raise reject(["attribute %s must be an IPv4 network without host bits" % name]) from None
        if network_prefix:
            return network.with_prefixlen
        return "%s %s" % (network.network_address, network.netmask)
    if not value:
        raise reject(["attribute %s: use null to remove the value, not an empty string" % name])
    if len(value) > attribute.max_length:
        raise reject(["attribute %s is longer than %d characters" % (name, attribute.max_length)])
    if attribute.type == "text" and validate_text:
        validate_text(name, value)
    elif not TEXT_VALUE.fullmatch(value):
        raise reject(["attribute %s may hold printable ASCII only, without quotes or backslashes" % name])
    if attribute.pattern is not None and not attribute.pattern.fullmatch(value):
        raise reject(["attribute %s must match %s" % (name, attribute.pattern.pattern)])
    if value.casefold() in attribute.forbidden_values:
        raise reject(["attribute %s: the value %r is a CLI keyword" % (name, value)])
    return value
