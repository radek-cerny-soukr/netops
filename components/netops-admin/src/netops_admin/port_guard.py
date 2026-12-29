"""Port check before a one-shot port action in ``admin_gate=enforce`` (NetOps 1.0.19).

A one-shot action (port bounce, PoE cycle) has no automatic return on the device: when its off step cuts the
management path of the Admin session or the uplink of the switch, the on step may never reach the device. In
``admin_gate=enforce`` Admin therefore refuses such an action on a port with another switch or router behind it,
on a port that carries the management path of the session, and on a port it cannot identify. ``admin_gate=warn``
keeps the behaviour of 1.0.18 (the warning about the devices behind a downstream switch and the consent
``endpoint_impact``). The check is added to the gate classification of the operation (gate.py), never replaces it.

The decision (``decide``) depends only on facts that the platform reads (``Facts``):

- a) The enabled capabilities of the detailed LLDP output decide (the supported capabilities are informative only:
  an access point reports Router among its supported capabilities, and the short listings of Fabric Engine and of
  FortiSwitch show the supported ones). Enabled Router: refused. Enabled Bridge (or another forwarding capability)
  without WLAN AP or Telephone: refused. A single neighbor with enabled WLAN AP or Telephone (an access point or a
  phone) is allowed also on a tagged port.
- b) An LLDP neighbor without the system capabilities TLV (Switch Engine advertises none by default) is unreadable:
  refused.
- c) A port without a discovery neighbor is allowed only as an untagged access port with at most one learned MAC
  address that is not a LAG member, not a routed port, not the spanning-tree root port and not on the management
  path. Anything else, and any of these facts unknown, is refused.
- d) More than one physical neighbor on the port, or a CDP neighbor that does not pair with the LLDP neighbor (CDP
  frames cross switches that do not speak CDP): refused.
- e) A phone is recognized only by the LLDP capability Telephone or the CDP capability Phone as a word of its own,
  never by a substring (an NX-OS switch reports ``CVTA phone port``).
- f) A phone behind an unmanaged switch cannot be told from a phone on the port (known limit).

- g) The management path of the session is determined for every one-shot action in enforce, also on a port with
  an identified access point, phone or station (an Admin connected over that access point, or from the PC on that
  port, would cut its own session): the action is allowed only when the management path is elsewhere (also an
  out-of-band interface). A management path over the port refuses (``port_management_path``), a management path
  that was not determined refuses (``port_management_path_unreadable``). warn reads nothing new (1.0.18). A WAN
  extender behind the port that carries the management path has its own code (``port_management_path_extender``).

A LAG member, a routed port, the spanning-tree root port and the management path of the session are refused
whenever the platform reports them. The platforms deliver the facts through ``observe_neighbors`` (the existing
neighbor classification, ``endpoint_neighbors.guard_switch``) and ``observe_port`` / ``observe_management`` (the
port state and the management path). Two kinds of missing fact are kept apart: a fact the platform does not deliver
(yet) is unknown and refuses wherever the rule needs it (fail-closed; an identified access point, phone or station
on its port does not need the spanning-tree role, but it needs the management path, rule g); a fact the platform
tried to read and whose reading failed (``observe_management(None, detail)``, ``observe_port_unreadable``) refuses
always, also for an identified access point, phone or station.
"""
from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from netops_admin import plugin_host
from netops_admin.errors import Rejected


def _cs():
    return plugin_host.cisco_layer("adapter.aacct")


AXIS = "admin_gate"
ENFORCE = "enforce"
LLDP, CDP = "lldp", "cdp"

# reason codes (docs/admin-configuration.md, Port check before a one-shot action)
NEIGHBOR_SWITCH = "port_neighbor_switch"
NEIGHBOR_ROUTER = "port_neighbor_router"
NEIGHBOR_UNREADABLE = "port_neighbor_unreadable"
NEIGHBOR_AMBIGUOUS = "port_neighbor_ambiguous"
NEIGHBOR_UNIDENTIFIED = "port_neighbor_unidentified"
SPANNING_TREE_ROOT = "port_spanning_tree_root"
MANAGEMENT_PATH = "port_management_path"
MANAGEMENT_PATH_UNREADABLE = "port_management_path_unreadable"
MANAGEMENT_PATH_EXTENDER = "port_management_path_extender"
LAG_MEMBER = "port_lag_member"
ROUTED = "port_routed"
UPLINK = "port_uplink"
CODES = (NEIGHBOR_SWITCH, NEIGHBOR_ROUTER, NEIGHBOR_UNREADABLE, NEIGHBOR_AMBIGUOUS, NEIGHBOR_UNIDENTIFIED,
         SPANNING_TREE_ROOT, MANAGEMENT_PATH, MANAGEMENT_PATH_UNREADABLE, MANAGEMENT_PATH_EXTENDER)

BRIDGE, ROUTER, WLAN_AP, TELEPHONE, STATION = "bridge", "router", "wlan ap", "telephone", "station"
REPEATER, OTHER = "repeater", "other"
ENDPOINT_ROLES = frozenset({WLAN_AP, TELEPHONE})
# capabilities that forward frames between ports: a neighbor with one of them and without WLAN AP or Telephone is
# another switch
FORWARDING = frozenset({BRIDGE, REPEATER, "docsis cable device", "c-vlan component", "s-vlan component",
                        "two-port mac relay"})

# LLDP capability names (IEEE 802.1AB) as the platforms print them
_WORDS = {
    "other": OTHER, "repeater": REPEATER, "bridge": BRIDGE, "wlan ap": WLAN_AP, "wlan access point": WLAN_AP,
    "wlan": WLAN_AP, "router": ROUTER, "telephone": TELEPHONE, "docsis cable device": "docsis cable device",
    "docsis": "docsis cable device", "station": STATION, "station only": STATION,
    "c-vlan component": "c-vlan component", "s-vlan component": "s-vlan component",
    "two-port mac relay": "two-port mac relay",
}
_WORD = "|".join(re.escape(name) for name in sorted(_WORDS, key=len, reverse=True))
# "Bridge, WLAN AP" (Switch Engine, EOS), "Bridge Router" (Junos), "Bridge(4), Router(16)" (Fabric Engine detail)
_WORD_ITEM = rf"(?:{_WORD})(?:[ \t]*\([ \t]*\d+[ \t]*\))?"
_WORD_LIST = re.compile(rf"{_WORD_ITEM}(?:(?:[ \t]*,[ \t]*|[ \t]+){_WORD_ITEM})*")
# IOS, IOS XE, NX-OS ("B,R", "B, W") and FortiOS ("BRWS"): upper-case codes
_CODES = dict(zip("OPBWRTCS", (OTHER, REPEATER, BRIDGE, WLAN_AP, ROUTER, TELEPHONE, "docsis cable device",
                                STATION)))
_CODE_LIST = re.compile(r"[OPBWRTCS](?:(?:[ \t]*,[ \t]*|[ \t]*)[OPBWRTCS])*")
# Fabric Engine legend: "B= Bridge, D= DOCSIS, O= Other, R= Repeater, S= Station, T= Telephone, W= WLAN, r= Router"
_FABRIC_ENGINE = {"B": BRIDGE, "D": "docsis cable device", "O": OTHER, "R": REPEATER, "S": STATION,
                  "T": TELEPHONE, "W": WLAN_AP, "r": ROUTER}
_FABRIC_ENGINE_LIST = re.compile(r"[BDORSTWr]+")
# CDP capability words of "show cdp neighbors detail"; "CVTA phone port" is one capability of a switch (NX-OS)
_CDP = {
    "router": ROUTER, "switch": BRIDGE, "bridge": BRIDGE, "source-route-bridge": BRIDGE,
    "source route bridge": BRIDGE, "trans-bridge": "trans-bridge", "trans bridge": "trans-bridge",
    "phone": TELEPHONE, "voip-phone": TELEPHONE, "voip phone": TELEPHONE, "host": STATION, "igmp": None,
    "filtering": None, "supports-stp-dispute": None, "repeater": REPEATER, "remote": OTHER,
    "remotely managed device": OTHER, "cvta phone port": "cvta phone port",
    "two-port mac relay": "two-port mac relay",
}
_CDP_WORD = "|".join(re.escape(name) for name in sorted(_CDP, key=len, reverse=True))
_CDP_LIST = re.compile(rf"(?:{_CDP_WORD})(?:(?:[ \t]*,[ \t]*|[ \t]+)(?:{_CDP_WORD}))*")
CDP_AP_PLATFORM = _cs().port_guard__CDP_AP_PLATFORM
_NOT_ADVERTISED = re.compile(r"(?i)^(?:-[ \t]*)?not[ \t]+advertised$|^no[ \t]+advertise$")


def capabilities(value, style="words"):
    """The capability set of one printed capability value, or None when the value is missing, not advertised or not
    recognised (an unreadable value is never an empty set).

    style: "words" (Switch Engine, EOS, Junos, Fabric Engine detail), "codes" (IOS, IOS XE, NX-OS, FortiOS),
    "fabric_engine" (the short SysCap of Fabric Engine, case-sensitive: R = Repeater, r = Router)."""
    if not isinstance(value, str):
        return None
    text = " ".join(value.strip().strip('"').split())
    if not text or _NOT_ADVERTISED.match(text):
        return None
    if style == "codes":
        if not _CODE_LIST.fullmatch(text):
            return None
        return frozenset(_CODES[code] for code in re.findall(r"[A-Z]", text))
    if style == "fabric_engine":
        if not _FABRIC_ENGINE_LIST.fullmatch(text):
            return None
        return frozenset(_FABRIC_ENGINE[code] for code in text)
    if style != "words":
        raise ValueError("unknown capability style %r" % style)
    words = text.casefold()
    if not _WORD_LIST.fullmatch(words):
        return None
    return frozenset(_WORDS[name] for name in re.findall(_WORD, words))


def cdp_capabilities(value, platform=None):
    """The capability set of a CDP ``Capabilities:`` value. Phone only as a word of its own (``CVTA phone port`` is a
    capability of a switch); Trans-Bridge is an access point only with a recognised AP platform, else a bridge."""
    if not isinstance(value, str):
        return None
    words = " ".join(value.casefold().split())
    if not words or not _CDP_LIST.fullmatch(words):
        return None
    found = {_CDP[name] for name in re.findall(_CDP_WORD, words)} - {None}
    if "trans-bridge" in found:
        found.discard("trans-bridge")
        ap = isinstance(platform, str) and CDP_AP_PLATFORM.fullmatch(platform.strip()) is not None
        found.add(WLAN_AP if ap else BRIDGE)
    if found & {BRIDGE, ROUTER} and TELEPHONE in found:
        # a CDP switch that also lists Phone stays a switch (the existing CDP classification of 1.0.18)
        found.discard(TELEPHONE)
    return frozenset(found) if found else None


@dataclass(frozen=True)
class Neighbor:
    """One discovery neighbor of the port. enabled None: the capabilities TLV is missing or unreadable."""
    source: str
    chassis_id: str | None = None
    system_name: str | None = None
    supported: frozenset | None = None
    enabled: frozenset | None = None
    med: str | None = None
    platform: str | None = None


PORT_FACTS = ("mode", "lag", "routed", "stp_root", "mac_count")


@dataclass(frozen=True)
class PortState:
    """The port as the platform reads it. None: the platform does not deliver the fact (yet). mode: "access"
    (untagged only) or "trunk" (tagged). unreadable: ((fact, detail), ...) of the facts the platform tried to read and
    whose reading failed (a command error, a refused right, an answer it does not recognise); such a fact always
    refuses, also for an identified access point, phone or station."""
    mode: str | None = None
    lag: bool | None = None
    routed: bool | None = None
    stp_root: bool | None = None
    mac_count: int | None = None
    unreadable: tuple = ()


ELSEWHERE, THIS_PORT, UNREADABLE = "elsewhere", "this-port", "unreadable"
EXTENDER_PATH = "this-port-extender"


@dataclass(frozen=True)
class ManagementPath:
    """The management path of the Admin session (rule g of the module documentation).
    result: "elsewhere" (does not use the port, also an out-of-band interface), "this-port", "this-port-extender" (the
    path runs over a WAN extender behind the port), "unreadable" (the
    platform tried to determine it and a step failed; detail names the step), or None (the platform does not deliver
    the management path yet). A result None with a detail is a failed reading: the detail names a failed step."""
    result: str | None = None
    detail: str | None = None

    def __post_init__(self):
        if self.result is None and self.detail is not None:
            object.__setattr__(self, "result", UNREADABLE)
        if self.result not in (None, ELSEWHERE, THIS_PORT, EXTENDER_PATH, UNREADABLE):
            raise ValueError("unknown management path result %r" % (self.result,))

    @property
    def delivered(self):
        return self.result is not None


@dataclass(frozen=True)
class Facts:
    """neighbors None: the platform did not read the discovery neighbors. count: the physical neighbors after the
    LLDP/CDP pairing of the platform (None: one per row)."""
    neighbors: tuple | None = None
    count: int | None = None
    port: PortState = field(default_factory=PortState)
    management: ManagementPath = field(default_factory=ManagementPath)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: str | None = None
    detail: str = ""
    neighbor: str | None = None

    def as_dict(self):
        return {"allowed": self.allowed, "code": self.reason_code, "detail": self.detail}


def _label(neighbor):
    name = neighbor.system_name or neighbor.chassis_id or "unnamed"
    return name if neighbor.chassis_id in (None, name) else "%s (%s)" % (name, neighbor.chassis_id)


def _names(capabilities):
    return ", ".join(sorted(capabilities)) if capabilities else "none"


def classify(neighbor):
    """(class, detail) of one neighbor by its enabled capabilities: router, switch, endpoint (an access point or a
    phone), station or unreadable."""
    enabled = neighbor.enabled
    protocol = neighbor.source.upper()
    if not enabled:
        return "unreadable", "%s neighbor %s reports no readable enabled capabilities" % (protocol, _label(neighbor))
    if ROUTER in enabled:
        return "router", "%s neighbor %s has the enabled capability Router (enabled: %s)" % (
            protocol, _label(neighbor), _names(enabled))
    if enabled & ENDPOINT_ROLES:
        return "endpoint", "%s neighbor %s is an %s (enabled: %s)" % (
            protocol, _label(neighbor), "access point" if WLAN_AP in enabled else "IP phone", _names(enabled))
    if enabled & FORWARDING:
        return "switch", "%s neighbor %s has the enabled capability Bridge without WLAN AP or Telephone (enabled: %s)" % (
            protocol, _label(neighbor), _names(enabled))
    if enabled == {STATION}:
        return "station", "%s neighbor %s is a station" % (protocol, _label(neighbor))
    return "unreadable", "%s neighbor %s reports only unidentified capabilities (enabled: %s)" % (
        protocol, _label(neighbor), _names(enabled))


def _refused(code, detail, neighbor=None):
    return Decision(False, code, detail, neighbor)


def _port_refusals(port, management):
    if port.lag is True:
        return _refused(LAG_MEMBER, "the port is a member of a link aggregation")
    if port.routed is True:
        return _refused(ROUTED, "the port is a routed port")
    if port.stp_root is True:
        return _refused(SPANNING_TREE_ROOT, "the port is the spanning-tree root port of the switch")
    if management.result == THIS_PORT:
        return _refused(MANAGEMENT_PATH, management.detail or "the management path of this session uses the port")
    if management.result == EXTENDER_PATH:
        return _refused(MANAGEMENT_PATH_EXTENDER, management.detail
                        or "the management path of this session uses a WAN extender behind the port")
    # a reading that the platform tried and that failed refuses always (also an access point, a phone or a station);
    # a fact the platform does not deliver yet is decided by the rules that need it
    if management.result == UNREADABLE:
        return _refused(MANAGEMENT_PATH_UNREADABLE, management.detail or "the management path was not determined")
    if port.unreadable:
        return _refused(NEIGHBOR_UNREADABLE, "reading the port failed: " + "; ".join(
            "%s: %s" % (name.replace("_", " "), detail) for name, detail in port.unreadable))
    return None


def read_failed(facts):
    """True when the platform tried to read a fact of the port or the management path and the reading failed."""
    return facts.management.result == UNREADABLE or bool(facts.port.unreadable)


def management_needed(identities, count, *, tagged=None):
    """True when a port with discovery neighbors (the confirmed identities of endpoint_neighbors) passes the neighbor
    rules a-f, so that the management path of the session decides (rule g): in enforce the platform reads the
    management path then, and not for a neighbor that is refused anyway."""
    if not count:
        return False
    mode = None if tagged is None else "trunk" if tagged else "access"
    neighbors = tuple(from_identity(row) for row in identities)
    return decide(Facts(neighbors, count, PortState(mode=mode), ManagementPath(ELSEWHERE))).allowed


def decide(facts: Facts) -> Decision:
    """The rule table a-g of the module documentation; a refusal names the first rule that refuses."""
    port, management = facts.port, facts.management
    known = _port_refusals(port, management)
    if facts.neighbors is None:
        return known or _refused(NEIGHBOR_UNREADABLE, "the discovery neighbors of the port were not read")
    neighbors = tuple(facts.neighbors)
    classes = [classify(neighbor) for neighbor in neighbors]
    for wanted, code in (("router", NEIGHBOR_ROUTER), ("switch", NEIGHBOR_SWITCH)):
        for neighbor, (kind, detail) in zip(neighbors, classes):
            if kind == wanted:
                return _refused(code, detail, _label(neighbor))
    for neighbor, (kind, detail) in zip(neighbors, classes):
        if kind == "unreadable":
            return _refused(NEIGHBOR_UNREADABLE, detail, _label(neighbor))
    count = len(neighbors) if facts.count is None else facts.count
    details = "; ".join(detail for _, detail in classes)
    if count > 1:
        return _refused(NEIGHBOR_AMBIGUOUS, "the port has %d discovery neighbors (%s); only a single access point or "
                        "phone is identified" % (count, details))
    if count == 1 and len({kind for kind, _ in classes}) > 1:
        return _refused(NEIGHBOR_AMBIGUOUS, "the LLDP and CDP neighbors of the port disagree (%s)" % details)
    if known:
        return known
    if count == 1 and neighbors:
        kind, detail = classes[0]
        # g) an identified access point, phone or station only with the management path elsewhere
        if kind == "endpoint" or port.mode == "access":
            if not management.delivered:
                return _refused(MANAGEMENT_PATH_UNREADABLE, "the management path was not determined (%s)" % detail,
                                _label(neighbors[0]))
            return Decision(True, None, detail + "; the management path does not use the port", _label(neighbors[0]))
        # a station (a server or a PC with its own LLDP agent) only on an untagged access port
        if port.mode == "trunk":
            return _refused(UPLINK, detail + " on a tagged port; only an access point or a phone is identified there",
                            _label(neighbors[0]))
        return _refused(NEIGHBOR_UNREADABLE, detail + "; the port mode was not read", _label(neighbors[0]))
    if count == 1:
        return _refused(NEIGHBOR_UNREADABLE, "the identity of the single discovery neighbor was not read")
    # c) no discovery neighbor
    if port.mode == "trunk":
        return _refused(UPLINK, "the port has no discovery neighbor and carries tagged VLANs")
    if isinstance(port.mac_count, int) and port.mac_count > 1:
        return _refused(NEIGHBOR_UNIDENTIFIED, "the port has no discovery neighbor and %d learned MAC addresses; "
                        "another switch may be behind it" % port.mac_count)
    if not management.delivered:
        return _refused(MANAGEMENT_PATH_UNREADABLE, "the management path was not determined")
    missing = [name for name, value in (("port mode", port.mode), ("LAG membership", port.lag),
                                         ("routed port", port.routed), ("spanning-tree role", port.stp_root),
                                         ("learned MAC addresses", port.mac_count)) if value is None]
    if missing:
        return _refused(NEIGHBOR_UNREADABLE, "the port has no discovery neighbor and these facts were not read: "
                        + ", ".join(missing))
    return Decision(True, None, "the port has no discovery neighbor, is an access port with %d learned MAC address%s "
                    "and does not carry the management path" % (port.mac_count, "" if port.mac_count == 1 else "es"))


ACTION_NAMES = {"port-bounce": "port bounce", "poe-cycle": "PoE cycle", "inline-power": "PoE cycle"}


def message(port, action, decision):
    """The English refusal text for the person; the warning about the devices
    behind the port stays."""
    name = ACTION_NAMES.get(action, "one-shot action")
    code = decision.reason_code
    if code == MANAGEMENT_PATH:
        return ("Port %s carries the management path of this session (%s). The %s has no automatic return; after "
                "the off step Admin could not complete the on step and the port would stay down. Run it from the "
                "console or over another management path." % (port, decision.detail, name))
    if code == MANAGEMENT_PATH_EXTENDER:
        return ("The WAN extender that carries the management path of this session is behind port %s (%s). The %s has no "
                "automatic return; it would cut the extender and this session. Run it from the console or over another "
                "management path." % (port, decision.detail, name))
    if code == MANAGEMENT_PATH_UNREADABLE:
        return ("The management path of this session could not be determined for port %s (%s). A %s without an "
                "automatic return is not run while Admin cannot rule out that it cuts the management path."
                % (port, decision.detail, name))
    if code in (NEIGHBOR_SWITCH, NEIGHBOR_ROUTER):
        kind = "router" if code == NEIGHBOR_ROUTER else "switch"
        return ("Port %s connects to %s %s (%s). The %s interrupts all traffic over this link in both directions "
                "while the port is down; the outage affects all devices behind it. admin_gate enforce refuses a "
                "one-shot action on a port with another switch or router behind it."
                % (port, kind, decision.neighbor or "unnamed", decision.detail, name))
    return ("Port %s: %s. admin_gate enforce runs a %s only on a port with a single identified access point or phone, "
            "or on an access port without another switch behind it; the outage would affect all devices behind the "
            "port." % (port, decision.detail, name))


def refusal(port, action, decision):
    detail = {"code": decision.reason_code, AXIS: ENFORCE, "port": port, "detail": decision.detail}
    return Rejected([message(port, action, decision)], reason_codes=[decision.reason_code], reason_details=[detail])


# --- pipeline: the facts of one plan and the decision in enforce ------------------------------------------------

def mode(plan):
    """The admin_gate mode bound into the plan by the gate (execute.gate_plan); None for a plan without one."""
    modes = plan.get("security_modes") if isinstance(plan, dict) else None
    return modes.get(AXIS) if isinstance(modes, dict) else None


def applies(plan):
    """A one-shot port action: a port bounce or PoE cycle of the off-on pipeline, or the NX-OS port bounce (scheduler
    safeguard)."""
    if not isinstance(plan, dict):
        return False
    if plan.get("oneshot"):
        return True
    return _cs().port_guard__applies(plan)


def enforced(plan):
    return applies(plan) and mode(plan) == ENFORCE


def _action(plan):
    action = plan.get("oneshot")
    return action.get("action") if isinstance(action, dict) else plan.get("table")


class Observation:
    """The facts that the prechecks of one plan delivered."""

    def __init__(self):
        self.neighbors = None
        self.count = None
        self.port = PortState()
        self.management = ManagementPath()

    def facts(self):
        return Facts(None if self.neighbors is None else tuple(self.neighbors), self.count, self.port,
                     self.management)


_CURRENT = ContextVar("netops_admin_port_guard", default=None)


@contextmanager
def observing():
    """Collect the facts of the prechecks of one plan (execute, oneshot.recheck)."""
    observation = Observation()
    token = _CURRENT.set(observation)
    try:
        yield observation
    finally:
        _CURRENT.reset(token)


def from_identity(row):
    """A Neighbor from a confirmed identity of endpoint_neighbors (LLDP: the enabled capabilities; CDP: the roles)."""
    capabilities = row.get("capabilities") or ()
    if row.get("protocol") == CDP:
        roles = set(capabilities)
        enabled = set()
        if roles & {"switch", "bridge"}:
            enabled.add(BRIDGE)
        if "router" in roles:
            enabled.add(ROUTER)
        if "phone" in roles and not enabled:
            enabled.add(TELEPHONE)
        if "trans-bridge" in roles and not enabled:
            # endpoint_neighbors accepts a Trans-Bridge only with a recognised AP platform
            enabled.add(WLAN_AP)
        if "host" in roles and not enabled:
            enabled.add(STATION)
        enabled = frozenset(enabled) or None
    else:
        enabled = frozenset(capabilities) or None
    return Neighbor(row.get("protocol") or LLDP, row.get("chassis_id"), row.get("system_name"), enabled=enabled)


def observe_neighbors(plan, count, identities, *, tagged=None):
    """The existing neighbor classification of a one-shot action (endpoint_neighbors.guard_switch): record the
    neighbors and, in enforce, refuse a switch, a router, an unreadable or an ambiguous neighbor at once (before the
    consent endpoint_impact is asked for, which could not lift this refusal)."""
    neighbors = [from_identity(row) for row in identities]
    observation = _CURRENT.get()
    if observation is not None:
        observation.neighbors = neighbors
        observation.count = count
        if tagged is not None:
            observation.port = PortState(**{**observation.port.__dict__, "mode": "trunk" if tagged else "access"})
    if not enforced(plan) or not count:
        return
    decision = decide(Facts(tuple(neighbors), count))
    if not decision.allowed and decision.reason_code in (NEIGHBOR_SWITCH, NEIGHBOR_ROUTER, NEIGHBOR_AMBIGUOUS):
        raise refusal(plan["key"], _action(plan), decision)


def observe_port(**state):
    """The port state of the platform (mode, lag, routed, stp_root, mac_count); a key that is not passed stays."""
    unknown = set(state) - set(PORT_FACTS)
    if unknown:
        raise ValueError("unknown port facts %s" % sorted(unknown))
    observation = _CURRENT.get()
    if observation is not None:
        observation.port = PortState(**{**observation.port.__dict__, **state})


def observe_port_unreadable(fact, detail):
    """The platform tried to read a port fact (one of PORT_FACTS) and the reading failed; detail names the step."""
    if fact not in PORT_FACTS:
        raise ValueError("unknown port fact %r" % (fact,))
    observation = _CURRENT.get()
    if observation is not None:
        port = observation.port
        observation.port = PortState(**{**port.__dict__, fact: None,
                                        "unreadable": port.unreadable + ((fact, detail or "the reading failed"),)})


def observe_management(result, detail=None):
    """The management path the platform determined: ELSEWHERE or THIS_PORT; None (or UNREADABLE) when it tried and a
    step failed (detail names the step). A platform that does not call it does not deliver the management path."""
    observation = _CURRENT.get()
    if observation is not None:
        if result is None:
            result = UNREADABLE
        observation.management = ManagementPath(result, detail or (
            "the management path was not determined" if result == UNREADABLE else None))


# the platforms whose prechecks report the discovery neighbors of a one-shot action (endpoint_neighbors.guard_switch);
# the others (FortiOS until its own reading) leave them unknown
def _neighbor_platforms(platforms):
    return frozenset({"eos", "exos", *platforms[:2], "junos", *platforms[2:]})


NEIGHBOR_PLATFORMS = _neighbor_platforms(_cs().port_guard__NEIGHBOR_PLATFORMS)
CONSENT = "endpoint_impact_required"


def before_consent(plan, observation, exc):
    """In enforce a refusal that the consent endpoint_impact cannot lift comes before the question for that consent:
    a precheck that asks for endpoint_impact gives way to the refusal of the port check when that refusal rests on
    facts the platform already reported (a switch, a router, several neighbors, a reported port state or management
    path, a reading that failed), or on a platform that reports no neighbors at all. A fact that is only unknown so far
    (the platform may read it after the consent) leaves the question for the consent; the decision after the
    prechecks follows."""
    if not enforced(plan) or CONSENT not in getattr(exc, "reason_codes", ()):
        return
    facts = observation.facts()
    decision = decide(facts)
    if decision.allowed:
        return
    if (decision.reason_code in (NEIGHBOR_UNREADABLE, MANAGEMENT_PATH_UNREADABLE)
            and plan.get("platform") in _neighbor_platforms(_cs().port_guard__before_consent(plan, observation, exc))
            and not read_failed(facts)):
        return
    raise refusal(plan["key"], _action(plan), decision) from None


def enforce(plan, observation):
    """The decision after the prechecks of a one-shot action in enforce: a refusal raises Rejected; an allowed
    action notes the decision among the prechecks. warn (and a plan without a bound mode) keeps 1.0.18."""
    if not enforced(plan):
        return None
    decision = decide(observation.facts())
    if not decision.allowed:
        raise refusal(plan["key"], _action(plan), decision)
    plan["prechecks"].append("port check (admin_gate enforce): allowed, %s" % decision.detail)
    return decision
