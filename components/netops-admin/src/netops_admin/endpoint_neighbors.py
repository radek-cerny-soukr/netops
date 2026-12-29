"""Discovery capability checks for one-shot port maintenance."""

import re

from netops_admin import plugin_host, port_guard
from netops_admin.errors import Rejected


LLDP_CAPABILITIES = {
    "other": "other", "repeater": "repeater", "bridge": "bridge", "wlan ap": "wlan ap",
    "wlan access point": "wlan ap", "router": "router", "telephone": "telephone",
    "docsis cable device": "docsis cable device", "station": "station", "station only": "station",
    "c-vlan component": "c-vlan component", "s-vlan component": "s-vlan component",
    "two-port mac relay": "two-port mac relay",
}
LLDP_CODES = dict(zip("OPBWRTCS", ("other", "repeater", "bridge", "wlan ap", "router",
                                  "telephone", "docsis cable device", "station")))
LLDP_WORDS = "|".join(re.escape(name) for name in sorted(LLDP_CAPABILITIES, key=len, reverse=True))
LLDP_WORD_LIST = re.compile(rf"(?:{LLDP_WORDS})(?:(?: *, *| +)(?:{LLDP_WORDS}))*")
LLDP_CODE_LIST = re.compile(r"[OPBWRTCS](?:(?:[ \t]*,[ \t]*|[ \t]+)?[OPBWRTCS])*")
LLDP_ENDPOINT_ROLES = {"station", "wlan ap", "telephone"}
CDP_SWITCH_ROLES = {"switch", "bridge", "trans-bridge", "phone", "host", "igmp", "filtering", "supports-stp-dispute"}
SWITCH_CLASS = "downstream_switch"
SWITCH_RETURN_SECONDS = 180


def retryable_read_errors():
    from netops_admin.access import AccessError

    return (AccessError, OSError, EOFError, Rejected, *plugin_host.PLUGIN_READ_ERRORS,
            ValueError, LookupError, TypeError, StopIteration)


def _lldp_capabilities(value, *, codes=False):
    if codes and LLDP_CODE_LIST.fullmatch(value):
        capabilities = {LLDP_CODES[code] for code in re.findall(r"[A-Z]", value)}
    else:
        words = " ".join(value.casefold().split())
        if not LLDP_WORD_LIST.fullmatch(words):
            return None
        capabilities = {LLDP_CAPABILITIES[name] for name in re.findall(LLDP_WORDS, words)}
    if (capabilities <= LLDP_ENDPOINT_ROLES | {"bridge"}
            and (capabilities == {"station"} or capabilities & {"bridge", "wlan ap", "telephone"})):
        return sorted(capabilities)


def field(block, label):
    values = re.findall(rf"(?im)^[ \t]*(?:-[ \t]+)?{label}[ \t]*:[ \t]*([^\r\n]*)", block)
    if len(values) != 1:
        return None
    value = values[0].strip()
    if value.startswith('"') or value.endswith('"'):
        if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
            return None
        value = value[1:-1]
    return value if value and value.isprintable() else None


def lldp_identity(block, label="Enabled Capabilities", *, codes=False):
    """Read the chassis and enabled base LLDP capabilities of a confirmed endpoint."""
    chassis = field(block, "Chassis ID")
    enabled = field(block, label)
    capabilities = _lldp_capabilities(enabled, codes=codes) if enabled else None
    if chassis and capabilities:
        return identity("lldp", chassis, field(block, "System Name"), capabilities)


def cdp_switch(roles):
    return "switch" in roles and roles <= CDP_SWITCH_ROLES


def identity(protocol, chassis, name, capabilities):
    row = {"protocol": protocol, "chassis_id": chassis, "system_name": name, "capabilities": capabilities}
    if _is_switch(protocol, capabilities):
        row["neighbor_class"] = SWITCH_CLASS
    return row


def _is_switch(protocol, capabilities):
    roles = set(capabilities)
    if protocol == "lldp":
        return "bridge" in roles and roles <= {"bridge", "station"}
    return cdp_switch(roles)


def ordered(neighbors):
    return sorted(neighbors, key=lambda row: (row["protocol"], row["chassis_id"], row["system_name"] or "",
                                              row["capabilities"]))


def bind(plan, neighbors):
    if neighbors:
        # The order of rows within discovery output can change across reads.
        plan.setdefault("port_impact", {})["neighbors"] = ordered(neighbors)


def _has_switch(neighbors):
    return any(row.get("neighbor_class") == SWITCH_CLASS for row in neighbors)


def guard_switch(plan, count, neighbors, code, *, tagged=None):
    # admin_gate enforce: the port check of a one-shot action (port_guard) records the neighbors and refuses a
    # switch or router behind the port before the consent below is asked for; warn keeps 1.0.18
    port_guard.observe_neighbors(plan, count, neighbors, tagged=tagged)
    if not _has_switch(neighbors):
        return
    port = plan["key"]
    warning = f"Port {port} has a downstream switch. The outage affects all devices behind it."
    if plan.get("endpoint_impact") != port:
        raise Rejected([f"{warning} Approve endpoint_impact naming {port}."], reason_codes=["endpoint_impact_required"])
    if count != 1:
        raise Rejected([f"Port {port} must have exactly one confirmed neighbor to act on a downstream switch."],
                       reason_codes=[code])
    plan["prechecks"].append(warning)


def approved_switch(plan):
    neighbors = plan.get("port_impact", {}).get("neighbors", [])
    return neighbors if _has_switch(neighbors) else []


def chassis_ids(neighbors):
    return sorted({row["chassis_id"] for row in neighbors})


def _pairs(neighbors):
    return {(row["protocol"], row["chassis_id"]) for row in neighbors}


def _approved_only(approved, count, observed):
    return count == 1 and _has_switch(observed) and _pairs(approved) == _pairs(observed)


def switch_returned(read_neighbors, query, plan, **context):
    """Require the approved chassis on the same port, with a singly identified switch.

    Presence alone does not prove a return after the on step (a device can keep an LLDP entry after link loss until
    its TTL expires): the wait after the on step uses ReturnWatch. This check only rereads a return that the wait
    has already proven, together with an up port link."""
    approved = approved_switch(plan)
    if not approved:
        return True
    try:
        with plugin_host.converting():
            count, observed = read_neighbors(query, plan["key"], **context)
    except retryable_read_errors():
        return False
    return _approved_only(approved, count, observed)


class ReturnWatch:
    """Prove that the approved downstream switch came back after the on step, not an entry kept from before.

    ExtremeXOS 33.7.1.6 keeps an LLDP entry after the link is lost until its TTL of 120 seconds expires, so the
    approved chassis in the neighbor list is no proof that the switch returned. The chassis counts only with the
    port link up and a new entry:
    - a platform that prints the age of an entry (ages) needs every approved entry younger than the time since the
      wait started right after the on step;
    - a platform without an age needs the port link down or the approved chassis absent first, and only then the
      chassis with the link up. For a port bounce the off step's own readback (admin down, link down) is that
      reading (gap); after a PoE cycle a reading of this wait must show it.
    An unreadable link, neighbor list or age confirms nothing; the wait continues until its time limit. The chassis
    counts as absent (a gap) only when read_neighbors returned: the summary parsers refuse an unrecognized or cut-off
    neighbor list by checking the total or closing line. A refusal counts as an unreadable reading, never a gap."""

    def __init__(self, read_neighbors, plan, started, *, ages=None, gap=False, **context):
        self.read_neighbors, self.plan, self.started = read_neighbors, plan, started
        self.ages, self.context = ages, context
        self.approved = approved_switch(plan)
        self.gap = gap

    def needs_gap(self):
        return self.ages is None

    def returned(self, query, link, now, *, check=True):
        """link is True (up), False (down) or None (unreadable); now is the monotonic time before this read."""
        if not self.approved:
            return True
        if link is False:
            self.gap = True
            return False
        if link is not True or not check:
            return False
        elapsed = now - self.started
        answers = {}

        def recorded(command):
            answers[command] = answer = query(command)
            return answer

        try:
            with plugin_host.converting():
                count, observed = self.read_neighbors(recorded, self.plan["key"], **self.context)
        except retryable_read_errors():
            return False
        if not _pairs(self.approved) <= _pairs(observed):
            self.gap = True
            return False
        if not _approved_only(self.approved, count, observed):
            return False
        if self.ages is None:
            return self.gap
        try:
            ages = self.ages(answers, self.plan["key"])
        except (ValueError, LookupError, TypeError):
            return False
        return (isinstance(ages, list) and len(ages) == count
                and all(type(age) is int and 0 <= age < elapsed for age in ages))


def link_flag(value, up, down):
    """True for an up link, False for a down link, None for anything else (unreadable)."""
    if value in up:
        return True
    if value in down:
        return False
    return None


def valid(neighbors, *, cdp=False):
    protocols = ("lldp", "cdp") if cdp else ("lldp",)
    return isinstance(neighbors, list) and bool(neighbors) and all(
        isinstance(row, dict) and row.keys() - {"neighbor_class"} == {
            "protocol", "chassis_id", "system_name", "capabilities"}
        and row["protocol"] in protocols
        and _identity_text(row["chassis_id"])
        and (row["system_name"] is None or _identity_text(row["system_name"]))
        and isinstance(row["capabilities"], list) and bool(row["capabilities"])
        and all(_identity_text(capability) for capability in row["capabilities"])
        and (row.get("neighbor_class") == SWITCH_CLASS if _is_switch(row["protocol"], row["capabilities"])
             else "neighbor_class" not in row)
        for row in neighbors)


def _identity_text(value):
    return isinstance(value, str) and value.isprintable()


def read_confirmed(read, command, parse, port, code):
    """A listed neighbor must have a matching, readable endpoint detail."""
    try:
        result = parse(read(command))
    except Exception:
        result = None
    if result is None or result is False:
        raise Rejected(["port %s has a neighbor without confirmed endpoint capabilities" % port],
                       reason_codes=[code])
    return result


MAC_ADDRESS = r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}"
PAGED = re.compile(r"--more--|---\(more|\x08|\ufffd", re.I)


def mac_address(value):
    if re.fullmatch(MAC_ADDRESS, value, re.I):
        return re.sub(r"[:.\-]", "", value).lower()
    raise ValueError("invalid MAC address")
