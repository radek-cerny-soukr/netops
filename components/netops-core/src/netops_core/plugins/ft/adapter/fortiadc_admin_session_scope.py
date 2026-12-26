"""SSH administrator observations and configuration scope checks for FortiADC."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from hmac import digest

from netops_core.api import ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, OUTSIDE_PROFILE, Rejected
from netops_core.host import AdminHost
from ..plan import fortiadc, fortiadc_plan
from . import fortiadc_snmp

QUERY = "diagnose system ps"
HEADER = re.compile(r"\s*PID\s+USER\s+VSZ\s+STAT\s+COMMAND\s*")
PROCESS = re.compile(r"\s*([1-9][0-9]*)\s+\S+\s+\S+\s+\S+\s+(.+?)\s*")
SSH_PROCESS = re.compile(r"(?:\{sshd(?:-session)?\}\s+)?sshd(?:-session)?:\s*(.*)")
LOGIN = re.compile(r"([^\s@]+)@(pts/[0-9]+|notty)")
AUTH_PROCESS = re.compile(r"(?:[^\s@]+\s+\[priv\]|(?:[^\s@]+\s+)?\[(?:net|preauth|accepted)\])")
LISTENER = re.compile(r"sshd: \S+ \[listener\] [0-9]+ of [0-9]+-[0-9]+ startups")
LOCAL_VIRTUAL_SERVERS = ("global-load-balance servers", "DEFAULT_DNS_SERVER", "virtual-server-list")


def count_foreign(text: str, logins) -> int:
    lines = [line for line in text.splitlines() if line.strip() and line.strip() != QUERY]
    own = Counter(logins)
    if not lines or not HEADER.fullmatch(lines[0]) or not own:
        raise Rejected(["FortiADC SSH administrator sessions are unreadable"], reason_codes=[ANSWER_UNREADABLE])
    pids, terminals = set(), set()
    terminal_users, users = Counter(), Counter()
    listener = False
    for line in lines[1:]:
        row = PROCESS.fullmatch(line)
        if row is None or row[1] in pids:
            raise Rejected(["FortiADC SSH administrator sessions are unreadable"], reason_codes=[ANSWER_UNREADABLE])
        pid, command = row.groups()
        pids.add(pid)
        if LISTENER.fullmatch(command):
            listener = True
            continue
        ssh = SSH_PROCESS.fullmatch(command)
        if ssh is None or AUTH_PROCESS.fullmatch(ssh[1]):
            continue
        active = LOGIN.fullmatch(ssh[1])
        if active is None:
            raise Rejected(["FortiADC SSH administrator sessions are unreadable"], reason_codes=[ANSWER_UNREADABLE])
        user, terminal = active.groups()
        if terminal != "notty":
            if terminal in terminals:
                raise Rejected(["FortiADC SSH administrator sessions are ambiguous"],
                               reason_codes=[ANSWER_UNREADABLE])
            terminals.add(terminal)
            terminal_users[user] += 1
        users[user] += 1
    if not listener or own - terminal_users:
        raise Rejected(["FortiADC SSH administrator sessions could not be tied to the Admin logins"],
                       reason_codes=[ANSWER_UNREADABLE])
    # DeviceAccess uses the held terminals for queries and the full audit export. An extra
    # authenticated exec process counts as another session even if its login matches ours.
    return sum((users - own).values())


# A pool prints these defaults only while its health check is enabled (measured on 7.6.8 build0711).
HEALTH_CHECK_DEFAULTS = {"health-check-relation": ("AND",), "direct-route-mode": ("disable",)}


def _target_parts(plan):
    table, key = plan["table"], plan["key"]
    if table == fortiadc_plan.TABLE:
        pool, member = fortiadc_plan.split_key(key)
        return (fortiadc_plan.POOLS, pool, fortiadc_plan.MEMBERS, member)
    if table == fortiadc_plan.CERT_MEMBER:
        group, member = fortiadc_plan.split_key(key)
        return (fortiadc_plan.CERT_GROUP, group, "group_member", member)
    if table == "system status":
        return ("system global",)
    if table in fortiadc_plan.management.SINGLETONS:
        return (table,)
    return (fortiadc_plan.profile_section(table), key)


def _rollout_mirror(audited, plan, side):
    if plan["table"] != fortiadc_plan.rollout.ROLLOUT or plan["op"] not in ("create", "delete"):
        return None
    family, server, section = LOCAL_VIRTUAL_SERVERS
    servers = audited.tree.section(family)
    local = servers.entries.get(server) if servers else None
    if local is None or local.value("auto-sync") != "enable":
        return None
    if (family in audited.context.duplicates or local.value("server-type") != "FortiADC-SLB"
            or local.value("ip") != "127.0.0.1"):
        raise Rejected(["FortiADC local virtual-server synchronization is unverified"],
                       reason_codes=[ANSWER_UNREADABLE if family in audited.context.duplicates else OUTSIDE_PROFILE])
    listing = local.section(section)
    entry = listing.entries.get(plan["key"]) if listing else None
    state = plan["predicted"][side]
    if state is None:
        if entry is not None:
            raise Rejected(["FortiADC local virtual-server mirror still exists"], reason_codes=[DEVICE_STATE_CHANGED])
    else:
        expected = {"address-type": ("ipv4",), "ip": (state["ip"],), "health-check-inherit": ("enable",),
                    "gateway": (), "instance": (), "description": ()}
        if (entry is None or entry.sub or entry.entries or
                {name: () if attr.unset else attr.values for name, attr in entry.attrs.items()} != expected):
            raise Rejected(["FortiADC local virtual-server mirror differs from the planned state"],
                           reason_codes=[DEVICE_STATE_CHANGED])
    return (*LOCAL_VIRTUAL_SERVERS, plan["key"])


def _node_config(node, target, changed, encrypted, mirror):
    if node.path == target and changed is None:
        return None
    attrs = []
    for name, attr in sorted(node.attrs.items()):
        if node.path == target and name in changed:
            continue
        values = attr.values
        if (node.path == target and target[0] == fortiadc_plan.POOLS and "health-check-ctrl" in changed
                and HEALTH_CHECK_DEFAULTS.get(name) == values):
            continue
        if len(values) > 1 and values[0] == "ENC":
            encrypted[node.path, name] = values
            values = ("ENC",)
        attrs.append((name, values, attr.unset))
    sections = [(name, _node_config(child, target, changed, encrypted, mirror))
                for name, child in sorted(node.sub.items())]
    entries = [(name, _node_config(child, target, changed, encrypted, mirror)) for name, child in node.entries.items()
               if child.path != mirror and (child.path != target or changed is not None)]
    return (attrs, sections, entries)


def fingerprint(audited, plan, *, side="before"):
    """Bind the public scope and keep ciphertext comparisons in memory for this operation."""
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    fields = None if before is None or after is None else {
        fortiadc_plan.DEVICE_NAMES.get(name, name)
        for name in before.keys() | after.keys() if before.get(name) != after.get(name)
    }
    if audited.tree is None or audited.context.duplicates:
        raise Rejected(["FortiADC configuration scope is unreadable"],
                       reason_codes=["fortiadc_audit_unreadable"])
    target = _target_parts(plan)
    management = fortiadc_plan.management
    if plan["table"] == management.NTP:
        target = (*target, management.NTP_SERVERS, management.NTP_SLOT)
        fields = {"server"}
    encrypted = {}
    mirror = _rollout_mirror(audited, plan, side)
    payload = _node_config(audited.tree, target, fields, encrypted, mirror)
    digest = hashlib.sha256(json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return digest, encrypted


def unverified_fields(before, after):
    # Report attribute names only. Paths can contain user-defined names.
    return sorted({key[1] for key in before.keys() & after.keys() if before[key] != after[key]})


def encrypted_tag(key, encrypted):
    payload = json.dumps(sorted(encrypted.items()), separators=(",", ":"), ensure_ascii=True).encode()
    return digest(key, b"fortiadc-preview-enc\0" + payload, "sha256").hex()


def target_matches(audited, plan, *, side="after", host: AdminHost):
    """Project the approved object from the validated full export, including explicit defaults."""

    table = plan["table"]
    path = _target_parts(plan)
    if path[0] in audited.context.duplicates:
        raise Rejected(["FortiADC audit export repeats the target section or one of its values"],
                       reason_codes=[ANSWER_UNREADABLE])
    node = audited.tree.section(path[0])
    if node is None:
        raise Rejected(["FortiADC audit export is missing the target section"], reason_codes=[ANSWER_UNREADABLE])
    for index, part in enumerate(path[1:], 1):
        node = node.sub.get(part) or node.entries.get(part)
        if node is None:
            return (index == len(path) - 1 and plan["predicted"][side] is None
                    and table not in fortiadc_plan.management.SINGLETONS)

    expected = plan["predicted"][side]
    if expected is None:
        return False
    if table == fortiadc_snmp.TABLE:
        return fortiadc_snmp.full_state(node) == expected
    management = fortiadc_plan.management
    if table == management.NTP:
        slots = node.section(management.NTP_SERVERS)
        slot = slots.entries.get(management.NTP_SLOT) if slots else None
        attributes = {"ntpserver": slot.value("server")} if slot and slot.value("server") is not None else {}
    else:
        profile = host.profiles.find_profile(plan["platform"], table, plan["firmware"])
        attributes = {name: value for name in profile.attributes.keys() | expected.keys()
                      if (value := node.value(fortiadc_plan.DEVICE_NAMES.get(name, name))) is not None}
        if table == management.INTERFACE and "allowaccess" in attributes:
            attributes["allowaccess"] = management.canonical_access(attributes["allowaccess"], OUTSIDE_PROFILE)
        if table == fortiadc_plan.TABLE and attributes.get("pool-member-cookie") == fortiadc_plan.default_cookie(path[-1]):
            attributes.pop("pool-member-cookie")
    return host.engine.observed_state(plan, attributes) == host.engine.check_view(plan, expected)


def _target_digest(snapshot, plan):
    target = _target_parts(plan)
    rows = (line for path, line in snapshot.rows if tuple(name for _, name in path[:len(target)]) == target)
    return fortiadc.clear_snapshot_digest("\n".join(rows))


def target_snapshot_digest(plan, snapshot_text):
    return _target_digest(fortiadc_plan.load(snapshot_text, plan["firmware"]), plan)


def compensation_conflict(plan, snapshot_text, previous_pools, postwrite_digest=None, *, host: AdminHost):
    """Give the reason an inverse would affect state outside the verified write."""
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    snapshot = fortiadc_plan.load(snapshot_text, plan["firmware"])
    if plan["table"] == "system status":
        return None  # The caller verifies the hostname from the targeted status read.
    table, key = plan["table"], plan["key"]
    if table == fortiadc_plan.TABLE and fortiadc_plan.split_key(key)[0] not in snapshot.pools:
        return "the compensation target's pool disappeared"
    if postwrite_digest is not None and _target_digest(snapshot, plan) != postwrite_digest:
        return "the compensation target changed after readback"
    if table == fortiadc_plan.healthcheck.HEALTH:
        if fortiadc_plan.healthcheck.pools_using(snapshot, key) - set(previous_pools):
            return "the health check gained a pool reference"
    entries = snapshot.entries(table)
    if entries is None:
        return "the compensation target is unreadable"
    entry = entries.get(key)
    if entry is None:
        if after is None:
            return None
        return "the compensation target disappeared"
    if entry.unsupported:
        return "the compensation target contains unverified settings"
    current = host.engine.observed_state(plan, entry.attributes)
    if current != host.engine.check_view(plan, after):
        return "the compensation target differs from the planned write"
    if before is None and not snapshot.projected_delete_is_safe(table, key):
        return "the created object contains additional settings"
    if before is None:
        profile = host.profiles.find_profile(plan["platform"], table, plan["firmware"])
        reasons = fortiadc_plan.prechecks(snapshot, profile, "delete", key, before, undo=True)
        if reasons:
            return reasons[0]
    return None
