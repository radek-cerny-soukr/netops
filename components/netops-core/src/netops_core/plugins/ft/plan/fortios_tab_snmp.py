"""SNMP agent, vault-backed SNMPv3 users and SNMPv2c communities."""
from __future__ import annotations

import re

from . import fortios_secrets
from netops_core.api import ATTRIBUTE_UNSUPPORTED, OUTSIDE_PROFILE, Rejected, VALUE_INVALID
from ..disclosure.fortios_redact import SNMP_COMMUNITY as COMMUNITY
from .fortios_tables import TableHooks

SNMP_USER = "system snmp user"
# the agent (singleton, 1.0.16): status, description, contact-info and location; the engine ID is never managed
# (a new engine ID invalidates the localized keys of every SNMPv3 user) and neither are the trap thresholds
SYSINFO = "system snmp sysinfo"
ORDER = ("status", "security-level", "auth-proto", "auth-pwd-ref", "priv-proto", "priv-pwd-ref", "notify-hosts")
V1_FLAGS = ("query-v1-status", "trap-v1-status")
HOST_ID = re.compile(r"[1-9][0-9]{0,8}")
HOST_TYPES = {"any", "query", "trap"}


def community_attributes(entry):
    """Expose the managed host types as numeric IDs and retain any other fields for scope validation."""
    from . import fortios

    attributes = fortios._shown_attributes(entry)
    for flag in V1_FLAGS:
        attributes.setdefault(flag, "enable")
    hosts = entry.section("hosts")
    if hosts is not None and hosts.entries:
        types = {key: host.value("host-type", "any") for key, host in hosts.entries.items()}
        if any(not HOST_ID.fullmatch(key) or value not in HOST_TYPES for key, value in types.items()):
            raise Rejected(["the SNMP community has an unsupported host ID or host type"],
                           reason_codes=[OUTSIDE_PROFILE])
        attributes["hosts"] = " ".join(f"{key}={value}" for key, value in sorted(types.items()))
    return attributes


def _host_pairs(value):
    return [tuple(item.split("=", 1)) for item in value.split()]


def community_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if op == "create":
        if "hosts" in after:
            raise Rejected(["hosts can only change the types of existing host entries"],
                           reason_codes=[ATTRIBUTE_UNSUPPORTED])
        return []
    active = before.get("status", "enable") == "enable"
    if op != "delete":
        current = [host_id for host_id, _ in _host_pairs(before.get("hosts", ""))]
        proposed = [host_id for host_id, _ in _host_pairs(after.get("hosts", ""))]
        if current != proposed:
            raise Rejected(["hosts must name every existing host ID once in ascending text order"],
                           reason_codes=[VALUE_INVALID])
        active = active or after.get("status", "enable") == "enable"
    if active and impact != key and not undo:
        raise Rejected(["changing an active SNMP community requires endpoint_impact naming the community ID"],
                       reason_codes=["endpoint_impact_required"])
    return []


def community_render(profile, op, key, assign, remove):
    if op == "delete":
        return [f"config {COMMUNITY}", f"    delete {key}", "end"]
    lines = fortios_secrets.render(profile, op, key, {name: value for name, value in assign.items() if name != "hosts"},
                                   remove, ("status", "name-ref"))
    lines[1] = f"    edit {key}"
    if op == "create":
        lines[-2:-2] = [f"        set {flag} disable" for flag in V1_FLAGS]
    if "hosts" in assign:
        commands = ["        config hosts"]
        for host_id, host_type in _host_pairs(assign["hosts"]):
            commands.extend((f"            edit {host_id}", f"                set host-type {host_type}",
                             "            next"))
        lines[-2:-2] = [*commands, "        end"]
    return lines


def community_predict(tree, plan):
    from ..identity.fortios import Attr, Node

    key = plan["key"]
    table = tree.sub.setdefault(COMMUNITY, Node((COMMUNITY,), 0))
    after = plan["predicted"]["after"]
    if after is None:
        table.entries.pop(key, None)
        if not table.entries:
            tree.sub.pop(COMMUNITY)
        return
    entry = table.entries.setdefault(key, Node((COMMUNITY, key), 0))
    entry.attrs.pop("status", None)
    if "status" in after:
        entry.attrs["status"] = Attr((after["status"],), 0)
    if plan["op"] == "create":
        for flag in V1_FLAGS:
            entry.attrs[flag] = Attr(("disable",), 0)
    for host_id, host_type in _host_pairs(after.get("hosts", "")):
        host = entry.sub["hosts"].entries[host_id]
        if host_type == "any":
            host.attrs.pop("host-type", None)
        else:
            host.attrs["host-type"] = Attr((host_type,), 0)


def community_show(plan):
    return f"show {COMMUNITY} {plan['key']}"

def responders(snapshot) -> list:
    """The enabled SNMP communities and SNMPv3 users: they answer queries while the agent is enabled."""
    found = []
    for table in (COMMUNITY, SNMP_USER):
        entries = snapshot.entries(table)
        if entries is None:
            continue
        found.extend("%s %s" % (table, key) for key, entry in entries.items()
                     if entry.value("status", "enable") == "enable")
    return sorted(found)


def sysinfo_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    """Turning the agent on or off while a community or SNMPv3 user is enabled starts or stops the answers to every
    monitoring station: endpoint_impact "-" is required (not for the undo)."""
    status = profile.attributes["status"].default
    changed = (before or {}).get("status", status) != (after or {}).get("status", status)
    active = responders(snapshot)
    if changed and active and impact is None and not undo:
        raise Rejected(["turning the SNMP agent %s changes the answers of %s; endpoint_impact \"-\" is required"
                        % ((after or {}).get("status", status) == "enable" and "on" or "off", ", ".join(active))],
                       reason_codes=["endpoint_impact_required"])
    return []


TABLES = {
    SYSINFO: TableHooks(SYSINFO, kind="singleton", changeset_step=False, impact=True, prechecks=sysinfo_prechecks,
                        rest_permission="sysgrp"),
    SNMP_USER: TableHooks(SNMP_USER, kind="object", changeset_step=False, secret_attrs=("auth-pwd", "priv-pwd"),
                          render=fortios_secrets.renderer(ORDER), rest_permission="sysgrp"),
    COMMUNITY: TableHooks(COMMUNITY, kind="object", changeset_step=False, secret_attrs=("name",),
                          child_sections=("hosts",), impact=True, prechecks=community_prechecks,
                          render=community_render, predict=community_predict, readback_command=community_show,
                          rest_permission="sysgrp"),
}

DERIVED = {}
IN_USE_CODE = {SNMP_USER: "secret_object_active"}
# an active SNMP user (status enable) is in use: its undo refuses it
ACTIVE = {SNMP_USER: ("status", "enable"), COMMUNITY: ("status", "enable")}
