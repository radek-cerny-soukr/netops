"""Scope of FortiOS profile operations on a multi-VDOM device."""
from __future__ import annotations

import re

from netops_core.plugins.ft.identity import fortios as cli
from netops_core import tested

from netops_core.api import Rejected
from netops_core.profile_request import ProfileBatch, Request

VDOM_TABLES = frozenset((
    "firewall address", "firewall addrgrp", "firewall address6", "firewall addrgrp6",
    "firewall service custom", "firewall service group", "firewall schedule recurring",
    "firewall schedule onetime", "firewall policy", "firewall vip", "firewall ippool",
    "router static", "router static6", "user local", "user group", "webfilter urlfilter", "system dhcp server",
))
NESTED_TABLES = {
    table + "/" + child: table
    for table, children in (("webfilter urlfilter", ("entries",)),
                            ("system dhcp server", ("ip-range", "reserved-address")))
    for child in children
}
AUTOMATION = frozenset("system automation-" + part for part in ("action", "trigger", "stitch"))
GLOBAL_TABLES = AUTOMATION | {"system admin", "system accprofile", "system interface", "system global"}
STATUS = "get system status"
GLOBAL_CONFIG = "show full-configuration system global"
INVENTORY = "show full-configuration system vdom-property"
MARKER = "#netops-vdom="
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,30}")
MODE_LINE = re.compile(r"(?m)^[ \t]*Virtual domain configuration:[ \t]*([^\r\n]*?)[ \t]*\r?$")
STATUS_MODES = {"disable": "no-vdom", "split-task": "split-vdom"}
# None qualified for profile writes in a VDOM yet. A matching single-VDOM profile does not qualify this path.
EXACT_VERSIONS = ()


def refuse(message):
    return Rejected([message], reason_codes=["fortios_vdom_scope"])


def valid_name(name):
    return isinstance(name, str) and NAME.fullmatch(name) is not None


def allows(table):
    return NESTED_TABLES.get(table, table) in VDOM_TABLES


def firmware_support(firmware, model=None):
    if EXACT_VERSIONS:
        return tested.support("fortios", firmware, EXACT_VERSIONS, model=model)
    return {"status": tested.UNTESTED, "platform": "fortios", "device_version": firmware, "model": model,
            "tested_versions": [], "message": None}


def require_request(domain, request):
    if domain is None:
        return
    if not isinstance(request, Request) or isinstance(request, ProfileBatch):
        raise refuse("FortiOS VDOM writes require a single profile request")
    if not valid_name(domain) or not allows(request.table) or request.op in ("clear", "save"):
        raise refuse("the FortiOS VDOM configuration or requested table is outside the profile write scope")


def require_plan(device, plan):
    if (plan["platform"] == "fortios" and plan.get("vdom") != getattr(device, "vdom", None)):
        raise refuse("the configured FortiOS VDOM differs from the stored plan")


def prefix(domain):
    return ["config global"] if domain is None else ["config vdom", f'edit "{domain}"']


def wrap(domain, commands):
    if domain is not None and not valid_name(domain):
        raise refuse("invalid FortiOS VDOM name")
    return [*prefix(domain), *commands, "end"] if commands else []


def is_scoped_block(commands, domain, tables):
    wrapper = prefix(domain)
    if commands[:len(wrapper)] != wrapper or commands[-1:] != ["end"] or len(commands) < len(wrapper) + 3:
        return False
    depth = 0
    try:
        for _, line in cli.logical_lines("\n".join(commands[len(wrapper):-1])):
            verb, _, table = " ".join(line.split()).partition(" ")
            if not depth and (verb != "config" or table not in tables):
                return False
            if verb == "config":
                if table.casefold() in ("global", "vdom"):
                    return False
                depth += 1
            elif verb == "end":
                depth -= 1
            elif verb not in ("edit", "next", "set", "unset", "delete", "rename", "move", "append", "unselect"):
                return False
    except cli.TruncatedError:
        return False
    return depth == 0


def query_domain(command, domain):
    """Choose the scope for a profile read. Device status is read at the top-level prompt."""
    match = re.fullmatch(r"show (?:full-configuration )?(.+)", command)
    if command == "get system admin list":
        return None
    if match and any(match[1] == table or match[1].startswith(table + " ") for table in GLOBAL_TABLES):
        return None
    return domain


def require_mode(tree):
    section = tree.section("system global")
    values = () if section is None else section.values("vdom-mode")
    if values != ("multi-vdom",):
        if values in (("split-vdom",), ("no-vdom",)):
            raise refuse("FortiOS VDOM profiles refuse %s; multi-vdom is required" % values[0])
        raise refuse("the FortiOS vdom-mode multi-vdom setting could not be verified")


def parse_scope(text, parse=None):
    try:
        return (parse or cli.parse)(text)
    except (cli.ParseError, cli.TruncatedError):
        raise refuse("the FortiOS VDOM configuration is incomplete or unreadable") from None


def require_live_mode(status):
    modes = MODE_LINE.findall(status)
    if modes == ["multiple"]:
        return
    if len(modes) == 1 and modes[0] in STATUS_MODES:
        raise refuse("FortiOS VDOM profiles refuse %s; multi-vdom is required" % STATUS_MODES[modes[0]])
    raise refuse("the FortiOS multi-VDOM mode could not be verified from system status")


def live_global_config(text):
    """Keep the snapshot format after system status has proved multi-VDOM mode."""
    section = parse_scope(text).section("system global")
    if section is None:
        raise refuse("the FortiOS system global configuration is missing")
    modes = [cli.tokenize(line.strip()) for _, line in cli.logical_lines(text)
             if re.match(r"[ \t]*(?:set|unset)[ \t]+vdom-mode(?:\s|$)", line)]
    if not modes:
        # FortiOS releases that omit this field from the export still report it in status.
        lines = text.split("\n")
        lines.insert(section.line, "    set vdom-mode multi-vdom")
        return "\n".join(lines)
    if modes == [["set", "vdom-mode", "multi-vdom"]] and section.values("vdom-mode") == ("multi-vdom",):
        return text
    raise refuse("FortiOS system global configuration disagrees with the verified VDOM mode")


def inventory(text):
    return parse_scope(text).section("system vdom-property")


def require_inventory(text, domain):
    section = inventory(text)
    if section is None or domain not in section.entries:
        raise refuse("the configured FortiOS VDOM is absent from the live inventory")


def _sections(text, nodes):
    """Extract whole blocks while preserving original order, repeated edits and quoted values."""
    starts = {node.line for node in nodes}
    lines = []
    level = 0
    for number, line in cli.logical_lines(text):
        if not level and number not in starts:
            continue
        lines.append(line)
        verb = line.split(None, 1)[0] if line.strip() else ""
        if verb in ("config", "edit"):
            level += 1
        elif verb in ("next", "end"):
            level -= 1
    return lines


def compose(header, domain, scoped, globals_):
    """Compose the profile/Auditor view from the chosen VDOM and explicitly global sections only."""
    active = parse_scope(scoped)
    global_tree = parse_scope(globals_)
    require_mode(global_tree)
    if active.entries or active.attrs or {"vdom", "global"} & active.sub.keys() or not active.sub:
        raise refuse("the FortiOS VDOM read did not return one complete configuration")
    global_sections = (node for table, node in global_tree.sub.items() if table in GLOBAL_TABLES)
    vdom_sections = (node for table, node in active.sub.items() if table not in GLOBAL_TABLES)
    return "\n".join([header, MARKER + domain, *_sections(globals_, global_sections),
                      *_sections(scoped, vdom_sections), ""])


def project(text, domain, *, parse=None):
    """Accept an explicitly scoped backup as well as a composed live profile snapshot."""
    if not valid_name(domain):
        raise refuse("invalid FortiOS VDOM name")
    tree = parse_scope(text, parse)
    lines = text.split("\n", 2)
    if len(lines) > 1 and lines[1] == MARKER + domain:
        require_mode(tree)
        if {"global", "vdom"} & tree.sub.keys() or tree.entries or tree.attrs:
            raise refuse("the FortiOS snapshot contains mixed VDOM scopes")
        return text
    global_node, inventory = tree.section("global"), tree.section("vdom")
    target = inventory.entries.get(domain) if inventory is not None else None
    if set(tree.sub) != {"global", "vdom"} or tree.attrs or tree.entries or target is None:
        raise refuse("the FortiOS snapshot does not contain the configured VDOM")
    globals_ = "\n".join(_sections(text, global_node.sub.values()))
    scoped = "\n".join(_sections(text, target.sub.values()))
    return compose(lines[0], domain, scoped, globals_)
