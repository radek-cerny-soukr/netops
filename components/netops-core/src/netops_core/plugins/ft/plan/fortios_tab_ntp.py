"""FortiOS NTP profile hooks. The profiles require live acceptance before distribution."""
from __future__ import annotations

import ipaddress
import re

from . import fortios, fortios_tables
from netops_core.api import Rejected, VALUE_INVALID
from ..identity import fortios as l1_fortios

TABLE = "system ntp"
SECTION = "ntpserver"
SERVER = TABLE + "/" + SECTION
TABLE_NAMES = frozenset((TABLE, SERVER))
SERVER_ID = re.compile(r"[1-9][0-9]{0,9}")
EXCLUDED = ("authentication", "key", "key-id", "key-type")
SERVER_MODE_FIELDS = frozenset(("server-mode", "interface"))


def _unreadable():
    return Rejected(["the NTP configuration cannot be read completely"],
                    reason_codes=["fortios_service_readback_unreadable"])


def parent(root):
    node = root.section(TABLE)
    if node is None or node.entries or node.sub.keys() - {SECTION}:
        raise _unreadable()
    section = node.section(SECTION)
    children = {} if section is None else section.entries
    if section is not None and (section.attrs or section.sub):
        raise _unreadable()
    if any(not _valid_server_id(key) or entry.sub or entry.entries for key, entry in children.items()):
        raise _unreadable()
    excluded = set()
    for entry in (node, *children.values()):
        excluded.update(fortios_tables.excluded_names(TABLES[TABLE], entry.attrs))
    if excluded:
        raise fortios_tables.scope_refusal(TABLES[TABLE], sorted(excluded))
    return node, children


def _valid_server_id(key):
    return SERVER_ID.fullmatch(key) and int(key) <= 4_294_967_295


def _snapshot_parent(snapshot):
    node, entries = parent(snapshot.root)
    repetitions = fortios._repetitions(snapshot._text)
    if any(path[:1] == (TABLE,) for path in repetitions):
        raise _unreadable()
    return node, entries


def singleton_entries(snapshot):
    node, _ = _snapshot_parent(snapshot)
    return {fortios_tables.SINGLETON_KEY: node}


def server_entries(snapshot):
    _, entries = _snapshot_parent(snapshot)
    return {"-:" + key: node for key, node in entries.items()}


def _last_server():
    return Rejected(["custom NTP requires at least one configured server"],
                    reason_codes=["fortios_ntp_last_server"])


def _require_impact(impact, key, undo):
    if not undo and impact != key:
        raise Rejected(["an active NTP change requires endpoint_impact naming the request key"],
                       reason_codes=["fortios_service_impact_required"])


def singleton_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    _, entries = parent(snapshot.root)
    if after.get("type", "fortiguard") == "custom" and not entries:
        raise _last_server()
    _require_impact(impact, key, undo)
    return []


def server_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if not _valid_server_id(fortios.split_nested(SERVER, key)[1]):
        raise Rejected(["the NTP server ID must be between 1 and 4294967295"], reason_codes=[VALUE_INVALID])
    host = (after or {}).get("server", "")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise Rejected(["the NTP server has an invalid IPv6 address"], reason_codes=[VALUE_INVALID]) from None
    node, entries = parent(snapshot.root)
    if node.value("type", "fortiguard") == "custom":
        if op == "delete" and len(entries) <= 1:
            raise _last_server()
        _require_impact(impact, key, undo)
    return []


def _set_lines(assign, remove):
    # Set the type first because it can affect which fields are available.
    names = sorted(assign, key=lambda name: (name != "type", name))
    values = {name: fortios._quoted(assign[name]) if name == "server" else assign[name] for name in names}
    return [f"set {name} {value}" for name, value in values.items()] + [f"unset {name}" for name in sorted(remove)]


def render_singleton(profile, op, key, assign, remove):
    return ["config " + TABLE, *_set_lines(assign, remove), "end"]


def render_server(profile, op, key, assign, remove):
    _, server_id = fortios.split_nested(SERVER, key)
    lines = [f"delete {server_id}"] if op == "delete" else [
        f"edit {server_id}", *_set_lines(assign, remove), "next"]
    return ["config " + TABLE, "config " + SECTION, *lines, "end", "end"]


def predict_server(tree, plan):
    node, _ = parent(tree)
    section = node.sub.setdefault(SECTION, l1_fortios.Node((TABLE, SECTION), 0))
    _, key = fortios.split_nested(SERVER, plan["key"])
    state = plan["predicted"]["after"]
    if state is not None:
        entry = section.entries.setdefault(key, l1_fortios.Node((TABLE, SECTION, key), 0))
        entry.attrs = {name: l1_fortios.Attr((value,), 0) for name, value in state.items()}
    else:
        section.entries.pop(key, None)
        if not section.entries:
            node.sub.pop(SECTION)


readback_command = fortios.singleton_readback_command(TABLE)


def _readback(text):
    if (not text.lstrip().startswith("config " + TABLE + "\n") or not text.rstrip().endswith("\nend")
            or "--More--" in text or fortios.cli_error("\n" + text)):
        raise _unreadable()
    try:
        root = l1_fortios.parse(text)
        if root.sub.keys() != {TABLE} or fortios._repetitions(text):
            raise _unreadable()
    except l1_fortios.ParseError:
        raise _unreadable() from None
    return parent(root)


def readback_signature(text):
    node, entries = _readback(text)
    return signature(node, entries)


def signature(node, entries):
    def attrs(item):
        return sorted((name, attr.values, attr.unset) for name, attr in item.attrs.items())
    return attrs(node), [(key, attrs(entry)) for key, entry in entries.items()]


def readback_singleton(text, plan):
    node, _ = _readback(text)
    return manage_singleton(fortios._shown_attributes(node))


def readback_server(text, plan):
    _, entries = _readback(text)
    _, key = fortios.split_nested(SERVER, plan["key"])
    node = entries.get(key)
    return None if node is None else fortios._shown_attributes(node)


def manage_singleton(attributes):
    return {name: value for name, value in attributes.items() if name not in SERVER_MODE_FIELDS}


TABLES = {
    TABLE: fortios_tables.TableHooks(
        TABLE, kind="singleton", entries=singleton_entries, prechecks=singleton_prechecks,
        render=render_singleton, readback_command=readback_command, readback_parse=readback_singleton,
        excluded=EXCLUDED, impact=True, readback_code="fortios_service_readback_unreadable", changeset_step=False,
    ),
    SERVER: fortios_tables.TableHooks(
        SERVER, kind="nested", parent=(TABLE, SECTION), entries=server_entries,
        prechecks=server_prechecks, predict=predict_server, render=render_server,
        readback_command=readback_command, readback_parse=readback_server,
        excluded=EXCLUDED, impact=True, readback_code="fortios_service_readback_unreadable", changeset_step=False,
    ),
}
