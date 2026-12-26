"""FortiOS profile snapshot prediction after one planned step."""
from __future__ import annotations

from netops_core.host import AdminHost

from ..identity import fortios as l1_fortios
from . import fortios, fortios_tables, fortios_write_scope


def fortios_text(node, indent=""):
    lines = []
    for name, attr in node.attrs.items():
        if attr.unset:
            lines.append(indent + "unset " + name)
        else:
            values = " ".join('"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
                              for value in attr.values)
            lines.append(indent + "set " + name + (" " + values if values else ""))
    for name, section in node.sub.items():
        lines += [indent + "config " + name] + fortios_text(section, indent + "    ") + [indent + "end"]
    for name, entry in node.entries.items():
        lines += [indent + 'edit "' + name.replace("\\", "\\\\").replace('"', '\\"') + '"']
        lines += fortios_text(entry, indent + "    ") + [indent + "next"]
    return lines


def snapshot_after(text, plan, *, host: AdminHost):
    state = plan["predicted"]["after"]
    key, table = plan["key"], plan["table"]
    vdom = plan.get("vdom")
    snapshot = fortios.load(text, plan["firmware"], requests=host.request, vdom=vdom)
    header = text.splitlines()[0]
    if vdom is not None:
        header += "\n" + fortios_write_scope.MARKER + vdom
    tree = fortios.own_tree(snapshot.root)
    if fortios.rename_plan(plan):
        fortios.predict_rename(tree, plan["predicted"]["before"][fortios.RENAME], state[fortios.RENAME])
        return header + "\n" + "\n".join(fortios_text(tree)) + "\n"
    registered = fortios_tables.hooks(table)
    singleton = registered is not None and registered.kind == "singleton"
    if registered is not None and registered.predict is not None:
        registered.predict(tree, plan)
        return header + "\n" + "\n".join(fortios_text(tree)) + "\n"
    if singleton:
        # the section of a singleton holds the attributes itself (key "-"), as rest_digest and readback; a
        # singleton the whole show omits at its defaults gets its section for the change from the defaults
        section = tree.section(table)
        if section is None and registered.omitted_at_defaults:
            section = tree.sub.setdefault(table, l1_fortios.Node((table,), 0))
    elif table in fortios.NESTED:
        parent_table, child_table = fortios.NESTED[table]
        parent_key, key = fortios.split_nested(table, key)
        parent = tree.section(parent_table).entries[parent_key]
        section = parent.sub.setdefault(child_table, l1_fortios.Node((parent_table, parent_key, child_table), 0))
    elif table in fortios.SWITCH_PORT_TABLES:
        serial, key = key.split(":")
        section = tree.section(fortios.MANAGED_SWITCH).entries[serial].section("ports")
    elif table in (fortios.GROUP_TABLE, fortios.POLICY_TABLE, fortios.PHASE2_TABLE, *fortios.NAT_TABLES) or registered:
        section = tree.sub.setdefault(table, l1_fortios.Node((table,), 0))
    else:
        section = tree.section(table)
    if state is None:
        section.entries.pop(key, None)
        if table in (fortios.GROUP_TABLE, *fortios.NAT_TABLES) and not (section.entries or section.attrs or section.sub):
            tree.sub.pop(table)
        elif table in fortios.NESTED and not (section.entries or section.attrs or section.sub):
            parent.sub.pop(fortios.NESTED[table][1], None)
    elif plan["op"] != "move":
        entry = section if singleton else section.entries.setdefault(key, l1_fortios.Node((table, key), 0))
        profile = host.profiles.find_profile("fortios", table, plan["firmware"])
        for name in profile.attributes:
            entry.attrs.pop(name, None)
        for name, value in state.items():
            if table == fortios.POLICY_TABLE and name == "uuid":
                entry.attrs[name] = l1_fortios.Attr((value,), 0)
                continue
            if name not in profile.attributes:
                continue
            attribute = profile.attributes[name]
            tokens = (value,) if attribute.type == "text" else tuple(host.request.list_items(attribute, value, profile.platform))
            entry.attrs[name] = l1_fortios.Attr(tokens, 0)
        if singleton and registered.omitted_at_defaults and not (entry.attrs or entry.sub or entry.entries):
            # back at the defaults, the whole show omits the section again
            tree.sub.pop(table, None)
    if "policy_order" in plan:
        section.entries = {item: section.entries[item] for item in plan["policy_order"]["after"]}
    return header + "\n" + "\n".join(fortios_text(tree)) + "\n"
