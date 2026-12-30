"""FortiOS schema identity, measured contexts and configuration domains."""

from netops_core.domain_schema import SchemaError

SCOPES = ("global", "vdom", "global+vdom", None)


def require_platform(platform):
    if platform != "fortios":
        raise SchemaError("this schema runtime requires FortiOS")


def measured_context(value):
    return (isinstance(value, str) and value.isprintable() and
            (value == "global" or value.startswith("vdom:") and 1 <= len(value[5:].encode("utf-8")) <= 128))


def context_matches_scope(config, path, context):
    expected = "global" if context == "global" else "vdom"
    words = path.split(" ")
    for index in range(1, len(words) + 1):
        node = config.get(" ".join(words[:index]))
        if not isinstance(node, dict) or "scope" not in node:
            continue
        scope = node["scope"]
        if not isinstance(scope, str) or expected not in scope.split("+"):
            return False
    return True


def scope(config, chain):
    domains = {"global", "vdom"}
    measured = False
    for parent in chain:
        node = config[parent]
        if "scope" not in node:
            continue
        measured = True
        value = node["scope"]
        if value is None:
            return None
        domains &= {"global", "vdom"} if value == "global+vdom" else {value}
    if not measured or not domains:
        return None
    return "global+vdom" if len(domains) == 2 else next(iter(domains))


def roots(tree):
    """Visit the implicit root first, then global and the named VDOMs."""
    yield tree, "root"
    global_node = tree.section("global")
    if global_node is not None:
        yield global_node, None
    vdom_node = tree.section("vdom")
    if vdom_node is not None:
        for name, node in sorted(vdom_node.entries.items()):
            yield node, name


def is_scope_container(prefix, name):
    return not prefix and name in ("global", "vdom")


def instance_scope(node_scope, inherited):
    return None if node_scope == "global" else inherited
