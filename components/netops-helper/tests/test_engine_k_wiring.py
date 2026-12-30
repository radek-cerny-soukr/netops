"""Names of the engine that came from the Core keep the values of the 1.0.23 engine (pins taken from its source)."""

import re

from netops_core import transport_read
from netops_helper import engine


def test_openssh_diagnostics_are_the_released_ones():
    assert engine._OPENSSH_STDERR_NOTICES == frozenset({
        "** WARNING: connection is not using a post-quantum key exchange algorithm.",
        '** This session may be vulnerable to "store now, decrypt later" attacks.',
        "** This session may be vulnerable to store-now decrypt-later attacks.",
        "** The server may need to be upgraded. See https://openssh.com/pq.html",
    })
    assert engine._OPENSSH_KNOWN_HOST_ADDED.pattern == (
        r"Warning: Permanently added '[^'\r\n]+' \([A-Z0-9-]+\) to the list of known hosts\.")
    assert engine._OPENSSH_KNOWN_HOST_ADDED.flags == re.compile("").flags
    assert engine._EMPTY_READ_STDERR_ERROR == "The device read returned unexpected SSH diagnostics without data"


def test_terminal_text_and_the_planned_cost_error_are_the_cores():
    assert engine._pty_body is transport_read.pty_body and engine._erase_backspaces is transport_read.erase_backspaces
    assert engine.PlannedCostExceeded is transport_read.PlannedCostExceeded
    error = engine.PlannedCostExceeded(3)
    assert (str(error), error.sent) == ("the step's reserved command budget is spent", 3)
    assert not any(name in vars(engine) for name in ("_SSH_LEGACY_PROFILES", "_SSH_LEGACY_KEX"))


def test_engine_operations_select_a_unique_helper_binding():
    """Check static calls and the engine dispatchers against the production registry."""
    import ast
    from pathlib import Path

    from netops_core.domain import Operation, Role
    from netops_helper import plugin_host

    registry = plugin_host.registry()
    source = Path(engine.__file__).parent
    parts = [source / "engine.py", *sorted(source.glob("engine_*.py")), *sorted(source.glob("family_*_engine.py")),
             *sorted(source.glob("family_*_page.py")),
             *(Path(plugin_host.cs_layer("read.family_cisco_" + part).__file__) for part in ("engine", "page")),
             # The Fortinet steps of ssh_read, triage_slb and the Wi-Fi tools call the engine from the plugin.
             *(Path(plugin_host.family_layer("fortinet", "read." + name).__file__)
               for name in ("page_fortinet", "triage_slb_run", "wifi_live"))]
    assert len(parts) > 1
    tree = ast.Module([node for path in parts for node in ast.parse(path.read_text(encoding="utf-8")).body], [])
    prefixes = {"_triage_plan": "triage_plan.", "_vdom_tables": "vdom_tables.", "_planned_ft": "planned.",
                "_fortinet_configuration": "config_read."}
    checked = set()

    def literal_name(call):
        assert call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str), (
            f"Expected a literal operation name on line {call.lineno}: {ast.unparse(call.func)}")
        return call.args[0].value

    owners = {node: function.name for function in ast.walk(tree)
              if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
              for node in ast.walk(function) if isinstance(node, ast.Call)}
    for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
        owner = owners.get(call)
        callee = ast.unparse(call.func).removeprefix("_engine.").removeprefix("engine.")
        if callee == "partial" and len(call.args) > 1 and isinstance(call.args[1], ast.Constant):
            callee = ast.unparse(call.args[0])
            call = ast.Call(func=call.args[0], args=call.args[1:], keywords=call.keywords, lineno=call.lineno)
        if callee in prefixes:
            name = prefixes[callee] + literal_name(call)
            platforms = ("fortinet",)
        elif callee in {"_ft_call", "plugin_host.plugin_call", "plugin_host.capability"}:
            if callee == "plugin_host.plugin_call" and owner in prefixes:
                assert ast.unparse(call.args[0]) == repr(prefixes[owner]) + " + name"
                assert ast.literal_eval(call.args[1]) == "fortinet"
                continue
            if callee == "plugin_host.plugin_call" and owner == "_ft_call":
                continue
            name = literal_name(call)
            profiles = call.args[2 if callee == "_ft_call" else 1:]
            platforms = ((profiles[0].value,) if profiles and isinstance(profiles[0], ast.Constant)
                         else ("fortinet", "fortiadc"))
        else:
            continue
        for profile in platforms:
            operation = Operation(Role.HELPER, registry.aliases.get(profile, profile), name)
            assert registry.select(operation).role == Role.HELPER
            checked.add((profile, name))
    assert {("fortiadc", "config.verify_identity"), ("fortinet", "wifi_reads.wifi_get"),
            ("fortinet", "triage_plan.triage_vpn_plan"), ("fortinet", "vdom_tables.vdom_scoped_table")} <= checked
    assert ("fortinet", "ssh_result.fortigate_interface_samples") in checked
    assert {("fortinet", "ssh_page.page"), ("fortiadc", "ssh_page.page")} <= checked


def test_read_policy_exports_the_same_declarations_as_the_engine():
    from netops_core.platforms import HELPER_CATALOGS
    from netops_core.read import policy
    from netops_helper import query_catalog, read_policy

    assert read_policy.normalize_platform is policy.normalize_platform
    assert read_policy.READ_QUERIES is query_catalog.READ_QUERIES
    assert read_policy.PLATFORM_MAP is HELPER_CATALOGS
