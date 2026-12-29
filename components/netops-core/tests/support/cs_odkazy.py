"""Static source and dependency checks shared by the Cisco gates. Never import the inspected tree."""

import ast
from functools import lru_cache
from hashlib import sha256
from importlib.util import resolve_name
from pathlib import Path


PREFIX = "netops_core.plugins.cs."
ROOT = Path("src/netops_core/plugins/cs")

# Retired paths stay forbidden even if the corresponding plugin file disappears.
RETIRED = {
    "netops_admin": frozenset("""
        backup_ios.py backup_nxos.py backup_xe.py cisco_accounts.py cisco_acl_objects.py cisco_bfd_profiles.py
        cisco_bgp_profiles.py cisco_capture_profiles.py cisco_edge_gateway.py cisco_endpoint_neighbors.py
        cisco_forwarding_guard.py cisco_forwarding_profiles.py cisco_identity.py cisco_igp_profiles.py
        cisco_ios_rib.py cisco_l2_access.py cisco_l2_guard.py cisco_link_profile.py cisco_maintenance.py
        cisco_management_auth.py cisco_port_auth.py cisco_port_settings.py cisco_qos_profiles.py
        cisco_restore.py cisco_route_policy.py cisco_routing.py cisco_snmp_profile.py cisco_snmp_vacm.py
        cisco_tracking_profiles.py cisco_vrf_profiles.py exec_ios.py exec_ios_vlan.py exec_nxos.py
        family_cisco_apply.py family_cisco_build_commands.py family_cisco_build_document.py
        family_cisco_build_input.py family_cisco_build_state.py family_cisco_change.py family_cisco_clear.py
        family_cisco_cli.py family_cisco_device_access.py family_cisco_dispatch.py family_cisco_operations.py
        family_cisco_prepare.py family_cisco_profile_rules.py family_cisco_recover.py family_cisco_return.py
        family_cisco_state.py family_cisco_stored.py family_cisco_undo.py family_cisco_verify.py ios.py
        ios_acl.py ios_ap_profile.py ios_cycle.py ios_port_guard.py ios_save.py ios_services.py
        iosxe_wlc_profiles.py nxos.py nxos_clear.py nxos_overlay_profiles.py nxos_vlan_usage.py
    """.split()),
    "netops_helper": frozenset("""
        cdp.py cisco_monitoring.py cisco_multicast.py cisco_system_state.py config_cisco_ios.py
        config_cisco_ios_adapter.py config_cisco_nxos_adapter.py config_cisco_projection.py
        config_cisco_xe_adapter.py family_cisco_config.py family_cisco_config_rules.py family_cisco_engine.py
        family_cisco_locate.py family_cisco_page.py family_cisco_policy.py family_cisco_proxy.py
        family_cisco_slots.py family_cisco_tables.py family_cisco_transport.py family_cisco_triage.py fhrp.py
        ios_ports.py log_cisco.py overview/cisco.py query_catalog/cisco.py route_fallback.py sanitize_cisco.py
        sanitize_cisco_mgmt.py switch_vpc.py
    """.split()),
    "netops_auditor": frozenset("""
        checks_cisco_ios.py checks_cisco_nxos.py family_cisco.py
    """.split()),
    "netops_core": frozenset("""
        c9800.py cisco_identity.py disclosure/secret_syntax_cisco.py disclosure_strict/grammars/cisco_ios.py
        disclosure_strict/grammars/cisco_nxos.py disclosure_strict/grammars/log_cisco_ios.py
        disclosure_strict/grammars/log_cisco_nxos.py disclosure_strict/tables/cisco_ios.py nxos_config.py
    """.split()),
}
OLD_PATHS = {Path("src", package, file) for package, files in RETIRED.items() for file in files}


@lru_cache(maxsize=8)
def _branches(source):
    tree = ast.parse(source)
    [lookup] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "module"]
    if [arg.arg for arg in lookup.args.args] != ["name"]:
        raise ValueError("invalid module lookup")
    [branch] = [node for node in lookup.body if isinstance(node, ast.If)]
    names = []
    while isinstance(branch, ast.If):
        match branch:
            case ast.If(test=ast.Compare(left=ast.Name(id="name"), ops=[ast.Eq()],
                                         comparators=[ast.Constant(value=str(name))]),
                        body=[ast.Import(names=[ast.alias(name=target, asname="found")])], orelse=[following]):
                if target != PREFIX + name or name in names:
                    raise ValueError("mismatched or duplicate layer")
                names.append(name)
                branch = following
            case _:
                raise ValueError("invalid layer branch")
    if (len(lookup.body) != 3 or ast.get_docstring(lookup) is None
            or ast.unparse(branch) != "raise KeyError((FAMILY, name))" or ast.unparse(lookup.body[-1]) != "return found"):
        raise ValueError("invalid module lookup result")
    # Pin the reviewed names and order independently of the files in the tree being checked.
    if len(names) != 132 or sha256(repr(names).encode()).hexdigest() != (
            "d7bfb1bd3878196111be6bfa206047e6333d0312d05f5ea0e5fa28506e957960"):
        raise ValueError("unexpected layer list")
    return frozenset(names)


def _regular(root, path, *, directory=False):
    """Check each component before descending, including dangling links."""
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        if current.is_symlink():
            raise ValueError("symlink")
        if not current.exists():
            return False
    if directory:
        if not path.is_dir():
            raise ValueError("not a directory")
    elif not path.is_file():
        raise ValueError("not a regular file")
    return True


def sources(root, paths, errors):
    # rglob omits symlinked directories, including parents of a retired source.
    for directory in sorted({path.parent for path in OLD_PATHS}):
        try:
            _regular(root.parent, root / directory, directory=True)
        except (OSError, ValueError) as error:
            errors.append(f"{directory}: unsafe directory ({error})")
    for path in paths:
        relative = path.relative_to(root)
        if relative in OLD_PATHS:
            errors.append(f"{relative}: retired Cisco path")
        try:
            if _regular(root.parent, path):
                yield path
        except (OSError, ValueError) as error:
            errors.append(f"{relative}: unsafe source ({error})")


def plugin_sources(core, layers, errors):
    """Check all files in the requested layers, including new ones and symlinked directories."""
    base = core / ROOT
    lookup = base / "__init__.py"
    try:
        # Small test fixtures may contain individual modules without a package declaration.
        names = None
        if _regular(core.parent, lookup):
            names = _branches(lookup.read_bytes())
        elif _regular(core.parent, base.parent / "__init__.py") and b'"cs"' in (base.parent / "__init__.py").read_bytes():
            errors.append(f"{ROOT}: missing Cisco module lookup")
        if not _regular(core.parent, base, directory=True):
            return []
    except (OSError, ValueError, SyntaxError) as error:
        errors.append(f"{ROOT}: invalid Cisco module lookup ({error})")
        return []

    paths = []
    found = set()

    def unreadable(error):
        errors.append(f"{ROOT}: unreadable plugin source ({error})")

    for directory, _, files in base.walk(on_error=unreadable):
        for file in sorted(files):
            path = directory / file
            relative = path.relative_to(base)
            if path.is_symlink() or (file.endswith(".py") and not path.is_file()):
                errors.append(f"{ROOT / relative}: symlink or irregular source")
            elif file.endswith(".py"):
                if file != "__init__.py":
                    found.add(".".join(relative.with_suffix("").parts))
                if relative.parts[0] in layers:
                    paths.append(path)
    if names is not None:
        for missing in sorted(names - found):
            errors.append(f"{ROOT}: missing target {missing}")
        for extra in sorted(found - names):
            errors.append(f"{ROOT}: unregistered module {extra}")
    return paths


def _definition_nodes(statement):
    """Defaults and decorators run at definition time. A module replacement matters in any scope."""
    pending = [statement]
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(node.args.defaults)
            pending.extend(value for value in node.args.kw_defaults if value is not None)
            if not isinstance(node, ast.Lambda):
                pending.extend(node.decorator_list)
                for child in node.body:
                    yield from (part for part in ast.walk(child)
                                if isinstance(part, ast.Subscript) and isinstance(part.ctx, ast.Store))
        else:
            pending.extend(ast.iter_child_nodes(node))


def check(tree, relative, errors, *, plugin=False, role=False):
    """Only deferred Cisco lookups may run in consumers. No source may replace itself."""
    layers = {"layer"}
    module_tables = {"modules"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module in ("registry", "netops_core.registry"):
                layers.update(a.asname for a in node.names if a.name == "layer" and a.asname)
            if node.module == "sys":
                module_tables.update(a.asname for a in node.names if a.name == "modules" and a.asname)
    for statement in tree.body:
        for node in _definition_nodes(statement):
            match node:
                case ast.Subscript(value=(ast.Attribute(attr="modules") | ast.Name()) as source,
                                   slice=ast.Name(id="__name__"), ctx=ast.Store()) if (
                                       isinstance(source, ast.Attribute) or source.id in module_tables):
                    permitted = {"src/netops_core/pseudonym.py": "_pseudonyms",
                                 "src/netops_core/secret_classes.py": "_classes"}
                    if not (isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Name)
                            and statement.value.id == permitted.get(str(relative))):
                        errors.append(f"{relative}:{node.lineno} module replacement")
                case ast.Call(func=func) if (getattr(func, "attr", None) == "layer"
                                              or getattr(func, "id", None) in layers):
                    family = node.args[0] if node.args else next(
                        (kw.value for kw in node.keywords if kw.arg == "family"), None)
                    if getattr(family, "attr", None) == "CISCO":
                        errors.append(f"{relative}:{node.lineno} Cisco layer called at import time")
    if not (role or plugin):
        return
    # Relative imports must stay within the same plugin, even in a nested package.
    package = ".".join(relative.parts[relative.parts.index("netops_core"):-1]) if plugin else ""
    ssh_consumers = ("read/family_cisco_engine.py", "adapter/backup_ios.py", "adapter/backup_nxos.py",
                     "adapter/backup_xe.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [item.name for item in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level and role:
                continue
            try:
                base = resolve_name("." * node.level + (node.module or ""), package)
            except ImportError:
                errors.append(f"{relative}:{node.lineno} invalid relative import")
                continue
            modules = [base + "." + item.name for item in node.names]
        else:
            continue
        for module in modules:
            if role:
                if (module + ".").startswith("netops_core.plugins."):
                    errors.append(f"{relative}:{node.lineno} forbidden plugin import: {module}")
            elif (module.partition(".")[0] in ("netops_helper", "netops_auditor", "netops_admin")
                    or module.startswith("netops_core.plugins.") and not (module + ".").startswith(PREFIX)
                    or module == "netops_core.plugins" or module.startswith("netops_core.ssh.")
                    or module == "netops_core.ssh" and not any(
                        relative == ROOT / name or relative == Path("netops-core") / ROOT / name
                        for name in ssh_consumers)):
                errors.append(f"{relative}:{node.lineno} forbidden Cisco dependency {module}")
