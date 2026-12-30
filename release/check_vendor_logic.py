"""Block new vendor decisions outside plugins. Only the release tools are imported.

Run with --docasne to locate unfinished moves and --konec to require their
completion. Use --odecet FILE to export disappeared rows and --uplatni FILE
to remove those exact rows. Retain empty groups until the final cleanup.
Line numbers are diagnostic only. The identity includes the enclosing symbol
and the AST of the decision (including its result), not a line budget.
"""

import argparse
import ast
from collections import defaultdict
from functools import cache
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
SOURCES = tuple(Path(f"components/netops-{role}/src") for role in ("core", "helper", "auditor", "admin"))
CORE = SOURCES[0] / "netops_core"
PLUGINS = CORE / "plugins"
LIST = Path("release/vendor-logic.json")
ASSIGNMENTS = (ast.Assign, ast.AnnAssign, ast.NamedExpr)
COLLECTIONS = (ast.Set, ast.List, ast.Tuple)


@cache
def load_boundaries():
    spec = importlib.util.spec_from_file_location("core_check_gates", ROOT / "components/netops-core/tests/support/check_gates.py")
    gates = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gates)
    return gates


def target(node):
    if isinstance(node, ast.Assign):
        return node.targets[0]
    return node.target


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def declaration(path, key):
    tree = ast.parse(path.read_bytes(), filename=str(path))
    values = [node.value for node in tree.body if isinstance(node, ASSIGNMENTS) and name(target(node)) == key]
    if len(values) != 1:
        raise ValueError(f"{path}:1: missing or repeated {key} declaration")
    return values[0]


def manifest(root):
    """Map all platform spellings (including role keys) to native package IDs."""
    plugins = root / PLUGINS
    packages = ast.literal_eval(declaration(plugins / "__init__.py", "PACKAGE_NAMES"))
    if (not isinstance(packages, (tuple, list)) or not packages
            or any(not isinstance(p, str) or not p.isidentifier() for p in packages)
            or len(set(packages)) != len(packages)):
        raise ValueError(f"{plugins}/__init__.py:1: invalid package list")
    names = {}
    for package in packages:
        family = declaration(plugins / package / "__init__.py", "FAMILY")
        if (not isinstance(family, ast.Attribute) or name(family.value) != "Family"
                or family.attr.casefold() in names):
            raise ValueError(f"{plugins}/{package}/__init__.py:{family.lineno}: invalid FAMILY")
        names[family.attr.casefold()] = names[package] = package

    path = root / CORE / "platforms.py"
    seen = set()
    for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
        if not isinstance(node, ast.Call) or name(node.func) != "Platform":
            continue
        keys = [ast.literal_eval(arg) for arg in node.args[:3]]
        if len(keys) != 3 or keys[1] not in names:
            raise ValueError(f"{path}:{node.lineno}: unknown platform family")
        package = names[keys[1]]
        seen.add(package)
        for field in node.keywords:
            if field.arg in ("aliases", "auditor_aliases"):
                aliases = ast.literal_eval(field.value)
                if not isinstance(aliases, (tuple, list)) or not all(isinstance(s, str) for s in aliases):
                    raise ValueError(f"{path}:{node.lineno}: invalid platform aliases")
                keys.extend(aliases)
            elif field.arg in ("helper", "admin", "auditor", "auditor_id", "version_format"):
                keys.append(ast.literal_eval(field.value))
        for key in keys:
            if key is None or key in ("image", "release"):
                continue
            if not isinstance(key, str) or not key or names.setdefault(key.casefold(), package) != package:
                raise ValueError(f"{path}:{node.lineno}: invalid or ambiguous platform name")
    if not seen or seen != set(packages):
        raise ValueError(f"{path}:1: incomplete platform manifest")
    return names


def normalized(node):
    # Stable across interpreter releases adding empty optional fields.
    if isinstance(node, ast.AST):
        return (type(node).__name__, tuple(
            (key, normalized(value)) for key, value in ast.iter_fields(node)
            if value is not None and value != [] and not (key == "is_lazy" and not value)
        ))
    if isinstance(node, list):
        return tuple(map(normalized, node))
    return node


class Key(NamedTuple):
    path: str
    symbol: str
    family: str
    rule: str
    fingerprint: str

    def location(self, line):
        return f"{self.path}:{line}: {self.symbol} vendor {self.rule} [{self.family}]"


# CLI verbs and wire-format signatures also occur in parsers with entirely
# generic names. Shared CLI syntax need not identify a unique manufacturer.
COMMAND = re.compile(
    r"^(?:show|diagnose|execute|display|configure|config|set(?! to | --)|unset|edit|delete(?! from )|"
    r"clear(?! command | readback )|debug|get system|"
    r"get router|get hardware|request system|run show|terminal length|no shutdown|switchport mode|"
    r"aaa authentication|aaa authorization|ip routing|ipv6 unicast-routing|service routing|"
    r"ip (?:-\S+ |address|route|link)|systemctl|journalctl)(?:[ \t]|$)", re.I)
SIGNATURES = {
    "cs": re.compile(r"current privilege|privilege level|current view|no view is active|device id:|"
                     r"privilege.{1,12}level|device.{1,10}id:|platform:.{0,80}capabilities|"
                     r"capabilities:|port id \(|trans[- ]bridge|cvta phone|%parser-|cdp neighbors", re.I),
    "ft": re.compile(r"accprofile|access-profile|is-system-admin|command fail|unknown action|"
                     r"command parse error|full-configuration|switch-controller|fortilink|forti(?:gate|ap|wifi)-|"
                     r"fortiap\|fap|super_admin|prof_admin|global\+vdom|version:.*build|\\bENC|^\^\\s\*set\\s"),
    "xt": re.compile(r"configure\[.*(?:account|snmp)|user ran:|BDORSTWr|this user does not have permissions|"
                     r"method is not implemented on this platform|running-configuration-only", re.I),
    "ru": re.compile(r"rkscli:|passphrase\[.*=|ruckus wireless", re.I),
}
# Vendor-specific fields and prefixes used in stored plans and parsed output.
FIELDS = {
    "restore_point_fields": "xt", "vlan_detail": "xt", "pair_transactions": "xt",
    "protected_groups": "ft", "address_networks": "ft", "dhcp_networks": "ft",
    "vlan_tags": "xt", "port_vlans": "xt", "dangling_reference": "ft", "schema_reference": "ft",
    "c9800": "cs", "cdp": "cs", "vpc": "cs", "forti": "ft", "vdom": "ft", "zoneflex": "ru",
}
# The following parser and policy entry points can use entirely neutral
# vocabulary. Guard their implementations and the remaining obsolete exports.
ENTRY_POINTS = {
    "ft": {"_fortios_read_only_refused_queries", "_replace_forti_enc", "_forti_enc", "_forti_enc_value",
           "fortios_write", "fortios_check", "fortios_oneshot_write", "_fortios_profile", "fortiadc_write",
           "fortiadc_check", "_require_vdom", "_fortinet_password"},
    "xt": {"exos_restore_points", "record_exos_restore_point", "join_interfaces"},
    "cs": {"vpc_compare", "cdp_capabilities", "_cisco_inventory_valid", "_cisco_transition_valid"},
    "ru": {"_pty_read"},
}
EXPORTS = {
    "ft": {"fortiadc_probe", "SWITCH_INFO", "fortiadc_counter_actions", "fortiadc_admin_session_scope",
           "fortiadc_healthcheck", "fortios_text", "SAFE_FORTIADC_OBJECT_VALUE"},
    "cs": {"CISCO_OPT_IN", "IOS_FORWARDING_TABLES", "NXOS_LOOKUPS", "NXOS_SCOPED_TABLES", "cisco_lldp",
           "route_ios", "route_nxos", "_ios_acl_rows", "parse_nxos_forwarding", "parse_nxos_qos_hardware",
           "nxos_overlay_diagnostics", "ios_security_diagnostic", "ios_qos_nat_vpn_diagnostics", "ios_xe_qfp_diagnostic"},
    "ju": {"JUNOS_ENCRYPTED_VALUE", "JUNOS_SAFEGUARD_SECONDS", "JUNOS_MIN_CONFIRM_MARGIN_SECONDS"},
}
# Qualify neutral names to avoid capturing unrelated functions such as
# "names" or "tags" in other modules.
NAMED_IMPLEMENTATIONS = {
    "privileges": {"_refusal": "ft", "_fields": "ft"},
    "switch_accounts": {"names": "cs"},
    "capture": {"cli_rows": "ft/ru"},
    "ip_interfaces": {"tags": "xt", "link_addresses": "lx"},
    "locate_wifi": {"controllers": "ft"},
    "port_errors": {"_metadata": "ju/xt"},
    "credential_attributes": {"forti_context": "ft"},
    "derived_strict": {"consistency": "cs"},
    "embedded_credentials": {"_wtp_128_length_password_capability": "ft", "SnmpSections": "ft"},
    "platforms": {"version_record": "ft"},
    "wifi": {"classify_logdesc": "ft"},
}
NAMED_TABLES = {
    "platforms": {"VERSION_RECORD": "ft"},
}
DISPLAY = re.compile(r"(?:^|_)(?:help|description|message|example|support|supported|labels|names|display)(?:_|$)"
                     r"|^(?:BUILDS|PREDECESSOR_PROFILES|REASON_CODES|MAINTENANCE_EVIDENCE)$", re.I)
MESSAGE = {"print", "error", "warning", "info", "debug", "exception", "add_argument", "add_parser"}


def literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal(node.left), literal(node.right)
        if left and right:
            return left + right
    return ""


def bindings(tree):
    """Simple local names, including chains and collections declared later."""
    aliases = {}
    for node in tree.body:
        if isinstance(node, ASSIGNMENTS) and node.value is not None:
            for key in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(key, ast.Name):
                    aliases[key.id] = node.value
    return aliases


def passive(node):
    """Data in a support table, as opposed to a callable or a command."""
    if isinstance(node, ast.Constant):
        return not COMMAND.match(literal(node).lstrip())
    if isinstance(node, ast.Name):
        return node.id.isupper()
    if isinstance(node, (*COLLECTIONS, ast.Dict)):
        return all(passive(n) for n in ast.iter_child_nodes(node) if not isinstance(n, ast.Load))
    return False


def forwards(node):
    """A single call to a registry operation, possibly via a loaded layer."""
    body = [stmt for stmt in node.body if not isinstance(stmt, (ast.Import, ast.ImportFrom))]
    if body and isinstance(body[0], ast.Expr) and literal(body[0].value):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return) or not isinstance(body[0].value, ast.Call):
        return False
    func = body[0].value.func
    return any(name(part) in {"registry", "plugin_host", "plugin_call", "layer"} for part in ast.walk(func))


class Scanner(ast.NodeVisitor):
    def __init__(self, path, names, found):
        self.path = path.as_posix()
        self.names = names
        self.found = found
        self.scope = []
        self.stack = []
        self.aliases = {}
        self.recorded = set()
        self.module = path.stem
        self.file_family = names.get(path.stem.split("_")[1], "unknown") if path.stem.startswith("family_") else None

    def record(self, node, rule, families, line=None):
        if not families or (node, rule) in self.recorded:
            return
        self.recorded.add((node, rule))
        # A local alias can change from one OS to another of the same family.
        used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in self.aliases}
        aliases = []
        for key in sorted(used):
            value = self.aliases[key]
            seen = set()
            while isinstance(value, ast.Name) and value.id in self.aliases and value.id not in seen:
                seen.add(value.id)
                value = self.aliases[value.id]
            if literal(value).casefold() in self.names:
                aliases.append((key, literal(value)))
        digest = hashlib.sha256(repr((normalized(node), aliases)).encode()).hexdigest()
        scope = self.scope
        if not scope:
            assignment = next((p for p in (node, *reversed(self.stack)) if isinstance(p, ASSIGNMENTS)), None)
            if assignment and name(target(assignment)):
                scope = [name(target(assignment))]
        key = Key(self.path, ".".join(scope) or "<module>", "/".join(sorted(families)), rule, digest)
        self.found[key].append(line or getattr(node, "lineno", 1))

    def tokens(self, value):
        value = value.casefold()
        if value in self.names:
            return {self.names[value]}
        if value in FIELDS:
            return {FIELDS[value]}
        if not value or not re.fullmatch(r"[a-z0-9._-]+", value):
            return set()
        result = {family for part in re.split("[._-]", value) if len(part) >= 3
                  if (family := self.names.get(part) or FIELDS.get(part))}
        if "fabric_engine" in value:
            result.add("xt")
        return result

    def families(self, node, seen=()):
        """Follow values, never descend into arbitrary calls such as registry.layer."""
        if isinstance(node, ast.Name):
            key = node.id
            if key in self.aliases and key not in seen:
                resolved = self.families(self.aliases[key], (*seen, key))
                if resolved:
                    return resolved
            return self.tokens(key) if len(key) > 2 else set()
        if isinstance(node, ast.Attribute):
            owner = node.value
            if isinstance(owner, ast.Call):
                layer = name(owner.func)
                if layer.endswith("_layer") and layer[:-6] in self.names:
                    return {self.names[layer[:-6]]}
                return self.tokens(node.attr) | self.tokens(layer)
            return self.tokens(node.attr) | self.tokens(name(owner))
        if isinstance(node, ast.Constant):
            return self.tokens(literal(node))
        if isinstance(node, ast.Call):
            if name(node.func) in ("set", "frozenset", "tuple", "list", "Family", "normalize", "get",
                                   "startswith", "endswith", "is_platform", "is_family"):
                return set().union(*(self.families(arg, seen) for arg in node.args))
            if name(node.func) in ("clear_kinds", "bgp_count", "_ruckus_relay_update", "_ruckus_relay_missing"):
                return self.families(node.func, seen) | set().union(*(self.families(a, seen) for a in node.args))
            return set()
        if isinstance(node, ast.BinOp) and literal(node) in self.names:
            return {self.names[literal(node)]}
        if isinstance(node, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Subscript, ast.Starred,
                             ast.pattern, *COLLECTIONS)):
            return set().union(*(self.families(n, seen) for n in ast.iter_child_nodes(node)))
        return set()

    def display(self, *, message=False):
        for parent in reversed(self.stack):
            if isinstance(parent, ast.Raise):
                return True
            if isinstance(parent, ast.Call) and name(parent.func) in MESSAGE:
                return True
            if isinstance(parent, ast.keyword) and parent.arg in ("help", "description", "message", "title", "epilog"):
                return True
            if isinstance(parent, ASSIGNMENTS):
                field = name(target(parent))
                if message:
                    return field.lower().endswith(("message", "description", "help"))
                return bool(DISPLAY.search(field))
            if isinstance(parent, ast.Return):
                return bool(not message and self.scope and DISPLAY.search(self.scope[-1]))
            if isinstance(parent, ast.stmt):
                return False
        return False

    def visit_Module(self, node):
        self.aliases = bindings(node)
        if self.file_family:
            # The filename is itself a finding, even for an empty module.
            # Review definitions separately so a move can remove just its row.
            self.record(ast.Constant(value=self.module), "family-file", {self.file_family})
        self.generic_visit(node)

    def visit_scope(self, node):
        previous = self.aliases
        self.aliases = {**previous, **bindings(node)}
        self.scope.append(node.name)
        family = NAMED_IMPLEMENTATIONS.get(self.module, {}).get(node.name)
        if family and (isinstance(node, ast.ClassDef) or not forwards(node)):
            self.record(node, "implementation", family.split("/"))
        if self.file_family and len(self.scope) == 1:
            self.record(node, "family-definition", {self.file_family})
        elif node.name == "views" and self.module == "scoped_fortios":
            self.record(node, "legacy-export", {"ft"})
        else:
            for family, symbols in ENTRY_POINTS.items():
                if node.name in symbols and (node.name.startswith("_cisco_") or not forwards(node)):
                    self.record(node, "implementation", {family})
        self.generic_visit(node)
        self.scope.pop()
        self.aliases = previous

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = visit_scope

    def generic_visit(self, node):
        self.stack.append(node)
        super().generic_visit(node)
        self.stack.pop()

    def visit_BoolOp(self, node):
        expression = node
        for parent in reversed(self.stack):
            if not isinstance(parent, ast.UnaryOp):
                break
            expression = parent
        in_test = isinstance(parent, (ast.If, ast.IfExp, ast.While)) and parent.test is expression
        if not in_test and not isinstance(parent, ast.BoolOp) and not self.display():
            if (parent, "flag") not in self.recorded:
                self.record(expression, "boolean", self.families(expression))
        self.generic_visit(node)

    def visit_Compare(self, node):
        for parent in reversed(self.stack):
            if isinstance(parent, (ast.If, ast.IfExp, ast.While)):
                self.generic_visit(node)
                return
            if not isinstance(parent, (ast.BoolOp, ast.UnaryOp)):
                break
        self.record(node, "comparison", self.families(node))
        self.generic_visit(node)

    def visit_If(self, node):
        families = self.families(node.test)
        line = node.lineno
        if families and isinstance(node.test, ast.BoolOp):
            line = next(part.lineno for part in node.test.values if self.families(part))
        if isinstance(node, ast.IfExp):
            families |= self.families(node.body) | self.families(node.orelse)
        if self.scope and self.scope[-1] == "admin_fortios_maintenance" and isinstance(node.test, ast.Compare):
            if name(node.test.left) == "action":
                families.add("ft")
        if self.scope and self.scope[-1] == "_fabric_engine_pair" and isinstance(node, ast.IfExp):
            families.add("xt")
        if isinstance(node, ast.IfExp) and isinstance(node.orelse, ast.Dict):
            if any(literal(k) == "rollback_evidence" for k in node.orelse.keys):
                families.add("xt")
        self.record(node, "condition", families, line)
        self.generic_visit(node)

    visit_IfExp = visit_While = visit_If

    def visit_Match(self, node):
        for case in node.cases:
            self.record(ast.Match(subject=node.subject, cases=[case]), "match", self.families(case.pattern),
                        case.pattern.lineno)
        self.generic_visit(node)

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if key is None:
                continue
            families = self.families(key) or self.families(value)
            if families and not (self.display() and passive(value)):
                self.record(ast.Dict(keys=[key], values=[value]), "mapping", families, key.lineno)
        self.generic_visit(node)

    def platform(self, node):
        """A platform spelling or alias, excluding ordinary data fields."""
        seen = set()
        while isinstance(node, ast.Name) and node.id in self.aliases and node.id not in seen:
            seen.add(node.id)
            node = self.aliases[node.id]
        value = literal(node) or name(node)
        if len(value) > 2 or literal(node):
            return self.names.get(value.casefold())
        return None

    def visit_Subscript(self, node):
        if isinstance(node.ctx, ast.Store):
            self.record(self.stack[-1], "mapping", self.families(node.slice))
        elif isinstance(node.ctx, ast.Load) and (family := self.platform(node.slice)):
            self.record(node, "lookup", {family})
        elif isinstance(node.ctx, ast.Del):
            self.record(node, "delete", self.families(node.slice))
        self.generic_visit(node)

    def visit_Set(self, node):
        if not isinstance(self.stack[-1], (ast.Compare, *ASSIGNMENTS)) and not self.display():
            families = self.families(node)
            if families:
                line = next((item.lineno for item in node.elts if self.tokens(literal(item))), node.lineno)
                self.record(node, "set", families, line)
        self.generic_visit(node)

    def visit_Tuple(self, node):
        # The manifest declares platform spellings, including passive aliases.
        parent = self.stack[-1]
        aliases = (isinstance(parent, ast.keyword) and parent.arg in ("aliases", "auditor_aliases")
                   and isinstance(self.stack[-2], ast.Call) and name(self.stack[-2].func) == "Platform")
        if (not aliases and isinstance(node.ctx, ast.Load) and not isinstance(self.stack[-1], (ast.Compare, *ASSIGNMENTS))
                and not self.display()):
            # A row inside a larger table is a decision in its own right.
            families = {family for item in node.elts if (family := self.platform(item))}
            if self.module == "classes" and self.scope == ["_rules"]:
                for item in node.elts:
                    families.update(self.tokens(literal(item)))
            if families:
                self.record(node, "collection", families, node.elts[0].lineno)
        self.generic_visit(node)

    visit_List = visit_Tuple

    def visit_Call(self, node):
        func = name(node.func)
        if func in ("compile", "match", "search", "fullmatch", "findall", "finditer") and node.args:
            pattern = literal(node.args[0]).casefold()
            if pattern:
                words = re.findall(r"[a-z][a-z0-9_-]{2,}", pattern)
                families = {self.names[word] for word in words if word in self.names}
                self.record(node, "recognizer", families)
        if func in ("dict", "update"):
            for item in node.keywords:
                if item.arg and not (self.display() and passive(item.value)):
                    families = {self.names[item.arg]} if item.arg in self.names else self.tokens(literal(item.value))
                    self.record(item, "mapping", families)
        if func == "_extreme" and node.args and name(node.args[0]) == "profile":
            self.record(node, "selector", {"xt"})
        if func in ("set", "frozenset") and not isinstance(self.stack[-1], ASSIGNMENTS) and not self.display():
            self.record(node, "set", self.families(node))
        if func in ("startswith", "endswith", "is_platform", "is_family", "fromkeys", "setdefault",
                    "require_platform", "check_platform", "allows", "authorize", "require_family"):
            self.record(node, "selector", set().union(*(self.families(arg) for arg in node.args)))
        self.generic_visit(node)

    def visit_Assign(self, node):
        field = name(target(node))
        value = node.value
        if isinstance(target(node), ast.Name) and value is not None:
            self.aliases[field] = value
        family = NAMED_TABLES.get(self.module, {}).get(field)
        if family:
            self.record(node, "table", family.split("/"))
        if self.module == "proxy" and field == "_canonical_fortios_interface":
            self.record(node, "legacy-export", {"ft"})
        for family, symbols in EXPORTS.items():
            if field in symbols:
                self.record(node, "legacy-export", {family})
        if not DISPLAY.search(field):
            if isinstance(value, (ast.Compare, ast.BoolOp, ast.UnaryOp)):
                self.record(node, "flag", self.tokens(field))
            if isinstance(value, COLLECTIONS) or isinstance(value, ast.Call) and name(value.func) in ("frozenset", "set"):
                self.record(node, "collection", self.families(value))
            if field.isupper() and isinstance(value, (*COLLECTIONS, ast.Dict, ast.BinOp, ast.Constant, ast.Call)):
                prose = isinstance(value, ast.Constant) and " " in literal(value) and not re.search(r"[\\^[({]", literal(value))
                if not prose and (not isinstance(value, ast.Call) or name(value.func) in ("compile", "frozenset", "set", "replace")):
                    self.record(node, "field", self.tokens(field))
        self.generic_visit(node)

    visit_AnnAssign = visit_NamedExpr = visit_Assign

    def visit_BinOp(self, node):
        # A constant expression can split a verb or recognition pattern.
        text = literal(node)
        if text:
            self.check_text(node, text)
        else:
            self.generic_visit(node)

    def visit_Constant(self, node):
        if not isinstance(node.value, (str, bytes)) or isinstance(self.stack[-1], ast.Expr):
            return
        text = node.value if isinstance(node.value, str) else node.value.decode("ascii", "ignore")
        self.check_text(node, text)

    def check_text(self, node, text):
        if not text or self.display(message=True):
            return
        parent = self.stack[-1]
        if isinstance(parent, ast.JoinedStr) and parent.values[0] != node:
            return
        if self.module == "classes" and isinstance(parent, ast.Call) and name(parent.func) == "_s" and "{secret}" in text:
            return  # Synthetic examples in the disclosure taxonomy.
        if isinstance(parent, (ast.Dict, *COLLECTIONS)):
            parent = node
        families = {family for family, pattern in SIGNATURES.items() if pattern.search(text)}
        if (COMMAND.match(text.lstrip()) and (len(text.split()) > 1 or text.endswith(" ")
                                             or text == "show" and isinstance(parent, ast.Return))):
            self.record(parent, "command", families or {self.file_family or "cli"}, node.lineno)
        elif families:
            self.record(parent, "recognizer", families, node.lineno)


def scan(root, names, *, components_checked=False):
    found = defaultdict(list)
    gates = load_boundaries()
    for source in (*SOURCES, Path("src/netops")):
        base = root / source
        if not base.is_dir():
            raise ValueError(f"{source}:1: missing source directory")
        for path in sorted(base.rglob("*.py")):
            relative = path.relative_to(root)
            if relative.is_relative_to(PLUGINS):
                continue
            tree = ast.parse(path.read_bytes(), filename=str(relative))
            scanner = Scanner(relative, names, found)
            # The source gate already checks component imports. Reuse its resolver
            # for the top-level package and for standalone runs of this script.
            if not components_checked or source not in SOURCES:
                module_path = path.relative_to(base if source in SOURCES else root / "src")
                module = gates._module(module_path)
                if module != "netops_core.registry":
                    for node, imported in gates._imports(tree, module, ".".join(module_path.parent.parts)):
                        if imported and gates._plugin_reference(imported):
                            scanner.record(node, "plugin-import", {"plugins"})
            scanner.visit(tree)
    return found


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in vendor exceptions")
    return result


def compact(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def render(groups):
    # Keep both boundary lines even after removing a group's last rule.
    blocks = []
    for path, rows in groups.items():
        body = ",\n".join("    " + compact(row) for row in rows)
        blocks.append(f"  {compact(path)}: [\n" + (body + "\n" if body else "") + "  ]")
    return "{\n" + ",\n".join(blocks) + "\n}\n"


def read_groups(root):
    groups = json.loads((root / LIST).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(groups, dict) or list(groups) != sorted(groups):
        raise ValueError(f"{LIST}:1: expected an ordered object of vendor exceptions by path")
    for path, rows in groups.items():
        if not path.strip() or not isinstance(rows, list):
            raise ValueError(f"{LIST}:1: invalid vendor exception group")
    return groups


def validate(row, location):
    fields = set(Key._fields) | {"line", "count", "reason", "status"}
    if isinstance(row, dict) and row.get("status") == "dočasná":
        fields.add("step")
    if (not isinstance(row, dict) or set(row) != fields
            or any(type(row[k]) is not int or row[k] < 1 for k in ("line", "count"))
            or any(not isinstance(row[k], str) or not row[k].strip() for k in fields - {"line", "count"})
            or row["status"] not in ("trvalá", "dočasná")
            or not re.fullmatch(r"[a-f0-9]{64}", row["fingerprint"])
            or "step" in row and not re.fullmatch(r"[ADX]?[0-9]{2}", row["step"])):
        raise ValueError(f"{location}: invalid vendor exception")
    return Key(*(row[k] for k in Key._fields))


def index_rows(groups):
    result = {}
    for path, rows in groups.items():
        for number, item in enumerate(rows, 1):
            if not isinstance(item, dict) or "path" in item:
                raise ValueError(f"{LIST}: invalid vendor exception in {path}")
            row = {"path": path, **item}
            key = validate(row, f"{LIST}: {path} entry {number}")
            if key in result:
                raise ValueError(f"{key.location(row['line'])}: duplicate vendor exception")
            result[key] = row
    if list(result) != sorted(result):
        raise ValueError(f"{LIST}:1: vendor exceptions out of order")
    return result


def reviewed(root):
    return index_rows(read_groups(root))


def export_removed(root, destination):
    expected = reviewed(root)
    found = scan(root, manifest(root))
    removed = [compact(row) for key, row in expected.items() if key not in found]
    destination.write_text("".join(line + "\n" for line in removed), encoding="utf-8")
    return len(removed)


def apply_removed(root, source):
    groups = read_groups(root)
    expected = index_rows(groups)
    lines = source.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, 1):
        row = json.loads(line, object_pairs_hook=unique_object)
        key = validate(row, f"{source}:{number}")
        if expected.pop(key, None) != row:
            return [f"{source}:{number}: no exact vendor exception for {key.location(row['line'])}"]
    if lines:
        remaining = {path: [] for path in groups}
        for row in expected.values():
            remaining[row["path"]].append({k: v for k, v in row.items() if k != "path"})
        (root / LIST).write_text(render(remaining), encoding="utf-8")
    return []


def compare(found, expected, *, final=False):
    errors = []
    for key in sorted(found.keys() | expected.keys()):
        lines = found.get(key, [])
        row = expected.get(key)
        if not row:
            item = dict(key._asdict(), count=len(lines), line=lines[0])
            del item["path"]
            errors.append(f"{key.location(lines[0])}: new or changed vendor logic: {compact(item)}")
        elif not lines:
            errors.append(f"{key.location(row['line'])}: stale exception ({row['reason']})")
        elif len(lines) != row["count"]:
            errors.append(f"{key.location(lines[-1])}: expected {row['count']} occurrences, found {len(lines)}")
        elif final and row["status"] == "dočasná":
            errors.append(f"{key.location(lines[0])}: temporary exception, step {row['step']}")
    return errors


def check(root, *, components_checked=False, final=False, temporary=False):
    if not (root / LIST).is_file():
        return [f"{LIST}:1: missing vendor exception list"]
    groups = read_groups(root)
    expected = index_rows(groups)
    found = scan(root, manifest(root), components_checked=components_checked)
    if temporary:
        pending = defaultdict(list)
        for key, row in expected.items():
            if row["status"] == "dočasná":
                lines = found.get(key, [row["line"]])
                pending[key.path].append((lines[0], row["step"], key.symbol, key.family, key.rule, row["count"]))
        for path, entries in sorted(pending.items()):
            print(path)
            for line, step, symbol, family, rule, count in sorted(entries):
                print(f"  {line} step {step} {symbol} [{family}] {rule} x{count}")
    errors = compare(found, expected, final=final)
    if final:
        errors.extend(f"{LIST}: empty vendor exception group: {path}" for path, rows in groups.items() if not rows)
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--docasne", action="store_true", help="list temporary exceptions by file")
    parser.add_argument("--konec", action="store_true", help="fail if any temporary exceptions remain")
    changes = parser.add_mutually_exclusive_group()
    changes.add_argument("--odecet", type=Path, metavar="FILE", help="export vanished exceptions as JSON lines")
    changes.add_argument("--uplatni", type=Path, metavar="FILE", help="remove exact exceptions from a JSON lines file")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if (args.odecet or args.uplatni) and (args.konec or args.docasne):
        parser.error("cannot combine exception transfers with checks")
    if args.odecet:
        if args.odecet.resolve() == (root / LIST).resolve():
            parser.error("cannot overwrite the vendor exception list")
        print(f"removed_exceptions={export_removed(root, args.odecet)}")
        return 0
    if args.uplatni:
        errors = apply_removed(root, args.uplatni)
    else:
        errors = check(root, final=args.konec, temporary=args.docasne)
    for error in errors:
        print(error)
    print("vendor_logic=" + ("FAIL" if errors else "PASS"))
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
