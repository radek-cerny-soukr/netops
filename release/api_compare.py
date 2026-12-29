#!/usr/bin/env python3
"""Compare the MCP API of the previous release with a tree and list the documentation that names the changes.

Two sources of the API:

source (default)  Compare trusted source trees. Read the tool, prompt and server declarations statically:
                  every ``@mcp.tool`` of the Helper, Auditor and Admin servers (name, description, the
                  parameters with their annotations, defaults and the module-level types they use, the return type
                  and the decorator options), the Helper proxy's ``target_scope`` tool and the schema filter of the
                  Helper bridge, the Helper prompts (only while the gateway registers them), the registrations made
                  outside decorators (``add_tool``, ``add_middleware``, ``register`` and similar calls of the
                  gateway, the worker, the prompts and the servers, with their enclosing conditions), the gateway
                  instructions and the pinned FastMCP/MCP versions that produce the capabilities. The slot tools
                  of a server (SLOT_TOOLS, registered only with their implementation, as the Admin changeset tools
                  of 1.0.14) count as tools exactly when the tree holds their implementation file; the calls of
                  their registrar (SLOT_REGISTRARS) are not a registration change. A schema produced
                  by a dependency is not visible here. Reason codes of the product (including Auditor snapshot
                  integrity reasons) are listed for the text review.
                  By default, run each tree's Helper catalogue in a separate interpreter and verify the full
                  read_query_catalog response against the declaration. Use --no-check-catalog for a static
                  comparison of untrusted or incomplete trees. Source snapshots omit the catalogue.
captures          two complete verify_state MCP captures (``initialize`` with capabilities, ``tools/list`` without
                  a continuation cursor and, when the server offers prompts, ``prompts/list``). Pass both files to
                  ``--captures BEFORE AFTER`` to compare the exact served definitions, capabilities and instructions.

The result lists added, removed and changed tools, prompts, server objects and reason codes; for each the README,
docs and component docs lines that name it (for the one text review at the freeze, DK5), and the comparison with
the reviewed declaration release/acceptance/api-changes-<from>-<to>.json of the target tree. A change of a tool,
prompt, registration or (in the captures) of the served capabilities or instructions without a declaration is a
FAIL; reason code changes, and declared codes without such a change, are listed for the text review (INFO).
Until the freeze the tool reports (rc 0), with --enforce a FAIL gives rc 1; rc 2 = bad input.
"""
import argparse
import ast
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import api_changes  # noqa: E402
from git_tree import Tree, git, previous_version, release_tags, version_key  # noqa: E402

SERVERS = (("helper", "components/netops-helper/src/netops_helper/server.py"),
           ("auditor", "components/netops-auditor/src/netops_auditor/mcp_server.py"),
           ("admin", "components/netops-admin/src/netops_admin/mcp_server.py"))
PROXY = "components/netops-helper/src/netops_helper/proxy.py"
HELPER = "components/netops-helper/src/netops_helper"
CORE = "components/netops-core/src/netops_core"
CATALOG = "read_query_catalog"
WORKER = "src/netops/worker.py"
PROMPTS = "src/netops/prompts.py"
GATEWAY = "src/netops/gateway.py"
LOCK = "requirements.lock"
SNAPSHOT_SCHEMA = "netops-api-source/3"
PROMPT_PREFIX = "prompt:"
REASON_PREFIX = "reason:"
REGISTRATION_PREFIX = "mcp:registration:"
CAPABILITIES = "mcp:capabilities"
INSTRUCTIONS = "mcp:instructions"
HELPER_BRIDGE = "helper:bridge"
# Calls that register or remove MCP objects or change what the server serves, outside the @mcp.tool decorators.
REGISTRATION_CALLS = ("add_tool", "add_prompt", "add_resource", "add_resource_template", "add_template",
                      "add_middleware", "mount", "import_server", "remove_tool", "remove_prompt", "tool", "prompt",
                      "resource", "list_tools", "register")
REGISTRATION_SOURCES = (("gateway", GATEWAY), ("worker", WORKER), ("prompts", PROMPTS), ("proxy", PROXY)) + SERVERS
PRODUCT_SOURCES = ("src/netops", "components")
REASON_KEYS = ("reason_codes", "reason_code", "reason", "integrity_reason")
REASON_CODE = re.compile(r"^[a-z][a-z0-9_]*[a-z0-9]$")
PINS = ("fastmcp", "mcp")
DOC_PATTERNS = (re.compile(r"^README\.md$"), re.compile(r"^docs/.+\.md$"),
                re.compile(r"^components/[^/]+/README\.md$"), re.compile(r"^components/[^/]+/docs/.+\.md$"))
# History documents describe earlier releases; the text review covers the current documentation.
DOC_HISTORY = ("docs/changelog-archive.md", "docs/release-history.md")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _dump(node):
    return ast.dump(node, include_attributes=False)


def _docstring_free(function):
    body = function.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return _dump(ast.Module(body=body, type_ignores=[])) + _dump(function.args)


def _assignments(module):
    found = {}
    for node in module.body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        for target in targets:
            if isinstance(target, ast.Name):
                found[target.id] = node
    return found


def _resolve(expressions, assignments):
    """Source of the module-level definitions that the expressions use, transitively."""
    seen, pending, types = set(), list(expressions), {}
    while pending:
        node = pending.pop()
        if node is None:
            continue
        for name in {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}:
            if name in seen or name not in assignments:
                continue
            seen.add(name)
            types[name] = ast.unparse(assignments[name])
            pending.append(assignments[name])
    return dict(sorted(types.items()))


def _text(node, assignments, *, fallback=True):
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except ValueError:
        if isinstance(node, ast.Name) and node.id in assignments and getattr(assignments[node.id], "value", None):
            return _text(assignments[node.id].value, assignments, fallback=fallback)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _text(node.left, assignments, fallback=False)
            right = _text(node.right, assignments, fallback=False)
            if isinstance(left, str) and isinstance(right, str):
                return left + right
        return ast.unparse(node) if fallback else None


def _tool_decorator(decorator):
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    return isinstance(target, ast.Attribute) and target.attr == "tool" and isinstance(target.value, ast.Name) \
        and target.value.id == "mcp"


def _definition(role, node, description, keywords, assignments):
    arguments = node.args
    positional = arguments.posonlyargs + arguments.args
    defaults = [None] * (len(positional) - len(arguments.defaults)) + list(arguments.defaults)
    pairs = list(zip(positional, defaults)) + list(zip(arguments.kwonlyargs, arguments.kw_defaults))
    parameters, used = {}, [node.returns]
    for argument, default in pairs:
        annotation = argument.annotation
        if annotation is not None and ast.unparse(annotation) == "Context":
            continue  # injected by FastMCP, not part of the input schema
        parameters[argument.arg] = digest([None if annotation is None else ast.unparse(annotation),
                                          None if default is None else ast.unparse(default)])
        used += [annotation, default]
    options = {k: ast.unparse(v) for k, v in sorted(keywords.items()) if k not in ("name", "description")}
    return {"source": role, "description": digest(description), "parameters": parameters,
            "returns": digest(None if node.returns is None else ast.unparse(node.returns)),
            "options": digest(options), "types": digest(_resolve(used, assignments))}


def _literal(assignments, name, default):
    node = assignments.get(name)
    return default if node is None or getattr(node, "value", None) is None else ast.literal_eval(node.value)


def _slot_implemented(path, read_text):
    """Check the package's runtime ENTRY_POINTS contract against its module-level function definitions."""
    package = read_text(path)
    if package is None:
        return False
    entry_points = _literal(_assignments(ast.parse(package)), "ENTRY_POINTS", {})
    if not entry_points:
        return False
    for module, names in entry_points.items():
        source = read_text(str(PurePosixPath(path).with_name(module + ".py")))
        if source is None:
            return False
        functions = {node.name for node in ast.parse(source).body
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        if not functions.issuperset(names):
            return False
    return True


def _helper_constants(module, read_text):
    """Compare Helper annotations and defaults across the move from registry to Core tools.

    Substitute the source expressions, never execute them. Resolve names in assignment order
    because SINCE_PATTERN builds on its previous value and two other patterns.
    """
    class Constants(ast.NodeTransformer):
        def __init__(self):
            self.values = {}

        def visit_Name(self, node):
            return self.values.get(node.id, node)

        def load(self, path):
            for node in ast.parse(read_text(path) or "").body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    name = getattr(node.targets[0], "id", "")
                    if name.isupper():
                        self.values[name] = self.visit(node.value)

    class Substitute(ast.NodeTransformer):
        def visit_Attribute(self, node):
            if isinstance(node.value, ast.Name) and node.value.id in sources:
                return sources[node.value.id].values.get(node.attr, node)
            return node

    sources = {}
    for node in module.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        for alias in node.names:
            name = alias.asname or alias.name
            if node.level == 1 and node.module is None and alias.name == "registry":
                sources[name] = Constants()
                sources[name].load(HELPER + "/registry.py")
            elif node.module == "netops_core" and alias.name == "tools":
                sources[name] = Constants()
                sources[name].load(CORE + "/config/__init__.py")
                sources[name].load(CORE + "/tools.py")
    Substitute().visit(module)


def _admin_constants(module, assignments, read_text):
    """Resolve Cisco description fragments without importing the adapter."""
    def acli_name(node):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Name) and call.func.id == "_acli" and not call.args and not call.keywords:
                return node.attr
        return None

    source = read_text(CORE + "/plugins/cs/adapter/acli.py")
    if source is None:
        # Older releases have inline text. In partial trees _text fingerprints unresolved expressions.
        return
    constants = _assignments(ast.parse(source))
    tables = {}
    for alias, assignment in assignments.items():
        name = acli_name(assignment.value)
        if name in ("mcp_server__admin_apply", "mcp_server__admin_preview"):
            table = _literal(constants, name, None)
            if not isinstance(table, dict):
                raise ValueError(f"expected a description dictionary for {name}")
            tables[alias] = table

    class Substitute(ast.NodeTransformer):
        def visit_Subscript(self, node):
            if isinstance(node.value, ast.Name) and node.value.id in tables:
                key = ast.literal_eval(node.slice)
                text = tables[node.value.id].get(key) if isinstance(key, str) else None
                if not isinstance(text, str):
                    raise ValueError(f"expected a description string for {ast.unparse(node)}")
                return ast.Constant(value=text)
            return self.generic_visit(node)

        def visit_Attribute(self, node):
            name = acli_name(node)
            if name == "mcp_server__CHANGESET_PREVIEW_DESCRIPTION":
                text = _literal(constants, name, None)
                if not isinstance(text, str):
                    raise ValueError(f"expected a description string for {name}")
                return ast.Constant(value=text)
            return self.generic_visit(node)

    Substitute().visit(module)


def server_tools(role, source, read_text=None):
    """Read @mcp.tool declarations and each implemented slot in SLOT_TOOLS.

    A slot maps a package's ENTRY_POINTS source path to a tuple of (tool name, function, description constant).
    An implemented slot can replace an existing tool under the same name."""
    module = ast.parse(source)
    if role == "helper" and read_text is not None:
        _helper_constants(module, read_text)
    assignments = _assignments(module)
    if role == "admin" and read_text is not None and "_acli" in source:
        _admin_constants(module, assignments, read_text)
    tools, functions = {}, {}
    for node in module.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        functions[node.name] = node
        decorators = [d for d in node.decorator_list if _tool_decorator(d)]
        if not decorators:
            continue
        keywords = {k.arg: k.value for k in decorators[0].keywords} if isinstance(decorators[0], ast.Call) else {}
        name = _text(keywords.get("name"), assignments) or node.name
        description = _text(keywords["description"], assignments) if "description" in keywords else ast.get_docstring(node)
        tools[name] = _definition(role, node, description, keywords, assignments)
    for path, listed in sorted(_literal(assignments, "SLOT_TOOLS", {}).items()):
        if read_text is None or not _slot_implemented(path, read_text):
            continue
        entries = getattr(assignments.get(listed), "value", None)
        if not isinstance(entries, (ast.Tuple, ast.List)):
            raise ValueError("slot %s names no tuple of tools" % listed)
        for entry in entries.elts:
            if not (isinstance(entry, ast.Tuple) and len(entry.elts) == 3 and isinstance(entry.elts[1], ast.Name)
                    and entry.elts[1].id in functions):
                raise ValueError("slot %s holds an entry other than (name, function, description)" % listed)
            name = ast.literal_eval(entry.elts[0])
            tools[name] = _definition(role, functions[entry.elts[1].id], _text(entry.elts[2], assignments), {},
                                      assignments)
    return tools


def registrations(source):
    """Registration calls outside decorators, each with the conditions and loops that enclose it.

    The calls inside a slot registrar (SLOT_REGISTRARS of a server) register the slot tools, which server_tools
    compares as tools when they are served; they are not counted again here."""
    found = []
    module = ast.parse(source)
    registrars = set(_literal(_assignments(module), "SLOT_REGISTRARS", ()))

    def visit(node, context):
        decorators = {id(d) for d in getattr(node, "decorator_list", [])}
        for field, value in ast.iter_fields(node):
            for child in value if isinstance(value, list) else [value]:
                if not isinstance(child, ast.AST) or id(child) in decorators:
                    continue
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child.name in registrars \
                        and node is module:
                    continue
                inner = context
                if isinstance(node, ast.If) and field in ("body", "orelse"):
                    inner = context + ["%s %s" % ("if" if field == "body" else "if not", ast.unparse(node.test))]
                elif isinstance(node, (ast.For, ast.AsyncFor)) and field == "body":
                    inner = context + ["for %s in %s" % (ast.unparse(node.target), ast.unparse(node.iter))]
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and field == "body":
                    inner = context + ["in " + node.name]
                if isinstance(child, ast.Call):
                    target = child.func
                    name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", None)
                    if name in REGISTRATION_CALLS:
                        found.append(" / ".join(inner + [ast.unparse(child)]))
                visit(child, inner)

    visit(module, [])
    return sorted(found)


def prompts_registered(gateway):
    """True when the gateway calls register() of the prompts module (directly or as prompts.register)."""
    module = ast.parse(gateway)
    imported = any(isinstance(n, ast.ImportFrom) and (n.module or "").endswith("prompts")
                   and any(a.name == "register" for a in n.names) for n in ast.walk(module))
    for node in ast.walk(module):
        if isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name) and target.id == "register" and imported:
                return True
            if isinstance(target, ast.Attribute) and target.attr == "register" \
                    and isinstance(target.value, ast.Name) and target.value.id == "prompts":
                return True
    return False


def _strings(node, assignments, seen=()):
    """String constants of an expression (dict values, not keys), module-level names resolved."""
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []
    if isinstance(node, ast.Name):
        value = getattr(assignments.get(node.id), "value", None)
        return _strings(value, assignments, seen + (node.id,)) if value is not None and node.id not in seen else []
    found = []
    for field, value in ast.iter_fields(node):
        if isinstance(node, ast.Dict) and field == "keys":
            continue
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, ast.AST):
                found += _strings(child, assignments, seen)
    return found


def reason_codes(tree):
    """Find reason codes as string constants or module constants in arguments, variables and keys in REASON_KEYS.

    Auditor's snapshot integrity reason is serialized as the finding's evidence reason.
    """
    codes = set()
    for prefix in PRODUCT_SOURCES:
        for path, data in tree.walk(prefix, ".py").items():
            if "/tests/" in "/" + path or not ("/src/" in "/" + path):
                continue
            try:
                module = ast.parse(data.decode("utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                raise ValueError("%s: %s is not readable Python" % (tree.label, path))
            assignments = _assignments(module)
            for node in ast.walk(module):
                values = []
                if isinstance(node, ast.keyword) and node.arg in REASON_KEYS:
                    values.append(node.value)
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and any(
                        isinstance(t, ast.Name) and t.id in REASON_KEYS
                        for t in (node.targets if isinstance(node, ast.Assign) else [node.target])):
                    values.append(node.value)  # reason = "..." before reason_codes=[reason]
                elif isinstance(node, ast.Dict):
                    values += [v for k, v in zip(node.keys, node.values)
                               if isinstance(k, ast.Constant) and k.value in REASON_KEYS]
                for value in values:
                    codes.update(code for code in _strings(value, assignments) if REASON_CODE.match(code))
    return sorted(codes)


def _function(module, name, cls=None):
    for node in ast.walk(module):
        if cls is not None and isinstance(node, ast.ClassDef) and node.name == cls:
            return _function(node, name)
        if cls is None and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def api_version(tree):
    """Before the freeze, the first changelog section can be ahead of the package version."""
    version = tree.version()
    heading = re.search(r"(?m)^## (.+)$", tree.text("CHANGELOG.md") or "")
    pending = heading and re.fullmatch(r"(\d+\.\d+\.\d+) - TODO\(release-date\)", heading[1])
    if pending and version and version_key(pending[1]) > version_key(version):
        return pending[1]
    return version


def snapshot(tree):
    api = {}
    for role, path in SERVERS:
        source = tree.text(path)
        if source is None:
            raise ValueError("%s: %s is missing" % (tree.label, path))
        for name, definition in server_tools(role, source, read_text=tree.text).items():
            if name in api:
                raise ValueError("%s: tool %s is declared twice" % (tree.label, name))
            api[name] = definition
    proxy = tree.text(PROXY)
    if proxy is not None:
        module = ast.parse(proxy)
        scope = _function(module, "_target_scope_tool", cls="Proxy")
        if scope is not None:
            api["target_scope"] = {"source": "helper-proxy", "definition": digest(_docstring_free(scope))}
        private = _assignments(module).get("PRIVATE_ARGUMENTS")
        worker = tree.text(WORKER)
        bridge = _function(ast.parse(worker), "tools", cls="HelperBridge") if worker else None
        if private is not None or bridge is not None:
            api[HELPER_BRIDGE] = {"source": "helper-bridge", "definition": digest(
                [None if private is None else ast.unparse(private), None if bridge is None else _docstring_free(bridge)])}
    gateway = tree.text(GATEWAY)
    prompts = tree.text(PROMPTS)
    if prompts is not None and (gateway is None or prompts_registered(gateway)):
        module = ast.parse(prompts)
        listed = _assignments(module).get("PROMPTS")
        signature = _function(module, "prompt")
        signature = digest(None if signature is None else _dump(signature.args))
        for name, title, description in (ast.literal_eval(listed.value) if listed is not None else ()):
            api[PROMPT_PREFIX + name] = {"source": "gateway", "description": digest([title, description]),
                                         "parameters": signature}
    for role, path in REGISTRATION_SOURCES:
        source = tree.text(path)
        if source is not None:
            api[REGISTRATION_PREFIX + role] = {"source": "registration", "definition": digest(registrations(source))}
    for code in reason_codes(tree):
        api[REASON_PREFIX + code] = {"source": "reason-code"}
    if gateway is not None:
        for node in ast.walk(ast.parse(gateway)):
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "FastMCP" and node.args \
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value == "NetOps":
                options = {k.arg: ast.unparse(k.value) for k in node.keywords if k.arg != "version"}
                api[INSTRUCTIONS] = {"source": "gateway", "definition": digest(options)}
    lock = tree.text(LOCK) or ""
    pins = {name: (re.search(r"(?m)^%s==([^\s\\]+)" % re.escape(name), lock) or [None, None])[1] for name in PINS}
    api[CAPABILITIES] = {"source": "dependencies", "pins": pins}
    return {"schema": SNAPSHOT_SCHEMA, "ref": tree.label, "commit": tree.commit, "version": api_version(tree),
            "api": dict(sorted(api.items()))}


def _changed_parts(before, after):
    parts = []
    for key in sorted(set(before) | set(after)):
        if key == "source" or before.get(key) == after.get(key):
            continue
        if isinstance(before.get(key), dict) and isinstance(after.get(key), dict):
            a, b = before[key], after[key]
            detail = ["+" + n for n in sorted(set(b) - set(a))] + ["-" + n for n in sorted(set(a) - set(b))] + \
                     ["~" + n for n in sorted(set(a) & set(b)) if a[n] != b[n]]
            parts.append("%s(%s)" % (key, " ".join(detail)) if key != "pins" else "%s(%s)" % (key, ", ".join(
                "%s %s -> %s" % (n, a.get(n), b.get(n)) for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n))))
        else:
            parts.append(key)
    return parts


def compare(before, after):
    old, new = before["api"], after["api"]
    changes = []
    for name in sorted(set(old) | set(new)):
        if name not in old:
            changes.append({"object": name, "kind": "added", "parts": []})
        elif name not in new:
            changes.append({"object": name, "kind": "removed", "parts": []})
        elif old[name] != new[name]:
            changes.append({"object": name, "kind": "definition", "parts": _changed_parts(old[name], new[name])})
    return changes


def catalog_snapshot(tree):
    """Unpaged public fields and the server's canonical digest, in a fresh interpreter per trusted tree."""
    probe = """
import json, sys
sys.path[:0] = ["src", "components/netops-core/src", "components/netops-helper/src"]
from netops_helper.read_policy import public_query_catalog, public_query_metadata
print(json.dumps([public_query_catalog(), public_query_metadata()], sort_keys=True, separators=(",", ":")))
"""
    with tempfile.TemporaryDirectory() as directory:
        root = tree.root
        if tree.ref is not None:
            data = git(root, "archive", tree.commit, "--", "src/netops", CORE, HELPER, binary=True)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                archive.extractall(directory, filter="data")
            root = directory
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", probe], cwd=root,
                                capture_output=True, timeout=120)
        if result.returncode:
            raise ValueError(f"{tree.label}: Helper catalogue unavailable: " +
                             (result.stderr.decode(errors="replace").splitlines() or ["no output"])[-1])
        payload = result.stdout.strip()
        queries, metadata = json.loads(payload)
        return {"queries": queries, "query_metadata": metadata, "total": sum(map(len, queries.values())),
                "catalog_sha256": hashlib.sha256(payload).hexdigest()}


def catalog_change(before, after, declared):
    """Match both directions of the response diff, including the reviewed hashes and scalar values."""
    from acceptance.verify_state import expectation_ok, pointer_diff, valid_expectation, value_at

    entries = (declared or {}).get((CATALOG, "response"), ())
    parts, rows = [], []
    diff = pointer_diff(before, after)
    for field in ("added_keys", "changed_keys", "removed_keys"):
        pointers = diff.get(field, ())
        action = field.removesuffix("_keys")
        expected = {}
        for item in entries:
            kind = list if field == "removed_keys" else dict
            values = item.get(field, kind())
            if not isinstance(values, kind) or not all(isinstance(p, str) for p in values):
                raise ValueError(f"invalid {CATALOG} {field}")
            for pointer in values:
                if pointer in expected:
                    raise ValueError(f"duplicate {CATALOG} {field} {pointer}")
                expected[pointer] = None if kind is list else values[pointer]
        for pointer in pointers:
            parts.append(f"{action} {pointer}")
            if pointer not in expected:
                rows.append(("FAIL", f"{CATALOG} {action} {pointer} is not declared"))
            elif field != "removed_keys" and not (
                    valid_expectation(expected[pointer]) and expectation_ok(expected[pointer], value_at(after, pointer))):
                rows.append(("FAIL", f"{CATALOG} value differs from declaration at {pointer}"))
        for pointer in sorted(expected.keys() - set(pointers)):
            rows.append(("FAIL", f"{CATALOG} has no declared {action} change at {pointer}"))
    return {"object": CATALOG, "kind": "response", "parts": parts}, rows


def capture_snapshot(path):
    """API objects of a complete verify_state MCP capture with their exact definitions.

    Complete means: initialize with capabilities, tools/list with a tools list and, when the capabilities offer
    prompts, prompts/list with a prompts list. A continuation cursor makes tools/list incomplete."""
    from acceptance.verify_state import tool_definitions
    capture = json.loads(Path(path).read_text(encoding="utf-8"))
    calls = capture.get("calls") if isinstance(capture, dict) else None
    result = lambda method: (((calls or {}).get(method) or {}).get("reply") or {}).get("result")
    initialize = result("initialize")
    if not isinstance(initialize, dict) or not isinstance(initialize.get("capabilities"), dict):
        raise ValueError("%s is not a complete capture: initialize has no capabilities" % path)
    tools = result("tools/list")
    if not isinstance(tools, dict) or not isinstance(tools.get("tools"), list):
        raise ValueError("%s is not a complete capture: tools/list has no tools list" % path)
    if "nextCursor" in tools:
        raise ValueError("%s is not a complete capture: tools/list has a nextCursor" % path)
    if "prompts" in initialize["capabilities"] and not isinstance((result("prompts/list") or {}).get("prompts"), list):
        raise ValueError("%s is not a complete capture: the server offers prompts, but prompts/list is missing" % path)
    found = tool_definitions(capture)
    if not any(not name.startswith((PROMPT_PREFIX, "mcp:")) for name in found):
        raise ValueError("%s has no tools/list result" % path)
    if "instructions" in initialize:
        found[INSTRUCTIONS] = {"instructions": initialize["instructions"]}
    return {"schema": "verify_state-capture", "ref": str(path), "commit": None, "version": None, "api": found}


def compare_captures(before, after):
    from acceptance.verify_state import pointer_diff
    changes = []
    old, new = before["api"], after["api"]
    for name in sorted(set(old) | set(new)):
        if name not in old or name not in new:
            changes.append({"object": name, "kind": "added" if name not in old else "removed", "parts": []})
            continue
        diff = pointer_diff(old[name], new[name])
        parts = ["%s %s" % (field.split("_")[0], pointer) for field, pointers in diff.items() for pointer in pointers]
        if parts:
            changes.append({"object": name, "kind": "definition", "parts": parts})
    return changes


def documentation(tree):
    if tree.ref is None:
        names = [str(p.relative_to(tree.root)) for p in tree.root.rglob("*.md")
                 if ".git" not in p.parts and p.is_file()]
    else:
        names = git(tree.root, "ls-tree", "-r", "--name-only", tree.commit).splitlines()
    names = sorted(n for n in names if n not in DOC_HISTORY and any(p.match(str(PurePosixPath(n))) for p in DOC_PATTERNS))
    return {n: (tree.text(n) or "").splitlines() for n in names}


def mentions(name, docs, notes):
    """path:line of every documentation line that names the object, the release notes included."""
    plain = name.split(":", 1)[1] if name.startswith((PROMPT_PREFIX, REASON_PREFIX)) else name
    if name.startswith("mcp:") or name == HELPER_BRIDGE:
        return []
    pattern = re.compile(r"(?<![\w-])%s(?![\w-])" % re.escape(plain))
    found = []
    for path, lines in list(docs.items()) + list(notes.items()):
        found += ["%s:%d" % (path, number) for number, line in enumerate(lines, 1) if pattern.search(line)]
    return found


def declaration(tree, path, old_version, new_version, *, source=True):
    path, entries, _ = read_declaration(tree, path, old_version, new_version, source=source)
    return path, entries


def read_declaration(tree, path, old_version, new_version, *, source):
    canonical = api_changes.declaration_path(old_version, new_version)
    path = path or canonical
    document = api_changes.read(tree, path, fragment=path != canonical and (
        not new_version or version_key(new_version) < (1, 0, 24)))
    if document is None:
        return path, None, None
    entries = {}
    for item in document["changes"]:
        entries.setdefault((item["tool"], item["kind"]), []).append(item)
    registrations = document.get("source_registrations", {})
    if source:
        for item in document.get("behavior", []):
            if item.get("point") == "reason_codes":
                for side, kind in (("before", "removed"), ("after", "added")):
                    codes = item[side]
                    if not isinstance(codes, list) or not all(isinstance(c, str) and REASON_CODE.fullmatch(c)
                                                             for c in codes):
                        raise ValueError(f"{path}: expected a list of reason codes in {side}")
                    for code in codes:
                        entries.setdefault((item["operation"] + ":" + REASON_PREFIX + code, kind), []).append(item)
        for role, reason in registrations.items():
            name = REGISTRATION_PREFIX + role
            entries[name, "definition"] = [{"tool": name, "kind": "definition", "reason": reason}]
    return path, entries, document


def declared_reason(name):
    """(operation, code) of a reason code declaration keyed <operation>:reason:<code>, otherwise None."""
    if not isinstance(name, str):
        return None
    operation, separator, code = name.rpartition(":" + REASON_PREFIX)
    return (operation, code) if separator and operation and REASON_CODE.fullmatch(code) else None


def check_declaration(changes, declared, path, captures=False):
    """Rows for the changes against a declaration keyed by (tool, kind).

    In the source comparison the Helper bridge and the instructions reach the served API only through tools/list
    or initialize and a pin change only may change the capabilities: the captures decide (INFO). In the
    comparison of captures every served change, capabilities and instructions included, must be declared.
    The capability declaration must match the added, removed and changed JSON pointers of the capture.
    Reason codes are collected from the whole source, so a code change is not bound to an operation; the
    declaration binds each code to its operation. Every code change is listed with the documentation that names
    it for the text review (INFO), and so is a declared code without such a change."""
    operations = {}
    for name, kind in declared or {}:
        found = declared_reason(name)
        if found:
            operations.setdefault((REASON_PREFIX + found[1], kind), set()).add(found[0])
    reasons = []
    for change in changes:
        if not change["object"].startswith(REASON_PREFIX):
            continue
        key = change["object"], change["kind"]
        declaration = " is declared for " + ", ".join(sorted(operations[key])) if key in operations else ""
        reasons.append(("INFO", "reason code %s %s%s; review the documentation that names it: %s" % (
            change["object"][len(REASON_PREFIX):], change["kind"], declaration,
            ", ".join(change.get("documentation") or []) or "not named in README, docs or the release notes")))
    changed = {(c["object"], c["kind"]) for c in changes}
    for (name, kind), names in sorted(operations.items()):
        if (name, kind) not in changed:
            reasons.append(("INFO", "reason code %s %s is declared for %s, but the comparison shows no such change. "
                            "%s" % (name[len(REASON_PREFIX):], kind, ", ".join(sorted(names)),
                                    "A removed code can still be used by another operation; check the declaration."
                                    if kind == "removed" else "Check the declaration.")))
    changes = [c for c in changes if not c["object"].startswith(REASON_PREFIX)]
    return _declaration_rows(changes, declared, path, captures) + reasons


def _capability_rows(parts, entries, path):
    observed = {"added_keys": set(), "removed_keys": set(), "changed_keys": set()}
    for part in parts:
        action, pointer = part.split(" ", 1)
        observed[action + "_keys"].add(pointer)
    rows = []
    for field, pointers in observed.items():
        field_type = list if field == "removed_keys" else dict
        fields = [entry[field] for entry in entries if field in entry]
        if any(not isinstance(value, field_type) or not all(isinstance(pointer, str) for pointer in value)
               for value in fields):
            rows.append(("FAIL", "%s has invalid %s in %s" % (CAPABILITIES, field, path)))
            continue
        listed = {pointer for value in fields for pointer in value}
        missing, extra = sorted(pointers - listed), sorted(listed - pointers)
        if missing:
            rows.append(("FAIL", "%s changed at %s, not named in %s of %s" % (
                CAPABILITIES, ", ".join(missing), field, path)))
        if extra:
            rows.append(("FAIL", "%s has no changes at %s as declared in %s of %s" % (
                CAPABILITIES, ", ".join(extra), field, path)))
    return rows


def _declaration_rows(changes, declared, path, captures):
    rows = []
    if declared is None:
        if changes:
            rows.append(("FAIL", "%d API changes but no declaration %s" % (len(changes), path)))
        return rows
    for change in changes:
        name, kind = change["object"], change["kind"]
        if not captures and name in (HELPER_BRIDGE, INSTRUCTIONS):
            continue  # reaches the served API only through tools/list or initialize; the capture decides
        if not captures and name == CAPABILITIES:
            if (CAPABILITIES, "definition") not in declared:
                rows.append(("INFO", "%s: dependency pins changed (%s); MCP captures show whether "
                             "the served capabilities change" % (name, ", ".join(change["parts"]))))
            continue
        if (name, kind) not in declared:
            rows.append(("FAIL", "%s %s is not declared in %s" % (name, kind, path)))
        elif captures and name == CAPABILITIES and kind == "definition":
            entries = declared[name, kind] if isinstance(declared, dict) else ()
            if isinstance(entries, dict):
                entries = (entries,)
            rows += _capability_rows(change["parts"], entries, path)
    changed = {(c["object"], c["kind"]) for c in changes}
    for name, kind in sorted(declared, key=lambda item: (str(item[0]), str(item[1]))):
        # Reason code declarations are checked in check_declaration.
        if declared_reason(name):
            continue
        if kind in ("added", "definition", "removed") and (name, kind) not in changed:
            rows.append(("INFO", "%s %s is declared, but the comparison shows no such change. "
                         "Check the served definitions in both MCP captures." % (name, kind)))
    return rows


def candidate_declaration_rows(tree, path, document, declared, from_version, to_version):
    """Check the release pair and the public record of intentional API changes."""
    if not from_version:
        return [("FAIL", "API comparison requires the preceding release for " + to_version)]
    if declared is None:
        return [("FAIL", "missing API change declaration " + path)]
    canonical = api_changes.declaration_path(from_version, to_version)
    if path != canonical and document != api_changes.read(tree, canonical):
        return [("FAIL", "API declaration differs from " + canonical)]
    if document.get("from") != from_version or document.get("to") != to_version:
        return [("FAIL", f"expected API declaration for {from_version} -> {to_version} in {path}")]
    sections = re.split(r"(?m)^## +", tree.text("CHANGELOG.md") or "")
    current = [section for section in sections[1:] if section.startswith(to_version + " - ")]
    rows = []
    names = {name for name, _ in declared}
    for entry in declared.get((CATALOG, "response"), ()):
        for pointer in entry.get("added_keys", {}):
            if re.fullmatch(r"/queries/[^/]+/[^/]+", pointer):
                names.add(pointer.rsplit("/", 1)[1])
    for name in sorted(names, key=str):
        if not isinstance(name, str) or not name.strip():
            return [("FAIL", "missing API object name in " + path)]
        reason = declared_reason(name)
        label = reason[1] if reason else name.removeprefix(PROMPT_PREFIX)
        if len(current) != 1 or not re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(label), current[0]):
            rows.append(("FAIL", "%s is missing from CHANGELOG.md for %s" % (name, to_version)))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(HERE.parent), help="Git repository")
    parser.add_argument("--from-ref", help="previous release (default: tag of the previous version)")
    parser.add_argument("--to-ref", help="default: the working tree")
    parser.add_argument("--from-snapshot", help="API snapshot written by --write-snapshot")
    parser.add_argument("--check-catalog", action=argparse.BooleanOptionalAction,
                        help="execute and compare both Helper catalogues (default for two trusted source trees)")
    parser.add_argument("--captures", nargs=2, metavar=("BEFORE", "AFTER"), help="verify_state MCP captures")
    parser.add_argument("--declaration", help="default: release/acceptance/api-changes-<from>-<to>.json of the tree")
    parser.add_argument("--output", help="write the JSON result")
    parser.add_argument("--write-snapshot", help="also write the API snapshot of the target tree")
    parser.add_argument("--enforce", action="store_true", help="blocking mode from the freeze: rc 1 on FAIL")
    args = parser.parse_args(argv)
    source_pair = not (args.captures or args.from_snapshot)
    if args.check_catalog and not source_pair:
        parser.error("--check-catalog requires two source trees")
    try:
        tree = Tree(args.root, args.to_ref)
        to_version = api_version(tree)
        if args.captures:
            before, after = (capture_snapshot(path) for path in args.captures)
            changes = compare_captures(before, after)
            from_version = previous_version(args.root, to_version) if to_version else None
        else:
            if args.from_snapshot:
                before = json.loads(Path(args.from_snapshot).read_text(encoding="utf-8"))
                if not isinstance(before, dict) or before.get("schema") != SNAPSHOT_SCHEMA:
                    raise ValueError(f"{args.from_snapshot}: expected {SNAPSHOT_SCHEMA}. Regenerate the snapshot "
                                     "with this version of api_compare.py --to-ref <original-ref> "
                                     "--write-snapshot <file>")
            else:
                ref = args.from_ref or release_tags(args.root).get(previous_version(args.root, to_version) or "")
                if ref is None:
                    raise ValueError("no previous release tag; give --from-ref")
                previous = Tree(args.root, ref)
                before = snapshot(previous)
            after = snapshot(tree)
            changes = compare(before, after)
            from_version = before.get("version")
            if args.write_snapshot:
                Path(args.write_snapshot).write_text(json.dumps(after, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        path, declared, document = read_declaration(tree, args.declaration, from_version, to_version,
                                                    source=not args.captures)
        rows = []
        if source_pair and args.check_catalog is not False:
            old, new = catalog_snapshot(previous), catalog_snapshot(tree)
            change, rows = catalog_change(old, new, declared)
            if change["parts"]:
                changes.append(change)
            print(f"api_compare: {CATALOG} {old['total']} -> {new['total']} sha256={new['catalog_sha256']}")
        elif source_pair or (CATALOG, "response") in (declared or {}):
            rows.append(("WARN", f"{CATALOG} response not checked. Compare two trusted source trees "
                         "without --no-check-catalog to verify it."))
        docs = documentation(tree)
        notes_path = "release/notes-%s.md" % to_version
        notes = {notes_path: (tree.text(notes_path) or "").splitlines()} if tree.text(notes_path) else {}
        for change in changes:
            change["documentation"] = mentions(change["object"], docs, notes)
        rows += check_declaration(changes, declared, path, captures=bool(args.captures))
        if to_version and version_key(to_version) >= (1, 0, 24):
            rows += candidate_declaration_rows(tree, path, document, declared, from_version, to_version)
    except (OSError, ValueError, SyntaxError, KeyError, subprocess.SubprocessError, tarfile.TarError) as error:
        print("api_compare=ERROR %s: %s" % (type(error).__name__, error))
        return 2
    for change in changes:
        where = change["documentation"]
        shown = ", ".join(where[:12]) + (" (+%d more)" % (len(where) - 12) if len(where) > 12 else "")
        print("api_compare: %s %s%s; documentation: %s" % (
            change["kind"].upper(), change["object"], " " + "; ".join(change["parts"]) if change["parts"] else "",
            shown or "not named in README, docs or the release notes"))
    for status, detail in rows:
        print("api_compare: %s %s" % (status, detail))
    failed = any(status == "FAIL" for status, _ in rows)
    if args.output:
        Path(args.output).write_text(json.dumps({
            "from": from_version, "to": to_version, "tree": tree.label, "declaration": path,
            "changes": changes, "checks": [{"status": s, "detail": d} for s, d in rows]},
            indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print("api_compare=%s from=%s to=%s tree=%s changes=%d mode=%s" % (
        "FAIL" if failed else "PASS", from_version, to_version, tree.label, len(changes),
        "enforce" if args.enforce else "report"))
    return 1 if failed and args.enforce else 0


if __name__ == "__main__":
    sys.exit(main())
