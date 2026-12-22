"""Limit profile writes and keep the certificate import outside the Admin configuration audit.

The catalog names no sections for FortiADC, so the design lists configuration inputs that affect the rules.
Exercise the gate's configuration rules against the 7.6.7 export and check the write tables against the CLI and
HTTPS renderers.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

import fortiadc_audit_fixture as fx
from netops_admin import audit_gate
from netops_core.plugins.ft.plan import fortiadc
from netops_admin.fortinet_execution import fortiadc_snmp

from netops_admin import plugin_host
from netops_admin.profiles import load_profiles
from netops_auditor import checks_fortiadc
from netops_core.plugins.ft.identity import fortios as l1_fortios
from netops_auditor.engine import evaluate, load_catalog
from netops_core.plugins.ft.identity.fortiadc_https import Management

fortiadc_plan = plugin_host.capability("planning", "fortiadc")

LOGIN = "netops-rw"
# every rule reads the visibility of the collecting account from its own row and access profile
VISIBILITY = frozenset(("system admin", "system accprofile"))
READS = {
    "fortiadc.scope.unsupported-version": frozenset(),          # identity of `get system status`
    "fortiadc.scope.vdom-unsupported": frozenset(("system vdom", "vdom", "global")),
    "fortiadc.mgmt.trusted-hosts-open": frozenset(("system admin",)),
    "fortiadc.mgmt.plaintext-admin-access": frozenset(("system interface",)),
    "fortiadc.tls.legacy-versions": frozenset(("load-balance client-ssl-profile",)),
    # the binding of a local certificate group in the profile, never the members of the group
    "fortiadc.tls.factory-certificate": frozenset(("load-balance client-ssl-profile",)),
    "fortiadc.lb.pool-no-health-check": frozenset(("load-balance pool",)),
    "fortiadc.lb.pool-single-member": frozenset(("load-balance pool",)),
}
# configuration tables Admin writes on FortiADC (profiles, and the HTTPS certificate import)
WRITES = frozenset((fortiadc_plan.TABLE, fortiadc_plan.VIRTUAL_SERVERS, fortiadc_plan.REAL_SERVERS,
                    fortiadc_plan.POOLS, fortiadc.CERT_MEMBER, fortiadc.CERT_TABLE, "system health-check",
                    "system interface", "system dns", "system time ntp/ntp-server", "log setting global_remote",
                    "router static", "system snmp user", "system snmp user/host"))
# runtime state only (a clear), no configuration family
RUNTIME = frozenset(fortiadc.CLEAR_TABLES)
# listings Admin reads for its own snapshot and never writes
LISTINGS = frozenset((fortiadc_plan.ADMINS, fortiadc.CERT_GROUP))


# Static inventory of what the rules of checks_fortiadc can read: the observed reads of
# `_observed_rule_reads` follow only the branches the 7.6.7 export reaches, so a read hidden in a branch
# that depends on the data (an optional section, a count, an attribute value) is caught here, in the source.
PASS_THROUGH = {"_entries", "_attribute_gap", "_live_format_gap", "_formats"}  # forward their family argument
FAMILY_ARGUMENT = {"_entries": 1, "_attribute_gap": 1, "_live_format_gap": 2, "_formats": 0}
NESTED_READS = {"fortiadc.lb.pool-single-member": {"pool_member"}}
# The live shape check only tests whether these top-level sections exist. Editing a member keeps that shape.
PRESENCE_READS = {
    rule: {"load-balance pool", "load-balance client-ssl-profile"}
    for rule in ("fortiadc.tls.legacy-versions", "fortiadc.tls.factory-certificate",
                 "fortiadc.lb.pool-no-health-check", "fortiadc.lb.pool-single-member")
}
NODE_ATTRIBUTES = frozenset(("path", "attrs", "line_of", "value", "values", "section", "entries", "line"))


def _static_reads(source):
    """Map each catalog rule to its content, nested and presence reads, including its status callback."""
    module = ast.parse(source)
    parent = {child: node for node in ast.walk(module) for child in ast.iter_child_nodes(node)}
    bindings = {target.id: node.value for node in module.body if isinstance(node, ast.Assign)
                for target in node.targets if isinstance(target, ast.Name)}
    constants = {name: value.value for name, value in bindings.items()
                 if isinstance(value, ast.Constant) and isinstance(value.value, str)}
    functions = {node.name: node for node in module.body if isinstance(node, ast.FunctionDef)}
    contextual = {node.value.args[0].value: node.value.args[1:] for node in module.body
                  if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                  and isinstance(node.value.func, ast.Name) and node.value.func.id == "_contextual"}
    factory_check = "fortiadc_factory_certificate"
    registration, = (node for node in ast.walk(functions["checks"]) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id == "Check"
                     and isinstance(node.args[0], ast.Constant) and node.args[0].value == factory_check)
    factory_status = next(keyword.value for keyword in registration.keywords if keyword.arg == "status")
    presence_guard = ast.dump(ast.parse('"load-balance" in areas', mode="eval").body)
    reads = {}

    def ancestors(node):
        while node in parent:
            node = parent[node]
            yield node

    def resolve(expression, where):
        if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
            return {expression.value}
        if isinstance(expression, (ast.Tuple, ast.List)):
            return set().union(*(resolve(item, where) for item in expression.elts)) if expression.elts else set()
        if not isinstance(expression, ast.Name):
            raise AssertionError("line %d: a table name that is not a constant" % where.lineno)
        for above in ancestors(where):
            if isinstance(above, ast.For) and isinstance(above.target, ast.Name) and above.target.id == expression.id:
                return resolve(above.iter, above)
            if isinstance(above, (ast.FunctionDef, ast.Lambda)) and expression.id in {
                    argument.arg for argument in above.args.args}:
                if getattr(above, "name", None) in PASS_THROUGH or any(
                        getattr(outer, "name", None) in PASS_THROUGH for outer in ancestors(above)):
                    return set()  # forwarded: the call sites of the pass-through function are scanned
                raise AssertionError("line %d: %s is a parameter outside the table helpers"
                                     % (where.lineno, expression.id))
        if expression.id in constants:
            return {constants[expression.id]}
        raise AssertionError("line %d: the table name %s is not a constant" % (where.lineno, expression.id))

    def uses_load_balance(expression):
        assert isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name)
        assert expression.func.id == "frozenset" and len(expression.args) == 1
        assert isinstance(expression.args[0], ast.Tuple)
        return any(isinstance(item, ast.Constant) and item.value == "load-balance"
                   for item in expression.args[0].elts)

    for rule in audit_gate._configuration_rules("fortiadc"):
        tree_reads, nested_reads, presence_reads = reads[rule.id] = (set(), set(), set())
        visited = set()

        def scan(root, load_balance=False):
            for node in ast.walk(root):
                if isinstance(node, ast.Attribute):
                    if node.attr == "section":
                        call = parent[node]
                        assert isinstance(call, ast.Call) and call.func is node, \
                            f"line {node.lineno}: section must be called directly"
                    assert node.attr != "sub", f"line {node.lineno}: .sub bypasses the section reads"
                    if isinstance(node.value, ast.Name) and node.value.id == "tree":
                        assert node.attr == "section", f"line {node.lineno}: tree.{node.attr} is not an audited read"
                    if isinstance(node.value, ast.Name) and node.value.id == "node":
                        assert node.attr in NODE_ATTRIBUTES, f"line {node.lineno}: node.{node.attr} is not an audited read"
                if not isinstance(node, ast.Call):
                    continue
                function = node.func
                if isinstance(function, ast.Attribute) and function.attr == "section":
                    assert isinstance(function.value, ast.Name) and function.value.id in ("tree", "node"), \
                        f"line {node.lineno}: section() on an unknown receiver"
                    assert len(node.args) == 1 and not node.keywords, f"line {node.lineno}: section() call shape"
                    names = resolve(node.args[0], node)
                    compare = parent[node]
                    if (root is functions["_live_absent"] and isinstance(compare, ast.Compare) and compare.left is node
                            and len(compare.ops) == 1 and isinstance(compare.ops[0], ast.Is)
                            and isinstance(compare.comparators[0], ast.Constant)
                            and compare.comparators[0].value is None):
                        guarded = any(isinstance(above, ast.If) and not above.orelse
                                      and ast.dump(above.test) == presence_guard for above in ancestors(node))
                        if load_balance or not guarded:
                            presence_reads.update(names)
                    else:
                        (tree_reads if function.value.id == "tree" else nested_reads).update(names)
                if isinstance(function, ast.Name) and function.id in FAMILY_ARGUMENT:
                    index = FAMILY_ARGUMENT[function.id]
                    assert len(node.args) > index, f"line {node.lineno}: {function.id}() takes its table positionally"
                    tree_reads.update(resolve(node.args[index], node))
                if any(isinstance(arg, ast.Name) and arg.id == "tree" for arg in node.args):
                    assert isinstance(function, ast.Name) and (function.id in functions or any(
                        isinstance(above, (ast.FunctionDef, ast.Lambda)) and function.id in {
                            argument.arg for argument in above.args.args} for above in ancestors(node))), \
                        f"line {node.lineno}: the tree is handed to code outside the module"
                if isinstance(function, ast.Name) and function.id in functions:
                    areas = load_balance
                    if function.id == "_live_absent" and not isinstance(node.args[1], ast.Name):
                        areas = uses_load_balance(node.args[1])
                    visit(function.id, areas)

        def visit(name, load_balance=False):
            key = (name, load_balance)
            if key not in visited:
                visited.add(key)
                scan(functions[name], load_balance)

        def scan_callback(callback, load_balance=False):
            if isinstance(callback, ast.Name):
                visit(callback.id, load_balance)
            else:
                assert isinstance(callback, (ast.Call, ast.Lambda))
                scan(callback, load_balance)

        if rule.check in contextual:
            hits, areas, undetermined, _, live_format = contextual[rule.check]
            load_balance = uses_load_balance(areas)
            visit("_contextual", load_balance)
            for callback in (hits, undetermined, live_format):
                scan_callback(callback, load_balance)
        elif rule.check == factory_check:
            scan_callback(registration.args[1])
            scan_callback(factory_status)
        else:
            visit(rule.check)
    return reads


def family(table):
    return table.split("/", 1)[0]


def read_families(reads, severities=None):
    return VISIBILITY.union(*(reads[rule.id] for rule in audit_gate._configuration_rules("fortiadc")
                              if severities is None or rule.severity in severities))


def overlap(writes, reads=READS, severities=audit_gate.BLOCKING_SEVERITIES):
    families = read_families(reads, severities)
    return {table for table in writes if family(table) in families}


@pytest.fixture
def import_target(monkeypatch):
    """Observe the actual Core write endpoint used by Admin's dedicated import."""
    client = Management("fortiadc.example", 443, "0" * 64)
    requests = []

    def request(method, path, _body, _content_type):
        requests.append((method, path))
        return {"payload": 0}

    monkeypatch.setattr(client, "_request", request)
    assert client.upload_certificate("multipart/form-data", b"fixture") == 0
    assert requests == [("POST", "/api/upload/certificate_local")]
    return "system " + requests[0][1].rsplit("/", 1)[-1].replace("_", " ")


def _rendered_tables(commands):
    path, tables = [], set()
    for line in commands:
        verb, _, value = line.partition(" ")
        if verb == "config":
            path.append(value)
        elif verb == "end":
            path.pop()
        elif verb in ("set", "unset", "delete"):
            tables.add("/".join(path))
    assert not path
    return tables


def _profile_write_targets():
    # Profile undo and compensation use the same renderers. The retired CLI is covered at cli.main.
    tables = set()
    for (platform, table), profile in load_profiles().items():
        if platform != "fortiadc":
            continue
        attributes = {fortiadc.CERT_MEMBER: {"local-cert": "Fixture"},
                      fortiadc_snmp.TABLE: {"manager": "192.0.2.42", "auth-pwd-ref": "FIXTURE_AUTH",
                                           "priv-pwd-ref": "FIXTURE_PRIV"},
                      "system time ntp": {"ntpserver": "ntp.example"}}.get(table, {"status": "disable"})
        render = {
            "create": lambda: fortiadc_plan.render_create(profile, "scope:1", attributes),
            "update": lambda: fortiadc_plan.render_update(profile, "scope:1", attributes, []),
            "delete": lambda: fortiadc_plan.render_delete(profile, "scope:1"),
        }
        for op in {*profile.ops, *profile.undo_ops}:
            target = _rendered_tables(render[op]())
            expected = {"load-balance virtual-server/rollout": fortiadc_plan.VIRTUAL_SERVERS,
                        "system time ntp": "system time ntp/ntp-server",
                        fortiadc_snmp.TABLE: fortiadc_snmp.SECTION}.get(table, table)
            expected_tables = {expected}
            if table == fortiadc_snmp.TABLE and op == "create":
                expected_tables.add(fortiadc_snmp.SECTION + "/host")
            assert target == expected_tables, (op, table, target)
            tables.update(target)
    return tables


def _observed_rule_reads(monkeypatch):
    audited = fx.read(LOGIN)
    policy = checks_fortiadc.attach(None, audited.context)
    actual_section = l1_fortios.Node.section
    reads = {}
    for rule in audit_gate._configuration_rules("fortiadc"):
        families = set(READS[rule.id])

        def section(node, name):
            if node is audited.tree:
                families.add(name)
            return actual_section(node, name)

        with monkeypatch.context() as patch:
            patch.setattr(l1_fortios.Node, "section", section)
            evaluate(audited.tree, "netops-admin", "adc", [rule], policy)
        reads[rule.id] = families
    return reads


def test_every_configuration_rule_has_its_read_families():
    gate_rules = {rule.id for rule in audit_gate._configuration_rules("fortiadc")}
    assert gate_rules == set(READS)
    assert {rule.id for rule in load_catalog("fortiadc")} - gate_rules == {checks_fortiadc.CERTIFICATE_RULE}


def _assert_declared_reads(source):
    found = _static_reads(source)
    assert set(found) == set(READS)
    for rule, (content, nested, presence) in found.items():
        assert content == READS[rule], f"{rule}: content reads changed"
        assert nested == NESTED_READS.get(rule, set()), f"{rule}: nested reads changed"
        assert presence == PRESENCE_READS.get(rule, set()), f"{rule}: presence reads changed"


def test_the_rules_read_exactly_the_declared_tables_in_every_branch():
    _assert_declared_reads(Path(checks_fortiadc.__file__).read_text(encoding="utf-8"))


@pytest.mark.parametrize(("function", "statement", "caught"), [
    ("_trusted_hosts_hits", 'if len(_entries(tree, _ADMIN) or {}) > 99: _entries(tree, _POOL)',
     "fortiadc.mgmt.trusted-hosts-open"),
    ("_legacy_tls_hits", '_entries(tree, _POOL)', "fortiadc.tls.legacy-versions"),
    ("_live_member_gap", 'if len(_entries(tree, _POOL) or {}) > 99: _entries(tree, "system certificate local")',
     "fortiadc.lb.pool-single-member"),
    ("_single_member_hits", 'tree.section("system certificate local")', "fortiadc.lb.pool-single-member"),
    ("_factory_hits", 'tree.section("system " + "certificate local")', "not a constant"),
    ("_factory_hits", 'tree.sub.get(_POOL)', "sub bypasses"),
    ("_factory_hits", 'tree.entries', "tree.entries"),
    ("_factory_hits", 'jsontext.dump(tree)', "outside the module"),
    ("_factory_hits", 'tree.section(_POOL + " x")', "not a constant"),
    ("_factory_hits", 'reader = tree.section\nreader("system certificate local")', "section must be called directly"),
    ("_factory_hits", 'map(tree.section, ("system certificate local",))', "section must be called directly"),
    ("_factory_hits", 'x.y.sub', "sub bypasses"),
], ids=["other-rule-family", "presence-is-not-content", "member-branch", "single-member-branch", "concatenated-name",
        "sub-bypass", "tree-entries", "tree-to-other-module", "computed-name", "section-alias", "section-map",
        "chained-sub"])
def test_the_static_inventory_rejects_undeclared_reads(function, statement, caught):
    module = ast.parse(Path(checks_fortiadc.__file__).read_text(encoding="utf-8"))
    target = next(node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == function)
    target.body[:0] = ast.parse(statement).body
    with pytest.raises(AssertionError, match=caught):
        _assert_declared_reads(ast.unparse(module))


def test_every_written_table_is_classified(import_target):
    assert WRITES == _profile_write_targets() | {import_target}
    for module in (fortiadc, fortiadc_plan):
        for name, value in vars(module).items():
            if name.isupper() and isinstance(value, str) and value.startswith(("load-balance ", "system ")):
                assert value in WRITES | LISTINGS, (module.__name__, name, value)


def test_only_interface_writes_reach_a_medium_or_high_rule():
    assert overlap(WRITES) == {"system interface"}
    # The interface profile can touch a blocking rule's input. Its allowlist excludes plaintext
    # services and the post-write new_blocking gate still checks the full export.
    profile = load_profiles()["fortiadc", "system interface"]
    for service in ("http", "telnet", "ftp"):
        assert profile.attributes["allowaccess"].pattern.fullmatch(service) is None
    # VDOM: Admin writes in root only and never the VDOM table or a wrapper
    assert not {family(table) for table in WRITES} & {"system vdom", "vdom", "global"}
    assert RUNTIME.isdisjoint(WRITES)


def test_guard_fails_for_a_table_a_blocking_rule_reads():
    assert overlap(WRITES | {"system admin"}) == {"system admin", "system interface"}
    assert overlap(WRITES | {"load-balance client-ssl-profile"}) == {"load-balance client-ssl-profile", "system interface"}
    # the pool is read by low rules only
    assert overlap({"load-balance pool/pool_member"}) == set()


def test_certificate_import_target_is_outside_the_configuration_audit(import_target, monkeypatch):
    assert import_target in WRITES
    assert overlap(WRITES & {import_target}, _observed_rule_reads(monkeypatch), severities=None) == set()


def test_low_rule_dependency_invalidates_the_import_exception(import_target, monkeypatch):
    rule = next(rule for rule in audit_gate._configuration_rules("fortiadc") if rule.severity == "low")
    from netops_auditor import engine

    from dataclasses import replace
    from netops_core.rules import RuleEngine

    original = engine.rule_engine()
    check = original.checks[rule.check]

    def reads_certificate_table(tree, policy):
        tree.section(import_target)
        yield from check.function(tree, policy)

    checks = dict(original.checks)
    checks[rule.check] = replace(check, function=reads_certificate_table)
    modified = RuleEngine(original.catalogs, checks.values(), original.schema)
    monkeypatch.setattr(engine, "rule_engine", lambda: modified)
    reads = _observed_rule_reads(monkeypatch)
    assert overlap(WRITES & {import_target}, reads) == set()
    assert overlap(WRITES & {import_target}, reads, severities=None) == {import_target}


def _after(text, anchor, old, new):
    at = text.index(anchor)
    found = text.index(old, at)
    return text[:found] + new + text[found + len(old):]


def _remove_entry(text, anchor, entry):
    at = text.index(entry, text.index(anchor))
    depth, cursor = 0, at
    while True:
        end = text.index("\n", cursor)
        word = text[cursor:end].strip().split(" ", 1)[0]
        depth += 1 if word in ("config", "edit") else -1 if word in ("next", "end") else 0
        cursor = end + 1
        if depth == 0:
            return text[:at] + text[cursor:]


POOL = "config load-balance pool\n"
MUTATIONS = {
    "member-status": lambda t: _after(t, POOL + "edit POOL_APP\n", "    set status enable\n",
                                      "    set status disable\n"),
    "member-add": lambda t: _after(t, POOL, "config pool_member\n", "config pool_member\nedit 9\n"
                                   "    set status disable\n    set real-server RS_B\nnext\n"),
    "member-remove": lambda t: _remove_entry(t, POOL, "edit 2\n"),
    "virtual-server": lambda t: _after(t, "config load-balance virtual-server\n", "    set status enable\n",
                                       "    set status maintain\n"),
    "real-server": lambda t: _after(t, "config load-balance real-server\n", "    set ip 203.0.113.11\n",
                                    "    set ip 203.0.113.21\n"),
    "certificate-member": lambda t: _after(t, "config system certificate local_cert_group\n",
                                           "    set local-cert HTTP2_RSA_2048\n", "    set local-cert Factory\n"),
    "certificate-member-add": lambda t: _after(t, "edit LOCAL_CERT_GROUP\n", "config group_member\n",
                                               "config group_member\nedit 2\n    set local-cert HTTP2_RSA_2048\n"
                                               "    set default disable\nnext\n"),
}


def _state(text):
    audited = fx.read(LOGIN, text)
    found, statuses = audit_gate.rule_status("fortiadc", audited.text, "adc", context=audited.context)
    blocking = sorted(finding.fingerprint() for finding in found
                      if finding.severity in audit_gate.BLOCKING_SEVERITIES)
    return {rule: (item["status"], item["reason"]) for rule, item in statuses.items()}, blocking


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_each_configuration_write_keeps_states_blocking_findings_and_the_factory_suffix(name):
    base = fx.export(LOGIN)
    mutated = MUTATIONS[name](base)
    assert mutated != base
    before_states, before_blocking = _state(base)
    after_states, after_blocking = _state(mutated)
    assert after_states == before_states
    assert after_blocking == before_blocking
    factory = after_states["fortiadc.tls.factory-certificate"]
    assert factory[0] == "not-evaluated" and factory[1].startswith("factory-provenance-unproven:id-")
