"""Contracts of the fixed packages and the per-operation services prepared for their readers."""

import ast
from contextlib import contextmanager
from dataclasses import fields
from pathlib import Path
import runpy
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

from netops_core import plugins, registry
from netops_core.api import Family

ROOT = Path(plugins.__file__).parent
LAYERS = {
    "ft": """
        adapter.actions adapter.bindings adapter.change_fortinet adapter.dispatch_fortinet
        adapter.fortios_maintenance adapter.prepare_fortinet adapter.secret_object audit.availability
        audit.catalog_status audit.checks_fortios audit.disclosure_role audit.fortios_rules audit.inventory_role
        audit.management audit.policy_fields audit.policy_values audit.scoped_fortios disclosure.class_rules
        disclosure.credential_steps disclosure.marker_rules disclosure.sanitize disclosure.sanitize_forti
        identity.firmware_fortinet identity.port_rules identity.schema_scope plan.build_input_fortinet
        plan.changeset plan.operations_fortinet plan.privileges plan.profile_rules_fortinet read.catalog_rules
        read.clients read.commands read.config_compare read.config_history read.config_read read.costs
        read.dhcp_capacity read.dhcp_fortinet read.diagnostic_reads read.diagnostic_recipes read.engine_steps
        read.enrolment_fortinet read.exec read.fortiadc_catalogue read.fortiadc_diagnostics
        read.fortios_diagnostics read.fortios_monitoring read.fortios_vdom read.fortiswitch_ports
        read.health_parsers read.history read.ip_interfaces_fortinet read.locate read.overview_rules
        read.page_fortinet read.planned read.policy read.proxy_plan read.proxy_tools read.query_catalog.fortinet
        read.schema_command read.session_steps read.slots read.tables_fortinet read.tool_options read.tool_rules
        read.topology_fortinet read.transport_probe read.triage_plan read.triage_slb_run read.triage_steps
        read.triage_wifi read.vdom_tables read.wifi_events read.wifi_live read.wifi_parsers read.wifi_reads
        read.wifi_rest
    """.split(),
    "xt": """
        adapter.apply_extreme adapter.bindings adapter.dispatch_extreme adapter.exos_restore
        adapter.readiness_extreme adapter.recover_extreme adapter.return_extreme
        adapter.transaction_fabric_engine audit.checks_exos audit.collect_role audit.exos_collect
        audit.fabric_engine_collect audit.management_exos audit.policy_fields audit.policy_values
        disclosure.sanitize_exos disclosure.secret_syntax_exos identity.fabric_engine identity.firmware_extreme
        identity.port_rules plan.build_input_extreme plan.build_state_extreme plan.fabric_engine_fabric
        plan.fabric_engine_pair plan.profile_rules_extreme plan.state_extreme plan.stored_extreme
        read.backup_events read.config_rules_exos read.history_rules read.ip_interfaces_exos read.log_exos
        read.overview_rules read.page_exos read.page_fabric_engine read.port_errors_exos read.port_vlan_exos
        read.proxy_extreme read.read_policy_extreme read.session_steps read.tables_hooks_extreme
        read.topology_exos read.transport_exos
    """.split(),
    "lx": """
        adapter.transaction adapter.undo_linux audit.l1_linux disclosure.class_rules identity.login_patterns
        plan.support read.history_rules read.ip_interfaces_linux read.log_rules read.overview_rules
        read.page_linux read.query_catalog.catalog_linux read.tables_hooks_linux read.transport_linux
    """.split(),
    "ru": """
        adapter.device_access_ruckus adapter.dispatch_ruckus adapter.prepare_ruckus adapter.readiness_ruckus
        adapter.recover_ruckus adapter.return_ruckus adapter.undo_ruckus audit.collect_role audit.l1_ruckus
        audit.policy_fields disclosure.class_rules disclosure.marker_rules disclosure.ruckus_redaction
        disclosure.sanitize_ruckus identity.firmware_ruckus identity.ruckus_zoneflex plan.profile_rules_ruckus
        plan.ruckus plan.state_ruckus plan.verify_ruckus read.config_rules_ruckus read.history_ruckus
        read.locate_ruckus read.logs_ruckus read.overview_rules read.page_ruckus read.proxy_ruckus
        read.read_policy_ruckus read.ssh_ruckus read.transport_ruckus read.visibility_rules
        read.wifi_parse_ruckus
    """.split(),
    "ar": """
        adapter.aacct adapter.eos_cycle adapter.family_eos_clear audit.uaudit
        disclosure.disclosure_strict.grammars.arista_eos disclosure.eos_statements disclosure.marker_rules
        identity.ksys plan.areq plan.eos plan.eos_identity read.history_rules read.hproxy read.htab
    """.split(),
    "ju": """
        adapter.aacct adapter.acli adapter.family_junos_clear adapter.family_junos_profile_rules
        adapter.junos_cycle audit.uaudit disclosure.kmask disclosure.marker_rules plan.areq plan.junos
        read.history_rules read.hpage
    """.split(),
    "cs": """
        adapter.aacct adapter.cisco_endpoint_neighbors adapter.ios_port_guard audit.family_cisco audit.uaudit
        disclosure.kmask disclosure.vpc_fields identity.tested_builds plan.areq plan.cisco_accounts read.cdp
        read.family_cisco_transport read.history_rules read.hpage read.hport read.hwifi read.log_cisco
        read.overview_rules read.proxy read.tables
    """.split(),
}


# Remove the entry when the module gains its first implementation.
# Blank lines keep independent deletions mergeable, even for consecutive names.
EMPTY_RESERVATIONS = (









































)


def test_empty_reservations_match_the_bound_modules():
    gates = runpy.run_path(str(Path(__file__).with_name("support") / "check_gates.py"))
    empty = []
    for family, names in LAYERS.items():
        for name in names:
            path = (ROOT / family / name.replace(".", "/")).with_suffix(".py")
            assert path.is_file(), path
            if not gates["_filled"](path):
                empty.append(f"{family}.{name}")
    assert tuple(sorted(empty)) == EMPTY_RESERVATIONS


def literal_bindings(source, family):
    package = f"netops_core.plugins.{family}."
    lookup, = (n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "module")
    bindings = {}
    for branch in ast.walk(lookup):
        if not isinstance(branch, ast.If):
            continue
        name = branch.test.comparators[0].value
        statement, = branch.body
        alias, = statement.names
        assert alias.asname == "found" and name not in bindings
        if isinstance(statement, ast.ImportFrom):
            assert statement.level == 1
            target = package + (statement.module + "." if statement.module else "") + alias.name
        else:
            target = alias.name
        assert target == package + name
        bindings[name] = target
    return bindings


@pytest.mark.parametrize("key", LAYERS)
def test_literal_bindings_and_identity(key):
    source = (ROOT / key / "__init__.py").read_text(encoding="utf-8")
    bindings = literal_bindings(source, key)
    family = Family(key)
    for name in LAYERS[key]:
        module = registry.layer(family, name)
        assert module is sys.modules[bindings[name]]
        assert module is registry.layer(family, name)
    with pytest.raises(KeyError) as error:
        registry.layer(family, "read.invalid")
    assert error.value.args == ((family, "read.invalid"),)


def test_wrong_literal_binding_is_detected():
    source = (ROOT / "ft/__init__.py").read_text(encoding="utf-8")
    wrong = source.replace("import netops_core.plugins.ft.read.session_steps as found",
                           "import netops_core.plugins.ft.read.engine_steps as found")
    assert source != wrong
    with pytest.raises(AssertionError):
        literal_bindings(wrong, "ft")


@pytest.mark.parametrize("key", LAYERS)
def test_before_startup(key):
    code = f"""
import sys
from netops_core import plugins, registry
from netops_core.api import Family
from netops_core.domain import Role
key = {key!r}
family = Family(key)
if key in ('ar', 'ju', 'cs'):
    assert registry.layer(family, 'audit.collect_role', role=Role.AUDITOR) is None
    assert registry.layer(family, 'audit.cli_role', role=Role.AUDITOR) is None
    assert registry.layer(family, 'audit.disclosure_role', role=Role.AUDITOR) is registry.layer(family, 'audit.uaudit')
else:
    registry.layer(family, {dict(ft="audit.availability", xt="adapter.bindings", lx="identity.login_patterns",
                                 ru="audit.policy_fields").get(key)!r})
assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not set(sys.modules).intersection(("netops_helper", "netops_admin", "netops_auditor"))
assert {{m.split('.')[2] for m in sys.modules if m.startswith("netops_core.plugins.")}} == {{key}}
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True, timeout=120)


def test_login_row_is_deferred(monkeypatch):
    table = registry.layer(Family.LINUX, "identity.login_patterns")
    assert registry.login_patterns("linux") is table.LOGIN_PATTERNS["linux"]
    monkeypatch.delattr(table, "LOGIN_PATTERNS")
    assert registry.login_patterns("linux") is None
    row = object()
    monkeypatch.setattr(table, "LOGIN_PATTERNS", {"linux": row}, raising=False)
    assert registry.login_patterns("linux") is row
    assert registry.login_patterns("unknown") is None


def test_reader_lifetime_and_context(monkeypatch):
    from netops_helper import engine, plugin_host

    events = []
    auth = object()

    @contextmanager
    def operation(target, *, finish=False):
        assert target is auth
        events.append(("open", finish))
        try:
            yield target
        finally:
            events.append("close")

    monkeypatch.setattr(engine, "_fortinet_operation", operation)
    monkeypatch.setattr(engine, "_vdom_context_read", lambda *args, **kw: (args, kw))
    monkeypatch.setattr(engine, "_global_context_read", lambda *args: args)
    session = plugin_host.session_services(auth, "fortinet")
    assert not events
    token = engine._FORTINET_READER.set(SimpleNamespace(auth=object()))
    try:
        assert session.current() is None
        with pytest.raises(ValueError), session.operation(finish=True):
            raise ValueError
    finally:
        engine._FORTINET_READER.reset(token)
    assert events == [("open", True), "close"]
    p = SimpleNamespace(auth=auth, normalized="fortinet", holder={}, command="sample", sequence=True)
    diag = plugin_host.diagnostic_readers(p)
    locate = plugin_host.locate_readers(auth, p.normalized, p.holder, object())
    assert diag.holder is locate.holder is p.holder
    assert diag.global_read("root") == (auth, "fortinet", "sample", "root")
    assert diag.vdom_read("root", ("a",), ()) == ((auth, "fortinet", "root", ("a",)), dict(sequence=True, extra=()))
    for services in (session, diag, locate, plugin_host.page_services(p), plugin_host.table_parsers()):
        assert not any(isinstance(getattr(services, field.name), ModuleType) for field in fields(services))
        assert not hasattr(services, "host")
    assert not hasattr(locate, "global_read") and not hasattr(diag, "read")


def test_budget_precedes_the_audited_get(monkeypatch):
    from netops_helper import engine, plugin_host

    events = []
    auth = SimpleNamespace(alias="sample", ssh_platform="fortinet", fortios_rest_token=True)

    def charge(target, endpoint):
        assert target is auth
        events.append(("charge", endpoint))
        if endpoint == "stop":
            raise ValueError("budget")
        return 2

    def get(target, endpoint, *, budget_seconds):
        assert target is auth
        events.append(("get", endpoint, budget_seconds))
        return dict(records=[], unparsed_rows=0, content_sha256="sample")

    monkeypatch.setattr(engine, "fortios_wifi_get", get)
    monkeypatch.setattr(engine, "_triage_now", lambda: "fixed")
    services = plugin_host.rest_services(auth, charge)
    with pytest.raises(ValueError, match="budget"):
        services.rest_result((("first", "one"), ("second", "stop")))
    assert events == [("charge", "one"), ("get", "one", 2), ("charge", "stop")]
    assert services.now() == "fixed"


@pytest.mark.parametrize("parser,table,text", [
    ("fortinet", "neighbor_l3", "ifindex=2 ifname=port1 192.0.2.1 00:00:5E:00:53:AB state=REACHABLE"),
    ("fortinet", "neighbor_l3", "192.0.2.2 3 00:00:5E:00:53:AB port2"),
    ("fortinet", "mac_entry", "MAC: 00:00:5E:00:53:AB VLAN: 12 Port: port1 (port-id 1)\nFlags: 0x1 [dynamic]"),
    ("_fortiadc_ipv6_neighbors", "neighbor_l3",
     "Address Age(min) Hardware Addr Interface\n2001:db8::1 4 00:00:5E:00:53:AB port3"),
])
def test_fortinet_table_services(parser, table, text):
    from netops_core.plugins.ft.read import tables_fortinet
    from netops_helper import plugin_host, tables

    parse = getattr(tables_fortinet, parser)
    expected = parse(table, text, tables=tables)
    rows, errors = expected
    assert len(rows) == 1 and not errors
    assert parse(table, text, tables=plugin_host.table_parsers()) == expected


@pytest.mark.parametrize("sequence", [False, True])
def test_verified_context_services(monkeypatch, sequence):
    from functools import partial
    from netops_core.plugins.ft.identity import scope
    from netops_helper import engine, plugin_host

    auth = SimpleNamespace(alias="sample")
    platform = "fortinet"
    commands = ("execute log filter reset", "execute log display") if sequence else ("get system arp",)
    calls = []

    def context(target, profile, vdom, parts, *, sequence, extra):
        calls.append((target, profile, vdom, parts, sequence, extra))
        return 0, "output", 7, ("membership",)

    monkeypatch.setattr(engine, "_check_identity", lambda *args: ("get system status", 0, "status"))
    monkeypatch.setattr(engine, "_session_scope", lambda *args: {"vdom_mode": "multiple", "vdom": "blue"})
    monkeypatch.setattr(engine, "_vdom_context_read", context)
    services = plugin_host.session_services(auth, platform)
    extra = ("show system interface",)
    with engine._scope_capture(extra) as holder:
        shared = dict(operation=services.operation, check_identity=services.check_identity, scope_of=services.scope_of)
        if sequence:
            result = scope.verified_sequence(platform, commands, **shared, plain_read=pytest.fail,
                                             vdom_read=partial(services.context_read, sequence=True))
        else:
            result = scope.verified_read(platform, commands[0], False, **shared, read=pytest.fail,
                                         unverified_commands=frozenset(), vdom_read=services.context_read)
        assert result == (0, "output")
        assert holder == {"extra": extra, "index": 7, "extras": ("membership",)}
    assert calls == [(auth, platform, "blue", commands, sequence, extra)]
