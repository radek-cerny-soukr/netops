"""Management catalogue, dispatch and Admin gate contracts across both roles."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import audit_gate as gate, config, errors
from netops_auditor import management, plugin_host
from netops_core import api, audit_management, plugins, registry, rules
from netops_core.domain import Role


FORTIOS = ("address-unused", "address-policy", "group-empty", "group-dangling", "group-cycle",
           "dhcp-conflict", "dhcp-subnet")
EXOS = ("vlan-empty", "vlan-policy", "port-policy", "port-native", "port-description")
NAMES = [("fortios", FORTIOS), ("exos", EXOS)]
ADDRESS = 'config firewall address\n edit "sample"\n set subnet 192.0.2.3 255.255.255.255\n next\nend\n'
VLAN = '# Module vlan configuration.\ncreate vlan "guest"\nconfigure vlan guest tag 10\n'


def test_ordered_names_catalogues_and_parsers():
    assert management.FORTIOS_PREFIX == audit_management.FORTIOS_PREFIX == "fortios.management."
    for view in (management.RULES, management.FACTS.rules, gate.MANAGEMENT.names, config.policy_facts().rules):
        assert list(view.items()) == NAMES
    assert tuple(gate.ENGINES) == ("fortios", "fortiadc", "exos", "fabric_engine")
    assert list(gate.PARSERS.items()) == [
        ("fortios", gate.l1_fortios), ("exos", gate.l1_exos),
        ("fortiadc", gate.l1_fortios), ("fabric_engine", gate.l1_fabric_engine),
    ]
    switch, fabric = gate.ENGINES["exos"], gate.ENGINES["fabric_engine"]
    assert switch.catalogs["exos"].legacy
    assert not fabric.catalogs["fabric-engine"].legacy
    assert tuple(switch.checks.values()) == (*gate.management_exos.declarations(), *gate.checks_exos.checks())
    assert tuple(fabric.checks.values()) == gate.checks_fabric_engine.checks()


@pytest.mark.parametrize("missing", [False, True])
def test_one_discovery_read_and_one_strict_admin_read(monkeypatch, missing):
    path = gate.ENGINES["fortios"].catalog_path("fortios")
    read_bytes = Path.read_bytes
    reads = []

    def read(file):
        if file == path:
            reads.append(file)
            if missing:
                raise FileNotFoundError
        return read_bytes(file)

    monkeypatch.setattr(Path, "read_bytes", read)
    monkeypatch.setattr(plugins, "_ROLES", {})
    view = registry.Registry(Role.AUDITOR)
    monkeypatch.setattr(plugin_host, "native_registry", lambda: view)
    monkeypatch.setattr(management, "native_registry", lambda: view)
    assert tuple(management._fortios_checks()) == (() if missing else FORTIOS)
    assert reads == [path]
    engine = gate.ENGINES["fortios"]
    if missing:
        with pytest.raises(rules.CatalogError, match="catalog is missing"):
            audit_management.fortios_checks(engine)
    else:
        assert tuple(audit_management.fortios_checks(engine)) == FORTIOS
    assert reads == [path, path]


def test_discovery_ignores_foreign_operations_and_resolves_in_order(monkeypatch):
    prefix = management.FORTIOS_PREFIX
    operations = [SimpleNamespace(os=os, name=name) for os, name in (
        ("fortios", prefix + "second"), ("exos", prefix + "foreign"),
        ("fortios", "other"), ("fortios", prefix + "first"))]
    calls = []

    def lookup(name, os):
        calls.append((name, os))
        if name == "rule_engine":
            return SimpleNamespace(checks={"second": 2, "first": 1})
        return SimpleNamespace(check=name.removeprefix(prefix))

    monkeypatch.setattr(management, "native_registry", lambda: SimpleNamespace(operations=operations))
    monkeypatch.setattr(management, "capability", lookup)
    assert list(management._fortios_checks().items()) == [("second", 2), ("first", 1)]
    assert calls == [("rule_engine", "fortios"), (prefix + "second", "fortios"), (prefix + "first", "fortios")]


@pytest.mark.parametrize("platform,text,name,key", [
    ("fortios", ADDRESS, "address-unused", "firewall address/sample"),
    ("exos", VLAN, "vlan-empty", "vlan/guest"),
])
def test_both_roles_match_engine_hits_and_ordered_coverage(platform, text, name, key):
    tree = gate._tree(platform, text)
    engine = gate.ENGINES[platform]
    selected = [r for r in engine.load_catalog(platform) if r.id.startswith(platform + ".management.")]
    found, states = engine.evaluate(tree, "tenant", "device", selected)
    assert [(f.rule_id, f.object_key, f.severity) for f in found] == [(platform + ".management." + name, key, "info")]
    for view in (gate.MANAGEMENT, management.MANAGEMENT):
        for policy in (None, {}):
            coverage = view.coverage(platform, tree, policy)
            assert tuple(coverage) == view.names[platform]
            assert coverage[name] == "evaluated"
            assert coverage["address-policy" if platform == "fortios" else "vlan-policy"] == "not-configured"
            for rule in selected:
                short = rule.id.split(".")[-1]
                assert view.rule_status(platform, short, tree, policy) == states[rule.id]
                hits = list(view.hits(platform, short, tree, policy))
                assert [hit["object_key"] for hit in hits] == ([key] if short == name else [])


def test_unknown_platform_falls_back_only_for_direct_calls():
    tree = gate._tree("exos", VLAN)
    broken = gate._tree("exos", "# Module upm configuration.\ncreate upm profile unfinished\n")
    for view in (gate.MANAGEMENT, management.MANAGEMENT):
        assert list(view.hits("other", "vlan-empty", tree)) == list(view.hits("exos", "vlan-empty", tree))
        assert view.rule_status("other", "unknown", tree) == (rules.EVALUATED, "")
        with pytest.raises(KeyError, match="other"):
            view.coverage("other", tree)
        with pytest.raises(KeyError, match="unknown"):
            view.rule_status("fortios", "unknown", tree)
        with pytest.raises(management.PolicyError, match="unterminated UPM profile"):
            list(view.hits("other", "vlan-empty", broken))
        assert view.coverage("exos", broken)["vlan-empty"] == "not-evaluated"


def test_native_error_conversion_includes_iteration_but_does_not_wrap_foreign_checks(monkeypatch):
    def fail(*args):
        yield "first"
        raise api.CheckError("late", "failure")

    check = rules.Check("sample", fail)
    view = audit_management.ManagementRules({"sample": check}, gate.management_exos)
    hits = view.hits("fortios", "sample", None)
    assert next(hits) == "first"
    with pytest.raises(rules.CheckError) as error:
        next(hits)
    assert error.value.args == ("late", "failure")
    assert type(error.value.__cause__) is api.CheckError
    monkeypatch.setattr(gate.management_exos, "_exos", fail)
    with pytest.raises(api.CheckError):
        list(view.hits("exos", "vlan-empty", None))


def test_tree_selection_and_unsupported_platform(monkeypatch):
    monkeypatch.setattr(gate.fortios, "shared_tree", lambda text: ("shared", text))
    for platform in gate.PARSERS:
        monkeypatch.setitem(gate.PARSERS, platform, SimpleNamespace(parse=lambda text: ("parsed", text)))
        expected = "shared" if platform == "fortios" else "parsed"
        assert gate._tree(platform, "input") == (expected, "input")
    with pytest.raises(errors.Rejected) as refused:
        gate.rule_status("other", "", "device")
    assert refused.value.reason_codes == [errors.ACTION_UNSUPPORTED]


@pytest.mark.parametrize("after,reason", [
    ({"tagged": "users", "untagged": "Mgmt"}, "the change touches a management VLAN"),
    ({"tagged": "users Mgmt"}, "the change touches a management VLAN"),
    ({"tagged": "users"}, None),
])
def test_membership_gate_runs_before_evaluation(monkeypatch, after, reason):
    calls = []
    monkeypatch.setattr(gate, "rule_status", lambda *args: (calls.append(args) or [], {}))
    plan = {"platform": "exos", "table": "vlan-membership", "key": "1", "device": "device",
            "predicted": {"before": {"tagged": "old"}, "after": after}}
    policy = {"port_vlans": {"1": {}}, "management_vlans": ["mgmt"]}
    if reason:
        with pytest.raises(errors.Rejected) as refused:
            gate.check_policy(plan, policy, "")
        assert refused.value.reasons == [reason]
        assert refused.value.reason_codes == [errors.OBJECT_PROTECTED]
        assert calls == []
    else:
        gate.check_policy(plan, policy, "")
        assert calls == [("exos", "", "device", policy, "vlan-membership", None)]
