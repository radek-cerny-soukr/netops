"""K table dispatcher on a minimal services namespace; parity with the role is checked in the Helper tests."""
import ast
import inspect
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.read import fortigate_tables as fortinet
from netops_core.read import tables


def normalize_port(value):
    if ";" in value:
        raise ValueError("unsafe")
    return {"kind": "physical", "name": value}


def services(*families, **more):
    values = dict(
        families=families, VR_REFUSAL="vr is refused here", VRF_REFUSAL="vrf is refused here",
        FIELDS={**tables.fields(("port", "vlan_id")), "interface_errors": ("port",)}, BINDINGS={"cisco_ios": {"vlan": "vlans"}}, PARSERS={},
        TABLE_PARSERS={}, QUERY_PARSERS={}, ROUTER_BINDINGS={}, PRIVATE_BINDINGS={}, PRIVATE_QUERIES={},
        MANAGED_BINDINGS={}, MANAGED_READERS={}, MANAGED_STEP_QUERIES={}, CANDIDATES={"fortinet": {"q": object()}},
        validate_slot=lambda value, kind, **_: str(value),
        read_query_definition=lambda profile, name: SimpleNamespace(command="show vlan", group=None, slots={}, empty_allowed=False) if name else None,
        normalize_port=normalize_port, ip_interfaces=SimpleNamespace(name=lambda value: value),
        port_errors=SimpleNamespace(request=lambda profile, interface: ("errors", {}, {}), PROFILES=(),
                                    output_state=lambda profile, query, text, state, rc: state,
                                    finalize=lambda result: {**result, "finalized": True}),
        output_status=lambda text, rc=0, profile=None, command=None: "ok" if text else "empty",
        response_envelope=lambda profile, state, sources: {"profile": profile, "state": state, "sources": sources,
                                                           "warnings": []},
        source_record=lambda query, text, state: {"query": query, "state": state},
        refusal_hint=lambda profile, text, command=None: None, confirmed_bgp_disabled=lambda *args: False,
        confirmed_not_configured=lambda *args: False,
        optional_fields=lambda profile, table: set(),
    )
    values.update(more)
    return SimpleNamespace(**values)


class Family:
    """A family that records which hooks were asked and in which order."""

    def __init__(self, name, log, **hooks):
        self.name, self.log = name, log
        for hook, function in hooks.items():
            setattr(self, hook, self._logged(hook, function))

    def _logged(self, hook, function):
        def call(*args):
            self.log.append((self.name, hook))
            return function(*args)
        return call


def test_record_keeps_the_declared_fields_and_the_optional_subtype():
    s = services()
    assert tables.record(s, "vlan", vlan_id=5, junk=1) == {"vlan_id": 5, "name": None, "ports": None}
    assert "neighbor_port_subtype" not in tables.record(s, "lldp_neighbor")
    assert tables.record(s, "lldp_neighbor", neighbor_port_subtype="x")["neighbor_port_subtype"] == "x"


def test_fields_take_the_port_vlan_shape_from_the_caller():
    assert tables.fields(("a", "b"))["port_vlan"] == ("a", "b")


def test_port_vlan_and_longest_prefix():
    s = services()
    assert tables.port(s, "Gi1/0/1,") == "Gi1/0/1"
    with pytest.raises(ValueError, match="not a port name"):
        tables.port(s, "bad;name")
    assert tables.vlan("Vlan10") == 10 and tables.vlan("5000") is None
    rows = [{"prefix": "198.51.100.0/24"}, {"prefix": "198.51.100.128/25"}, {"prefix": "x"}]
    assert tables.longest_prefix(rows, "198.51.100.131") == [{"prefix": "198.51.100.128/25"}]


def test_request_refuses_what_the_dispatcher_decides_and_resolves_a_binding():
    s = services()
    with pytest.raises(ValueError, match="unknown normalized table"):
        tables.request(s, "cisco_ios", "nothing")
    # with no family that takes vr or vrf, the refusal text of the caller is the answer
    with pytest.raises(ValueError, match="vr is refused here"):
        tables.request(s, "cisco_ios", "vlan", vr="VR-1")
    with pytest.raises(ValueError, match="vrf is refused here"):
        tables.request(s, "cisco_ios", "vlan", vrf="red")
    with pytest.raises(ValueError, match="address_family must be ipv4 or ipv6"):
        tables.request(s, "cisco_ios", "vlan", address_family="ipv4")
    with pytest.raises(ValueError, match="filter does not apply"):
        tables.request(s, "cisco_ios", "vlan", mac="00:00:5e:00:53:01")
    assert tables.request(s, "cisco_ios", "vlan") == ("vlans", {}, {})
    assert tables.request(s, "cisco_ios", "interface_errors") == ("errors", {}, {})


def test_request_asks_the_families_in_order_and_the_first_answer_wins():
    log = []
    first = Family("first", log, claim=lambda s, ask: None, table_request=lambda s, ask: None)
    second = Family("second", log, claim=lambda s, ask: ("claimed", {}, {}))
    third = Family("third", log, claim=lambda s, ask: ("never", {}, {}))
    assert tables.request(services(first, second, third), "any", "vlan") == ("claimed", {}, {})
    assert log == [("first", "claim"), ("second", "claim")]
    # nobody claims: every family is asked in turn, then the common route is taken
    log.clear()
    silent = [Family(name, log, claim=lambda s, ask: None) for name in ("a", "b", "c")]
    assert tables.request(services(*silent), "cisco_ios", "vlan") == ("vlans", {}, {})
    assert log == [("a", "claim"), ("b", "claim"), ("c", "claim")]


def test_family_hooks_shape_the_query_and_parameters():
    log = []
    family = Family(
        "f", log,
        vr_applies=lambda ask: ask.profile == "cisco_ios" and ask.table == "vlan",
        routing_query=lambda s, ask, query, filters: (query + "_x",),
        scoped_query=lambda s, ask, query, key, filters: (query, {"scope": "1"}),
        vr_query=lambda s, ask, query, parameters: (query + "_vr", SimpleNamespace(command="show vlan", group=None)))
    s = services(family)
    assert tables.request(s, "cisco_ios", "vlan", vr="VR-1") == ("vlans_x_vr", {"scope": "1"}, {})
    assert [hook for _, hook in log].count("routing_query") == 1


def test_managed_request_needs_a_served_table():
    s = services()
    with pytest.raises(ValueError, match="managed_switch applies only"):
        fortinet.managed_request(s, "lag", "S124EPTF00000001")
    s.MANAGED_BINDINGS["lag"] = "cfg"
    s.QUERY_PARSERS["fortinet", "lag", "cfg"] = lambda *args: None
    assert fortinet.managed_request(s, "lag", "S124EPTF00000001") == ("cfg", {"managed_switch": "S124EPTF00000001"}, {})
    with pytest.raises(ValueError, match="filter does not apply"):
        fortinet.managed_request(s, "lag", "S124EPTF00000001", mac="x")


def test_the_plugin_only_qualifies_private_tables_the_host_registers_them():
    # What the host does (H/tables.register_private_table): it owns and changes the registries; the plugin answers
    # only whether a profile, a shape and a candidate are Fortinet/FortiLink ones.
    s = services()
    assert fortinet.qualifies_profile("fortinet") and not fortinet.qualifies_profile("juniper_junos")
    assert fortinet.managed_shape_allowed("lag", ("a",)) and not fortinet.managed_shape_allowed("lag", None)
    assert not fortinet.managed_shape_allowed("new", ("a",))
    assert not fortinet.managed_candidate_qualified(s, "fortinet", "q")
    s.MANAGED_BINDINGS["lag"] = "q"
    assert not fortinet.managed_candidate_qualified(s, "fortinet", "q")      # a binding without a parser
    s.QUERY_PARSERS["fortinet", "lag", "q"] = len
    assert fortinet.managed_candidate_qualified(s, "fortinet", "q")
    assert not fortinet.managed_candidate_qualified(s, "fortinet", "other")
    for name in ("register_private_table", "private_query_definition"):   # the host's, not the plugin's
        assert not hasattr(fortinet, name), name


def _function_source(module, name):
    tree = ast.parse(inspect.getsource(module))
    return ast.get_source_segment(inspect.getsource(module),
                                  next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name))


FAMILY_WORDS = ("fortinet", "fortiadc", "fortigate", "fortios", "fortilink", "fortiswitch", "nxos", "nx-os", "cisco",
                "ios", "xe", "junos", "juniper", "exos", "extreme", "eos", "arista", "linux", "fabric_engine",
                "ruckus")


def test_both_dispatchers_name_no_device_family():
    """The request and the parse dispatcher decide nothing for a family: no family name, no family table."""
    words = [word for word in FAMILY_WORDS if word not in ("ios", "xe", "eos")]
    for name in ("request", "parse", "answer", "port", "literal", "vlan"):
        source = _function_source(tables, name).lower()
        for word in words:
            assert word not in source, (name, word)
        # whole-word check of the short names (not "positions", "rows", "notes", ...)
        import re
        for word in ("ios", "xe", "eos"):
            assert not re.search(r"(?<![a-z0-9_])%s(?![a-z0-9_])" % word, source), (name, word)
    # every string literal of the two dispatchers is a table, a state, a hook or a generic text
    forbidden = set(words)
    for name in ("request", "parse"):
        tree = ast.parse(_function_source(tables, name))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert not any(word in node.value.lower() for word in forbidden), (name, node.value)
    for name in ("MANAGED_TABLES", "managed_request", "managed_sources", "managed_served", "register_private_table",
                 "private_query_definition", "IOS_FORWARDING_PROFILES", "EXOS_ROUTING_QUERIES", "exos_routing_query",
                 "_ios_forwarding_request", "NXOS_VRF_TABLE_QUERIES"):
        assert not hasattr(tables, name), name


def test_the_hooks_documented_in_the_module_are_the_hooks_the_dispatchers_ask():
    asked = set()
    for name in ("request", "parse"):
        for node in ast.walk(ast.parse(_function_source(tables, name))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("_first", "_any", "_each", "_hooks")
                    and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)):
                asked.add(node.args[1].value)
    for name in asked:
        assert name in tables.__doc__, name
    assert len(asked) >= 25


def test_parse_applies_the_family_hooks_around_the_common_states():
    log = []
    family = Family(
        "f", log,
        parse_state=lambda s, ctx: ctx.facts.update(seen=ctx.state) or setattr(ctx, "state", "ok"),
        parser_for=lambda s, ctx, parser: (lambda table, text: ([{"port": "p1", "vlan_id": None}], [])),
        rows_fixup=lambda s, ctx: ctx.rows[0].update(vlan_id=7),
        result_early=lambda s, ctx, result: result.update(early=ctx.facts["seen"]),
        finalize=lambda s, ctx, result: {**result, "final": ctx.table})
    s = services(family, PARSERS={"cisco_ios": None})
    result = tables.parse(s, "cisco_ios", "port_vlan", "q", "", status="empty")
    assert result["state"] == "ok" and result["early"] == "empty" and result["final"] == "port_vlan"
    assert result["records"] == [{"port": "p1", "vlan_id": 7}] and result["coverage"]["complete"] is True
    assert "finalized" not in result      # the answer of a family is final, the common finish is skipped


def test_parse_without_families_keeps_the_common_states():
    s = services()
    assert tables.parse(s, "cisco_ios", "vlan", "q", "")["state"] == "empty"   # no parser, nothing to parse
    result = tables.parse(s, "cisco_ios", "vlan", "q", "text")
    assert result["state"] == "unsupported" and result["ok"] is False and result["records"] == []
    s.PARSERS["cisco_ios"] = lambda table, text: ([{"vlan_id": 1, "name": "a", "ports": None}], [])
    result = tables.parse(s, "cisco_ios", "vlan", "q", "text")
    assert result["state"] == "ok" and result["records"] and result["coverage"]["missing_fields"] == ["ports"]
    assert "fields_absent_in_catalogue_output" in result["warnings"]
