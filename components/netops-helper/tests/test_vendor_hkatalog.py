"""Public contracts of the catalogue, overview and strict views on synthetic inputs."""

from hashlib import sha256
from types import MappingProxyType, SimpleNamespace

import pytest

from netops_core import security_modes
from netops_core.disclosure_strict import markers
from netops_helper import disclosure, proxy, query_catalog, read_policy, read_visibility, registry, sources, tables
from netops_helper import tool_visibility
from netops_helper.overview import model
from netops_helper.query_catalog.model import Query, Slot
from netops_helper.query_catalog.table_sources import CANDIDATES

STRICT = disclosure.Input({"schema": security_modes.SCHEMA})
SAMPLE = Query("show {port}", {"port": Slot("interfaces", "interface")}, "Synthetic declaration.", visibility="facts")


def test_catalogue_order_hidden_identity_and_duplicate_errors():
    base = query_catalog.READ_QUERIES
    merged = query_catalog.compose({"linux": {"extra": SAMPLE}, "cisco_ios": {"extra": SAMPLE}})
    assert type(merged) is MappingProxyType
    assert tuple(merged) == tuple(base)
    assert type(merged["linux"]) is type(base["linux"])
    assert type(merged["cisco_ios"]) is MappingProxyType
    for platform in ("linux", "cisco_ios"):
        assert tuple(merged[platform]) == (*base[platform], "extra")
        assert merged[platform]["extra"] is SAMPLE
    assert merged["linux"]["version"] is base["linux"]["kernel"]
    assert merged["linux"].get("version") is None
    with pytest.raises(ValueError) as error:
        query_catalog.compose({"linux": {"version": SAMPLE, "kernel": SAMPLE}})
    assert str(error.value) == "duplicate linux queries: ['kernel', 'version']"
    with pytest.raises(ValueError, match="^invalid query declaration for linux$"):
        query_catalog.compose({"linux": {"extra": object()}})


def test_fixed_read_excludes_both_the_name_and_the_contract_only_on_linux():
    fixed = "overview_link_statistics"
    queries = {fixed: SAMPLE, "extra": SAMPLE}
    names, slots = query_catalog.proxy_read_tables(dict.fromkeys(("linux", "exos"), queries))
    contract = {"port": {"inventory": "interfaces", "kind": "interface"}}
    assert names == {"linux": {"extra"}, "exos": {fixed, "extra"}}
    assert slots == {"linux": {"extra": contract}, "exos": {fixed: contract, "extra": contract}}
    assert tuple(slots["exos"]) == (fixed, "extra")
    names, slots = query_catalog.proxy_read_tables()
    assert fixed in query_catalog.READ_QUERIES["linux"]
    assert not {fixed, "version"} & (names["linux"] | slots["linux"].keys())


def test_overview_identity_order_and_dependencies():
    assert list(model.IDENTITY_QUERIES.items()) == [
        ("linux", "kernel"), ("fortinet", "system_status"), ("fortiadc", "system_status"),
        ("ruckus_unleashed", "system_info"), ("fabric_engine", "version"), ("exos", "version"),
        ("cisco_ios", "version"), ("cisco_xe", "version"), ("cisco_nxos", "version"),
        ("arista_eos", "version"), ("juniper_junos", "version"), ("juniper_junos_els", "version"),
    ]
    for platform, query in model.IDENTITY_QUERIES.items():
        scope = model.Scope(platform, (), {})
        spec = model.ReadSpec("next", "detail", ("ports",), requires=("identity",))
        plan = model.with_identity(scope, (spec,))
        assert plan == (model.ReadSpec("identity", query, ("identity",)), spec)
        assert model.with_identity(scope, plan) is plan
        with pytest.raises(ValueError, match="^invalid overview read declaration$"):
            model.with_identity(scope, (spec, spec))


def test_rest_tools_authorization_order_and_charges(monkeypatch):
    client = proxy.Proxy()
    calls = []
    section = SimpleNamespace(fortios_rest_certificate_sha256="a" * 64)
    monkeypatch.setattr(client, "_authorize_tool", lambda *args: calls.append(args))
    tools = [("switch_status", "fortiswitch_overview"), ("switch_health", "fortiswitch_overview"),
             ("managed_ap", "wifi_aps_live"), ("ap_status", "wifi_aps_live")]
    assert list(model.REST_TOOLS.items()) == tools
    for query, tool in tools:
        spec = model.ReadSpec("monitor", query, ("ports",), cost=3, transport="https")
        assert client._overview_cost(spec, None, section, object()) == 3
        with pytest.raises(proxy.AuthenticationMaterialError) as error:
            client._overview_cost(spec, None, section, None)
        assert (error.value.code, error.value.category) == (-32006, "auth_material")
        assert calls == [(tool, {}, None, section)] * 2
        calls.clear()


@pytest.mark.parametrize("credential,pin,ca,expected", [
    (None, True, True, False), (True, None, None, False), (True, True, None, True), (True, None, True, True),
])
def test_rest_scope(credential, pin, ca, expected):
    auth = SimpleNamespace(ssh_platform="fortinet", enabled_queries=("system_status",), read_inventory={},
                           device_types=("firewall",), fortios_rest_token=credential,
                           fortios_rest_certificate_sha256=pin, tls_ca_certificate=ca)
    assert sources.scope_for(auth) == model.Scope("fortinet", ("system_status",), {}, ("firewall",), expected)


def test_snapshot_platforms():
    assert registry.CONFIGURATION_PLATFORMS == frozenset({
        "fortios", "fortinet", "fortiadc", "exos", "cisco_ios", "cisco_xe", "cisco_nxos",
        "arista_eos", "juniper_junos", "juniper_junos_els", "ruckus_unleashed",
    })


def test_zoneflex_flags_require_a_matching_query_and_service_statement():
    page = "Telnet Service is disabled\nHTTP access is enabled\n"
    record = {"records": [{"service": "telnet", "enabled": False}, {"service": "http", "enabled": False}]}
    for profile, query in (("ruckus_zoneflex", "unknown"), ("ruckus_unleashed", "management_access")):
        assert read_visibility.stated_flags(profile, query) is None
    rule = read_visibility.stated_flags("ruckus_zoneflex", "management_access")
    assert read_visibility._normalized_page(record, page, rule) == {"records": [{"enabled": False}]}


@pytest.mark.parametrize("table,query,command", [
    ("stp_bridge", "switch_stp", "diagnose switch-controller switch-info stp S000SSSS00000003 0"),
    ("transceiver", "switch_modules", "diagnose switch-controller switch-info modules summary S000SSSS00000003"),
])
def test_fortilink_needs_both_a_binding_and_a_parser(monkeypatch, table, query, command):
    assert tuple(CANDIDATES["fortinet"]) == ("switch_stp", "switch_modules")
    candidate = CANDIDATES["fortinet"][query]
    assert candidate.visibility == "opaque"
    assert candidate.slots == {"managed_switch": Slot("managed_switches", "managed_switch_serial")}
    key = ("fortinet", table, query)
    # Both the bridge and the port parser can qualify the same STP query.
    for binding in tuple(tables.QUERY_PARSERS):
        if binding[0] == "fortinet" and binding[2] == query:
            monkeypatch.delitem(tables.QUERY_PARSERS, binding)
    assert tables.MANAGED_BINDINGS[table] == query
    assert read_policy.read_query_definition("fortinet", query) is None
    with pytest.raises(ValueError, match="parser and qualification"):
        tables.register_private_table("fortinet", table, query, parser=None, evidence="synthetic")
    monkeypatch.setitem(tables.QUERY_PARSERS, key, lambda *_: ([], []))
    with monkeypatch.context() as without_binding:
        without_binding.delitem(tables.MANAGED_BINDINGS, table)
        assert read_policy.read_query_definition("fortinet", query) is None
    assert read_policy.read_query_definition("fortinet", query) is candidate
    serial = "S000SSSS00000003"
    params = {"managed_switch": serial}
    inventory = {"managed_switches": (serial,)}
    assert read_policy.render_read_query("fortinet", query, params, inventory) == ("fortinet", command)
    with pytest.raises(ValueError):
        read_policy.render_read_query("fortinet", query, params, {"managed_switches": ()})
    assert query not in read_policy.public_query_catalog()["fortinet"]


def test_every_diagnostic_class_and_projected_digest():
    expected = {
        "fortinet": ("ping traceroute speedtest sessions", "logs", "flow sniffer"),
        "fortiadc": ("ping traceroute nslookup session_list persistence_list", "",
                     "http_probe health_check_verify packet_capture disk_usage ntp_status admin_sessions "
                     "system_event_logs waf_attack_logs health_check_event_logs admin_event_logs "
                     "configuration_event_logs slb_http_traffic_logs slb_layer4_traffic_logs"),
    }
    for profile, groups in expected.items():
        recipes = {name: kind for kind, group in zip(("facts", "log", "opaque"), groups, strict=True)
                   for name in group.split()}
        assert list(tool_visibility.RECIPE_VISIBILITY[profile].items()) == list(recipes.items())
        for recipe, kind in {**recipes, "unknown": None}.items():
            assert tool_visibility.recipe_visibility(profile, recipe) == kind
            raw = {"ok": True, "recipe": recipe, "untrusted_device_output": "private text\n", "detail": "private"}
            with disclosure.use(STRICT):
                view = tool_visibility.fortios_diagnostics("device", profile, recipe, raw)
            assert view["strict_coverage"] == (kind or "unclassified")
            if kind == "facts":
                assert all(view[key] == value for key, value in raw.items())
            else:
                assert "detail" not in view
                hidden = view["untrusted_device_output"]
                assert "private" not in hidden
                if kind != "log":
                    assert hidden == markers.OPAQUE_LINE + "\n"
                assert view["returned_bytes"] == len(hidden.encode())
                assert view["content_sha256"] == sha256(hidden.encode()).hexdigest()
