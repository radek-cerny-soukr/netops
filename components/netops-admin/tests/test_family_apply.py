"""The apply, its dispatch and the preview ask the family for its part; the role keeps the common order."""

import ast
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected, StateUnreadable
from netops_admin.request import ProfileBatch, Request

PACKAGE = Path(execute.__file__).parent
LAYERS = {
    "ft": lambda: plugin_host.family_layer("fortios", "adapter.apply_fortinet"),
    "xt": lambda: plugin_host.xt_layer("adapter.apply_extreme"),
    "lx": lambda: plugin_host.lx_layer("adapter.apply_linux"),
    "ru": lambda: plugin_host.ru_layer("adapter.apply_ruckus"),
}
OFFERED = {
    "ft": "is_transaction require_write_scope wireless_client execute_action refuse_execute redeems_cycle audit_scope "
          "scope_gap scope_tag scope_ticket is_runtime_action journal_fields audited_attributes run_action "
          "preview_leases preview_warnings shows_impact",
    "xt": "runs_apply refuse_shared require_save_preview bind_file_plan save_action cycle_action other_operation "
          "lacks_model names_refused_support clear_support",
    "lx": "runs_apply apply preview",
    "ru": "runs_apply apply preview shows_impact preview_fields",
}
# Names of the moved branches that the common steps no longer read.
GONE = {
    "execute_apply": "Transaction family_linux cisco_bgp_profiles cisco_capture_profiles cisco_routing cisco_maintenance "
                     "cisco_restore cisco_port_settings cisco_snmp_profile eos_maintenance eos_save eos_snmp_user "
                     "exec_ios exos exos_save fortiadc_healthcheck fortios fortios_ap fortios_scoped_actions "
                     "fortios_tab_admin fortios_write_scope ios junos junos_aaa junos_maintenance JUNOS_FAILOVER_KIND "
                     "_eos_individual_kinds adc_ha adc_maintenance adc_scope_adapter",
    "execute_preview": "Transaction family_linux adc_counters adc_scope_adapter cisco_maintenance exos fortios "
                       "fortios_tab_webfilter fortios_tab_wifi ios junos tested _eos_individual_kinds",
}


@pytest.mark.parametrize("family", LAYERS)
def test_the_plugin_offers_the_part_of_the_family(family):
    layer = LAYERS[family]()
    assert [name for name in OFFERED[family].split() if not callable(getattr(layer, name, None))] == []


@pytest.mark.parametrize("module", GONE)
def test_the_common_steps_name_no_moved_branch(module):
    tree = ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
              for alias in node.names}
    assert names & set(GONE[module].split()) == set()


# The tests below hold for 1.0.27 as well: the answers of the moved branches did not change.

def device(platform, **fields):
    return SimpleNamespace(**{"name": "lab", "platform": platform, "firmware": "1", "protected": {}, "opt_in": (),
                              "isolated_diagnostic_ports": (), "vdom": None, **fields})


def request(table="vlan", op="update", key="10", changes=None, impact=None):
    return Request("lab", table, op, key, {} if changes is None else changes, "reason", "request", "r-1", impact)


def batch(*steps):
    return ProfileBatch("lab", "batch", "update", "batch", tuple(steps), "reason", "request", "r-1")


def refused(call, text, code):
    with pytest.raises(Rejected) as caught:
        call()
    assert type(caught.value) is Rejected
    assert (caught.value.reasons, caught.value.reason_codes) == ([text], [code])


CLEAR = ("clear is available for Extreme Switch Engine (EXOS) and Cisco IOS/IOS XE port-counters, fdb, iparp and"
         " neighbor-discovery, NX-OS port-counters, mac-address-table, ip-arp and ipv6-neighbor, Junos port-counters, fdb,"
         " arp, neighbor-discovery and bgp-neighbor-refresh, EOS port-counters, mac-address-table, ip-arp, ipv6-neighbor"
         " and bgp-refresh, FortiADC waf-block-ip, slb-session and slb-persistence, and FortiOS sessions, ipsec-tunnel and"
         " dhcp-lease (one IPv4 address)")
SAVE = "save takes the startup-config key and table with empty changes"
CISCO = "the request does not match a Cisco maintenance action"
CYCLE = {"admin-state": "enabled"}


@pytest.mark.parametrize(("platform", "asked", "action", "text", "code"), [
    ("exos", request("startup-config"), None, "startup-config accepts only save", "action_unsupported"),
    ("exos", request("inline-power", changes=CYCLE), "poe-cycle",
     "Switch Engine cycles require update with admin-state=disabled", "action_unsupported"),
    ("exos", request("vlan", "clear"), None, CLEAR, "action_unsupported"),
    ("ios", request("cisco-checkpoint"), None, CISCO, "action_unsupported"),
    ("eos", request("cisco-checkpoint", "checkpoint"), None, CISCO, "action_unsupported"),
    ("ios", request("wireless-client", "clear"), None, "wireless-client accepts clear on Catalyst 9800 IOS XE",
     "action_unsupported"),
    ("ios", request("bgp-neighbor-refresh", "clear", "192.0.2.1", {"mode": "soft-in"}), None,
     "soft refresh requires endpoint_impact naming the peer", "endpoint_impact_required"),
    ("eos", request("startup-config", "save", "other"), None, SAVE, "action_unsupported"),
    ("nxos", request("startup-config", "save", "startup-config", impact="x"), None, SAVE, "action_unsupported"),
    ("junos", request("system-reboot", "reboot", "system-reboot"), None, "endpoint_impact must name system-reboot",
     "endpoint_impact_required"),
    ("eos", request("chassis-cluster-failover", "failover"), None,
     "failover requires the Junos chassis-cluster-failover table", "action_unsupported"),
    ("junos", request("chassis-cluster-failover", "failover", "1"), None,
     "failover requires endpoint_impact naming the redundancy group", "endpoint_impact_required"),
    ("fortios", request("vlan", "execute"), None,
     "execute is available for FortiADC maintenance and HA operations", "action_unsupported"),
    ("fortiadc", request("vlan", "execute"), None,
     "execute is available for FortiADC maintenance and HA operations", "action_unsupported"),
    ("fortios", request("wireless-client"), None, "wireless-client accepts only clear on FortiOS", "action_unsupported"),
    ("exos", request("vlan"), "poe-cycle", "operation poe-cycle does not apply to table 'vlan' on platform exos",
     "action_unsupported"),
])
def test_a_request_outside_its_operation_is_refused(platform, asked, action, text, code):
    refused(lambda: execute._action(device(platform), asked, action), text, code)


def test_the_individual_tables_of_eos_accept_only_their_operations():
    eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")
    eos_snmp_user = plugin_host.family_layer("eos", "plan.eos_snmp_user")

    eos = device("eos")
    refused(lambda: execute._action(eos, request(eos_snmp_user.TABLE, "clear"), None),
            "EOS SNMPv3 users accept create, update and delete", "action_unsupported")
    for table in eos_maintenance.TABLES:
        refused(lambda: execute._action(eos, request(table, "delete"), None),
                "EOS maintenance tables accept only an EOS update", "action_unsupported")
        refused(lambda: execute._action(eos, batch(request(table)), None),
                "EOS maintenance requires an individual operation", "action_unsupported")
        execute._action(eos, request(table), None)


def test_a_reboot_is_individual_and_can_be_protected():
    reboot = request("system-reboot", "reboot", "system-reboot", impact="system-reboot")
    refused(lambda: execute._action(device("junos"), batch(reboot), None),
            "Junos reboot requires an individual operation", "action_unsupported")
    refused(lambda: execute._action(device("junos", protected={"system-reboot": ("system-reboot",)}), reboot, None),
            "reboot is protected on this device", "junos_reboot_scope")
    execute._action(device("junos"), reboot, None)


def test_a_batch_needs_a_platform_with_batches():
    from netops_admin import engine

    refused(lambda: execute._action(device("exos"), batch(request()), None), engine.BATCH_UNSUPPORTED,
            "action_unsupported")
    refused(lambda: execute._action(device("eos"), batch(request()), "poe-cycle"), engine.BATCH_UNSUPPORTED,
            "action_unsupported")


def test_a_valid_operation_of_the_family_passes():
    save = request("startup-config", "save", "startup-config")
    for platform in ("exos", "eos", "nxos", "ios"):
        execute._action(device(platform), save, None)
    execute._action(device("exos"), request("inline-power", changes={"admin-state": "disabled"}), "poe-cycle")
    execute._action(device("junos"), request("chassis-cluster-failover", "failover", "1", impact="1"), None)
    execute._action(device("nxos"), request("bgp-neighbor-refresh", "clear", "192.0.2.1", {"mode": "soft-in"}, "192.0.2.1"), None)


class Runtime:
    """The runtime of a request that ends before any device is reached."""

    def __init__(self, target, record=None):
        self.config = SimpleNamespace(devices={"lab": target})
        self.store, self.record = self, record

    def request(self, request_id):
        return None

    def operation_for_request(self, request_id):
        return self.record


@pytest.fixture
def counted(monkeypatch):
    seen = []
    monkeypatch.setattr(execute, "_count_rejection", seen.append)
    monkeypatch.setattr(execute, "_count_preview_rejection", lambda *arguments: seen.append(arguments[0]))
    return seen


STANDALONE = {"fabric_engine": "Fabric Engine", "linux": "Linux", "ruckus_zoneflex": "ZoneFlex"}


@pytest.mark.parametrize("platform", STANDALONE)
@pytest.mark.parametrize("options", ({"changeset_owner": "owner"}, {"expected_before": {}}))
def test_a_guarded_family_needs_its_own_approval(counted, platform, options):
    runtime = Runtime(device(platform))
    refused(lambda: execute.apply(runtime, "lab", request(), **options),
            "%s operations need standalone approval" % STANDALONE[platform], "action_unsupported")
    assert counted == [runtime]


@pytest.mark.parametrize("platform", ("linux", "ruckus_zoneflex"))
def test_a_guarded_family_takes_no_batch(counted, platform):
    runtime = Runtime(device(platform))
    for call in (execute.apply, execute.preview):
        refused(lambda: call(runtime, "lab", batch(request())),
                "%s operations need standalone approval" % STANDALONE[platform], "action_unsupported")
    assert counted == [runtime, runtime]


def test_the_required_preview_names_its_family(counted, monkeypatch):
    from netops_admin import engine

    port = request(sorted(engine.cisco_port_settings.TABLES)[0])
    refused(lambda: execute.apply(Runtime(device("exos")), "lab", request("startup-config", "save", "startup-config")),
            "save requires the approved preview's plan_sha256", "exos_save_preview_required")
    refused(lambda: execute.apply(Runtime(device("ios")), "lab", port),
            "a Cisco port or VLAN setting requires the approved preview's plan_sha256", "cisco_port_preview_required")
    assert len(counted) == 2
    # another platform with a table of that name goes on to the common apply
    monkeypatch.setattr(execute, "_target", lambda *_arguments: (_ for _ in ()).throw(Rejected(["reached"])))
    refused(lambda: execute.apply(Runtime(device("junos")), "lab", port), "reached", "unspecified_refusal")


def test_the_common_apply_refuses_what_only_a_preview_or_a_person_may_do(counted, monkeypatch):
    from netops_admin import execute_apply

    hashed = {"expected_plan_sha256": "a" * 64}
    adc = Runtime(device("fortiadc"))
    failover = plugin_host.exports("fortiadc_ha_action", "fortiadc")
    refused(lambda: execute.apply(Runtime(device("eos")), "lab", request(), changeset_owner="owner"),
            "A changeset operation requires its approved plan_sha256", "plan_changed")
    monkeypatch.setattr(execute_apply, "_action", lambda *_arguments: None)  # its targets are not the subject here
    refused(lambda: execute.apply(adc, "lab", request(sorted(failover.TABLES)[0], "execute"), changeset_owner="owner",
                                  **hashed),
            "FortiADC execute operations require standalone approval", "action_unsupported")
    refused(lambda: execute.apply(adc, "lab", request("firmware-upgrade", "execute"), **hashed),
            "FortiADC firmware upgrade is a manual operation; use its live preview", "action_unsupported")
    refused(lambda: execute.apply(Runtime(device("ios")), "lab", request("other", "upgrade"), **hashed),
            "Cisco upgrade supports preview only", "cisco_upgrade_preview_only")


def test_a_poe_cycle_and_a_change_do_not_share_a_request():
    asked = request("inline-power")
    record = {"request_sha256": asked.fingerprint(), "device": "lab", "kind": "poe-cycle"}
    exos = device("exos")
    assert execute._known(Runtime(exos, record), exos, asked, "poe-cycle") is record
    refused(lambda: execute._known(Runtime(exos, record), exos, asked), execute.REUSED_REQUEST, "request_id_reused")
    eos = device("eos")
    assert execute._known(Runtime(eos, record), eos, asked) is record
    refused(lambda: execute._known(Runtime(eos, record), eos, replace(asked, key="11")), execute.REUSED_REQUEST,
            "request_id_reused")


def test_only_an_undo_of_a_junos_account_needs_the_opt_in():
    from netops_admin import config
    junos_aaa = plugin_host.family_layer("junos", "plan.junos_aaa")

    table = sorted(set(junos_aaa.TABLES) & set(config.OPT_IN_TABLES))[0]
    text = "table %r is not enabled for device lab (opt_in)" % table
    refused(lambda: execute._opt_in(device("junos"), request(table), True), text, "opt_in_required")
    refused(lambda: execute._opt_in(device("eos"), request(table), False), text, "opt_in_required")
    execute._opt_in(device("eos"), request(table), True)
    execute._opt_in(device("junos", opt_in=(table,)), request(table), True)


def test_the_support_of_a_refused_preview_names_the_model_of_the_switch(monkeypatch):
    from netops_admin import access

    monkeypatch.setattr(access, "observed_model", lambda name: "5320-16P")
    exos = device("exos", firmware="33.7.1.6")
    support = execute._refused_support(exos, request("fdb", "clear"))["firmware_support"]
    assert support["model"] == "5320-16P"
    assert execute._refused_support(exos, request("no-such-table")) == {}
    assert execute._refused_support(device("eos"), request("fdb", "clear")) == {}
    plan = {"platform": "exos", "firmware_support": {"level": "x", "model": None}}
    assert execute._support_model(plan, exos) == {"level": "x", "model": "5320-16P"}
    assert plan["firmware_support"]["model"] is None
    assert execute._support_model(dict(plan, platform="eos"), exos) is plan["firmware_support"]


# The FortiADC scope: the decision of the plugin over the ticket that the role took.

def test_the_encrypted_scope_is_compared_with_the_ticket_of_the_preview():
    layer = LAYERS["ft"]()
    key, scope, read = b"k" * 32, {"config system admin/admin": "ENC"}, []

    def tag_key():
        read.append("key")
        return key

    def gap(ticket, *, now=1100, scope=scope):
        return layer.scope_gap(ticket, "subject", "plan", scope, seconds=600, now=lambda: now, tag_key=tag_key)

    ticket = layer.scope_ticket("subject", "plan", layer.scope_tag(key, scope), 1000)
    unusable = (None, dict(ticket, subject="x"), dict(ticket, sha256="x"), dict(ticket, encrypted_tag="x"),
                dict(ticket, issued_at=1101), dict(ticket, issued_at=499))
    assert [gap(each) for each in unusable] == ["preview-unavailable"] * len(unusable)
    assert read == []  # the key is read only for a ticket that can be compared
    assert gap(ticket) is None and gap(dict(ticket, issued_at=500)) is None
    assert gap(ticket, scope={"config system admin/admin": "other"}) == "preview-changed"

    def unreadable():
        raise StateUnreadable(["the key is lost"])

    with pytest.raises(StateUnreadable):
        layer.scope_gap(ticket, "subject", "plan", scope, seconds=600, now=lambda: 1100, tag_key=unreadable)
