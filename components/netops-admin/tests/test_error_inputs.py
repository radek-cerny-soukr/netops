"""Device rows and configuration values must not appear in refusal messages."""
import pytest

from netops_admin import engine
from netops_admin import plugin_host
from netops_admin.errors import Rejected
from netops_core import plan_state
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_core.plugins.ft.plan import fortios

ios = plugin_host.cisco_layer("plan.ios")
ios_port_guard = plugin_host.cisco_layer("adapter.ios_port_guard")
nxos = plugin_host.cisco_layer("plan.nxos")

eos = plugin_host.family_layer("eos", "plan.eos")
access = plugin_host.family_layer("eos", "plan.eos_access_profiles")
forwarding = plugin_host.family_layer("eos", "plan.eos_forwarding_profiles")
eos_maintenance = plugin_host.family_layer("eos", "adapter.eos_maintenance")
exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
junos = plugin_host.family_layer("junos", "plan.junos")

exos = plugin_host.xt_layer("plan.exos")

MARK = "ADMIN_INPUT_CANARY"


@pytest.mark.parametrize("check, args", [
    (junos.commits, (MARK,)),
    (junos.text_value, (MARK + "?",)),
    (junos.canonical_address, (MARK,)),
    (ios._text, (MARK + "\n",)),
    (ios.canonical_address, ("next-hop", MARK)),
    (ios.route_key, (MARK,)),
    (nxos._text, (MARK + "\n",)),
    (exos._text, (MARK + '"',)),
    (exos.plain_address, (MARK,)),
    (exos.route_key, (MARK,)),
    (exos.vrrp_key, (MARK,)),
    (exos.shown_l3, ("IPv4 Forwarding: " + MARK, True)),
    (exos.route_rows, ("*s " + MARK + "/24 192.0.2.1 1 UG vlan1 5\nTotal number of routes = 1", 4)),
    (exos.listed_virtual_routers, ("Virtual Number of Number of Flags\nRouter VLANs Ports\n---\n" + MARK + "\n---",)),
    (eos._text, (MARK + "\n",)),
    (eos._description, (MARK + "?",)),
    (eos._speed, (MARK,)),
    (forwarding._description, (MARK + "?",)),
    (access.vlan_list, (MARK,)),
    (access.canonical_changes, (access.POE, {"limit": MARK})),
    (access._interface_line, (access.POE, "priority", MARK)),
    (eos_maintenance._targets, ([MARK],)),
])
def test_refusal_omits_configuration_input(check, args):
    with pytest.raises(Rejected) as caught:
        check(*args)
    assert MARK not in str(caught.value)


@pytest.mark.parametrize("check, args", [
    (ios_port_guard.fdb_ports, ("Mac Address Table\nVlan Mac Address Type Ports\n" + MARK, "0011.2233.4455", 1)),
    (ios_port_guard.root_ports, ("Root Port\nVLAN0001 " + MARK,)),
])
def test_guard_omits_unreadable_rows(check, args):
    with pytest.raises(ios_port_guard.Unreadable) as caught:
        check(*args)
    assert MARK not in str(caught.value)


def test_refused_junos_read_omits_device_message():
    with pytest.raises(Rejected) as caught:
        exec_junos._read(None, "show system commit", query=lambda command: "error: " + MARK)
    assert "show system commit" in str(caught.value)
    assert MARK not in str(caught.value)


def test_invalid_gateway_omits_input():
    with pytest.raises(Rejected, match="usable") as caught:
        exos.canonical_address("gateway", "dead:beef:bad")
    assert "dead:beef:bad" not in str(caught.value)


@pytest.mark.parametrize("table", ["vrf", "poe"])
def test_unsupported_eos_lines(table):
    block = eos.Block("vrf instance test", 1)
    block.children.append(forwarding.INDENT + MARK)
    _, reasons = (forwarding._vrf_state(block) if table == "vrf"
                  else access.interface_state(access.POE, ["poe priority " + MARK]))
    assert reasons and MARK not in str(reasons)


@pytest.mark.parametrize("module", [pytest.param(engine.fortios, id="planning"), fortios])
@pytest.mark.parametrize("field", ["tcp-portrange", "dst"])
def test_fortios_reasons_omit_invalid_values(module, field):
    class EmptySnapshot:
        root = module.parse_snapshot("")

        def entries(self, table):
            return {}

    if field == "tcp-portrange":
        reasons = module.service_prechecks(EmptySnapshot(), "service", {field: MARK})
        assert reasons and MARK not in str(reasons)
        return
    with pytest.raises(fortios.Rejected if module is fortios else Rejected) as caught:
        module.route6_prechecks(EmptySnapshot(), "1", {"dst": MARK}, None, {})
    assert MARK not in str(caught.value)


@pytest.mark.parametrize("module, options", [
    pytest.param(fortios_redact, {}, id="configured"),
    (fortios_redact, {"configuration": None}),
])
def test_non_text_change_name_is_not_echoed(module, options):
    if not options:
        options = {"configuration": plugin_host.host().configuration}
    names = module.plan_refusal(None, None, {(MARK,): "value"}, **options)
    assert names and MARK not in str(names)


@pytest.mark.parametrize("module, options", [(engine, {}), (plan_state, {"mask": "<redacted-secret>"})])
def test_verify_difference_names_the_field_only(module, options):
    result = module._difference("description", {"description": MARK}, {"description": [MARK]}, **options)
    assert "description" in result and MARK not in result


@pytest.mark.parametrize("role", ["admin", "core"])
def test_invalid_inventory_alias(role):
    from netops_admin import config
    from netops_core.config import check_admin_device

    with pytest.raises(Rejected, match="inventory alias") as caught:
        if role == "admin":
            config._device(MARK + "!", {})
        else:
            check_admin_device(MARK + "!", {}, allowed=(), platforms=(), require=config._require, shown=config.shown)
    assert MARK not in str(caught.value)


def test_invalid_object_key(exos_snapshot):
    from conftest import request_bytes
    from netops_admin.request import parse_request

    request = parse_request(request_bytes(table="vlan", key=MARK + "!", changes={"tag": 3000}))
    with pytest.raises(Rejected, match="does not match") as caught:
        engine.build_plan("exos", exos_snapshot, request, firmware="33.7.1.6")
    assert MARK not in str(caught.value)


def test_invalid_rename_target(exos_snapshot):
    from netops_admin.profiles import find_profile

    snapshot = exos.load(exos_snapshot.decode(), "33.7.1.6")
    reasons = exos.rename_prechecks(snapshot, find_profile("exos", "vlan", "33.7.1.6"), "guest", MARK + "!", {})
    assert reasons and MARK not in str(reasons)


def test_refused_dynamic_junos_read_omits_arguments():
    with pytest.raises(Rejected) as caught:
        exec_junos._read(None, "show interfaces " + MARK + " terse", query=lambda command: "error: refused")
    assert MARK not in str(caught.value)
