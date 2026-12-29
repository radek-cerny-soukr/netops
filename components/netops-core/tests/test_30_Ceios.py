"""The IOS and IOS XE execution modules in the Cisco package: isolated import, registry lookups and host services."""

import re
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import AccessError as ApiAccessError
from netops_core.api import Family, Rejected
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins import cs

NAMES = {
    "adapter.exec_ios": (
        "DRIFT_FRACTION", "ENROLLMENT_TIMER_SECONDS", "EXEC_BANNER_LOST", "EXEC_BANNER_LOST_REASON", "MIN_MINUTES",
        "QUERY_ADDRESSES", "QUERY_PRIVILEGE", "QUERY_TCP", "QUERY_USERS", "READBACK_BUDGET_SECONDS",
        "_identity_prechecks", "_management", "_query", "accounts_check", "clear_access_error", "clear_prechecks",
        "clear_readback", "dhcp_read_failure", "enrollment_pending_timer", "foreign_sessions", "has_exec_banner",
        "hostname", "leftovers", "link_state", "observe", "observe_clear", "pending", "persist", "poe_answer",
        "port_neighbors", "ports", "prechecks", "prompt_spec", "routing_management", "running_version",
        "safeguard_absent", "safeguard_label", "safeguard_state", "write_clear"),
    "adapter.exec_ios_vlan": ("observe", "plan_prechecks"),
}
PORT = "GigabitEthernet0/1"


def _run(script, *arguments):
    subprocess.run([sys.executable, "-B", "-c", script, *arguments], check=True, timeout=120)


@pytest.mark.parametrize("name", NAMES)
def test_layer_loads_alone_and_offers_every_name(name):
    _run("""
import sys
from netops_core import plugins, registry
from netops_core.api import Family

name, wanted = sys.argv[1], sys.argv[2:]
module = registry.layer(Family.CISCO, name)
assert module.__name__ == "netops_core.plugins.cs." + name
missing = [item for item in wanted if not hasattr(module, item)]
assert not missing, missing
loaded = [item for item in sys.modules if item.startswith("netops_core.plugins.")]
assert all(item.startswith("netops_core.plugins.cs") for item in loaded), loaded
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
assert Family.CISCO.value in plugins.PACKAGE_NAMES
""", name, *NAMES[name])


@pytest.mark.parametrize("import_first", [True, False])
@pytest.mark.parametrize("name", ["exec_ios", "exec_ios_vlan"])
def test_import_and_registry_share_the_module(name, import_first):
    _run("""
import importlib
import sys
from netops_core import registry
from netops_core.api import Family

name, import_first = sys.argv[1], sys.argv[2] == "True"
path = "netops_core.plugins.cs.adapter." + name
if import_first:
    direct = importlib.import_module(path)
layer = registry.layer(Family.CISCO, "adapter." + name)
if not import_first:
    direct = importlib.import_module(path)
assert direct is layer is sys.modules[path]

# Replacing the shared function must affect the VLAN adapter as well.
from netops_core.plugins.cs.adapter import exec_ios, exec_ios_vlan
ios = registry.layer(Family.CISCO, "adapter.exec_ios")
vlan = registry.layer(Family.CISCO, "adapter.exec_ios_vlan")
assert vlan is exec_ios_vlan
for writer, value in ((exec_ios, "one"), (ios, None), (ios, "two"), (exec_ios, None)):
    writer.pending = lambda access, value=value: value
    assert exec_ios.pending(None) == ios.pending(None) == value
    assert vlan.safeguard_absent(None, {}) is (value is None)
""", name, str(import_first))


class Refused(Exception):
    """The access error of the test host. It is no api error, so only the class of the host can catch it."""


class ConnectionRefused(Refused):
    pass


class Calls:
    """Record each service call with its arguments and answer it from a table."""

    def __init__(self, **answers):
        self.log, self.answers = [], answers

    def group(self, group, *members):
        def member(name):
            def call(*args, **kwargs):
                self.log.append((group + "." + name, args, kwargs))
                return self.answers.get(name)
            return call
        return SimpleNamespace(**{name: member(name) for name in members})

    def named(self, name):
        return [(args, kwargs) for called, args, kwargs in self.log if called == name]


def _host(calls):
    access = calls.group("access", "fresh_ssh_readback")
    access.AccessError, access.SSHConnectionRefused = Refused, ConnectionRefused
    return SimpleNamespace(
        access=access, execute=calls.group("execute", "PromptSpec"),
        engine=calls.group("engine", "observed_state", "check_view"),
        endpoint_neighbors=calls.group("endpoint_neighbors", "guard_switch", "bind", "approved_switch"),
        oneshot=calls.group("oneshot", "port_name", "port_protected"),
        port_guard=calls.group("port_guard", "observe_port", "enforced", "management_needed"))


def _in_call(calls):
    host = _host(calls)
    return converting_errors(lambda error: None, host=lambda: host, role=Role.ADMIN)


@pytest.fixture
def layer():
    return registry.layer(Family.CISCO, "adapter.exec_ios")


@pytest.fixture
def replace(monkeypatch):
    """Stand in for a module of the package that this module imports when it is called."""
    def install(name, **members):
        package, _, short = name.rpartition(".")
        path = cs.__name__ + "." + name
        module = ModuleType(path)
        vars(module).update(members)
        parent = sys.modules.get(cs.__name__ + "." + package)
        if parent is None:
            parent = __import__(cs.__name__ + "." + package, fromlist=["_"])
        monkeypatch.setitem(sys.modules, path, module)
        monkeypatch.setattr(parent, short, module, raising=False)
        return module
    return install


def test_prompt_comes_from_the_host(layer, replace):
    ios = replace("plan.ios", cli_error=object())
    calls = Calls(PromptSpec="spec")
    with _in_call(calls):
        assert layer.prompt_spec("r1") == "spec"
    assert calls.log == [("execute.PromptSpec", (), dict(
        anchor=b"\nr1", ends=(b"#", b">"), continuation=None, error=ios.cli_error))]


def _raising(error):
    def read(*_args, **_kwargs):
        raise error
    return read


def test_check_account_keeps_a_refused_connection_apart(layer, replace):
    replace("plan.ios", privilege=int)
    with _in_call(Calls()):
        with pytest.raises(ConnectionRefused):
            layer.check_account_privilege(SimpleNamespace(check_query=_raising(ConnectionRefused("refused"))))
        for error in (Refused("lost"), Rejected(["lost"])):
            with pytest.raises(Rejected) as refused:
                layer.check_account_privilege(SimpleNamespace(check_query=_raising(error)))
            assert refused.value.reason_codes == ["check_account_privilege"]
            assert "could not be read (lost)" in refused.value.reasons[0]
        with pytest.raises(Rejected) as refused:
            layer.check_account_privilege(SimpleNamespace(check_query=lambda command: "15"))
        assert "privilege 15" in refused.value.reasons[0]
        assert layer.check_account_privilege(SimpleNamespace(check_query=lambda command: "1")) == 1


@pytest.mark.parametrize("text, reads, dhcp, acl", [
    ("read timed out", "ios_port_read_timeout", "ios_dhcp_read_timeout", "ios_acl_read_timeout"),
    ("read failed", "port_usage_unreadable", "unreadable", "ios_acl_readback_unreadable"),
])
def test_access_error_of_the_host_becomes_the_same_refusal(layer, replace, text, reads, dhcp, acl):
    replace("plan.ios", dhcp_unreadable=lambda: Rejected(["dhcp"], reason_codes=["unreadable"]))
    replace("plan.ios_acl", refuse=lambda reason, code: Rejected([reason], reason_codes=[code]))
    failing = _raising(Refused(text))
    with _in_call(Calls()):
        for call, code in ((lambda: layer._port_read(failing, "show x", "x", xe=True), reads),
                           (lambda: layer._dhcp_read(failing, "show x"), dhcp),
                           (lambda: layer._acl_guarded(failing), acl)):
            with pytest.raises(Rejected) as refused:
                call()
            assert refused.value.reason_codes == [code]
        # Another error is not an access error of the host.
        with pytest.raises(ApiAccessError):
            layer._port_read(_raising(ApiAccessError(text)), "show x", "x")


def test_clear_and_routing_reads_use_the_access_error_of_the_host(layer, replace, monkeypatch):
    replace("plan.ios", clear_unreadable=lambda: Rejected(["clear"], reason_codes=["unreadable"]), WIRELESS_CLIENT="w",
            clear_entry_identity=lambda row: row)
    replace("plan.cisco_port_auth", REAUTH="reauth")
    replace("plan.cisco_management_auth", CLEAR="vty")
    replace("plan.cisco_routing", refuse=lambda reason, code: Rejected([reason], reason_codes=[code]))
    target = SimpleNamespace(table="neighbor-discovery", read="show ipv6 neighbors", write="clear ipv6 neighbors")
    failing = _raising(Refused("connection lost"))
    with _in_call(Calls()):
        with pytest.raises(Rejected) as refused:
            layer.observe_clear(SimpleNamespace(check_query_status=failing), target)
        assert refused.value.reason_codes == ["unreadable"]
        monkeypatch.setattr(layer, "observe_clear", lambda access, target: {"entries": []})
        plan = {"predicted": {"before": {"entries": []}}}
        access = SimpleNamespace(apply=failing, last_answers=["x\n%s\n" % layer.ND_DELETE_REFUSED])
        with pytest.raises(Rejected) as refused:
            layer.write_clear(access, None, target, plan)
        assert refused.value.reason_codes == ["clear_command_refused"]
        access.last_answers = []
        with pytest.raises(Refused):
            layer.write_clear(access, None, target, plan)
        monkeypatch.setattr(layer, "_management", failing)
        with pytest.raises(Rejected) as refused:
            layer.routing_management(None, None, None, {"Vlan1"})
        assert refused.value.reason_codes == ["cisco_routing_read_unreadable"]


@pytest.mark.parametrize("archive, returned", [("flash:own", True), ("flash:other", False)])
def test_revert_resets_the_readback_connection(layer, monkeypatch, archive, returned):
    monkeypatch.setattr(layer, "pending", lambda access: None)
    monkeypatch.setattr(layer, "_owned", lambda access, record, found: True)
    monkeypatch.setattr(layer, "_send_owned", lambda access, record, command, spec: (
        command == "configure revert now", "Rollback Confirmed Change: rolling to:flash:own"))
    calls, access = Calls(), object()
    with _in_call(calls):
        assert layer.revert_now(access, {"safeguard": {"archive": archive}}, None) is returned
    assert calls.log == [("access.fresh_ssh_readback", (access,), {})]


@pytest.mark.parametrize("same", [True, False])
def test_batch_compares_the_observed_state_through_the_engine(layer, replace, monkeypatch, same):
    replace("plan.ios", batch_interface=lambda table, key: None, load=lambda text, firmware: SimpleNamespace(
        blocks=(), interfaces=()), refused=lambda text: False, L3_TABLE="l3-interface")
    replace("plan.ios_acl", BINDING="acl-binding")
    vlan = registry.layer(Family.CISCO, "adapter.exec_ios_vlan")
    seen = []
    monkeypatch.setattr(vlan, "plan_prechecks", lambda *args: seen.append(args) or [])
    monkeypatch.setattr(layer, "observe", lambda access, plan: {"name": "users"})
    calls = Calls(observed_state="state", check_view="state" if same else "other")
    plan = {"table": "vlan", "key": "2000", "op": "update", "predicted": {"before": None, "after": {}}}
    device = SimpleNamespace(firmware="fw")
    access = SimpleNamespace(query=lambda command: "VTP Operating Mode : Transparent\nVTP version running : 2\n")
    with _in_call(calls):
        if same:
            layer.batch_prechecks(access, device, plan, "text", [])
        else:
            with pytest.raises(Rejected) as refused:
                layer.batch_prechecks(access, device, plan, "text", [])
            assert refused.value.reason_codes == ["ios_batch_read_unreadable"]
        access.query = _raising(Refused("timed out"))
        with pytest.raises(Rejected) as refused:
            layer.batch_prechecks(access, device, plan, "text", [])
        assert refused.value.reason_codes == ["ios_batch_read_timeout"]
    assert seen == [(access, device, plan, "text")]
    assert calls.log == [("engine.observed_state", (plan, {"name": "users"}), {}), ("engine.check_view", (plan, None), {})]


def _port_ios(replace, trunk):
    snapshot = SimpleNamespace(interfaces={PORT: ()}, addresses=lambda: {"192.0.2.1": "Vlan99"},
                               interface_lines=lambda key: ["channel-group 1 mode active"])
    replace("plan.ios", load=lambda text, firmware: snapshot, ACTION_TABLES=("port-bounce",), POE_TABLES=(),
            BOUNCE_TABLE="port-bounce", POE_CYCLE_TABLE="poe-cycle", LAG=re.compile("channel-group "),
            refused=lambda text: False, session_addresses=lambda text: {"192.0.2.1"},
            ip_interfaces=lambda text: {"192.0.2.1": "Vlan99"}, switchport=lambda text, key: {
                "mode": "trunk" if trunk else "static access"},
            switchport_membership=lambda text, key: {"mode": "trunk" if trunk else "access", "access-vlan": "10",
                                                     "voice-vlan": "none", "allowed-vlans": "10", "native-vlan": "1"},
            switchport_operational_mode=lambda text, key, xe: "trunk" if trunk else "static access",
            vlan_numbers=lambda text: [10], status_row=lambda text, key: "connected",
            lldp_rows=lambda text, require_complete: ["Gi0/1"], cdp_rows=lambda text, require_complete: [],
            short_name=lambda key: "Gi0/1", cdp_name=lambda key: "Gig 0/1", learned_macs=lambda text, key: 3)
    return snapshot


@pytest.mark.parametrize("trunk", [False, True])
def test_one_shot_port_action_asks_the_host(layer, replace, trunk):
    snapshot = _port_ios(replace, trunk)
    neighbors, observed = [], []

    def cisco_endpoints(read, key, lldp, cdp, normalize, *, trunk):
        neighbors.append((read("show lldp neighbors detail"), key, lldp, cdp, normalize("Gi0/1"), trunk))
        return 1, ["phone"]

    replace("adapter.cisco_endpoint_neighbors", cisco_endpoints=cisco_endpoints)
    replace("adapter.ios_port_guard", observe=lambda *args, **kwargs: observed.append((args, kwargs)))
    calls = Calls(port_name=PORT, port_protected=False, approved_switch=True, enforced=True, management_needed=True)
    plan = {"key": PORT, "table": "port-bounce", "oneshot": True, "endpoint_impact": PORT, "prechecks": [],
            "port_impact": {}}
    device = SimpleNamespace(platform="ios", firmware="fw", protected={}, audit_policy={"protected_ports": ["Gi0/9"]})
    access = SimpleNamespace(query=lambda command: "answer", check_query=lambda command: "answer")
    with _in_call(calls):
        assert layer._port_action_prechecks(access, device, plan, "text") == []
    assert neighbors == [("answer", PORT, 1, 0, PORT, trunk)]
    assert calls.log == [
        ("oneshot.port_protected", ("ios", PORT, ["Gi0/9"]), {}),
        ("oneshot.port_name", ("ios", "Gi0/1"), {}),
        ("endpoint_neighbors.guard_switch", (plan, 1, ["phone"], "port_uplink" if trunk else "port_lldp_neighbor"),
         {"tagged": trunk}),
        ("endpoint_neighbors.bind", (plan, ["phone"]), {}),
        ("endpoint_neighbors.approved_switch", (plan,), {}),
        ("port_guard.observe_port", (), {"lag": True, "routed": False, "mac_count": 3}),
        ("port_guard.enforced", (plan,), {}),
        ("port_guard.management_needed", (["phone"], 1), {"tagged": trunk}),
    ]
    assert plan["port_impact"] == {"discovery_tagged": trunk}
    assert observed == [((access.query, snapshot, PORT, "answer", {"192.0.2.1": "Vlan99"}), {"stp": False})]


def test_protected_port_and_ios_xe_names(layer, replace):
    _port_ios(replace, False)
    replace("adapter.ios_port_guard")
    plan = {"key": PORT, "table": "port-bounce", "oneshot": True, "prechecks": []}
    device = SimpleNamespace(platform="ios", firmware="fw", protected={}, audit_policy=None)
    access = SimpleNamespace(query=lambda command: "answer", check_query=lambda command: "answer")
    calls = Calls(port_protected=True)
    with _in_call(calls), pytest.raises(Rejected) as refused:
        layer._port_action_prechecks(access, device, plan, "text")
    assert refused.value.reason_codes == ["port_protected"]
    assert calls.log == [("oneshot.port_protected", ("ios", PORT, ()), {})]
    replace("adapter.cisco_endpoint_neighbors",
            cisco_endpoints=lambda read, key, lldp, cdp, normalize, *, trunk: normalize("Gi1/0/1"))
    calls = Calls(port_name="GigabitEthernet1/0/1")
    with _in_call(calls):
        assert layer.port_neighbors(access.query, PORT, counts=(1, 0), xe=True) == "GigabitEthernet1/0/1"
    assert calls.log == [("oneshot.port_name", ("iosxe", "Gi1/0/1"), {})]
