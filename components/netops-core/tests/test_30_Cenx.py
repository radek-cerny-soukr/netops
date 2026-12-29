"""NX-OS execution layers, their native import paths and the host services they call."""

import json
import re
import subprocess
import sys
from importlib import import_module
from importlib.util import find_spec
from ipaddress import ip_address
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

from netops_core import api, host, plugins, registry
from netops_core.domain import Role

EXPORTS = {
    "adapter.nxos_clear": (
        "FIRMWARE KIND TABLES config_digest ethernet observation prediction readback stable target"
    ),
    "adapter.exec_nxos": (
        "QUERY_CHECKPOINTS QUERY_USERS SWITCH_MARGIN_CODE SWITCH_MARGIN_REASON _require_oob_management checkpoints "
        "observe_clear prompt_spec read_save_diff recover_bounce routing_management run_bounce save_prechecks "
        "service_read_error switch_bounce_budget timer_seconds"
    ),
}
PREFIX = "netops_core.plugins.cs."
KEY = "Ethernet1/1"
UP, DOWN = {"admin": "up", "link": "up"}, {"admin": "down", "link": "down"}
# The names that exec_nxos reads from its planner while it loads or in the calls below.
NXOS = {name: name.lower().replace("_", "-") for name in (
    "ACL_BINDING_TABLE ACL_TABLE BOUNCE_TABLE DNS_DOMAIN DNS_SERVER MEMBERSHIP_TABLE NTP_SERVER NTP_SOURCE RELAY_TABLE "
    "SYSLOG_SERVER SYSLOG_SOURCE VLAN_TABLE").split()}


def _layer(name):
    return registry.layer(api.Family.CISCO, name)


def _dependencies():
    """Stand in only for the modules that this tree does not have."""
    stubs = {
        PREFIX + "plan.nxos": dict(NXOS, MONTHS=("Jan",), SVI=re.compile(r"Vlan([0-9]+)"), cli_error=Mock(),
                                   unreadable=lambda what: api.Rejected([what], reason_codes=["unreadable"])),
        "netops_core.disclosure.secret_syntax_indented": {"Masker": Mock()},
    }
    for name in ("plan.cisco_routing", "plan.cisco_port_settings", "adapter.cisco_endpoint_neighbors",
                 "adapter.cisco_forwarding_guard", "adapter.cisco_identity"):
        stubs[PREFIX + name] = {}
    for name, members in stubs.items():
        if find_spec(name) is None:
            sys.modules[name] = ModuleType(name)
            vars(sys.modules[name]).update(members)


def _assert_isolated():
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert not [name for name in sys.modules if name.startswith("netops_core.plugins.")
                and name != PREFIX[:-1] and not name.startswith(PREFIX)]
    assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert "cs" in plugins.PACKAGE_NAMES


def _check_imports(order):
    _dependencies()
    for name, exports in EXPORTS.items():
        path = PREFIX + name
        assert path not in sys.modules
        if order == "import":
            direct = import_module(path)
        module = _layer(name)
        assert module is sys.modules[path]
        assert not [key for key in exports.split() if not hasattr(module, key)], name
        if order == "isolated":
            continue
        if order == "registry":
            direct = import_module(path)
        assert direct is module
        key = exports.split()[0]
        for source, target in ((module, direct), (direct, module)):
            with patch.object(source, key, object()) as marker:
                assert getattr(target, key) is marker
    if order == "isolated":
        _assert_isolated()
        for check in (_check_refusals, _check_save, _check_requests, _check_batch, _check_port, _check_guard,
                      _check_bounce, _check_recovery):
            check(_layer("adapter.exec_nxos"))
        _assert_isolated()


class Lost(Exception):
    """The access error of the host."""


def _services():
    groups = {name: Mock() for name in ("admin_accounts", "audit_gate", "endpoint_neighbors", "engine", "execute",
                                        "oneshot", "port_guard", "request")}
    groups["port_guard"].configure_mock(THIS_PORT="here", ELSEWHERE="elsewhere")
    return SimpleNamespace(access=SimpleNamespace(AccessError=Lost), save=SimpleNamespace(SNAPSHOT_INPUT="public form"),
                           **groups)


def _calling(services):
    return host.converting_errors(lambda error: error, role=Role.ADMIN, host=lambda: services)


def _refused(code, function, *args):
    with pytest.raises(api.Rejected) as refused:
        function(*args)
    assert refused.value.reason_codes == [code]
    return refused.value


def _check_refusals(module):
    clear = _layer("adapter.nxos_clear")
    assert module.nxos_clear is clear and module.Rejected is clear.Rejected is api.Rejected
    assert module.SnapshotRejected is api.SnapshotRejected
    target = clear.target("port-counters", "Eth1/2", {})
    assert (target.read, target.write) == ("show interface Ethernet1/2", "clear counters interface Ethernet1/2")
    _refused("clear_invalid_target", clear.target, "ip-arp", "192.0.2.1", {"vrf": "all"})
    with patch.object(module.nxos, "unreadable", side_effect=lambda what: api.Rejected([what], reason_codes=["seen"])):
        assert _refused("seen", module._document, '{"a": 1, "a": 2}', "rows").reasons == ["rows"]
    # No service is needed to load the layer or to judge a text. A call that needs one names the missing host.
    with pytest.raises(host.HostUnavailable):
        module.prompt_spec("switch")

    services, access = _services(), Mock()
    with _calling(services):
        assert module.prompt_spec("switch") is services.execute.PromptSpec.return_value
        services.execute.PromptSpec.assert_called_once_with(
            anchor=b"\rswitch", ends=(b"# ",), continuation=None, error=module.nxos.cli_error, seconds=module._line_seconds)
        access.check_query.side_effect = Lost("gone")
        _refused("clear_readback_unreadable", module.observe_clear, access, "port-counters", target)
        access.check_query.assert_called_once_with(target.read)
        access.query.side_effect = Lost("gone")
        with patch.object(module.nxos, "nxos_version", create=True) as version:
            _refused("clear_readback_unreadable", module.clear_device_prechecks, access, None, "")
            version.assert_not_called()
        access.check_query.side_effect = ValueError("other")
        with pytest.raises(ValueError, match="other"):
            module.observe_clear(access, "port-counters", target)


def _check_save(module):
    text = ("*** Startup-config\n--- Running-config\n***************\n*** 1,2 ****\n  hostname a\n- old\n"
            "--- 1 ----\n  hostname a\n")
    secret = SimpleNamespace(kind="password", use=lambda: "example")
    access = Mock(credential=secret, check_credential=None)
    masker = Mock(command=lambda line: ("<%s>" % line, 0))
    services = _services()
    with _calling(services), patch.object(module.cisco, "Masker", return_value=masker) as built:
        access.query_status.return_value = 0, text
        state = module.read_save_diff(access)
        access.query_status.assert_called_once_with("show running-config diff")
        built.assert_called_once_with("nxos", ("example",))
        assert list(state) == ["diff_sha256", "diff", "snapshot_input"]
        assert state["snapshot_input"] == "public form"
        assert state["diff"][2:] == ["***************", "*** 1,2 ****", "  <hostname a>", "- <old>", "--- 1 ----",
                                     "  <hostname a>"]
        assert module.parse_save_diff("") == {"diff_sha256": module.hashlib.sha256(b"").hexdigest(), "diff": [],
                                               "snapshot_input": "public form"}
        for error, code in (("read timed out", "nxos_save_read_timeout"), ("closed", "nxos_save_diff_unreadable")):
            access.query_status.side_effect = Lost(error)
            _refused(code, module.read_save_diff, access)


def _check_requests(module):
    services, runtime, wanted = _services(), object(), object()
    execute = services.execute
    with _calling(services):
        parsed = module.request(module.BOUNCE, "switch", 7, "reason", "words", "id", endpoint_impact=KEY)
        assert parsed is services.request.parse_request.return_value
        (raw,), options = services.request.parse_request.call_args
        assert not options and raw == json.dumps({
            "device": "switch", "table": module.nxos.BOUNCE_TABLE, "op": "update", "key": "7", "reason": "reason",
            "user_request": "words", "request_id": "id", "changes": {"admin-state": "disabled"},
            "endpoint_impact": KEY}).encode()

        def prepared(*args, plan_out, **options):
            plan_out.append({"commands": ["off"], "inverse": ["on"]})
            return {"commands": ["off"]}, refused

        execute.preview_plan.side_effect = prepared
        for refused in (False, True):
            execute.count_rejection.reset_mock()
            assert module.preview(runtime, "switch", module.BOUNCE, wanted) == {
                "commands": ["off"], "operation": module.BOUNCE, "hold_seconds": module.HOLD_SECONDS,
                "cycle_commands": ["off", "on"]}
            assert execute.count_rejection.mock_calls == [call(runtime)] * refused
        assert execute.preview_plan.call_args.args == (runtime, "switch", wanted)
        assert execute.preview_plan.call_args.kwargs.keys() == {"action", "plan_out"}
        assert execute.preview_plan.call_args.kwargs["action"] == module.BOUNCE
        # The Admin classes for a busy device and an exhausted budget pass the host unchanged.
        for counted in (True, False):
            error = RuntimeError("role refusal")
            execute.preview_plan.side_effect, execute.counts_as_rejection.return_value = error, counted
            execute.count_rejection.reset_mock()
            with pytest.raises(RuntimeError) as raised:
                module.preview(runtime, "switch", module.BOUNCE, wanted)
            assert raised.value is error
            execute.counts_as_rejection.assert_called_with(error)
            assert execute.count_rejection.mock_calls == [call(runtime)] * counted

        assert module.apply(runtime, "switch", module.BOUNCE, wanted,
                            expected_plan_sha256="hash") is execute.apply_counted.return_value
        execute.expected_plan.assert_called_once_with(wanted, "hash")
        execute.apply_counted.assert_called_once_with(
            runtime, "switch", wanted, expected_plan=execute.expected_plan.return_value, action=module.BOUNCE)
        execute.expected_plan.side_effect = api.Rejected(["changed"], reason_codes=["plan_changed"])
        execute.count_rejection.reset_mock()
        _refused("plan_changed", module.apply, runtime, "switch", module.BOUNCE, wanted)
        execute.count_rejection.assert_called_once_with(runtime)
        assert execute.apply_counted.call_count == 1


def _check_batch(module):
    services, access = _services(), object()
    plan = {"table": module.nxos.VLAN_TABLE, "key": "10", "predicted": {"before": None, "after": {}}}
    services.engine.observed_state.return_value = services.engine.check_view.return_value = "state"
    with (_calling(services), patch.object(module.nxos, "interface_target", return_value=None, create=True),
          patch.object(module, "plan_prechecks", return_value=[]), patch.object(module, "observe_vlan") as observed):
        module.batch_prechecks(access, None, plan, "", [])
        services.engine.observed_state.assert_called_once_with(plan, observed.return_value)
        services.engine.check_view.assert_called_once_with(plan, None)
        services.engine.check_view.return_value = "other"
        with pytest.raises(api.Rejected, match="planned starting state"):
            module.batch_prechecks(access, None, plan, "", [])
        observed.side_effect = Lost("read timed out")
        _refused("nxos_l2_read_timeout", module.batch_prechecks, access, None, plan, "", [])


def _check_port(module):
    services, access, neighbors = _services(), Mock(), [{"chassis_id": "example"}]
    guard, discovery = services.port_guard, services.endpoint_neighbors
    snapshot = SimpleNamespace(interfaces={KEY: None}, interface_lines=lambda _key: [], hostname="switch")
    device = SimpleNamespace(audit_policy={"protected_ports": ["listed"]}, protected={}, check_address=None)
    plan = {"table": module.nxos.BOUNCE_TABLE, "key": KEY, "endpoint_impact": KEY, "prechecks": [], "firmware": None,
            "predicted": {"before": {}, "after": {}}}
    planner = {"status_row": {"status": "connected", "vlan": "10"}, "disruptive": True, "load": snapshot,
               "short_name": "Eth1/1", "trunk_ports": set(), "mac_types": ["dynamic"], "lldp_rows": ["Eth1/1"],
               "bounce_mode": "access"}
    with _calling(services), patch.multiple(module.nxos, create=True, **{
            name: Mock(return_value=value) for name, value in planner.items()}):
        with (patch.object(module, "port_neighbors", return_value=(1, neighbors)),
              patch.object(module, "interface_operational", return_value=UP),
              patch.object(module, "guard_facts") as facts):
            services.oneshot.port_protected.return_value = True
            _refused("port_protected", module.port_prechecks, access, device, plan, "text")
            services.oneshot.port_protected.assert_called_once_with("nxos", KEY, ["listed"])
            access.query.assert_not_called()
            services.oneshot.port_protected.return_value = False
            assert module.port_prechecks(access, device, plan, "text") == []
    guard.observe_port.assert_called_once_with(lag=False, routed=False, mac_count=1)
    discovery.guard_switch.assert_called_once_with(plan, 1, neighbors, "port_lldp_neighbor", tagged=False)
    assert guard.enforced.mock_calls[0] == call(plan)
    guard.management_needed.assert_called_with(neighbors, 1, tagged=False)
    discovery.bind.assert_called_once_with(plan, neighbors)
    discovery.approved_switch.assert_called_once_with(plan)
    assert plan["port_impact"]["discovery_tagged"] is False
    facts.assert_called_once_with(access, snapshot, KEY, stp=False)


def _check_guard(module):
    peer, snapshot = ip_address("192.0.2.1"), SimpleNamespace(hostname="switch")
    read = Mock()
    access = SimpleNamespace(with_interactive_reader=Mock(side_effect=lambda spec, inspect: inspect(read)))
    planner = dict(ssh_session_peer=peer, unmap_ipv4=peer, ssh_session_vrf="management", spanning_tree_root_ports={KEY})
    with patch.multiple(module.nxos, create=True, short_name=lambda name: name,
                        **{name: Mock(return_value=value) for name, value in planner.items()}):
        for interface, result, detail in (
                ("mgmt0", "elsewhere", "peer 192.0.2.1 in VRF management: the route leaves through mgmt0 (out of band)"),
                (KEY, "here", "peer 192.0.2.1, the route leaves through " + KEY)):
            services = _services()
            with _calling(services), patch.object(module.nxos, "route_paths", create=True,
                                                  return_value=(True, [(peer, interface, "direct")])):
                module.guard_facts(access, snapshot, KEY)
            assert services.port_guard.mock_calls == [call.observe_port(stp_root=True),
                                                      call.observe_management(result, detail)]
            assert access.with_interactive_reader.call_args.args[0] is services.execute.PromptSpec.return_value
        services = _services()
        read.side_effect = Lost("refused")
        with _calling(services):
            module.guard_facts(access, snapshot, KEY)
        assert services.port_guard.mock_calls == [
            call.observe_port_unreadable("stp_root", "show spanning-tree root: refused"),
            call.observe_management(None, "show users: refused")]
        for error, detail in ((TimeoutError(), "timeout"), (Lost("closed"), "closed")):
            services = _services()
            access.with_interactive_reader.side_effect = error
            with _calling(services):
                module.guard_facts(access, snapshot, KEY)
            detail = "the interactive read failed (%s)" % detail
            assert services.port_guard.mock_calls == [call.observe_port_unreadable("stp_root", detail),
                                                      call.observe_management(None, detail)]


class Runtime:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _bounce(module):
    services = _services()
    neighbors = [{"chassis_id": "example"}]
    services.endpoint_neighbors.configure_mock(SWITCH_RETURN_SECONDS=180)
    services.endpoint_neighbors.approved_switch.return_value = neighbors
    services.endpoint_neighbors.ordered.side_effect = lambda rows: rows
    services.endpoint_neighbors.chassis_ids.return_value = ["example"]
    services.endpoint_neighbors.retryable_read_errors.return_value = (TimeoutError,)
    services.engine.verify.return_value = {"result": "match", "differences": []}
    services.execute.Deadline.side_effect = lambda *_args: SimpleNamespace(
        read=lambda access, query, *args: query(access, *args), poll=lambda _seconds: True)
    device = SimpleNamespace(confirm_margin_seconds=10)
    plan = {"key": KEY, "table": module.nxos.BOUNCE_TABLE, "commands": ["off"], "inverse": ["on"],
            "cycle_state": {"link": "up"}, "port_impact": {"mode": "access", "discovery_tagged": False}}
    record = {"accounts": "accounts", "audit_policy": "policy", "audit_before": "before"}
    return services, neighbors, device, plan, record


def _check_bounce(module):
    services, neighbors, device, plan, record = _bounce(module)
    discovery, execute, engine = services.endpoint_neighbors, services.execute, services.engine
    runtime, adapter = Runtime(), object()
    access = Mock(snapshot=Mock(return_value="text"))
    services.admin_accounts.observe.return_value = "accounts"
    states = [UP, DOWN, TimeoutError(), dict(UP)]
    with (_calling(services), patch.object(module, "interface_operational", side_effect=states),
          patch.object(module, "port_neighbors", return_value=(1, neighbors)) as read_neighbors,
          patch.object(module, "before_write", return_value=None),
          patch.object(module, "remove_safeguard", return_value=True)):
        assert module.switch_bounce_budget(device) == (
            module.HOLD_SECONDS + 180 + module.WRITE_BUDGET_SECONDS + module.READBACK_BUDGET_SECONDS + 10)
        assert module.run_bounce(runtime, adapter, access, record, plan, device, 1000) is execute.finish.return_value
        discovery.ReturnWatch.assert_called_once_with(read_neighbors, plan, module.HOLD_SECONDS, gap=True, tagged=False)
    assert access.apply.mock_calls == [call(["off"], execute.spec.return_value), call(["on"], execute.spec.return_value)]
    execute.spec.assert_called_once_with(record)
    assert execute.Deadline.mock_calls == [call(runtime, 1000, "bounce safeguard expired"),
                                           call(runtime, 180, "bounce link readback expired")]
    assert [item.args[2] for item in execute.step.mock_calls] == [
        "change_start", "port_off", "port_restore_sent", "port_restored", "postcheck_passed", "confirm_start"]
    services.admin_accounts.observe.assert_called_once_with(runtime, adapter, access, device, "text")
    services.audit_gate.evaluate.assert_called_once_with("nxos", "text", "policy", plan["table"], "before")
    assert engine.verify.mock_calls == [call(plan, b"text", expect="before")] * 2
    execute.persist.assert_called_once_with(runtime, adapter, access, record)
    execute.finish.assert_called_once_with(runtime, record, "confirmed")
    execute.settle_after_expiry.assert_not_called()
    assert record["cycle"] == {"before": UP, "off": DOWN, "after": {**UP, "neighbor_chassis": ["example"]}}

    # Too little of the timer: nothing is sent and the safeguard is removed.
    services, _neighbors, device, plan, record = _bounce(module)
    execute, access = services.execute, Mock(snapshot=Mock(return_value="text"))
    with _calling(services), patch.object(module, "discard_installation", return_value=(True, "clean")) as discarded:
        module.run_bounce(runtime, adapter, access, record, plan, device, runtime.monotonic() + 1)
        discarded.assert_called_once_with(access, record, execute.spec.return_value)
    access.apply.assert_not_called()
    execute.step.assert_called_once_with(runtime, record, "safeguard_removed", "clean")
    execute.finish.assert_called_once_with(runtime, record, "rejected", module.SWITCH_MARGIN_REASON,
                                           reason_code=module.SWITCH_MARGIN_CODE)

    # A changed preflight is settled by the host with the same arguments.
    services, neighbors, device, plan, record = _bounce(module)
    execute, access = services.execute, Mock()
    with (_calling(services), patch.object(module, "interface_operational", return_value=UP),
          patch.object(module, "port_neighbors", return_value=(2, neighbors))):
        assert module.run_bounce(runtime, adapter, access, record, plan, device,
                                 1000) is execute.settle_after_expiry.return_value
    execute.step.assert_called_once_with(runtime, record, "port_state_unreadable", "Rejected")
    execute.settle_after_expiry.assert_called_once_with(runtime, access, record, plan, "bounce preflight changed", 1000)
    access.apply.assert_not_called()


def _check_recovery(module):
    runtime, adapter, access = Runtime(), object(), Mock()
    for restored, returned, state, result in (
            (False, True, UP, ("unknown", "interrupted; bounce configuration differs")),
            (True, False, UP, ("unknown", "interrupted; downstream switch restoration unverified")),
            (True, True, TimeoutError(), ("unknown", "interrupted; bounce link unreadable")),
            (True, True, DOWN, ("unknown", "interrupted; bounce link restoration unverified")),
            (True, True, UP, ("confirmed", "confirmed before the interruption"))):
        services, neighbors, _device, plan, record = _bounce(module)
        services.endpoint_neighbors.switch_returned.return_value = returned
        record["cycle"] = {"after": {"link": "up", "neighbor_chassis": ["example"]}}
        with (_calling(services), patch.object(module, "interface_operational", side_effect=[state]),
              patch.object(module, "port_neighbors") as read_neighbors):
            assert module.recover_bounce(runtime, adapter, access, record, plan,
                                         restored) is services.execute.finish.return_value
        services.execute.finish.assert_called_once_with(runtime, record, *result)
        if restored and not isinstance(state, Exception):
            services.endpoint_neighbors.chassis_ids.assert_called_once_with(neighbors)
            services.endpoint_neighbors.switch_returned.assert_called_once_with(
                read_neighbors, access.check_query, plan, tagged=False)
        assert services.execute.persist.mock_calls == [
            call(runtime, adapter, access, record)] * (result[0] == "confirmed")


@pytest.mark.parametrize("order", ["isolated", "import", "registry"])
def test_layer_imports(order):
    subprocess.run([sys.executable, "-B", __file__, order], check=True, timeout=120)


if __name__ == "__main__":
    _check_imports(sys.argv[1])
