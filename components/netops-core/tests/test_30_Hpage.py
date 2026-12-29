"""Exercise the Cisco read layer and the shared Helper sequence in independent processes."""

from importlib.util import find_spec
import subprocess
import sys
from types import MappingProxyType, ModuleType, SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

EXPORTS = """
    engine___IOSV_SSH_LICENSE engine____getattr__ engine___check_identity engine___cli_refused
    engine___exec_command engine___exec_read engine___ssh_read_state engine___verified_read
    engine__read_from_device engine_page___FAMILY_FLAGS engine_page___FRESH_STEPS engine_page___PAGE_STEPS
    engine_page___family_step engine_page___page_capture_state engine_page___page_empty_records
    engine_page___page_families engine_page___page_firmware engine_page___page_mask
    engine_page___page_masked_text engine_page___page_query engine_page___page_read
    engine_page___page_read_failed engine_page___page_refusal engine_page___page_response
    engine_page___page_structured engine_page___page_vendor_text engine_page__ssh_read overview___adapters
    overview___ar_services__load_tables overview_model___identity_queries query_catalog__OVERVIEW_QUERY_MODULES
    query_catalog__READ_QUERIES query_catalog___Catalogue____getitem__ query_catalog____getattr__
    sources__switch_sources
""".split()

SLOTS = """
    CISCO_IOS_INTERFACE CISCO_IOS_PHYSICAL_INTERFACE CISCO_IOS_SWITCHPORT CISCO_NXOS_ERRORS_INTERFACE
    CISCO_NXOS_INTERFACE CISCO_NXOS_NON_SUBINTERFACE CISCO_XE_INTERFACE CISCO_XE_PHYSICAL_INTERFACE
    CISCO_XE_SWITCHPORT
""".split()

SERVICES = """
    ConfigurationRefusal DeviceCredential PolicyScopeError _CONFIG_REDACTION_CHANGED _READ_SCOPE
    _SSH_CAPTURE_MAX_BYTES _SSH_LOGIN_TIMEOUT_SECONDS _SSH_READ_TIMEOUT_SECONDS _TRANSPORT_EXCEPTIONS
    _audit_device_call _charge_command _config_firmware_fields _filtered_view _firmware_fields
    _forget_host_key_line _identity_refused _optional_command _paced_connection _pagination_refused
    _raise_transport _resolve_target_ipv4 _ssh_read _transport_failure host_key_line triage_wifi_read
""".split()


def dependency(name, **members):
    """Supply a parallel step only when its module is absent in this checkout."""
    full = f"netops_core.plugins.cs.read.{name}"
    if find_spec(full) is None:
        module = sys.modules[full] = ModuleType(full)
        vars(module).update(members)
    return registry.layer(Family.CISCO, "read." + name)


def slots():
    from netops_core.read.query import Slot

    model = dependency("query_catalog.model", **{
        name: MappingProxyType({"interface": Slot("interfaces", name.lower())}) for name in SLOTS})
    for name in SLOTS:
        assert getattr(model, name) == {"interface": Slot("interfaces", name.lower())}
    return model


def isolated():
    from netops_core import plugins

    assert not set(EXPORTS) - vars(page).keys()
    assert "cs" in plugins.PACKAGE_NAMES
    assert "PLUGINS" not in vars(plugins) and "PACKAGES" not in vars(plugins) and not plugins._ROLES
    slots()
    assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
    assert all(name.split(".")[2] == "cs" for name in sys.modules if name.startswith("netops_core.plugins."))


def transport():
    events = Mock()
    transport = SimpleNamespace(trace_output=events.trace, exec_options=events.options,
                                keep_identity=events.identity, log_clock=events.log, require_log_clock=events.require,
                                cli_refused=events.refused, unexpected_stderr=events.stderr, prompt_read=events.prompt,
                                CAPTURE_PLATFORMS={"cisco_ios"})
    auth, scope, command, profile = object(), {"device": True}, "show clock", "cisco_ios"
    identity, options = {"os_version": "test"}, {}
    read_scope = SimpleNamespace(get=lambda: scope)
    with patch.object(page, "_transport", return_value=transport):
        assert page.engine___exec_command(
            auth, "host", "pinned", object(), command, profile, stream_options=options) is events.trace.return_value
        page.exec_options(profile, options, _READ_SCOPE=read_scope)
        page.engine___check_identity(auth, profile, events.read, holder=scope, identity=identity)
        page.engine___verified_read(auth, profile, command, holder=scope, _triage_read=events.read)
        clock = events.log.call_args.kwargs["clock"]
        assert clock() is events.read.return_value
        page.engine___ssh_read_state(auth, profile, "log_history", {}, normalized=profile)
        assert page.engine___cli_refused(profile, "body", command=command) is events.refused.return_value
        assert page.engine__read_from_device(auth, profile, command, normalized=profile)
        page.prompt_read(auth, profile, command, None, probe=events.probe)
        target = SimpleNamespace(port=22)
        result = object()
        page.engine___exec_read(target, profile, command, result=result, text="body", address="host")(scope)
    assert events.mock_calls == [
        call.trace(profile, command, options), call.options(profile, scope, options),
        call.identity(profile, scope, identity), call.log(scope, clock=clock), call.read(auth, profile, "clock"),
        call.require(profile, "log_history", auth), call.refused(profile, "body", command),
        call.prompt(auth, profile, command, None, probe=events.probe),
        call.stderr(profile, command, scope, result=result, text="body", address="host", port=22,
                    notices=page._OPENSSH_STDERR_NOTICES, known_host_added=page._OPENSSH_KNOWN_HOST_ADDED,
                    license_text=page.engine___IOSV_SSH_LICENSE)]
    events.reset_mock()
    page.trace_timeout(None, TimeoutError(), _transport_status=events.status, _engine=events)
    assert not events.mock_calls


def catalogue():
    model = slots()
    from netops_helper import overview, query_catalog
    from netops_helper.overview import model as overview_model

    for name in SLOTS:
        assert getattr(query_catalog.model, name) is getattr(model, name)
    names = ("cisco_ios", "cisco_xe", "cisco_nxos")
    assert tuple(query_catalog.READ_QUERIES)[4:7] == names
    assert tuple(query_catalog.OVERVIEW_QUERY_MODULES)[:3] == names
    assert tuple(overview.ADAPTERS)[3:6] == names
    assert tuple(overview_model.IDENTITY_QUERIES)[6:9] == names
    catalogue = dependency("query_catalog.cisco", IOS_QUERIES={}, IOS_XE_QUERIES={}, NXOS_QUERIES={})
    for platform, name in zip(names, ("IOS_QUERIES", "IOS_XE_QUERIES", "NXOS_QUERIES"), strict=True):
        assert query_catalog.READ_QUERIES[platform] is getattr(query_catalog, name)
    factory = Mock(return_value={})
    with patch.object(catalogue, "IOS_QUERIES", factory):
        assert query_catalog.READ_QUERIES["cisco_ios"] is factory.return_value
        factory.assert_called_once_with(IPV4_ADDRESS=query_catalog.model.IPV4_ADDRESS,
                                        IPV6_ADDRESS=query_catalog.model.IPV6_ADDRESS)
    with patch.object(page.registry, "layer", side_effect=ModuleNotFoundError(name=page._overview.module_name)):
        assert overview.adapter("cisco_ios") is None
    with patch.object(page.registry, "layer", side_effect=ModuleNotFoundError(name="transitive")):
        with pytest.raises(ModuleNotFoundError) as error:
            overview.adapter("cisco_ios")
        assert error.value.name == "transitive"


def helper():
    slots()
    if find_spec("netops_core.plugins.cs.read.query_catalog.cisco") is None:
        from netops_helper.query_catalog import cisco
        dependency("query_catalog.cisco", **{k: v for k, v in vars(cisco).items() if not k.startswith("__")})
    from netops_helper import engine, engine_page, overview, sources, tables

    assert engine._cs_services() == {name: getattr(engine, name) for name in SERVICES}
    assert set(page.ENGINE_EXPORTS) <= vars(engine).keys()
    parser = dependency("tables", tables__cisco=Mock())
    ar = registry.layer(Family.ARISTA, "read.hdiag")
    assert overview._ar_services(ar)["load_tables"]() == (parser.tables__cisco, tables.port, tables.STATUS_UP)
    return engine, engine_page, sources


def steps():
    engine, pages, _ = helper()
    events = Mock()
    family = dependency("family_cisco_page", PLATFORMS={"cisco_ios"}, EMPTY_RECORDS_PLATFORMS={"cisco_ios"})
    assert pages._page_families()[0] is family and "cisco_ios" in pages._page_empty_records()

    def firmware(p, *, host, _firmware_fields):
        events.firmware(p, host, _firmware_fields)

    p = SimpleNamespace(normalized="cisco_ios", holder={"scope": "test", "device_identity": "unit"})
    host = object()
    with (patch.object(family, "firmware", firmware, create=True),
          patch.object(pages.plugin_host, "host", return_value=host)):
        pages._page_firmware(p)
        step = pages._family_step(p.normalized, "firmware")
        with patch.object(engine, "_firmware_fields", events.replacement):
            step(p)
    assert events.mock_calls == [call.firmware(p, host, engine._firmware_fields),
                                 call.firmware(p, host, events.replacement)]
    assert (p.verified_device, p.read_scope) == ("unit", {"scope": "test"})
    events.reset_mock()
    assert [step.__name__ for step in pages._FRESH_STEPS + pages._PAGE_STEPS] == [
        "_page_read", "_page_vendor_text", "_page_mask", "_page_masked_text",
        "_page_refusal", "_page_capture_state", "_page_structured"]
    p.offset = 0
    events.query.return_value = p
    for step in ("read", "vendor", "mask", "masked", "refusal", "capture", "structured", "continuation"):
        getattr(events, step).return_value = None
    args = (object(), "cisco_ios", "version", {}, 0, 100, None)
    with patch.multiple(pages, _page_query=events.query, _page_response=events.response,
                        _page_continuation=events.continuation,
                        _FRESH_STEPS=page.engine_page___FRESH_STEPS(events.read, events.vendor, events.mask, events.masked),
                        _PAGE_STEPS=page.engine_page___PAGE_STEPS(events.refusal, events.capture, events.structured)):
        assert pages._ssh_read_page(*args) is events.response.return_value
        assert events.mock_calls == [call.query(*args), call.read(p), call.vendor(p), call.mask(p), call.masked(p),
                                     call.refusal(p), call.capture(p), call.structured(p), call.response(p)]
        events.reset_mock()
        p.offset = 1
        events.refusal.return_value = {"ok": False}
        assert pages._ssh_read_page(*args) == {"ok": False}
        assert events.mock_calls == [call.query(*args), call.continuation(p), call.refusal(p)]


def sources():
    _, _, role = helper()
    from netops_helper import port_errors, tables

    scope = SimpleNamespace(platform="cisco_ios", read_inventory={}, device_types=(),
                            enabled_queries={"interfaces_trunk", "route_table", "route_table_vrf"})
    with patch.object(tables, "request", return_value=("route_lookup", {}, None)):
        for table, extra in (("route", "route_table"), ("vlan", "interfaces_trunk")):
            assert role.switch_sources(scope, {"table": table}) == [
                role.source(scope.platform, "route_lookup"), role.source(scope.platform, extra, required=False)]
        with patch.object(port_errors, "bounded_queries", return_value={"a": {}, "b": {}}) as bounded:
            assert role.switch_sources(scope, {"table": "interface_errors", "interface": "port"}) == [
                role.source(scope.platform, name, required=False) for name in ("a", "b")]
            bounded.assert_called_once_with(scope.platform, "port", scope.enabled_queries, scope.read_inventory)
        scope.platform = "cisco_nxos"
        assert role.switch_sources(scope, {"table": "ip_interface", "vrf": "blue"}) == [
            role.source(scope.platform, "route_lookup"), role.source(scope.platform, "route_table_vrf", {"vrf": "blue"})]


def shared_transport():
    engine, _, _ = helper()
    from netops_helper import plugin_host, read_policy

    events = Mock()
    platform, query, command = "cisco_xe", "log_history", "show logging"
    auth = SimpleNamespace(require_ssh_query=events.authorize)
    events.authorize.return_value = platform
    events.sequence.return_value = False
    events.render.return_value = platform, command
    events.cache.return_value = ("snapshot",)
    extreme = SimpleNamespace(require_snapshot_access=events.extreme, log_history_read=events.history)
    junos = SimpleNamespace(_ssh_read_state=events.junos, _verified_read=events.verified)
    transport = SimpleNamespace(require_log_clock=events.clock, log_clock=events.log)
    with (patch.object(page, "_transport", return_value=transport),
          patch.multiple(plugin_host, xt_layer=lambda name: extreme, ju_page=lambda: junos),
          patch.multiple(read_policy, is_read_sequence=events.sequence, render_read_query=events.render),
          patch.multiple(engine, _check_planned_source=events.planned, _ssh_cache_key=events.cache,
                         _check_identity=events.identity, read_from_device=events.read, _triage_read=events.triage)):
        assert engine._ssh_read_state(auth, platform, query, {}, {}) == (platform, command, ("snapshot",))
        assert events.mock_calls == [
            call.authorize(platform, query), call.planned(platform, query, {}),
            call.extreme(platform, query, auth, refusal=engine.PolicyScopeError),
            call.junos(platform, query, auth, refusal=engine.PolicyScopeError),
            call.clock(platform, query, auth), call.sequence(platform, query),
            call.render(platform, query, {}, {}), call.cache(auth, platform, query, {})]
        events.reset_mock()
        events.identity.return_value = ("show version", 0, "identity")
        events.history.return_value = None
        events.log.side_effect = lambda holder, clock: clock()
        events.read.return_value = (0, "answer")
        with engine._scope_capture() as holder:
            assert engine._verified_read(auth, platform, command, True) == (0, "answer")
        assert [c[0] for c in events.mock_calls] == ["identity", "verified", "log", "triage", "history", "read"]
        events.identity.assert_called_once_with(auth, platform, events.read)
        assert events.log.call_args.args == (holder,)
        events.triage.assert_called_once_with(auth, platform, "clock")
        events.read.assert_called_once_with(auth, platform, command, prompt=True)


def replies():
    engine, pages, _ = helper()
    events = Mock()
    profile, query = "cisco_ios", "interfaces"
    p = SimpleNamespace(normalized=profile, auth=SimpleNamespace(alias="switch"), query=query, parameters={},
                        cleaned="text", capture_state="ok", transport="exec", rc=0, verified_device=None,
                        labels={}, junos_labels={}, pagination_source="fresh", page={"next_offset": None},
                        ft_payload={}, c9800_payload={}, ruckus_settings=False, qfp_payload={}, chassis_payload={},
                        ios_management=False, identity_response=None, exos_success_250=False, snmp_table_masked=False,
                        nxos_management=False, trace_summary=None, ruckus_wifi=None, xe_probe=False,
                        nxos_overlay=False, diagnostics={}, nxos_diagnostics={}, nxos_health_details={},
                        ios_diagnostics={}, xe_summary={}, firmware={}, stderr_failure=None, cache_key=())
    for name in ("ports", "optics", "routing", "interfaces"):
        getattr(events, name).return_value = {name: True}
    with (patch.dict(vars(engine), _nxos_ports_read=events.ports, _ios_routing_read=events.routing,
                     _ios_ports_read=events.interfaces, _ios_xe_probe_result=events.probe),
          patch.multiple(pages, _optics_payload=events.optics, _family_step=lambda platform, name: None)):
        result = pages._page_response(p)
    assert events.mock_calls == [
        call.ports(profile, query, "text", {}, "ok", 0, None), call.optics(profile, query, "text", {}, "ok"),
        call.routing(query, "text", {}, "ok", profile), call.interfaces(profile, query, "text", {}, "ok", None)]
    assert list(result)[-4:] == ["ports", "optics", "routing", "interfaces"]
    p.normalized, p.query, p.rc = "cisco_nxos", "forwarding_ipv4_route", 1
    p.cleaned = "IPv4 routes for table default\n"
    page.initialize_query(p)
    p.refused = False
    failed = page.engine_page___page_refusal(p, nxos=True)
    fields = page.refusal_fields(p, *failed, False, _family_step=events.step)
    assert fields == {"error_code": "device_cli_error",
                      "error": "The device returned a partial forwarding table before the command failed",
                      "complete": False}
    events.step.assert_not_called()


CHECKS = (isolated, transport, catalogue, steps, sources, shared_transport, replies)


@pytest.mark.parametrize("check", [fn.__name__ for fn in CHECKS])
def test_read_layer(check):
    subprocess.run([sys.executable, "-B", __file__, check], check=True, timeout=120)


if __name__ == "__main__":
    from netops_core import registry
    from netops_core.api import Family

    page = registry.layer(Family.CISCO, "read.hpage")
    next(fn for fn in CHECKS if fn.__name__ == sys.argv[1])()
