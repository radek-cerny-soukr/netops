"""Cisco account hooks in isolation and at the shared Admin call sites."""

from contextlib import nullcontext
from dataclasses import dataclass, replace
import json
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call, sentinel

import pytest

from netops_core import registry
from netops_core.api import Family


def test_isolated_layer():
    script = """
import sys
from types import ModuleType
from netops_core import plugins, registry
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "adapter.aacct")
assert "cs" in plugins.PACKAGE_NAMES
assert layer.__name__ == "netops_core.plugins.cs.adapter.aacct"
name = layer.__package__ + ".family_cisco_device_access"
assert name not in sys.modules
family = sys.modules[name] = ModuleType(name)
family.SHARED_SSH_PLATFORMS = ("ios", "iosxe", "nxos")
family.MULTIPLEXED_SSH_PLATFORMS = ("nxos",)
family.SESSION_LISTINGS = ("show users",)
assert layer.access___SNAPSHOT_FAMILIES is layer.access___HELD_FAMILIES is family
assert layer.access__SHARED_SSH_PLATFORMS is family.SHARED_SSH_PLATFORMS
assert layer.access__MULTIPLEXED_SSH_PLATFORMS is family.MULTIPLEXED_SSH_PLATFORMS
assert layer.access__SESSION_LISTINGS is family.SESSION_LISTINGS
assert tuple(layer.enrollment__PROBES) == layer.enrollment__INTERFACE_PROBES == ("ios", "iosxe", "nxos")
assert registry.layer(Family.CISCO, "adapter.cisco_endpoint_neighbors").CDP_AP.fullmatch("Cisco CW9166I")
assert layer.port_guard__NEIGHBOR_PLATFORMS == ("ios", "iosxe", "nxos")
for hook in (
    "access__DeviceAccess__host_key", "access__DeviceAccess__lends_held", "access__DeviceAccess__query",
    "access__DeviceAccess__session", "access__DeviceAccess__ssh_connection", "access__DeviceAccess_cisco_password_query",
    "access__DeviceAccess_operation", "access__DeviceAccess_with_interactive_reader",
    "admin_accounts__check_baseline", "admin_accounts__observe", "admin_accounts__save_baseline",
    "admin_accounts__verify", "enrollment___matched", "enrollment___recovered_eos_baseline", "enrollment__run",
    "port_guard__applies", "port_guard__before_consent",
):
    assert callable(getattr(layer, hook)), hook
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert not plugins._ROLES and "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert all(n.split(".")[2] == "cs" for n in sys.modules if n.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def layer():
    return registry.layer(Family.CISCO, "adapter.aacct")


@pytest.fixture
def reader(monkeypatch, layer):
    from netops_admin import access

    family = SimpleNamespace(SHARED_SSH_PLATFORMS=("ios", "iosxe", "nxos"), MULTIPLEXED_SSH_PLATFORMS=("nxos",),
                             HELD_READ_PLATFORMS=("ios", "iosxe", "nxos"), SESSION_LISTINGS=("show users",),
                             ECHOED_READ_PLATFORMS=("nxos",), without_echo=Mock(return_value="answer"),
                             cisco_password_query=Mock(), query_seconds=Mock(return_value=90))
    monkeypatch.setattr(layer, "_device_access", lambda: family)
    tables = (access._held_families, access._snapshot_families, access._session_listings)
    for table in tables:
        table.cache_clear()
    client = object.__new__(access.DeviceAccess)
    client.device = SimpleNamespace(platform="nxos", name="switch", address="example", port=22, legacy_ssh=False,
                                    host_key=sentinel.pin, host_key_fingerprint=sentinel.fingerprint)
    client.credential = SimpleNamespace(login="writer")
    client.check_credential = SimpleNamespace(login="checker")
    try:
        yield client, family
    finally:
        for table in tables:
            table.cache_clear()


def test_shared_operation_and_session(reader, monkeypatch, layer):
    from netops_admin import access

    client, family = reader
    assert access.SHARED_SSH_PLATFORMS == ("junos", "eos", "ios", "iosxe", "nxos", "exos")
    assert access.MULTIPLEXED_SSH_PLATFORMS == ("junos", "eos", "nxos", "exos")
    assert access._SNAPSHOT_FAMILIES == (access.family_eos_device_access, family, access.family_junos_device_access,
                                         access._ruckus_access)
    assert access._HELD_FAMILIES["nxos"] is family
    assert access.SESSION_LISTINGS == (*access.family_eos_device_access.SESSION_LISTINGS, "show users",
                                       *access._extreme_access.SESSION_LISTINGS)
    events = Mock()
    for name in ("operation", "_ssh_connection", "_lends_held", "_session", "_host_key"):
        hook = "access__DeviceAccess_" + name
        spy = Mock(wraps=getattr(layer, hook))
        events.attach_mock(spy, name)
        monkeypatch.setattr(layer, hook, spy)
    monkeypatch.setattr(access.ssh, "_abandoned_removed", events.cleanup)
    monkeypatch.setattr(access.hostkey, "pinned_line", events.pin)
    monkeypatch.setattr(access.session, "Session", events.open)
    events.pin.return_value = sentinel.key
    events.open.return_value = sentinel.shell
    outsider = SimpleNamespace(login="new")
    with client.operation():
        assert client._ssh_connection(outsider, "example") is None
        assert not client._lends_held(sentinel.spec)
        assert client._session(keepalive=True) is sentinel.shell
    assert client._held is client._ssh_connections is None
    assert events.mock_calls == [
        call.operation(client), call.cleanup(), call._ssh_connection(client, outsider, "example"),
        call._lends_held(client, sentinel.spec, False), call._session(client, check=False, keepalive=True),
        call._host_key(client, "example"), call.pin("example", 22, sentinel.fingerprint, sentinel.pin),
        call.open("example", 22, None, client.credential, sentinel.key, legacy_ssh=False,
                  timeout_seconds=access.LOGIN_TIMEOUT_SECONDS, keepalive=True),
    ]


def test_password_query_never_retries(reader):
    from netops_admin.access import AccessError

    client, family = reader
    client.device.platform = "eos"
    family.cisco_password_query.side_effect = AccessError("refused")
    with pytest.raises(AccessError, match="refused"):
        client.cisco_password_query("user", sentinel.credential, "show users")
    family.cisco_password_query.assert_called_once_with(client, "user", sentinel.credential, "show users")


def test_refused_connection_does_not_repeat_command(reader, monkeypatch):
    from netops_admin import access

    client, family = reader
    run = Mock(side_effect=access.ssh.SshError("refused", connection_refused=True))
    monkeypatch.setattr(access.ssh, "run_command", run)
    monkeypatch.setattr(access.hostkey, "pinned_line", Mock(return_value=sentinel.key))
    with pytest.raises(access.SSHConnectionRefused) as refused:
        client._query(client.credential, "show clock", suppress_login_banner=True)
    assert refused.value.default_code == "ssh_connection_refused"
    assert str(refused.value) == "The device refused the SSH connection during setup."
    family.query_seconds.assert_called_once_with("nxos", "show clock", access.QUERY_TIMEOUT_SECONDS)
    run.assert_called_once_with("example", 22, None, client.credential, sentinel.key, "show clock",
                                legacy_ssh=False, timeout_seconds=90, session=None, separate_client_log=True,
                                suppress_login_banner=True)


def test_query_limit_order(reader, monkeypatch):
    from netops_admin import access

    client, family = reader
    events = Mock()
    events.attach_mock(family.query_seconds, "limit")
    events.junos.side_effect = [120, ("answer", "")]
    monkeypatch.setattr(access, "_junos_accounts", SimpleNamespace(access__DeviceAccess_query=events.junos))
    client.read_seconds = 70
    client._held_read = events.held
    events.held.return_value = SimpleNamespace(rc=0, stdout=b"answer", stderr=b"")
    monkeypatch.setattr(access.firmware_warnings, "observe_cli", events.observe)
    assert client._query(client.credential, "show clock", with_status=True) == (0, "answer")
    assert events.mock_calls == [
        call.junos("limit", "nxos", "show clock", access.QUERY_TIMEOUT_SECONDS), call.limit("nxos", "show clock", 120),
        call.held(client.credential, "example", "show clock", 70), call.observe("switch", "nxos", "show clock", 0, "answer"),
        call.junos("answer", "nxos", "show clock", "answer", ""),
    ]


@pytest.mark.parametrize("platform, refused", [("nxos", False), ("ios", False), ("nxos", True)])
def test_interactive_echo_after_error_check(reader, monkeypatch, platform, refused):
    from netops_admin import access

    client, family = reader
    client.device.platform = platform
    events = Mock()
    events.attach_mock(family.without_echo, "strip_echo")
    spec = SimpleNamespace(anchor=b"#", ends=(b" ",), error=events.error, seconds=lambda line: 5)
    events.error.return_value = "refused" if refused else None
    events.expect.side_effect = [(0, b"raw"), (0, b" ")]
    client._reading_session = lambda spec, check: nullcontext(events)
    monkeypatch.setattr(access.firmware_warnings, "observe_cli", events.observe)
    expected = [call.send("show clock"), call.expect([b"#"], 5), call.expect([b" "], 5), call.error("raw")]
    if refused:
        with pytest.raises(access.AccessError, match="interactive query was refused"):
            client.query_interactive("show clock", spec)
    else:
        text = "answer" if platform == "nxos" else "raw"
        assert client.query_interactive("show clock", spec) == text
        if platform == "nxos":
            expected.append(call.strip_echo("raw", "show clock", spec))
        expected.append(call.observe("switch", platform, "show clock", 0, text))
    assert events.mock_calls == expected


@dataclass(frozen=True)
class Device:
    platform: str
    name: str = "switch"
    firmware: str = "build"
    accounts: tuple = ()
    schema: object = None


@pytest.fixture
def accounts(monkeypatch):
    import netops_admin

    services = Mock()
    module = ModuleType("netops_admin.switch_accounts")
    for name in ("inventory", "names", "load", "transition", "verify_before", "finalize"):
        setattr(module, name, getattr(services, name))
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(netops_admin, "switch_accounts", module, raising=False)
    return services


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos", "eos"])
def test_account_transition_order(accounts, platform):
    from netops_admin import admin_accounts

    device = Device(platform)
    baseline = {"accounts": "previous"}
    runtime = SimpleNamespace(store=SimpleNamespace(baseline_document=accounts.baseline))
    accounts.baseline.return_value = baseline
    accounts.inventory.return_value = ["original"]
    accounts.load.return_value = sentinel.snapshot
    accounts.names.return_value = ["current"]
    accounts.accounts_check.return_value = "observed"
    accounts.transition.return_value = "changed"
    assert admin_accounts.observe(runtime, accounts, sentinel.reader, device, "config") == "observed"
    assert accounts.mock_calls == [
        call.baseline(device.name), call.inventory(device, baseline), call.load(platform, "config", device.firmware),
        call.names(sentinel.snapshot), call.accounts_check(sentinel.reader, replace(device, accounts=("current",)), "config"),
        call.transition(runtime, device, baseline, "observed", ["current"]),
    ]
    for preview in (True, False):
        accounts.reset_mock()
        admin_accounts.check_baseline(runtime, device, "observed", preview=preview)
        expected = [call.baseline(device.name), call.transition(runtime, device, baseline, "observed")]
        if not preview:
            expected.append(call.finalize(runtime, device, "changed"))
        assert accounts.mock_calls == expected


def test_baseline_and_original_credential(accounts, monkeypatch, layer):
    from netops_admin import admin_accounts, engine

    target = layer.__package__.rsplit(".", 1)[0] + ".plan.cisco_accounts"
    module = ModuleType(target)
    module.FIELD = "cisco_account"
    monkeypatch.setitem(sys.modules, target, module)
    runtime = SimpleNamespace(store=accounts)
    accounts.baseline_document.return_value = {"accounts": "old", "cisco_inventory": {"enrolled_accounts": "old"}}
    admin_accounts.save_baseline(runtime, "switch", "old")
    accounts.save_baseline.assert_not_called()
    admin_accounts.save_baseline(runtime, "switch", "new", pending="operation")
    accounts.save_baseline.assert_called_once_with("switch", "new", None, pending="operation")
    plan = {module.FIELD: {}, "platform": "ios"}
    monkeypatch.setattr(engine, "verify", accounts.verify)
    verdict = {"result": "match", "object_matches": True, "differences": []}
    accounts.verify.return_value = verdict
    accounts.verify_before.return_value = False
    accounts.reset_mock()
    assert admin_accounts.verify(runtime, plan, b"config", "after") is verdict
    assert admin_accounts.verify(runtime, plan, b"config", "before") == {
        "result": "mismatch", "object_matches": False,
        "differences": ["the original Cisco identity credential or scope differs"],
    }
    assert accounts.mock_calls == [
        call.verify(plan, b"config", expect="after"), call.verify(plan, b"config", expect="before"),
        call.verify_before(runtime, plan, b"config"),
    ]


def test_enrollment_binding_and_recovery(accounts, monkeypatch):
    from netops_admin import enrollment

    device = Device("eos")
    marker = enrollment.EOS_1_0_15_MARKER
    baseline = {"accounts": "old", "cisco_inventory": {"enrolled_accounts": "original"}, marker: True}
    accounts.baseline_document.return_value = baseline
    runtime = SimpleNamespace(store=accounts, config=sentinel.config)
    monkeypatch.setattr(enrollment, "binding", accounts.binding)
    accounts.binding.side_effect = ["new-binding", "original-binding"]
    accounts.transition.return_value = "changed"
    assert enrollment._matched(runtime, device, "new", "build", {"binding": "original-binding"}) is False
    assert accounts.mock_calls == [
        call.binding(device, "new", "build", sentinel.config), call.baseline_document("switch"),
        call.transition(runtime, device, baseline, "new"), call.binding(device, "original", "build", sentinel.config),
    ]
    assert enrollment._recovered_eos_baseline(runtime, device, "old") == {
        "accounts": "old", "cisco_inventory": {"enrolled_accounts": "old"}}
    assert baseline[marker] and baseline["cisco_inventory"]["enrolled_accounts"] == "original"


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos"])
def test_enrollment_probe(platform, monkeypatch):
    from netops_admin import enrollment, execute

    assert tuple(enrollment.PROBES) == ("exos", "eos", "ios", "iosxe", "nxos", "junos", "ruckus")
    assert enrollment.INTERFACE_PROBES == tuple(enrollment.PROBES)[1:]
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"switch": Device(platform)}))
    monkeypatch.setattr(enrollment.audit_gate, "has", lambda *args: False)
    monkeypatch.setattr(enrollment.audit_gate, "own", lambda *args: None)
    monkeypatch.setattr(enrollment, "parse_request", json.loads)
    monkeypatch.setattr(enrollment.secrets, "token_hex", lambda size: "a" * (2 * size))
    apply = Mock(return_value={"result": "finished"})
    monkeypatch.setattr(execute, "_apply", apply)
    assert enrollment.run(runtime, "switch", "port") == {"result": "finished"}
    apply.assert_called_once_with(runtime, "switch", {
        "device": "switch", "table": "interface", "op": "update", "key": "port",
        "changes": {"description": enrollment.PROBE_PREFIX + "a" * 12},
        "reason": "operator enrollment self-test", "user_request": "operator enrollment self-test",
        "request_id": "enroll-" + "a" * 24,
    }, execute.ANY_STATE, enrolling=True)


def test_port_decision_before_consent(layer, monkeypatch):
    from netops_admin import plugin_host, port_guard as guard

    discovery = plugin_host.cisco_layer("adapter.cisco_endpoint_neighbors")
    assert discovery.CDP_AP.fullmatch("cisco air-cap1234-A")
    assert not discovery.CDP_AP.fullmatch("Cisco CW916")
    assert guard.NEIGHBOR_PLATFORMS == {"eos", "exos", "ios", "iosxe", "junos", "nxos"}
    roles = discovery._cdp_capabilities("Platform: Cisco AIR-AP123, Capabilities: Trans-Bridge")
    assert guard.from_identity({"protocol": guard.CDP, "capabilities": roles}).enabled == {guard.WLAN_AP}
    events = Mock()
    for module, name in ((layer, "port_guard__applies"), (guard, "decide"), (layer, "port_guard__before_consent"),
                         (guard, "read_failed")):
        spy = Mock(wraps=getattr(module, name))
        events.attach_mock(spy, name)
        monkeypatch.setattr(module, name, spy)
    plan = {"platform": "nxos", "table": "port-bounce", "key": "port", "security_modes": {guard.AXIS: guard.ENFORCE}}
    exc = SimpleNamespace(reason_codes=[guard.CONSENT])
    facts = guard.Facts()
    events.facts.return_value = facts
    assert guard.before_consent(plan, events, exc) is None
    assert events.mock_calls == [
        call.port_guard__applies(plan), call.facts(), call.decide(facts),
        call.port_guard__before_consent(plan, events, exc), call.read_failed(facts),
    ]
    events.facts.return_value = replace(facts, port=replace(facts.port, unreadable=(("mode", "failed"),)))
    with pytest.raises(guard.Rejected) as error:
        guard.before_consent(plan, events, exc)
    assert error.value.reason_codes == [guard.NEIGHBOR_UNREADABLE]
