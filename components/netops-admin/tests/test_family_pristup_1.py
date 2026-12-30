"""The device access of the Admin asks the module of a family for its steps; the refusals keep the Admin classes."""

import ast
from contextlib import contextmanager
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import access, plugin_host
from netops_admin.errors import Rejected
from netops_core import api

SOURCE = Path(access.__file__).parent
PLUGINS = Path(importlib.import_module("netops_core.plugins").__file__).parent
FORTINET = PLUGINS / "ft/adapter/device_access_fortinet.py"
# The definitions of the shared module that the plugin took over; the first group keeps no name in the role.
MOVED = ("_public_fortios", "_is_fortinet", "_fortios_path", "_fortios_snapshot", "_fortios_context", "_scoped_show",
         "_vdom_snapshot", "_writer", "_fortinet_apply", "_abort_block")
CALLED = ("_fortinet", "fortios_login_times", "fortios_rescue", "fortios_managed_path", "space_fortios_login",
          "fresh_fortios_query", "renew_lost_session", "write_session_lost", "fortiadc_session_logins",
          "fortiadc_audit_read", "snapshot_for_audit", "_require_vdom", "_profile_read", "_fortinet_read",
          "_verify_fortinet_hostname", "fortios_maintenance_command", "fortiadc_confirm_action",
          "fortiadc_ha_query", "fortiadc_reboot_return", "generate_api_key")


def _functions(path, owner=None):
    body = ast.parse(path.read_text(encoding="utf-8")).body if path.is_file() else []
    if owner is not None:
        body = next(node.body for node in body if isinstance(node, ast.ClassDef) and node.name == owner)
    return {node.name: node for node in body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def test_password_step_is_owned_by_apply():
    assert "fortinet_password" in _functions(FORTINET.with_name("apply.py"))
    assert "_fortinet_password" not in _functions(FORTINET)
    assert "_fortinet_password" not in _functions(SOURCE / "access.py", "DeviceAccess")


@pytest.mark.parametrize("name", MOVED)
def test_a_step_without_a_caller_outside_left_the_role(name):
    assert name in _functions(FORTINET)
    assert name not in _functions(SOURCE / "access.py", "DeviceAccess")


@pytest.mark.parametrize("name", CALLED)
def test_a_step_with_a_caller_outside_is_one_call_of_the_plugin(name):
    assert name in _functions(FORTINET)
    kept = _functions(SOURCE / "access.py", "DeviceAccess")[name].body
    if name == "_require_vdom":
        assert len(kept) == 1 and ast.unparse(kept[0]) == (
            "return plugin_host.family_layer('fortios', 'adapter.device_access_fortinet')._require_vdom(self, shell, domain)")
    else:
        assert len(kept) == 1 and "_fortinet_access." + name + "(self" in ast.unparse(kept[0])


def test_the_schema_access_is_the_class_of_the_plugin():
    assert "SchemaAccess" in _functions(FORTINET)
    assert "SchemaAccess" not in _functions(SOURCE / "access.py")
    assert access.SchemaAccess.__mro__[1].__module__ == "netops_core.plugins.ft.adapter.device_access_fortinet"


def test_the_common_access_compares_no_fortinet_platform():
    compared = [ast.unparse(node) for node in ast.walk(ast.parse((SOURCE / "access.py").read_text(encoding="utf-8")))
                if isinstance(node, ast.Compare)
                and any(isinstance(item, ast.Constant) and item.value in ("fortios", "fortiadc") for item in ast.walk(node))]
    assert compared == []


def test_the_platform_lists_come_from_the_families():
    family_cisco_device_access = plugin_host.cisco_layer("adapter.family_cisco_device_access")
    family_eos_device_access = plugin_host.family_layer("eos", "adapter.family_eos_device_access")
    family_junos_device_access = plugin_host.family_layer("junos", "adapter.family_junos_device_access")

    assert access.SHARED_SSH_PLATFORMS == ("junos", "eos", "ios", "iosxe", "nxos", "exos")
    assert access.MULTIPLEXED_SSH_PLATFORMS == ("junos", "eos", "nxos", "exos")
    assert set(access._HELD_FAMILIES) == {"eos", "ios", "iosxe", "nxos"}
    assert family_cisco_device_access.SHARED_SSH_PLATFORMS == ("ios", "iosxe", "nxos")
    assert family_cisco_device_access.MULTIPLEXED_SSH_PLATFORMS == ("nxos",)
    assert family_eos_device_access.MULTIPLEXED_SSH_PLATFORMS == ("eos",)
    assert family_junos_device_access.MULTIPLEXED_SSH_PLATFORMS == ("junos",)
    assert plugin_host.family_layer("exos", "adapter.device_access_extreme").PINNED_KEY_PLATFORMS == ("exos",)


class Shell:
    context = None
    _closed = False

    def __init__(self, answer=b"", rc=0):
        self.answer, self.rc = answer, rc

    def close(self):
        self._closed = True

    def run(self, _command, **_limits):
        return SimpleNamespace(rc=self.rc, stdout=self.answer, continuation=False, context=None)


def device_access(monkeypatch, platform, opened):
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", platform=platform, address="192.0.2.1", check_address=None, port=22)
    handle.credential = SimpleNamespace(login="write", use=lambda: "fixture")
    handle.check_credential = SimpleNamespace(login="check", use=lambda: "fixture")
    calls = []

    @contextmanager
    def session(_device, credential, **options):
        calls.append((credential.login, options))
        if isinstance(opened, Exception):
            raise opened
        yield opened

    monkeypatch.setattr(access.session, "fortinet_session", session)
    return handle, calls


def test_a_refused_host_key_is_the_admin_error(monkeypatch):
    handle, _ = device_access(monkeypatch, "fortios", access.hostkey.HostKeyError("pin mismatch"))
    with pytest.raises(access.AccessError, match="host key check failed: pin mismatch"):
        with handle._fortinet(handle.credential):
            pass


def test_a_failed_write_login_is_the_admin_session_loss_and_is_not_repeated(monkeypatch):
    handle, calls = device_access(monkeypatch, "fortiadc", access.session.SessionError("refused"))
    with handle.operation():
        for _ in range(2):
            with pytest.raises(access.AuditSessionLost) as caught:
                with handle._fortinet(handle.credential):
                    pass
        assert str(caught.value) == str(api.AuditSessionLost())
    assert [login for login, _ in calls] == ["write"]


def test_the_login_limit_of_the_role_reaches_the_session(monkeypatch):
    handle, calls = device_access(monkeypatch, "fortios", Shell())
    monkeypatch.setattr(access, "LOGIN_TIMEOUT_SECONDS", 7.0)
    with handle._fortinet(handle.credential):
        pass
    assert calls[0][1]["connect_timeout_seconds"] == 7.0


def test_an_error_of_the_block_leaves_the_held_session_unchanged(monkeypatch):
    handle, _ = device_access(monkeypatch, "fortios", Shell())
    error = api.StateUnreadable(["the block failed"])
    with pytest.raises(api.StateUnreadable) as caught:
        with handle._fortinet(handle.credential):
            raise error
    assert caught.value is error


def test_the_reader_of_a_held_session_refuses_with_the_admin_error(monkeypatch):
    handle, _ = device_access(monkeypatch, "fortiadc", Shell(rc=1))
    handle._verify_fortinet_hostname = lambda _shell, _spec: None
    seen = []

    def inspect(read):
        with pytest.raises(access.AccessError, match="interactive query was refused"):
            read("get system status")
        seen.append(True)
        return "inspected"

    spec = SimpleNamespace(error=lambda _text: None, timeouts=None)
    monkeypatch.setattr(handle, "read_seconds", 5.0, raising=False)
    assert handle.with_interactive_reader(spec, inspect) == "inspected" and seen == [True]


def test_the_schema_access_refuses_with_the_admin_error():
    value = object.__new__(access.SchemaAccess)
    value.device = SimpleNamespace(schema={"vdoms": ["root"]})
    with pytest.raises(Rejected, match="outside the declared binding"):
        value._require_vdom("other")


def test_an_exec_platform_has_no_session_family(monkeypatch):
    handle, calls = device_access(monkeypatch, "ios", Shell())
    with handle.operation() as current:
        assert current is handle and handle._fortinet_shells is None
    assert handle._session_family is None and calls == []
