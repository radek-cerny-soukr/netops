"""The Fabric Engine channel and the reads of Extreme, Ruckus, Linux, Cisco, EOS and Junos are in their families."""

import ast
from contextlib import nullcontext
import importlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import access, plugin_host
from netops_admin.errors import Rejected
from netops_core import api

SOURCE = Path(access.__file__).parent
PLUGINS = Path(importlib.import_module("netops_core.plugins").__file__).parent
EXTREME, SHELL = PLUGINS / "xt/adapter/device_access_extreme.py", PLUGINS / "xt/adapter/shell_fabric_engine.py"
RUCKUS, LINUX = PLUGINS / "ru/adapter/device_access_ruckus.py", PLUGINS / "lx/adapter/device_access_linux.py"
CISCO = PLUGINS / "cs/adapter/family_cisco_device_access.py"
EOS = PLUGINS / "ar/adapter/family_eos_device_access.py"
JUNOS = PLUGINS / "ju/adapter/family_junos_device_access.py"
# The names without a user outside the shared module keep nothing in it, the others are a binding or one call.
MOVED = [(SHELL, name) for name in ("_FABRIC_STARTUP", "_FABRIC_MODE_PROMPT", "_FABRIC_RESET_QUESTION")] + [
    (CISCO, "NXOS_IMPACT_TIMEOUT_SECONDS"), (CISCO, "NXOS_SNAPSHOT"), (JUNOS, "JUNOS_SSH_REPLACEMENTS"),
    (JUNOS, "JUNOS_SNAPSHOT"), (JUNOS, "JUNOS_AAA_QUERY"), (JUNOS, "JUNOS_AAA_SECRET"),
    (CISCO, "IOS_SNAPSHOT"), (EOS, "EOS_SNAPSHOT"), (JUNOS, "JUNOS_QUERY_TIMEOUT_SECONDS"),
    (JUNOS, "JUNOS_ENCRYPTED_VALUE")]
BOUND = [(EXTREME, "COLLECT_LAYERS")]
CALLED = [(EXTREME, "fabric_engine_shell"), (EXTREME, "fabric_engine_account_login"),
          (EXTREME, "fabric_engine_account_login_refused"), (RUCKUS, "zoneflex_shell"),
          (LINUX, "linux_command"), (CISCO, "cisco_password_query"), (EOS, "eos_stage_restore")]
PLATFORMS = {"eos", "exos", "fabric_engine", "ios", "iosxe", "junos", "linux", "nxos", "ruckus", "ruckus_zoneflex"}


def _names(path, owner=None):
    body = ast.parse(path.read_text(encoding="utf-8")).body
    if owner is not None:
        body = next(node.body for node in body if isinstance(node, ast.ClassDef) and node.name == owner)
    found = {node.name: node for node in body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    found.update((node.targets[0].id, node) for node in body
                 if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name))
    return found


@pytest.mark.parametrize(("target", "name"), MOVED, ids=lambda value: getattr(value, "stem", value))
def test_a_name_without_a_user_outside_left_the_role(target, name):
    assert name in _names(target) and name not in _names(SOURCE / "access.py")


@pytest.mark.parametrize(("target", "name"), BOUND, ids=lambda value: getattr(value, "stem", value))
def test_a_name_with_a_user_outside_is_bound_from_the_family(target, name):
    assert name in _names(target)
    assert isinstance(_names(SOURCE / "access.py")[name].value, ast.Attribute)


@pytest.mark.parametrize(("target", "name"), CALLED, ids=lambda value: getattr(value, "stem", value))
def test_a_step_with_a_caller_outside_is_one_call_of_the_family(target, name):
    assert name in _names(target)
    kept = _names(SOURCE / "access.py", "DeviceAccess")[name].body
    if target == CISCO:
        hook = "access__DeviceAccess_" + name
        assert len(kept) == 1 and "_cs()." + hook + "(self" in ast.unparse(kept[0])
        bridge = _names(PLUGINS / "cs/adapter/aacct.py")[hook].body
        assert len(bridge) == 1 and "_device_access()." + name + "(self" in ast.unparse(bridge[0])
    else:
        assert len(kept) == 1 and "_access." + name + "(self" in ast.unparse(kept[0])


@pytest.mark.parametrize("name", ["check_ruckus_user_password", "_ruckus_query"])
def test_a_ruckus_read_is_bound_from_the_plugin(name):
    assert name in _names(RUCKUS)
    assert ast.unparse(_names(SOURCE / "access.py", "DeviceAccess")[name].value) == "_ruckus_access." + name


def test_the_common_access_compares_no_platform():
    compared = [ast.unparse(node) for node in ast.walk(ast.parse((SOURCE / "access.py").read_text(encoding="utf-8")))
                if isinstance(node, ast.Compare)
                and any(isinstance(item, ast.Constant) and item.value in PLATFORMS for item in ast.walk(node))]
    assert compared == []


def test_the_fabric_engine_channel_is_the_class_of_the_plugin():
    assert "_send" in _names(SHELL, "FabricEngineAdminShell")
    assert "_send" not in _names(SOURCE / "access.py", "FabricEngineAdminShell")
    assert access.FabricEngineAdminShell.__mro__[1].__module__ == "netops_core.plugins.xt.adapter.shell_fabric_engine"


def fabric_shell(**options):
    return access.FabricEngineAdminShell(SimpleNamespace(login="writer", _run=lambda _: SimpleNamespace(rc=1)), **options)


@pytest.mark.parametrize("call", [
    lambda shell: shell.read_startup("/intflash/config.cfg"), lambda shell: shell.configure(["reboot"]),
    lambda shell: shell.run_config("reboot", confirmation=None),
    lambda shell: shell.run_interactive_config("reboot", SimpleNamespace(), undo=True, credentials={}, confirmation=None),
], ids=["read_startup", "configure", "run_config", "run_interactive_config"])
def test_a_refused_channel_step_is_the_error_of_its_caller(call):
    with pytest.raises(Rejected) as admin:
        call(fabric_shell())
    with plugin_host.converting():
        with pytest.raises(api.Rejected) as plugin:
            call(fabric_shell())
    assert admin.value.reasons == plugin.value.reasons and admin.value.reason_codes == plugin.value.reason_codes


@pytest.mark.parametrize("error", [access.AccessError("off"), Rejected(["off"]), OSError("off")],
                         ids=lambda error: type(error).__name__)
@pytest.mark.parametrize("side", ["role", "plugin"])
def test_an_unreadable_startup_file_falls_back_to_the_channel(error, side):
    def reader(_path):
        raise error

    commands = []
    shell = access.FabricEngineAdminShell(
        SimpleNamespace(login="writer", _run=lambda command: commands.append(command) or SimpleNamespace(rc=1)),
        startup_reader=reader)
    refusal = Rejected if side == "role" else api.Rejected
    with nullcontext() if side == "role" else plugin_host.converting():
        with pytest.raises(refusal):
            shell.read_startup("/intflash/config.cfg")
    assert commands == ["more /intflash/config.cfg"]


def device_access(platform, **device):
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", platform=platform, address="192.0.2.1", check_address="192.0.2.2",
                                    port=22, legacy_ssh=None, host_key_fingerprint="pin", **device)
    handle.credential = SimpleNamespace(login="write")
    handle.check_credential = SimpleNamespace(login="check")
    return handle


@pytest.mark.parametrize(("platform", "method", "layer", "text"), [
    ("fabric_engine", "fabric_engine_shell", "xt.identity.fabric_engine_ssh",
     "Fabric Engine pinned ACLI session failed (credential_refused)"),
    ("ruckus_zoneflex", "zoneflex_shell", "ru.identity.ruckus_zoneflex_ssh",
     "ZoneFlex pinned CLI session failed (credential_refused)")])
@pytest.mark.parametrize("check", [False, True])
def test_a_refused_session_is_the_admin_error_with_the_limit_of_the_role(monkeypatch, platform, method, layer, text, check):
    calls = []

    def refuse(_device, credential, **options):
        calls.append((credential.login, options["address"], options["timeout_seconds"]))
        raise access.session.SessionError("refused", code="credential_refused")

    monkeypatch.setattr(importlib.import_module("netops_core.plugins." + layer), "open_session", refuse)
    monkeypatch.setattr(access, "QUERY_TIMEOUT_SECONDS", 7.0)
    with pytest.raises(access.AccessError) as caught:
        with getattr(device_access(platform), method)(check=check):
            pass
    assert str(caught.value) == text
    assert calls == [("check", "192.0.2.2", 7.0) if check else ("write", "192.0.2.1", 7.0)]


def test_a_ruckus_read_has_the_limits_of_the_role(monkeypatch):
    opened = []

    def refuse(address, *_args, timeout_seconds, **_options):
        opened.append((address, timeout_seconds))
        raise access.session.SessionError("lost")

    monkeypatch.setattr(access.session, "Session", refuse)
    handle = device_access("ruckus")
    monkeypatch.setattr(handle, "_host_key", lambda _address: "pinned", raising=False)
    with pytest.raises(access.AccessError, match="^query failed: lost$"):
        handle.query("show sysinfo")
    assert handle.check_ruckus_user_password("user", "fixture") is False
    assert opened == [("192.0.2.1", access.LOGIN_TIMEOUT_SECONDS)] * 2


@pytest.mark.parametrize("failed", [False, True])
def test_the_session_ends_with_the_block_and_its_error_passes_unchanged(monkeypatch, failed):
    closed = []
    native = SimpleNamespace(login="write", close=lambda: closed.append("close"), logout=lambda: closed.append("logout"))
    for layer in ("xt.identity.fabric_engine_ssh", "ru.identity.ruckus_zoneflex_ssh"):
        monkeypatch.setattr(importlib.import_module("netops_core.plugins." + layer), "open_session", lambda *_, **__: native)
    error = api.Rejected(["the block failed"])
    for opened in (device_access("fabric_engine").fabric_engine_shell(), device_access("ruckus_zoneflex").zoneflex_shell()):
        with pytest.raises(api.Rejected) if failed else nullcontext() as caught:
            with opened as shell:
                assert shell.shell is native
                if failed:
                    raise error
        assert not failed or caught.value is error
    assert closed == ["close", "close" if failed else "logout"]


def test_a_command_of_another_family_is_refused_with_the_admin_error():
    for call in (lambda: device_access("ios").linux_command("true"),
                 lambda: device_access("ios").eos_stage_restore("netops-restore-0123456789ab", "", None),
                 lambda: device_access("ios").login_query_status("user", "fixture", "show version")):
        with pytest.raises(access.AccessError):
            call()


@pytest.mark.parametrize(("platform", "command", "seconds"), [
    ("junos", "show version", 180.0), ("nxos", "show install all impact nxos bootflash:a.bin", 300.0),
    ("nxos", "show version", 60.0), ("ios", "show install all impact nxos bootflash:a.bin", 60.0),
    ("eos", "show version", 60.0)])
def test_the_limit_of_a_read_comes_from_the_family(monkeypatch, platform, command, seconds):
    limits = []
    handle = device_access(platform)
    monkeypatch.setattr(handle, "_host_key", lambda _address: "pinned", raising=False)
    monkeypatch.setattr(access.ssh, "run_command", lambda *_args, timeout_seconds, **_options: limits.append(
        timeout_seconds) or SimpleNamespace(rc=0, stdout=b"answer", stderr=b""))
    assert handle.query(command) == "answer" and limits == [seconds]


@pytest.mark.parametrize(("platform", "answer", "commands"), [
    ("eos", "x", ["show running-config"]), ("nxos", "x switchport", ["show running-config"]),
    ("ios", "x", ["show running-config"]), ("iosxe", "x", ["show running-config"]),
    ("junos", "x", ["show configuration | display set"])])
def test_the_snapshot_command_comes_from_the_family(monkeypatch, platform, answer, commands):
    handle, sent = device_access(platform), []
    monkeypatch.setattr(handle, "_query", lambda credential, command: sent.append((credential.login, command)) or answer,
                        raising=False)
    assert handle.snapshot() == answer and sent == [("write", command) for command in commands]


def test_a_failed_ruckus_snapshot_is_the_admin_error(monkeypatch):
    handle = device_access("ruckus")

    def fail(*_args, **_options):
        raise access.AccessError("query failed: lost")

    monkeypatch.setattr(handle, "_ruckus_query", fail, raising=False)
    with pytest.raises(access.AccessError, match="^snapshot collection failed: query failed: lost$"):
        handle.snapshot()


def test_the_replacements_of_a_junos_connection_are_counted():
    junos = plugin_host.family_layer("junos", "adapter.family_junos_device_access")

    handle = SimpleNamespace(_ssh_replacements_left=junos.JUNOS_SSH_REPLACEMENTS)
    assert [junos.replace_ssh_connection(handle) for _ in range(4)] == [True, True, True, False]
    assert handle._ssh_replacements_left == 0


def test_a_junos_answer_hides_encrypted_values():
    junos = plugin_host.family_layer("junos", "adapter.family_junos_device_access")

    secret = "$9$" + "fixture"
    assert junos.public_error("failed " + secret) == "failed <redacted>"
    line = "set system radius-server 192.0.2.9 secret " + secret
    assert junos.public_answer("show version", line, line) == (line, line.replace(secret, "<redacted>"))
    hidden = line.replace(secret, "<redacted>")
    assert junos.public_answer("show configuration system radius-server | display set", line, line) == (hidden, hidden)
