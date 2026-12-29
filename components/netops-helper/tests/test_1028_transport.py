"""The transport of the engine by vendor: the family file or the plugin decides, the engine keeps the order."""

import ast
import importlib
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import engine

SOURCE = Path(engine.__file__).resolve().parent
PLUGINS = {"extreme": "exos", "linux": "linux", "ruckus": "ruckus"}
HOOKS = {
    "cisco": ("trace_output", "exec_options", "banner_stderr", "expected_stderr", "prompt_read", "cli_refused",
              "keep_identity", "log_clock", "require_log_clock"),
    "junos": ("trace_timeout", "trace_text", "confirm_identity", "require_read_access"),
    "fortinet": ("require_output_standard", "prompt_read", "identity_refusal", "product_name"),
    "extreme": ("refuse_direct_read", "require_snapshot_access", "identity_version", "keep_identity",
                "log_history_read"),
    "linux": ("note_journal_denied",),
    "ruckus": ("refuse_direct_read", "cli_refused"),
}
# What the shared step still names: the planned EXOS session. EOS capture is selected by its plugin.
LEFT = {
    "_exec_command": {"exos"}, "_exec_read": set(), "read_from_device": set(), "_cli_refused": set(),
    "__init__": set(), "_check_identity": set(), "_verified_read": set(), "_ssh_read_state": set(),
    "_read_inventory": set(), "host_key_line": set(),
}


def family(name):
    if name in PLUGINS:
        return registry.layer(Family[name.upper()], f"read.transport_{PLUGINS[name]}")
    packages = {"cisco": "netops_core.plugins.cs.read", "junos": "netops_core.plugins.ju.read"}
    return importlib.import_module(f"{packages.get(name, 'netops_helper')}.family_{name}_transport")


def functions(name):
    tree = ast.parse((SOURCE / "engine.py").read_text(encoding="utf-8"))
    owners = [tree] if name != "__init__" else [
        node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "_ProductIdentityError"]
    return [node for owner in owners for node in owner.body
            if isinstance(node, ast.FunctionDef) and node.name == name]


@pytest.mark.parametrize(("name", "hook"), [(name, hook) for name, hooks in HOOKS.items() for hook in hooks])
def test_the_family_answers_for_its_part(name, hook):
    assert callable(getattr(family(name), hook))


@pytest.mark.parametrize(("name", "symbol"), [
    ("cisco", "_CISCO_AUTOCOMMAND_REFUSAL"), ("junos", "_JUNOS_REFUSAL")])
def test_a_moved_pattern_is_defined_only_in_the_family(name, symbol):
    assert getattr(family(name), symbol) is getattr(engine, symbol)
    assigned = {target.id for node in ast.parse((SOURCE / "engine.py").read_text(encoding="utf-8")).body
                if isinstance(node, ast.Assign) for target in node.targets if isinstance(target, ast.Name)}
    assert symbol not in assigned


@pytest.mark.parametrize("function", LEFT)
def test_the_shared_step_names_no_other_platform(function):
    found = functions(function)
    assert len(found) == 1
    named = {node.value for node in ast.walk(found[0]) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    assert named & (set(engine._SSH_TRANSPORTS) | {"fortios"}) == LEFT[function]
    if function == "read_from_device":
        eos = registry.layer(Family.ARISTA, "read.hpage")
        assert {p for p in engine._SSH_TRANSPORTS if eos.read_from_device(p)} == {"arista_eos"}


@pytest.mark.parametrize("name", ["cisco", "fortinet", "junos"])
def test_a_family_file_does_not_import_the_engine(name):
    """The engine hands over what a family needs, so a replaced engine name reaches the family."""
    tree = ast.parse(Path(family(name).__file__).read_text(encoding="utf-8"))
    names = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
             for alias in node.names}
    assert "engine" not in names


@pytest.mark.parametrize(("platform", "output", "command", "refused"), [
    ("cisco_nxos", "RADIUS server not found\n", "show radius-server statistics 192.0.2.1", True),
    ("cisco_nxos", "RADIUS server not found\n", "show radius-server", False),
    ("cisco_ios", "RADIUS server not found\n", "show radius-server statistics 192.0.2.1", False),
    ("cisco_xe", 'Line has invalid autocommand "show version"', None, True),
    ("juniper_junos_els", "error: device ge-0/0/99 not found", None, True),
    ("linux", "error: device ge-0/0/99 not found", None, False),
])
def test_refusals_of_the_cli(platform, output, command, refused):
    assert engine._cli_refused(platform, output, command=command) is refused


@pytest.mark.parametrize(("platform", "message"), [
    ("fabric_engine", "Fabric Engine reads require an authorized catalogue query"),
    ("ruckus_zoneflex", "ZoneFlex reads require an authorized catalogue query"),
])
def test_a_read_outside_the_catalogue_is_refused(platform, message):
    with pytest.raises(ValueError, match=message):
        engine.read_from_device(SimpleNamespace(alias="device-a"), platform, "show version")


def test_the_identity_refusal_keeps_its_text():
    refused = engine._ProductIdentityError("fortinet", 1, "identity_refused")
    assert "refused the identity command `get system status` (fortios)" in str(refused)
    assert "(fortios); no query output was returned" in str(engine._ProductIdentityError("fortinet", 0))
    assert "(exos); no query output" in str(engine._ProductIdentityError("exos", 1, "identity_refused"))


@pytest.fixture
def exec_result(monkeypatch):
    """Run the real `_exec_read` over one fixed SSH answer; returns the reply, the scope and the SSH options."""
    def run(platform, command, *, stdout=b"", stderr=b"", rc=0, scope=None):
        options = {}

        def run_command(*args, **keywords):
            options.update(keywords)
            return engine.core_ssh.Result(rc, stdout, "", "", "", stderr)

        monkeypatch.setattr(engine.core_ssh, "run_command", run_command)
        monkeypatch.setattr(engine, "_read_endpoint", lambda auth, platform: ("192.0.2.1", "pin"))
        monkeypatch.setattr(engine, "DeviceCredential", lambda auth: None)
        monkeypatch.setattr(engine, "_redaction_secret_forms", lambda auth: ())
        auth = SimpleNamespace(alias="device-a", port=22, login="reader", legacy_ssh=None, configuration_limits=None)
        with engine._scope_capture() as holder:
            holder.update(scope or {})
            reply = engine._exec_read(auth, platform, command)
        return reply, holder, options
    return run


def test_a_junos_traceroute_keeps_its_header_and_time(exec_result):
    reply, _, options = exec_result("juniper_junos", "traceroute 192.0.2.9", stdout=b" 1  192.0.2.9  1.0 ms\n",
                                    stderr=b"traceroute to 192.0.2.9\r\n")
    assert reply == (0, "traceroute to 192.0.2.9\n 1  192.0.2.9  1.0 ms\n")
    assert options["separate_client_log"] is True
    assert options["timeout_seconds"] == engine._JUNOS_TRACEROUTE_TIMEOUT_SECONDS


def test_an_nxos_banner_is_no_unexpected_stderr(exec_result):
    _, holder, _ = exec_result("cisco_nxos", "show clock", stdout=b"12:00\n", stderr=b"Authorized use only\n")
    assert holder["unexpected_stderr"] is False


@pytest.mark.parametrize(("platform", "scope", "unexpected"), [
    ("cisco_xe", {"ios_security_read": True}, False), ("cisco_xe", {}, True), ("exos", {}, True)])
def test_a_close_notice_is_expected_only_in_its_reads(exec_result, platform, scope, unexpected):
    _, holder, options = exec_result(platform, "show clock", stdout=b"12:00\n", scope=scope,
                                     stderr=b"Connection to 192.0.2.1 port 22 closed by remote host.\n")
    assert holder["unexpected_stderr"] is unexpected
    assert options.get("suppress_login_banner", False) is bool(scope)


@pytest.mark.parametrize(("platform", "command", "suppressed"), [
    ("juniper_junos", "show lacp interfaces | no-more", True), ("juniper_junos_els", "show bgp summary | no-more", True),
    ("arista_eos", "show ip bgp summary", True), ("cisco_nxos", "show ip ospf neighbors", True),
    ("cisco_ios", "show ip bgp summary", True), ("juniper_junos", "show interfaces terse | no-more", False)])
def test_a_login_banner_stays_out_of_the_stderr_of_a_configuration_statement(exec_result, platform, command, suppressed):
    _, holder, options = exec_result(platform, command, stdout=b"x\n", stderr=b"error: failed\n")
    assert options.get("suppress_login_banner", False) is suppressed
    assert holder.get("not_configured_stderr", False) is suppressed


def test_the_iosv_license_greeting_is_no_error_of_a_configuration_statement(exec_result):
    line = b"*" * 74 + b"\r\n"
    greeting = (line + b"* IOSv is strictly limited to use for evaluation, demonstration and IOS  *\r\n"
                + b"* education.                                                             *\r\n" * 4
                + b"* Cisco in writing.                                                      *\r\n" + line)
    for model, unexpected in (("IOSv", False), ("C9300", True)):
        _, holder, _ = exec_result("cisco_ios", "show ip bgp summary", stdout=b"% BGP not active\r\n", stderr=greeting,
                                   scope={"product_identity": {"model": model}})
        assert holder["not_configured_stderr"] is unexpected


def test_the_exos_log_read_keeps_the_order_of_its_evidence():
    transport, order = family("extreme"), []
    holder = {"exos_log_history": "nvram", "exos_log_identity": ({"model": "X"}, "text")}

    def evidence(command, parse):
        order.append(command)
        return parse.__name__

    def read(command):
        order.append(command)
        return 0, "rows"

    answered = transport.log_history_read(SimpleNamespace(alias="device-a"), "exos", "show log", holder, read=read,
                                          refused=lambda output: False, evidence=evidence, health=None)
    assert answered == (0, "rows")
    assert order == ["show switch", "show log", "show log messages nvram"]
    assert (holder["exos_log_clock"], holder["exos_log_oldest"]) == ("exos_log_clock", "exos_log_oldest")
    assert transport.log_history_read(None, "exos", "show log", {}, read=read, refused=None, evidence=evidence,
                                      health=None) is None


@pytest.mark.parametrize(("platform", "query", "message"), [
    ("fabric_engine", "snapshot", "Fabric Engine snapshots require admin-bounded config_access read"),
    ("juniper_junos", None, "Junos configuration reads require config_access read"),
])
def test_a_configuration_read_needs_its_access(platform, query, message):
    query = query or sorted(engine.JUNOS_CONFIG_READS)[0]
    auth = SimpleNamespace(account_role="read-only", read_inventory={}, alias="device-a",
                           require_ssh_query=lambda platform, query: platform)
    with pytest.raises(engine.PolicyScopeError, match=re.escape(message)):
        engine._ssh_read_state(auth, platform, query, None, {})
