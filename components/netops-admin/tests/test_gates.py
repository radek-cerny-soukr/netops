from __future__ import annotations

import importlib.util
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("admin_check_gates", ROOT / "tests" / "support" / "check_gates.py")
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)
CORE_SRC = ROOT.parent / "netops-core/src"
MOVED = gates.SWITCHES.PATHS
CS = CORE_SRC / gates.CS
CS_MOVED = {path.name: path.relative_to(CORE_SRC) for layer in ("adapter", "plan")
            for path in (CS / layer).glob("*.py")
            if path.name != "__init__.py" and path.relative_to(CS).as_posix() not in gates.CS_CONNECTORS}


@pytest.fixture
def tree(tmp_path) -> Iterator[Path]:
    copy = tmp_path / "netops-admin"
    copy.mkdir()
    try:
        shutil.copytree(ROOT / "src", copy / "src")
        shutil.copytree(CS, tmp_path / "netops-core/src" / gates.CS, ignore=shutil.ignore_patterns("__pycache__"))
        for relative in MOVED.values():
            destination = tmp_path / "netops-core/src" / relative
            destination.parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(CORE_SRC / relative, destination)
        shutil.copy2(ROOT / "pyproject.toml", copy / "pyproject.toml")
        yield copy
    finally:
        shutil.rmtree(copy)

@pytest.mark.parametrize(("line", "fragment"), [
    ("import socket\n", "imports socket"),
    ("import subprocess\n", "imports subprocess"),
    ("import importlib\n", "imports importlib"),
    ("from netops_core import transport\n", "imports transport from netops_core"),
    ("from netops import gateway\n", "imports gateway from netops"),
    ("from netops_auditor import collect\n", "imports collect from netops_auditor"),
    ("from importlib import import_module\n", "imports import_module from importlib"),
    ("value = eval('1')\n", "uses eval"),
    ("value = __import__('os')\n", "uses __import__"),
    ("import re\nre.system = None\n", "calls system"),
])
def test_forbidden_capability_is_reported(tree, line, fragment):
    module = tree / "src" / "netops_admin" / "cli.py"
    module.write_text(module.read_text(encoding="utf-8") + line, encoding="utf-8")
    assert any(fragment in error for error in gates.import_errors(tree)), gates.import_errors(tree)

@pytest.mark.parametrize("name", ["access.py", "audit_gate.py", "engine_read.py", "unlisted_module.py"])
@pytest.mark.parametrize("line", ["from netops_auditor import collect\n", "from netops_auditor import management\n",
                                  "from netops_auditor.engine import EVALUATED\n", "import netops_auditor.collect\n"])
def test_the_auditor_is_admitted_to_no_module(tree, name, line):
    assert _new_import_errors(tree, name, line)


def test_an_import_rule_that_admits_another_role_is_reported(tree, monkeypatch):
    assert gates.role_rule_errors() == []
    modules, allowed = gates.FILE_RULES["access.py"]
    monkeypatch.setitem(gates.FILE_RULES, "access.py",
                        (modules, {**allowed, "netops_auditor": frozenset(("collect",))}))
    assert "the import rule of access.py admits another role: netops_auditor" in gates.import_errors(tree)


@pytest.mark.parametrize(("table", "name"), [("FILE_RULES", "access.py"),
                                             ("PATH_RULES", "src/netops_admin/enrollment.py")])
@pytest.mark.parametrize("role", ["netops_auditor", "netops_helper.engine"])
def test_a_plain_import_of_another_role_in_a_rule_is_reported(tree, monkeypatch, table, name, role):
    modules, allowed = getattr(gates, table)[name]
    monkeypatch.setitem(getattr(gates, table), name, (modules | {role}, allowed))
    assert f"the import rule of {name} admits another role: {role}" in gates.import_errors(tree)


def _new_import_errors(tree, name, line, *, role_path=False):
    if name in CS_MOVED and not role_path:
        module = tree.parent / "netops-core/src" / CS_MOVED[name]
    elif name in MOVED:
        # Exercise the real plugin file and its exact path rule, keeping the released test IDs.
        module = tree.parent / "netops-core/src" / MOVED[name]
    else:
        module = tree / "src" / "netops_admin" / name
    before = set(gates.import_errors(tree))
    text = module.read_text(encoding="utf-8") if module.exists() else ""
    module.write_text(text + "\n" + line, encoding="utf-8")
    return sorted(set(gates.import_errors(tree)) - before)


def test_import_gate_reuses_unchanged_analysis_and_reports_edits(tmp_path, monkeypatch):
    package = tmp_path / "src" / "netops_admin"
    package.mkdir(parents=True)
    existing = package / "existing.py"
    edited = package / "edited.py"
    existing.write_text("import re\n", encoding="utf-8")
    edited.write_text("import json\n", encoding="utf-8")
    real_parse = gates.ast.parse
    parsed = []

    def parse(source, filename="<unknown>", *args, **kwargs):
        parsed.append(filename)
        return real_parse(source, filename, *args, **kwargs)

    with monkeypatch.context() as patch:
        # This synthetic tree consists of exactly two role files.
        patch.setattr(gates.SWITCHES, "PATHS", {})
        patch.setattr(gates.ast, "parse", parse)
        assert gates.import_errors(tmp_path) == []
        edited.write_text("import socket\n", encoding="utf-8")
        expected = ["src/netops_admin/edited.py:1 imports socket"]
        errors = gates.import_errors(tmp_path)
        assert errors == expected
        errors.clear()
        assert gates.import_errors(tmp_path) == expected
        edited.unlink()
        assert gates.import_errors(tmp_path) == []
    assert parsed == ["src/netops_admin/edited.py", "src/netops_admin/existing.py", "src/netops_admin/edited.py"]


def test_access_may_import_the_core_platforms_module(tree):
    assert _new_import_errors(tree, "access.py", "from netops_core import platforms\n") == []


def test_access_allows_dns_resolution_without_opening_socket_transport(tree):
    resolution = "from socket import SOCK_STREAM, getaddrinfo"
    assert _new_import_errors(tree, "access.py", resolution) == []
    assert _new_import_errors(tree, "exec_junos.py", resolution)
    assert _new_import_errors(tree, "access.py", "import socket")
    assert _new_import_errors(tree, "access.py", "from socket import socket")


# The modules that may import netops_core.platforms, with the files that the division of one of them creates.
PLATFORMS_ADMITTED = {"access.py", "gate.py", "profiles.py"}
PLATFORMS_ADMITTED |= {part for part, originals in gates.ORIGINS.items() if PLATFORMS_ADMITTED & set(originals)}
# Four former parts of access and profiles inherited the platforms allowance. Check them separately below.
FORMER_PARTS = {f"family_{family}_{part}.py" for family in ("eos", "junos")
                for part in ("device_access", "profile_rules")}
OTHER_ADMIN_MODULES = sorted(
    ({path.name for path in (ROOT / "src" / "netops_admin").rglob("*.py")} | set(gates.FILE_RULES) | {"unlisted_module.py"}
     | (MOVED.keys() - FORMER_PARTS)
     # Keep testing every moved layer and reject a new file under the retired role name.
     | CS_MOVED.keys() | {"legacy.py"}
     | {"exos_access_profiles.py"}  # Still reject its former Admin path after the last caller moved.
     | {name.partition(".")[2] + ".py" for name in gates._registry_layers() if name.startswith(("adapter.", "plan."))})
    - PLATFORMS_ADMITTED
)

def test_the_platforms_admission_check_covers_existing_listed_and_unlisted_modules():
    assert {"cli.py", "engine.py", "execute.py", "exec_exos.py", "unlisted_module.py"} <= set(OTHER_ADMIN_MODULES)
    assert set(gates.FILE_RULES) - PLATFORMS_ADMITTED <= set(OTHER_ADMIN_MODULES)
    assert not PLATFORMS_ADMITTED & set(OTHER_ADMIN_MODULES)
    assert len(CS_MOVED) == len(set(CS_MOVED.values())) == 64
    assert CS_MOVED.keys() == gates.CS_SOURCES.RETIRED["netops_admin"]
    assert len(MOVED) == len(set(MOVED.values())) == 99
    assert MOVED.keys() - FORMER_PARTS <= set(OTHER_ADMIN_MODULES)

def test_platforms_is_admitted_for_gate_and_profiles_only_by_name(tree):
    for name in sorted(FORMER_PARTS):
        assert _new_import_errors(tree, name, "from netops_core import platforms")
    for name in ("gate.py", "profiles.py"):
        assert _new_import_errors(tree, name, "from netops_core import platforms\n") == []
        assert _new_import_errors(tree, name, "from netops_core import transport\n")

def test_operation_host_admits_only_core_and_rejects_other_roles_and_plugins(tree):
    assert _new_import_errors(tree, "operation_host.py", "from netops_core.registry import Registry\n") == []
    for line in ("from netops_helper import config_fortios\n", "import netops_auditor\n",
                 "from netops_core.registry import Other\n", "from netops_plugins import x\n"):
        assert _new_import_errors(tree, "operation_host.py", line), line

@pytest.mark.parametrize(("name", "statement"), [
    ("operation_host.py", "from netops_core.api import AdminDisclosure, Apply, Plan, Preview, Undo"),
    ("operation_host.py", "from netops_core.host import operation_context"),
    ("operation_host.py", "from netops_core.platforms import MANIFEST"),
    ("plugin_host.py", "from netops_core.host import CycleMargin, EosBackup, EosConfiguration, "
                       "EosExecution, JunosExecution, SwitchAccess"),
])
def test_native_binding_imports_require_the_exact_role_path(name, statement):
    assert not gates._file_import_errors("src/netops_admin/" + name, statement, frozenset())
    assert gates._file_import_errors("src/netops_admin/subpackage/" + name, statement, frozenset())


def test_native_bindings_do_not_grant_transport_or_direct_layer_access():
    forbidden = {
        "operation_host.py": ("from netops_core.host import SwitchAccess", "from netops_core.platforms import device_identity"),
        "plugin_host.py": ("import datetime", "import fcntl", "import os", "from netops_core import hostkey",
                           "from netops_core import ssh", "from netops_core import transport_access",
                           "from netops_core.disclosure import secret_syntax_cisco", "from netops_core.vault import Credential",
                           'xt_layer("plan.exos_poe")', "def _bind_eos(): layer()", "def profile_files(): layer()"),
        "cli.py": ("from netops_core import hostkey", "from netops_core import session", "from netops_core import ssh"),
        "execute_prepare.py": ("from netops_core.domain import Role",
                               'plugin_host.xt_layer("adapter.prepare_extreme").clear_target'),
        "eos_cycle.py": ('plugin_host.xt_layer("plan.exos_poe")',),
    }
    for name, statements in forbidden.items():
        for statement in statements:
            assert gates._file_import_errors("src/netops_admin/" + name, statement, frozenset()), (name, statement)
    assert gates._file_import_errors(MOVED["eos_cycle.py"], 'xt_layer("plan.exos_poe")', frozenset())


@pytest.mark.parametrize("name", OTHER_ADMIN_MODULES)
def test_core_platforms_import_is_rejected_outside_access_gate_and_profiles(tree, name):
    errors = _new_import_errors(tree, name, "from netops_core import platforms\n")
    assert any("imports platforms from netops_core" in error for error in errors), errors

@pytest.mark.parametrize(("line", "fragment"), [
    ("from netops_core import transport\n", "imports transport from netops_core"),
    ("from netops_core import inputs\n", "imports inputs from netops_core"),
    ("import netops_core\n", "imports netops_core"),
    ("import netops_core.platforms\n", "imports netops_core.platforms"),
    ("from netops_core.platforms import version_record\n", "imports version_record from netops_core.platforms"),
])
def test_access_stays_closed_to_the_rest_of_netops_core(tree, line, fragment):
    errors = _new_import_errors(tree, "access.py", line)
    assert any(fragment in error for error in errors), errors


@pytest.mark.parametrize(("caller", "other", "statement"), [
    ("access.py", "cli.py", "from netops_core import firmware_warnings"),
    ("cli.py", "mcp_server.py", "from netops_core.firmware_warnings import firmware_result"),
    ("mcp_server.py", "cli.py", "from netops_core.firmware_warnings import with_firmware_warnings"),
])
def test_firmware_warning_imports_are_limited_to_their_callers(tree, caller, other, statement):
    assert _new_import_errors(tree, caller, statement) == []
    assert _new_import_errors(tree, other, statement)


def test_only_the_backup_module_can_import_the_backup_transport(tree):
    transport = "from http.client import HTTPSConnection"
    assert _new_import_errors(tree, "backup.py", transport) == []
    for name in ("cli.py", "access.py", "unlisted_module.py"):
        errors = _new_import_errors(tree, name, transport)
        assert any("imports HTTPSConnection from http.client" in error for error in errors), errors
    errors = _new_import_errors(tree, "backup.py", "from http.client import HTTPConnection")
    assert any("imports HTTPConnection from http.client" in error for error in errors), errors


def test_no_module_takes_the_exos_backup_or_its_sftp_download(tree):
    statement = "from netops_core.sftp import read_exos_configuration"
    layer = 'backup = plugin_host.xt_layer("adapter.backup_exos")'
    # The commands reach the archive through the plugin's cli_extreme, so no module of the role takes this layer.
    for name in ("cli.py", "execute.py", "unlisted_module.py"):
        assert _new_import_errors(tree, name, layer)
    assert any("imports read_exos_configuration from netops_core.sftp" in error
               for error in _new_import_errors(tree, "cli.py", statement))
    assert any("imports sftp from netops_core" in error
               for error in _new_import_errors(tree, "backup_exos.py", "from netops_core import sftp"))


def test_the_fabric_engine_shell_stays_in_access(tree):
    read_startup = 'read = plugin_host.xt_layer("adapter.backup_fabric_engine").read_startup'
    # The access reaches the startup file through the plugin's shell_fabric_engine.
    shell = 'shell = plugin_host.xt_layer("adapter.shell_fabric_engine")'
    assert _new_import_errors(tree, "access.py", shell) == []
    for name in ("access.py", "engine.py"):
        assert _new_import_errors(tree, name, read_startup)
    assert _new_import_errors(tree, "engine.py", shell)
    assert _new_import_errors(tree, "operation_host.py", "from netops_core import fabric_engine_ssh")
    assert _new_import_errors(tree, "execute.py", "from netops_core.plugins.xt.identity.fabric_engine_ssh import open_session")
    assert _new_import_errors(tree, "profiles.py", "from importlib import import_module")


def test_eos_backup_only_admits_the_reviewed_ssh_transport(tree):
    ssh = "from netops_core import hostkey, ssh"
    assert _new_import_errors(tree, "backup_eos.py", ssh) == []
    assert _new_import_errors(tree, "backup_eos.py", "from netops_admin import access")
    assert _new_import_errors(tree, "backup_eos.py", "from ...ju import adapter")
    assert len(_new_import_errors(tree, "backup.py", ssh)) == 2
    for statement, fragment in (
        ("import socket", "imports socket"),
        ("from http.client import HTTPSConnection", "imports HTTPSConnection"),
        ("from netops_core import session", "imports session"),
    ):
        errors = _new_import_errors(tree, "backup_eos.py", statement)
        assert any(fragment in error for error in errors), errors


def test_no_module_imports_the_dialog_framing_and_config_imports_pin_validation_only(tree):
    framing = "from netops_core.session import _FortinetOutput"
    for name in ("fortinet_cli.py", "cli.py"):
        assert any("imports _FortinetOutput" in error for error in _new_import_errors(tree, name, framing))
    assert any("imports fortinet_session" in error for error in _new_import_errors(
        tree, "fortinet_cli.py", "from netops_core.session import fortinet_session"))
    validation = "from netops_core.hostkey import checked_public_key"
    assert _new_import_errors(tree, "config.py", validation) == []
    assert any("imports scan" in error for error in _new_import_errors(
        tree, "config.py", "from netops_core.hostkey import scan"))


def test_fortiadc_reboot_port_probe_stays_on_device_access(tree):
    statement = "from socket import create_connection"
    assert _new_import_errors(tree, "access.py", statement) == []
    for module in ("cli.py", "fortinet_execution.py"):
        assert any("imports create_connection from socket" in error
                   for error in _new_import_errors(tree, module, statement))


def test_fortiadc_snmp_only_admits_the_reviewed_read_probe(tree):
    module = "fortinet_execution.py"
    read = "from pysnmp.hlapi.v3arch.asyncio import get_cmd"
    assert _new_import_errors(tree, module, read) == []
    assert _new_import_errors(tree, "access.py", read)
    assert _new_import_errors(tree, module, "from pysnmp.hlapi.v3arch.asyncio import set_cmd")
    assert _new_import_errors(tree, module, "import socket")


def test_junos_aaa_admits_only_os_randomness_for_sealing(tree):
    assert _new_import_errors(tree, "junos_aaa.py", "from os import urandom") == []
    assert _new_import_errors(tree, "junos_aaa.py", "from os import open")
    assert _new_import_errors(tree, "junos_aaa.py", "import os")
    relative = MOVED["junos_aaa.py"]
    (tree.parent / "netops-core/src" / relative).unlink()
    assert f"missing Admin plugin module: {relative}" in gates.import_errors(tree)


def test_same_named_eos_backup_in_subpackage_has_no_import_exception(tree):
    ssh = "from netops_core import hostkey, ssh"
    relative = Path(MOVED["backup_eos.py"])
    for other in (relative.parent / "subpackage" / relative.name, Path("src/netops_admin") / relative.name):
        assert len(gates._file_import_errors(other.as_posix(), ssh, frozenset())) == 2
    path = "subpackage/backup_eos.py"
    package = tree / "src" / "netops_admin" / "subpackage"
    package.mkdir()
    (package / "__init__.py").touch()
    errors = _new_import_errors(tree, path, "from netops_core import hostkey, ssh")
    assert errors == [
        f"src/netops_admin/{path}:2 imports hostkey from netops_core",
        f"src/netops_admin/{path}:2 imports ssh from netops_core",
    ]


def test_nxos_backup_only_admits_the_reviewed_imports(tree):
    statements = (
        "import fcntl",
        "import os",
        "from hmac import compare_digest",
        "from netops_core.files import read_private, write_private",
        "from netops_core import hostkey, ssh, tested",
        "from netops_core.api import Rejected",
        "from netops_core.domain import Role",
        "from netops_core.host import current_host",
        "from ..identity import nxos_config",
        "from netops_core.vault import Credential, VaultError",
    )
    assert _new_import_errors(tree, "backup_nxos.py", "\n".join(statements)) == []
    alias = tree / "src/netops_admin/backup_nxos.py"
    assert not alias.exists()
    errors = _new_import_errors(tree, "backup_nxos.py", "\n".join(statements), role_path=True)
    assert "src/netops_admin/backup_nxos.py: retired Cisco path" in errors
    assert any("imports VaultError" in error for error in errors)
    alias.unlink()

    nested = tree / "src" / "netops_admin" / "subpackage"
    nested.mkdir()
    errors = _new_import_errors(tree, "subpackage/backup_nxos.py", "from netops_core import hostkey, nxos_config, ssh")
    assert len(errors) == 3
    assert all(" from netops_core" in error for error in errors)

    nested_plugin = gates.CS + "adapter/subpackage/backup_nxos.py"
    for statement in statements:
        assert gates._file_import_errors(nested_plugin, statement, frozenset())
    for statement in (
        "from ..identity import ssh",
        "from .identity import nxos_config",
        "from netops_core import nxos_config",
        "import socket",
        "from hmac import new",
        "from netops_core.files import sync_directory",
        "from netops_core import session",
        "from netops_core.vault import Vault",
    ):
        assert len(_new_import_errors(tree, "backup_nxos.py", statement)) == 1


@pytest.fixture
def component(tmp_path) -> Iterator[Path]:
    copy = tmp_path / "netops-admin"
    copy.mkdir()
    try:
        shutil.copytree(ROOT, copy, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
        yield copy
    finally:
        shutil.rmtree(copy)

def test_private_material_in_a_released_file_is_reported(component):
    address = ".".join(("10", "1", "2", "3"))
    document = component / "README.md"
    document.write_text(document.read_text(encoding="utf-8") + "\nRun it on host %s as mail.example-corp.cz.\n" % address,
                        encoding="utf-8")
    errors = gates._release_text_errors("README.md", document.read_text(encoding="utf-8"), True)
    assert any(address in error for error in errors)
    assert any("example-corp.cz" in error for error in errors)

def test_host_imports_are_limited_to_the_named_services(tree):
    for line in ("from netops_helper import engine", "from netops_helper import configuration",
                 "from netops_helper import plugin_host", "from netops.operator import admin_configuration",
                 "from netops import bootstrap", "import netops_helper",
                 "from netops_helper import transport", "from netops_core.host import Other",
                 "from netops_core.plugins.ft import plan", "import socket"):
        assert _new_import_errors(tree, "plugin_host.py", line), line
    assert _new_import_errors(tree, "request.py", "from netops_core.profile_request import parse_request")


@pytest.mark.parametrize(("source", "fragment"), [
    ("def xt_plan():\n"
     "    from netops_core import registry as core_registry\n"
     "    return core_registry.layer(api.Family.EXTREME, 'plan')", "imports registry from netops_core"),
    ("def xt_plan():\n"
     "    from netops_core.registry import layer\n"
     "    return layer(api.Family.EXTREME, 'plan')", "calls layer outside xt_layer"),
])
def test_registry_layer_is_only_available_in_xt_layer(tree, source, fragment):
    errors = _new_import_errors(tree, "plugin_host.py", source)
    assert any(fragment in error for error in errors), errors


def test_error_pair_requires_a_literal_registry_branch(tree):
    source = 'ERROR_PAIRS = (("plan.unregistered", "NotInlinePower", errors.NotInlinePower),)'
    errors = _new_import_errors(tree, "plugin_host.py", source)
    assert any("plan.unregistered" in error and "ERROR_PAIRS" in error for error in errors), errors


@pytest.mark.parametrize("member", ["NotInlinePower", "Rejected", "SnapshotRejected"])
def test_converted_layer_errors_cannot_be_caught_in_admin(tree, member):
    source = f'exos = plugin_host.xt_layer("plan.exos")\ntry: pass\nexcept (ValueError, exos.{member}): pass'
    errors = _new_import_errors(tree, "engine.py", source)
    assert any(f"exos.{member}" in error for error in errors), errors


def test_error_pair_makes_an_otherwise_unchanged_handler_invalid(tree):
    # The Fabric Engine handler lives in the plugin. Recreate its old role binding in the test tree.
    handler = 'l2 = plugin_host.xt_layer("plan.fabric_engine_l2")\ntry: pass\nexcept l2.Refused: pass'
    assert _new_import_errors(tree, "profiles.py", handler) == []
    source = 'ERROR_PAIRS = (("plan.fabric_engine_l2", "Refused", errors.Rejected),)'
    errors = _new_import_errors(tree, "plugin_host.py", source)
    assert any("catches converted error l2.Refused" in error for error in errors), errors


def test_current_engine_import_and_profile_boundaries():
    assert gates.import_errors(ROOT) == []
    assert gates.profile_errors(ROOT) == []


def test_cisco_layer_access_has_an_exact_caller_family_and_target():
    model = "src/netops_admin/changeset/model.py"
    host = "src/netops_admin/plugin_host.py"
    for path, code in (
        (model, 'def eligibility(): return registry.layer(Family.CISCO, "adapter.acli")'),
        (model, 'def check_trunk_addition(): return registry.layer(Family.CISCO, "adapter.acli")'),
        (host, 'def cisco_layer(name): return layer(api.Family.CISCO, name)'),
    ):
        assert not gates._file_import_errors(path, code, frozenset())
        assert gates._file_import_errors(path, code.replace("CISCO", "ARISTA"), frozenset())
        assert gates._file_import_errors(path, code.replace(", name)", ', "plan.ios")').replace("acli", "aback"),
                                         frozenset())
        assert gates._file_import_errors(path.replace("admin/", "admin/sub/"), code, frozenset())
    assert gates._file_import_errors(model, 'def eligibility(): return registry.layer', frozenset())
    assert gates._file_import_errors(host, 'def cisco_layer(name): return layer', frozenset())
    caller = "src/netops_admin/cli.py"
    call = 'plugin_host.cisco_layer("adapter.acli")'
    assert not gates._file_import_errors(caller, call, frozenset())
    for changed in (call.replace("acli", "aback"), "plugin_host.cisco_layer(key)", "load = plugin_host.cisco_layer"):
        assert gates._file_import_errors(caller, changed, frozenset())
    assert gates._file_import_errors("src/netops_admin/access.py", call, frozenset())


@pytest.mark.parametrize("caller,statement", [
    ("engine.py", "from netops_core import plan_state"),
    ("fortinet_execution.py", "from inspect import signature"),
])
def test_planning_imports_are_limited_to_their_callers(tree, caller, statement):
    assert _new_import_errors(tree, caller, statement) == []
    assert _new_import_errors(tree, "unlisted_module.py", statement)
    assert _new_import_errors(tree, caller, "from netops_core.plugins import ft")
    assert _new_import_errors(tree, caller, "from netops_core.transport_ssh import checked_command")


# P/xt through plugin_host.xt_layer: each call is checked by the allowances of the import it stands for.
@pytest.mark.parametrize(("caller", "line"), [
    ("profiles.py", 'package = plugin_host.xt_layer("plan")\n'),
    ("enrollment.py", 'package = plugin_host.xt_layer("plan")\n'),
    ("access.py", 'session = plugin_host.xt_layer("identity.fabric_engine_ssh")\n'),
    ("access.py", 'Plan = plugin_host.xt_layer("plan.fabric_engine_l2").Plan\n'),
    ("operation_host.py", 'fabric = plugin_host.xt_layer("plan.fabric_engine_fabric")\n'),
])
def test_allowed_xt_layer_passes(tree, caller, line):
    assert _new_import_errors(tree, caller, line) == []


@pytest.mark.parametrize(("caller", "line", "fragment"), [
    # a layer the module has no allowance for
    ("profiles.py", 'adapter = plugin_host.xt_layer("adapter")\n',
     "takes adapter from netops_core.plugins.xt through xt_layer"),
    ("enrollment.py", 'adapter = plugin_host.xt_layer("adapter")\n',
     "takes adapter from netops_core.plugins.xt through xt_layer"),
    ("cli.py", 'package = plugin_host.xt_layer("plan")\n',
     "takes plan from netops_core.plugins.xt through xt_layer"),
    ("operation_host.py", 'ssh = plugin_host.xt_layer("identity.fabric_engine_ssh")\n',
     "takes fabric_engine_ssh from netops_core.plugins.xt.identity through xt_layer"),
    ("cli.py", 'checks = plugin_host.xt_layer("audit.checks_exos")\n',
     "takes checks_exos from netops_core.plugins.xt.audit through xt_layer"),
    ("unlisted_module.py", 'model = plugin_host.xt_layer("audit.management_exos")\n',
     "takes management_exos from netops_core.plugins.xt.audit through xt_layer"),
    ("access.py", 'reads = plugin_host.xt_layer("read.fabric_engine_reads")\n',
     "takes fabric_engine_reads from netops_core.plugins.xt.read through xt_layer"),
    # an allowed layer, a name of it that is not allowed
    ("access.py", 'opened = plugin_host.xt_layer("identity.fabric_engine_ssh").open_session\n',
     "takes open_session from netops_core.plugins.xt.identity.fabric_engine_ssh through xt_layer"),
    # the call imported by name
    ("cli.py", 'from netops_admin.plugin_host import xt_layer\nssh = xt_layer("identity.fabric_engine_ssh")\n',
     "takes fabric_engine_ssh from netops_core.plugins.xt.identity through xt_layer"),
    # fail closed: no literal layer name, a reference without a call
    ("access.py", 'name = "identity.fabric_engine_ssh"\nssh = plugin_host.xt_layer(name)\n',
     "calls xt_layer without one literal layer name"),
    ("access.py", 'take = plugin_host.xt_layer\n', "uses xt_layer outside a call"),
    # the allowance admits the call, never a direct import of the plugin
    ("access.py", "from netops_core.plugins.xt.identity import fabric_engine_ssh\n",
     "imports fabric_engine_ssh from netops_core.plugins.xt.identity (the Extreme plugin only through"),
])
def test_xt_layer_outside_the_allowances_is_reported(tree, caller, line, fragment):
    errors = _new_import_errors(tree, caller, line)
    assert any(fragment in error for error in errors), errors


def test_the_gate_checks_every_xt_layer_call_of_the_tree(monkeypatch):
    """Without the XT allowances each xt_layer call of the current tree is one error: the gate sees all of them."""
    calls = {}
    paths = sorted((ROOT / "src" / "netops_admin").rglob("*.py"))
    for path in paths:
        for node in gates.ast.walk(gates.ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, gates.ast.Call) and (getattr(node.func, "attr", None) == "xt_layer"
                                                    or getattr(node.func, "id", None) == "xt_layer"):
                calls.setdefault(path.relative_to(ROOT).as_posix(), []).append(node.lineno)
    # A divided module may leave its calls to its parts, which exist only after the division.
    for caller in {caller for caller, _, _ in gates.XT_WRITE_IMPORTS}:
        files = {caller, *(part for part, originals in gates.ORIGINS.items() if caller in originals)}
        assert {"src/netops_admin/" + file for file in files} & calls.keys(), caller
    assert "src/netops_admin/operation_host.py" in calls
    real = gates._rules

    def without_xt(relative):
        modules, allowed_from = real(relative)
        return modules, {key: value for key, value in allowed_from.items() if not gates._xt(key)}

    monkeypatch.setattr(gates, "_rules", without_xt)
    gates._file_import_errors.cache_clear()
    try:
        errors = gates.import_errors(ROOT)
    finally:
        gates._file_import_errors.cache_clear()
    assert all("through xt_layer" in error for error in errors), errors
    seen = sorted((error.split(":")[0], int(error.split(":")[1].split()[0])) for error in errors)
    assert seen == sorted((path, line) for path, lines in calls.items() for line in lines)


@pytest.mark.parametrize("body", [
    "    result = change.preview()\n    other()",
    "    if change.preview(): pass",
    "    try: change.preview()\n    except Exception: pass",
    "    with lock: change.preview()",
    "    for item in changes: item.preview()",
    "    result = change",
])
def test_conversion_requires_one_simple_call(tree, body):
    source = "with plugin_host.converting():\n" + body
    assert any("conversion block" in error for error in _new_import_errors(tree, "execute.py", source))


@pytest.mark.parametrize("name", ["access.py", "secret_object.py"])
def test_fortios_context_exception_does_not_cover_another_block(tree, name):
    source = "with plugin_host.converting():\n    first()\n    second()\n"
    errors = _new_import_errors(tree, name, source)
    assert any(error.startswith(f"src/netops_admin/{name}:") and "conversion block" in error
               for error in errors)


@pytest.mark.parametrize(("caller", "line", "fragment"), [
    ("execute_apply.py", 'apply = plugin_host.lx_layer("adapter.apply_linux")\n', None),
    ("family_ruckus.py", 'users = plugin_host.ru_layer("plan.ruckus_users")\n', None),
    ("cli.py", 'ssh = plugin_host.ru_layer("identity.ruckus_zoneflex_ssh")\n',
     "takes ruckus_zoneflex_ssh from netops_core.plugins.ru.identity through ru_layer"),
    ("access.py", 'plan = plugin_host.lx_layer("plan.common")\n',
     "takes common from netops_core.plugins.lx.plan through lx_layer"),
    ("access.py", 'take = plugin_host.ru_layer\n', "uses ru_layer outside a call"),
    ("access.py", 'ssh = plugin_host.lx_layer(name)\n', "calls lx_layer without one literal layer name"),
    ("access.py", "from netops_core.plugins.ru.identity import ruckus_zoneflex_ssh\n",
     "only through plugin_host.ru_layer"),
])
def test_linux_and_ruckus_layers_are_checked_like_the_extreme_ones(tree, caller, line, fragment):
    errors = _new_import_errors(tree, caller, line)
    assert errors == [] if fragment is None else any(fragment in error for error in errors), errors


@pytest.mark.parametrize("module", [".plugin_host", "netops_admin.plugin_host"])
@pytest.mark.parametrize("accessor", ["xt_layer", "lx_layer", "ru_layer"])
def test_a_renamed_layer_accessor_is_reported(tree, accessor, module):
    """A call under another name would pass the layer check unseen."""
    errors = _new_import_errors(tree, "cli.py", f'from {module} import {accessor} as x\nplan = x("plan.common")\n')
    assert len(errors) == 1 and errors[0].endswith(f"imports {accessor} under another name"), errors


def test_a_part_of_a_divided_module_has_the_rules_of_its_original(tree):
    """The parts are listed before they exist; each takes the imports and layers of the file it comes from."""
    assert len(gates.ORIGINS) == sum(len(files) for _, files in gates.PARTS)
    for part, originals in gates.ORIGINS.items():
        modules, allowed = gates._rules("src/netops_admin/" + part)
        for original in originals:
            wanted, names = gates._rules("src/netops_admin/" + original)
            assert wanted <= modules, (part, original)
            missing = {module for module, found in names.items() if not found <= allowed.get(module, set())}
            assert all(module.startswith("netops_core.plugins.") for module in missing), (part, original, missing)
    layer = 'exec_exos = plugin_host.xt_layer("adapter.exec_exos")\n'
    assert _new_import_errors(tree, "execute_apply.py", layer) == []
    assert _new_import_errors(tree, "engine_digest.py", layer)
    state = "from types import SimpleNamespace\n"
    assert _new_import_errors(tree, "engine_build.py", state) == []
    assert _new_import_errors(tree, "engine_read.py", state)


def test_a_reserved_plugin_module_is_admitted_to_the_files_it_takes_code_from(tree):
    for line, caller in (('new = plugin_host.xt_layer("adapter.dispatch_extreme")\n', "execute_adapters.py"),
                         ('new = plugin_host.lx_layer("adapter.cli_linux")\n', "cli.py"),
                         ('new = plugin_host.ru_layer("plan.state_ruckus")\n', "engine_state.py")):
        assert _new_import_errors(tree, caller, line) == [], line
        assert _new_import_errors(tree, "unlisted_module.py", line), line
