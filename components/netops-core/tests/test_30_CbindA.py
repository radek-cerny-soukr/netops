"""Cisco Admin bindings, and clean imports of every adapter and plan module."""

import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.formats import CommandGrammar
from netops_core.platforms import MANIFEST
from netops_core.plugins import cs
from netops_core.plugins.cs.adapter import bindings
from netops_core.plugins.cs.plan.bindings import profile_files
from netops_core.profile_request import BATCH, ProfileBatch, Request

ROOT = Path(cs.__file__).parent
SYSTEMS = ("cisco_ios", "cisco_xe", "cisco_nxos")
MODULES = [".".join((cs.__name__, layer, path.stem)) for layer in ("adapter", "plan")
           for path in sorted((ROOT / layer).glob("*.py")) if path.name != "__init__.py"]

# Each module loads in its own child process of an interpreter that holds no module of the product before it.
IMPORTS = """
import importlib
import importlib.util
import json
import os
import sys
import traceback

order, modules = sys.argv[1], json.loads(sys.argv[2])


def load(name):
    if order == "alone":
        # As the release gate does: the package of the plugins exists, its fixed list has not run.
        core = importlib.import_module("netops_core")
        spec = importlib.util.find_spec("netops_core.plugins")
        core.plugins = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
        importlib.import_module(name)
        assert not [item for item in sys.modules if item.startswith("netops_admin")]
        assert not [item for item in sys.modules if item.startswith("netops_core.plugins.")
                    and not (item + ".").startswith("netops_core.plugins.cs.")]
        return
    role = "netops_admin.plugin_host"
    names = (role, name) if order == "role first" else (name, role)
    for item in names:
        importlib.import_module(item)


failed = []
for name in modules:
    child = os.fork()
    if not child:
        try:
            load(name)
        except BaseException:
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(1)
        os._exit(0)
    if os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]):
        failed.append(name)
sys.exit("failed: " + ", ".join(failed) if failed else 0)
"""


@pytest.mark.parametrize("order", ["alone", "role first", "role last"])
def test_every_module_loads_in_a_clean_process(order):
    assert {cs.__name__ + ".adapter.bindings", cs.__name__ + ".plan.bindings"} <= set(MODULES)
    rows = json.dumps(MODULES)
    done = subprocess.run([sys.executable, "-B", "-c", IMPORTS, order, rows], capture_output=True, text=True,
                          timeout=300)
    assert done.returncode == 0, done.stderr


def test_ios_port_names_are_read_at_first_use():
    ios = cs.module("plan.ios")
    assert ios.SHORT_NAMES is cs.module("identity.ksys").IOS_PORT_NAMES
    assert "SHORT_NAMES" not in vars(ios)
    with pytest.raises(AttributeError, match="has no attribute 'unknown'"):
        ios.unknown


def test_profiles_of_each_system_in_file_order():
    found = {os: [name for name, _ in profile_files(os)] for os in SYSTEMS}
    for os, names in found.items():
        assert names and names == sorted(names)
        for name, path in profile_files(os):
            assert path.name == name
            assert json.loads(path.read_bytes())["platform"] == MANIFEST[os].admin
    # Each file belongs to exactly one system.
    assert sorted(sum(found.values(), [])) == sorted(path.name for path in (ROOT / "plan/profiles").glob("*.json"))
    for os in ("ios", "arista_eos"):
        with pytest.raises(KeyError):
            list(profile_files(os))
        with pytest.raises(KeyError):
            list(bindings.admin(os))


def test_declaration_reads_each_profile_once_and_only_loads_nxos_execution():
    script = """
import sys
from pathlib import Path

reads = []
original = Path.read_bytes
Path.read_bytes = lambda path: (reads.append(path.name), original(path))[1]
from netops_core.plugins.cs.adapter.bindings import admin

prefix = "netops_core.plugins.cs."
def loaded():
    return {name.removeprefix(prefix) for name in sys.modules if name.startswith(prefix)}

base = {"adapter", "adapter.bindings", "plan", "plan.bindings"}
for os in ("cisco_ios", "cisco_xe"):
    assert tuple(admin(os))
    assert loaded() == base
assert tuple(admin("cisco_nxos"))
assert reads and len(reads) == len(set(reads))
# The NX-OS command grammar is checked at startup, including its adapter dependencies.
assert loaded() == base | {
    "adapter.cisco_endpoint_neighbors", "adapter.cisco_forwarding_guard", "adapter.cisco_identity",
    "adapter.exec_nxos", "adapter.nxos_clear", "disclosure", "disclosure.secret_syntax_cisco",
    "plan.cisco_l2_access", "plan.cisco_l2_guard", "plan.cisco_link_profile", "plan.cisco_port_auth",
    "plan.cisco_port_settings", "plan.cisco_routing", "plan.nxos"}
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def _capability(os, name):
    found, = [cap for cap in bindings.admin(os) if cap.operation == name]
    return found


def _resources(os, name, host):
    return api.PluginResources("target", services=api.OperationContext(Operation(Role.ADMIN, os, name), host))


@pytest.mark.parametrize("os", SYSTEMS)
def test_operations_without_a_profile(os):
    caps = list(bindings.admin(os))
    fixed = ["disclosure", "secret_syntax"] if os == "cisco_nxos" else ["disclosure"]
    assert [cap.operation for cap in caps[:len(fixed)]] == fixed
    assert [cap.operation for cap in caps if cap.kind is api.CapabilityKind.DISCLOSURE] == fixed
    assert caps[-1].operation == f"{BATCH}:update" and caps[-1].kind is api.CapabilityKind.PROFILE
    assert all(cap.role is Role.ADMIN and cap.requires_host and callable(cap.handler) for cap in caps)
    host = SimpleNamespace(public_output=Mock())
    resources = _resources(os, "disclosure", host)
    assert caps[0].handler(resources, api.AdminDisclosure("text")) is host.public_output.response.return_value
    host.public_output.response.assert_called_once_with("text")
    with pytest.raises(api.MissingOperation):
        caps[0].handler(resources, "text")
    with pytest.raises(api.MissingOperation):
        caps[-1].handler(resources, api.AdminDisclosure("text"))


def test_nxos_grammar():
    cap = _capability("cisco_nxos", "secret_syntax")
    class Grammar:
        pass

    class Derived(Grammar):
        pass

    resources = _resources("cisco_nxos", "secret_syntax", SimpleNamespace(Grammar=Grammar))
    grammar = cap.handler(resources, Grammar())
    assert cap.handler(resources, Derived()) is grammar
    with pytest.raises(api.MissingOperation):
        cap.handler(resources, type("Grammar", (), {})())
    with pytest.raises(api.MissingOperation):
        cap.handler(_resources("cisco_nxos", "secret_syntax", SimpleNamespace()), Grammar())
    assert grammar is cs.module("adapter.exec_nxos").cisco
    assert all(callable(getattr(grammar, name)) for name in vars(CommandGrammar) if not name.startswith("_"))
    with pytest.raises(api.MissingOperation):
        cap.handler(resources, api.AdminDisclosure("text"))
    for os in ("cisco_ios", "cisco_xe"):
        with pytest.raises(KeyError):
            bindings.secret_syntax(os)


def _request(table, op, kind=Request, changes=None):
    return kind(None, table, op, "7", {} if changes is None else changes, "reason", "request", "id")


def test_profile_calls_reach_the_host_once():
    os, name = "cisco_ios", "vlan:create"
    handler, key = _capability(os, name).handler, MANIFEST[os].admin
    host = SimpleNamespace(engine=Mock(), execute=Mock())
    resources, runtime, request = _resources(os, name, host), object(), _request("vlan", "create")
    assert handler(resources, api.Plan(b"text", request, {"undo": False})) is (
        host.engine.build_plan_with_operation.return_value)
    host.engine.build_plan_with_operation.assert_called_once_with(key, b"text", request, undo=False)
    assert handler(resources, api.Preview(request, runtime=runtime)) is host.execute.preview.return_value
    host.execute.preview.assert_called_once_with(runtime, "target", request, allow_lab=False)
    assert handler(resources, api.Apply(request, "digest", runtime=runtime)) is host.execute.apply.return_value
    host.execute.apply.assert_called_once_with(runtime, "target", request, expected_plan_sha256="digest",
                                               allow_lab=False)
    assert handler(resources, api.Undo("id", "reason", runtime=runtime)) is host.execute.preview_undo.return_value
    host.execute.preview_undo.assert_called_once_with(runtime, "id", "reason", issue=False, allow_lab=False,
                                                      endpoint_impact=None)
    assert handler(resources, api.Undo("id", "reason", True, "digest", runtime=runtime)) is (
        host.execute.undo.return_value)
    host.execute.undo.assert_called_once_with(runtime, "id", "reason", expected_plan_sha256="digest",
                                              allow_lab=False, endpoint_impact=None)
    refused = [api.Plan("text", request), api.Plan(b"text", request, {"platform": key}),
               api.Plan(b"text", _request("vlan", "delete")), api.Apply(_request("vlan", "delete"), runtime=runtime),
               api.Preview(_request("vlan", "create", ProfileBatch, ()), runtime=runtime),
               api.AdminDisclosure("text"), None]
    for call in refused:
        with pytest.raises(api.MissingOperation):
            handler(resources, call)
    with pytest.raises(api.MissingOperation):
        handler(_resources(os, "vlan:delete", host), api.Preview(request, runtime=runtime))
    assert len(host.engine.mock_calls) == 1 and len(host.execute.mock_calls) == 4


@pytest.mark.parametrize("os", SYSTEMS)
def test_undo_only_operations_plan_nothing_but_a_return(os):
    caps = [cap for cap in bindings.admin(os) if cap.operation.startswith("undo:")]
    assert caps
    for cap in caps:
        _, table, op = cap.operation.split(":")
        host = SimpleNamespace(engine=Mock(), execute=Mock())
        resources, request = _resources(os, cap.operation, host), _request(table, op)
        cap.handler(resources, api.Plan(b"text", request, {"undo": True}))
        host.engine.build_plan_with_operation.assert_called_once_with(MANIFEST[os].admin, b"text", request, undo=True)
        for call in (api.Plan(b"text", request), api.Preview(request), api.Apply(request), api.Undo("id", "reason")):
            with pytest.raises(api.MissingOperation):
                cap.handler(resources, call)
        assert not host.execute.mock_calls and len(host.engine.mock_calls) == 1
