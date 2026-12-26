"""The Auditor reaches the code of the Extreme plugin (P/xt) only through the Core registry.

A fresh Python process records, before anything of the product is imported, which file imports every module of
the Extreme plugin (an import hook that only records and finds nothing itself). It then runs the Auditor as it
runs: the CLI module, the SSH collection (``collect.collect_ssh``) of a Switch Engine (EXOS) switch and of a Fabric
Engine (VOSS) switch with real relations (the anonymised running configurations and show answers of the fixtures)
and the evaluation of the whole rule catalogue of both platforms. Only the transport is fake: the exec channel of
the EXOS collection replays the answers (``run=``/``keyscan=``) and the interactive ACLI session of Fabric Engine
replays them as well (``open_session`` of the plugin module the Auditor already loaded, taken from ``sys.modules``).

The test checks ``sys.modules`` and the source of every load and of every import statement (``builtins.__import__``
records also an import of a module that is already loaded, including ``from netops_core.plugins import xt``, where
the plugin is only a name of the from-list) and of every ``importlib.import_module`` call (it bypasses
``builtins.__import__``): each P/xt module is loaded from the plugin package
and imported either by ``netops_core/registry.py`` (the package only), by the fixed plugin list of Core
(``netops_core/plugins/__init__.py``, the package only) or by the plugin itself (its ``module(name)`` serves
``registry.layer``), never by a module of the Auditor; the parser, readback, collector and check modules the Auditor used are exactly
these registry modules; no Auditor module of the old paths is loaded. A mutation run checks that the capture
works: the same driver runs an import of the plugin outside the registry as code of an Auditor module (after the
plugin is loaded), and the test must find it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
PLUGIN = "netops_core.plugins.xt"
AUDIT = ("l1_exos", "exos_readback", "checks_exos", "management_exos",
         "l1_fabric_engine", "fabric_engine_collect", "checks_fabric_engine")
# The Auditor modules before the V3 move (built from the stems, so the repository names no old module).
OLD = tuple("netops_auditor." + stem for stem in ("l1_exos", "exos_readback", "checks_exos", "l1_fabric_engine",
                                                  "fabric_engine_collect", "checks_fabric_engine",
                                                  "management_exos"))

DRIVER = r'''
import builtins, importlib, importlib.machinery, importlib.util, json, os, sys
from pathlib import Path

PLUGIN = "netops_core.plugins.xt"
SKIP = (os.path.dirname(importlib.__file__) + os.sep, "<frozen ")
records = {}


class Recorder:
    """Records the importing file of every P/xt module; finds nothing itself except that, for the Fabric Engine
    session module, it returns the spec of the normal path finder (the plugin file) with the fake ACLI session put
    in place once the module has run (the transport is the only replaced part)."""

    @staticmethod
    def find_spec(name, path=None, target=None):
        if name == PLUGIN or name.startswith(PLUGIN + ".") or name.startswith("netops_auditor."):
            frame = sys._getframe(1)
            while frame is not None and (frame.f_code.co_filename.startswith(SKIP)
                                         or frame.f_code is recording_import.__code__):
                frame = frame.f_back
            records.setdefault(name, None if frame is None else os.path.realpath(frame.f_code.co_filename))
        if name == PLUGIN + ".identity.fabric_engine_ssh":
            spec = importlib.machinery.PathFinder.find_spec(name, path)
            run_module = spec.loader.exec_module

            def exec_module(module):
                run_module(module)
                module.open_session = open_session

            spec.loader.exec_module = exec_module
            return spec
        return None


sys.meta_path.insert(0, Recorder)
statements = {}
_import = builtins.__import__


def _plugin(name):
    return name == PLUGIN or name.startswith(PLUGIN + ".")


def recording_import(name, globals=None, locals=None, fromlist=(), level=0):
    """Records the file of every import statement that names a P/xt module, also of a module already loaded and
    also as a name of the from-list only (from netops_core.plugins import xt)."""
    module = _import(name, globals, locals, fromlist, level)
    try:
        base = importlib.util.resolve_name("." * level + name, (globals or {}).get("__package__")) if level else name
    except (ImportError, ValueError):
        base = name
    found = [base] if _plugin(base) else []
    found += [base + "." + item for item in fromlist or ()
              if _plugin(base + "." + item) and base + "." + item in sys.modules]
    if found:
        where = (globals or {}).get("__file__")
        where = os.path.realpath(where) if where else "<unknown>"
        for name in found:
            statements.setdefault(name, set()).add(where)
    return module


_import_module = importlib.import_module


def recording_import_module(name, package=None):
    """Records the calling file of every importlib.import_module call that names a P/xt module (the call does not
    pass through builtins.__import__)."""
    module = _import_module(name, package)
    if _plugin(module.__name__):
        statements.setdefault(module.__name__, set()).add(os.path.realpath(sys._getframe(1).f_code.co_filename))
    return module


builtins.__import__ = recording_import
importlib.import_module = recording_import_module

from types import SimpleNamespace

TESTS = Path(sys.argv[1])
AUDITOR_FIXTURES = TESTS / "fixtures"
COMPONENTS = TESTS.parents[1]
SWITCH_ENGINE = COMPONENTS / "netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32"
FE_CORE = COMPONENTS / "netops-core/tests/fixtures/fabric-engine-9.3.1.0"
FE_LIVE = AUDITOR_FIXTURES / "fabric-engine"
HOST = "198.51.100.10"
KEY_BLOB = "AAAAC3NzaC1lZDI1NTE5AAAAIEdTwaiTIgcu/hVdAGf/B5Tu8i3/vYtTyb3SkSvXkYIi"
KEY_PIN = "SHA256:ainTqLVboX+ve469siLf72rOminn3mGxWCUt89zwYxc"

from subprocess import CompletedProcess

fe_commands = []


def fe_replies():
    fe = sys.modules[PLUGIN + ".identity.fabric_engine"]
    return {
        fe.SYS_INFO: (FE_CORE / "sys-info.txt").read_bytes(), fe.SOFTWARE: (FE_CORE / "software.txt").read_bytes(),
        fe.CLI_INFO: (FE_CORE / "cli-info.txt").read_bytes(), fe.BOOT_FLAGS: (FE_CORE / "boot-flags.txt").read_bytes(),
        fe.account_query("audit-ro"): b"audit-ro ro\n",
        "show running-config | no-more": (FE_LIVE / "running-defaults.conf").read_bytes(),
        "show running-config verbose | no-more": (FE_LIVE / "running-verbose.conf").read_bytes(),
        "show ntp": (FE_LIVE / "ntp-down.txt").read_bytes(),
        "show virtual-ist": (FE_LIVE / "vist-empty.txt").read_bytes(),
        "show access-policy": (FE_LIVE / "access-policy-disabled.txt").read_bytes(),
    }


class Shell:
    prompt = SimpleNamespace(mode="user_exec")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def enable(self):
        self.prompt = SimpleNamespace(mode="privileged_exec")
        return self.prompt

    def run(self, command):
        fe_commands.append(command)
        result = sys.modules[PLUGIN + ".identity.fabric_engine_ssh"].Result
        return result(0, fe_replies()[command], b"", "", "")


def open_session(target, credential, **options):
    return Shell()


from netops_auditor import cli, collect, engine, platforms
from netops_core.vault import Credential


class KeyCredential:
    kind = "ssh-key"
    login = "audit-ro"

    def use(self):
        return "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAUDIT-ACCESS\n-----END " + "OPENSSH PRIVATE KEY-----\n"


def evaluate(snapshot, platform):
    rules = tuple(engine.load_catalog(platform))
    context = platforms.AuditContext(snapshot=snapshot.metadata, live=True)
    findings, states = engine.evaluate(snapshot.metadata.tree, "tenant-a", "switch-example", rules, context=context)
    return {"complete": snapshot.metadata.complete, "identity": snapshot.metadata.identity.os,
            "rules": len(rules), "findings": sorted({finding.rule_id for finding in findings}),
            "evaluated": sum(1 for state, _ in states.values() if state == engine.EVALUATED)}


# Switch Engine (EXOS) 33.7.1.6-patch1-32 on a 5320-48T-8XE: the exec channel replays the answers.
answers = {
    "show configuration": (AUDITOR_FIXTURES / "exos-switch-engine/5320-48T-8XE__show-configuration.conf").read_bytes(),
    "show version": (SWITCH_ENGINE / "5320-version.out").read_bytes(),
    "show switch": (SWITCH_ENGINE / "5320-switch.out").read_bytes(),
}
exos_commands = []


def run(command, **kwargs):
    exos_commands.append(command[-1])
    return CompletedProcess(command, 0, answers.get(command[-1], b""), b"")


def scan(command, **kwargs):
    return CompletedProcess(command, 0, f"{HOST} ssh-ed25519 {KEY_BLOB}\n".encode(), b"")


snapshot, _ = collect.collect_ssh("switch-example", "exos", HOST, 22, KeyCredential(), KEY_PIN, run=run,
                                  keyscan=scan, inventory_platform="exos")
exos = evaluate(snapshot, "exos")

# Fabric Engine (VOSS) 9.3.1.0 on a 5520-24T: the ACLI session (open_session, put in place by the Recorder when the
# Auditor's collection loads the plugin module) replays the answers.
credential = Credential("example", "password", "synthetic-only", "audit-ro")
snapshot, _ = collect.collect_ssh("switch-example", "fabric-engine", HOST, 22, credential, "pin",
                                  inventory_platform="fabric_engine", host_key="pinned-fixture")
fabric = evaluate(snapshot, "fabric-engine")

# Mutation run: code that imports the plugin outside the registry runs as code of an Auditor module (the plugin is
# loaded by now, so only the record of the statement or call can find it).
if len(sys.argv) > 2:
    mutant = os.path.realpath(collect.__file__)
    exec(compile(sys.argv[2], mutant, "exec"), {"__name__": "netops_auditor.collect", "__file__": mutant,
                                                "__package__": "netops_auditor"})

checks = engine.rule_engine().checks
used = {
    "parser-exos": platforms.PLATFORMS["exos"].parser.__name__,
    "parser-fabric-engine": platforms.PLATFORMS["fabric-engine"].parser.__name__,
    "collect-l1_exos": collect.exos_collect.l1_exos.__name__,
    "collect-l1_fabric_engine": collect.l1_fabric_engine.__name__,
    "collect-exos_readback": collect.exos_collect.exos_readback.__name__, "cli-l1_exos": cli.l1_exos.__name__,
    "checks": sorted({checks[rule.check].function.__module__ for platform in ("exos", "fabric-engine")
                      for rule in engine.load_catalog(platform) if not rule.check.startswith("management_")}),
}
loaded = {name: getattr(module, "__file__", None) for name, module in sys.modules.items()
          if name == PLUGIN or name.startswith(PLUGIN + ".") or name.startswith("netops_auditor.")}
import netops_core

print(json.dumps({"core": os.path.dirname(os.path.realpath(netops_core.__file__)),
                  "collect": os.path.realpath(collect.__file__), "records": records,
                  "statements": {name: sorted(files) for name, files in statements.items()},
                  "loaded": {name: loaded[name] and os.path.realpath(loaded[name])
                                                 for name in loaded},
                  "used": used, "exos": exos, "fabric": fabric,
                  "commands": {"exos": exos_commands, "fabric_engine": fe_commands}}))
'''


def _observe(*mutation):
    result = subprocess.run([sys.executable, "-B", "-c", DRIVER, str(TESTS), *mutation], cwd=TESTS,
                            env=dict(os.environ), capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-4000:]
    return json.loads(result.stdout.splitlines()[-1])


def _outside_registry(seen):
    """The P/xt modules with an import statement or import_module call outside the registry, the fixed plugin list
    and the plugin itself."""
    core = Path(seen["core"])
    package, access = core / "plugins" / "xt", core / "registry.py"

    def permitted(name, path):
        return (Path(path).is_relative_to(package)
                or (name == PLUGIN and Path(path) in (access, core / "plugins" / "__init__.py")))

    statements = {name: [path for path in paths if not permitted(name, path)]
                  for name, paths in seen["statements"].items()}
    return {name: paths for name, paths in statements.items() if paths}


def test_the_auditor_loads_the_extreme_plugin_only_through_the_registry():
    seen = _observe()
    # The product the driver process loaded: the installation in the engine image, the sources with a mounted tree.
    core = Path(seen["core"])
    package = core / "plugins" / "xt"
    loaded, records = seen["loaded"], seen["records"]

    # The collection and the whole catalogue really ran on both platforms (real relations, fake transport only).
    assert seen["commands"]["exos"][:3] == ["show configuration", "show version", "show switch"]
    assert "show running-config | no-more" in seen["commands"]["fabric_engine"]
    assert seen["exos"]["complete"] and seen["exos"]["identity"] == "exos" and seen["exos"]["evaluated"] > 0
    assert seen["fabric"]["complete"] and seen["fabric"]["evaluated"] > 0
    assert seen["exos"]["findings"] and seen["fabric"]["findings"]

    # sys.modules: every audit layer of P/xt is loaded, from the plugin package.
    plugin_modules = {name: path for name, path in loaded.items() if name.startswith("netops_core.plugins.xt")}
    for stem in AUDIT:
        assert Path(plugin_modules["netops_core.plugins.xt.audit." + stem]) == package / "audit" / (stem + ".py")
    assert all(Path(path).is_relative_to(package) for path in plugin_modules.values() if path)
    assert [name for name in OLD if name in loaded] == []

    # Source of every load: the registry or the fixed plugin list (the package only) or the plugin itself, never a
    # module of the Auditor.
    access = core / "registry.py"
    importers = {name: records.get(name) for name in plugin_modules}
    assert None not in importers.values(), importers

    def permitted(name, path):
        return (Path(path).is_relative_to(package)
                or (name == PLUGIN and Path(path) in (access, core / "plugins" / "__init__.py")))

    direct = {name: path for name, path in importers.items() if not permitted(name, path)}
    assert direct == {}, direct
    # Every import statement and import_module call naming a P/xt module, also one of a module already loaded
    # (first loads above).
    assert _outside_registry(seen) == {}
    assert seen["statements"][PLUGIN + ".audit.l1_exos"]
    # registry.layer loaded the audit layers: module(name) of the package imports them by literal name.
    assert [stem for stem in AUDIT if Path(importers[PLUGIN + ".audit." + stem]) == package / "__init__.py"]

    # The modules the Auditor used are these registry modules.
    used = seen["used"]
    assert used["parser-exos"] == used["collect-l1_exos"] == used["cli-l1_exos"] == PLUGIN + ".audit.l1_exos"
    assert used["parser-fabric-engine"] == used["collect-l1_fabric_engine"] == PLUGIN + ".audit.l1_fabric_engine"
    assert used["collect-exos_readback"] == PLUGIN + ".audit.exos_readback"
    assert used["checks"] == [PLUGIN + ".audit.checks_exos", PLUGIN + ".audit.checks_fabric_engine"]


@pytest.mark.parametrize(("mutation", "name"), [
    ("from netops_core.plugins import xt", PLUGIN),
    ("import importlib\nimportlib.import_module('netops_core.plugins.xt.audit.l1_exos')", PLUGIN + ".audit.l1_exos"),
    ("from importlib import import_module\nimport_module('.xt.audit.checks_exos', 'netops_core.plugins')",
     PLUGIN + ".audit.checks_exos"),
])
def test_an_auditor_import_of_the_plugin_outside_the_registry_is_found(mutation, name):
    seen = _observe(mutation)
    found = _outside_registry(seen)
    assert found == {name: [seen["collect"]]}, found
