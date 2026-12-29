"""Direction of dependencies between Core, plugins and roles (rules 1-5), copies, named exceptions and removal."""

import ast
import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

GATE_PATH = Path(__file__).with_name("support") / "check_gates.py"
SPEC = importlib.util.spec_from_file_location("core_check_gates_roles", GATE_PATH)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

CORE = Path(__file__).resolve().parents[1]
REPO = CORE.parents[1]
HELPER = "components/netops-helper/src/netops_helper/"
AUDITOR = "components/netops-auditor/src/netops_auditor/"
ADMIN = "components/netops-admin/src/netops_admin/"
CORE_SRC = "components/netops-core/src/netops_core/"
PLUGIN = "components/netops-core/src/netops_core/plugins/one/"

# The frozen exception list (plan section 4 rule 6, inventory 9.2 as amended by the review of this point).
# Extending it needs a recorded review decision; remove an entry in the commit that removes its violation.
# No role imports another role (1.0.26).
EXPECTED_EXCEPTIONS = ()


def write(path, source=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def numbered(prefix, count):
    """A module with `count` meaningful lines, each unique to the prefix and the index."""
    return "".join(f"def {prefix}_{index}(value):\n    return '{prefix}', {index}\n" for index in range(count // 2))


@pytest.fixture
def tree(tmp_path):
    """A clean repository: Core with the fixed list and one plugin, three roles and the launcher."""
    core = tmp_path / "components/netops-core"
    write(tmp_path / "src/netops/__init__.py", "__version__ = '1'")
    write(core / "src/netops_core/__init__.py", '"""Core, used by netops_helper and the other roles."""\n'
          "from netops import __version__")
    write(core / "src/netops_core/registry.py", "from .plugins import PLUGINS")
    write(core / "src/netops_core/plugins/__init__.py", "from . import one\nPLUGINS = (one,)")
    write(core / "src/netops_core/plugins/one/__init__.py")
    write(core / "src/netops_core/plugins/one/parser.py", numbered("parse", 40))
    for role in ("helper", "auditor", "admin"):
        write(tmp_path / f"components/netops-{role}/src/netops_{role}/__init__.py")
    return core


def rules(core, exceptions=()):
    return gates.gate_boundaries(core, exceptions)


def test_clean_tree_passes(tree):
    assert rules(tree) == []


@pytest.mark.parametrize(("relative", "source", "rule"), [
    # rule 1: Core outside the plugins imports or names a plugin or a role
    (CORE_SRC + "transport.py", "import netops_helper.tables", 1),
    (CORE_SRC + "transport.py", "from .plugins import one", 1),
    (CORE_SRC + "transport.py", "import importlib\nimportlib.import_module('netops_core.plugins.one')", 1),
    (CORE_SRC + "transport.py", "FAMILY = 'netops_core.plugins.one.parser'", 1),
    # rule 2: role code loads a plugin directly instead of through the registry
    (HELPER + "adapter.py", "from netops_core.plugins.one import parser", 2),
    (HELPER + "adapter.py", "import importlib\nimportlib.import_module('netops_core.plugins.one.parser')", 2),
    (HELPER + "adapter.py", "__import__('netops_core.plugins.one')", 2),
    (HELPER + "adapter.py", "from . import plugin_host\nplugin_host.load('netops_core.plugins.one.parser')", 2),
    (AUDITOR + "cli.py", "def missing(error):\n    return error.name == 'netops_core.plugins.one.parser'", 2),
    (HELPER + "adapter.py", "import importlib\ndef load(name):\n    return importlib.import_module(name)", 2),
    ("src/netops/worker.py", "import importlib\nimportlib.import_module(MODULES[role])", 2),
    # rule 3: a role imports another role; a plugin imports a role or another plugin
    (ADMIN + "save.py", "from netops_helper.secret_syntax import exos", 3),
    (ADMIN + "save.py", "def late():\n    from netops_auditor import engine", 3),
    (ADMIN + "save.py", "import importlib\nimportlib.import_module('netops_auditor.engine')", 3),
    (PLUGIN + "reader.py", "import netops_admin", 3),
    (PLUGIN + "reader.py", "from netops_core.plugins.two import parse", 3),
    # rule 4: a forwarding module in Core, a role package name in a Core string outside docstrings
    (CORE_SRC + "forward.py", "from netops_core.plugins.one.parser import parse_0\n__all__ = ('parse_0',)", 4),
    (CORE_SRC + "labels.py", "SERVED = 'served by netops_helper'", 4),
    (CORE_SRC + "labels.py", "def label(name):\n    return f'{name} of netops_admin'", 4),
    # rule 5: a copy of a plugin module under the same or another name
    (HELPER + "parser.py", numbered("parse", 40), 5),
    (HELPER + "reader.py", numbered("parse", 40), 5),
])
def test_each_rule_fails(tree, relative, source, rule):
    write(tree.parents[1] / relative, source)
    errors = rules(tree)
    assert errors and all(error.startswith(f"rule {rule}: {relative}") for error in errors
                          if error.startswith(f"rule {rule}:"))
    assert any(error.startswith(f"rule {rule}: {relative}") for error in errors), errors


def test_plugin_two_is_a_plugin_when_it_exists(tree):
    write(tree / "src/netops_core/plugins/two/__init__.py")
    write(tree / "src/netops_core/plugins/one/reader.py", "from netops_core.plugins.two import parse")
    assert rules(tree) == [f"rule 3: {PLUGIN}reader.py:1 plugin imports or names netops_core.plugins.two.parse"]


@pytest.mark.parametrize(("relative", "source"), [
    # role names in Core docstrings are prose, not dependencies
    (CORE_SRC + "labels.py", '"""Labels shared by netops_helper and netops_admin."""\n'
     "class Label:\n    '''A label of netops_auditor.'''\n\n"
     "    def text(self):\n        '''Text for ``netops_helper.tables``.'''\n        return 'label'"),
    # the registry is the one Core reader of the fixed plugin list (part of rule 1, not an exception)
    (CORE_SRC + "registry.py", "from .plugins import PLUGINS\nfrom netops_core.plugins import one"),
    # a plugin uses its own modules; a role uses the registry and its own modules
    (PLUGIN + "reader.py", "from . import parser\nimport netops_core.plugins.one.parser"),
    (HELPER + "adapter.py", "from netops_core.registry import Registry\nfrom . import plugin_host\n"
     "plugin_host.plugin_call('read.parse', 'one')\nNAME = 'netops_helper.adapter'"),
    (HELPER + "tables.py", "register(__import__(__name__, fromlist=['']))"),
    # the launcher may import the roles
    ("src/netops/cli.py", "import netops_helper.server\nNAME = 'netops_admin.mcp_server'"),
    # a Core module that forwards Core symbols only is not a forwarding module of rule 4
    (CORE_SRC + "snmp.py", "from .transport_snmp import validate\n__all__ = ('validate',)"),
])
def test_allowed_references_pass(tree, relative, source):
    write(tree.parents[1] / relative, source)
    assert rules(tree) == []


def test_same_name_below_threshold_passes(tree):
    # a generic name (or a facade) shared with the plugin, less than 40 % of the lines alike
    write(tree.parents[1] / HELPER / "parser.py", numbered("parse", 10) + numbered("other", 30))
    assert rules(tree) == []


def test_same_name_above_threshold_fails(tree):
    # 20 of 40 lines kept: 2 * 20 / (40 + 40)
    write(tree.parents[1] / HELPER / "parser.py", numbered("parse", 20) + numbered("other", 20))
    assert rules(tree) == [f"rule 5: {HELPER}parser.py copies {PLUGIN}parser.py (50 % of lines, same name)"]


def test_small_files_under_another_name_pass(tree):
    write(tree / "src/netops_core/plugins/one/small.py", numbered("small", 18))
    write(tree.parents[1] / HELPER / "tiny.py", numbered("small", 18))
    assert rules(tree) == []


def test_comments_and_blank_lines_are_not_meaningful(tree):
    body = numbered("small", 18) + "# comment\n" * 10 + "\n" * 10 + "    # indented comment\n" * 5
    write(tree / "src/netops_core/plugins/one/small.py", body)
    write(tree.parents[1] / HELPER / "tiny.py", body)
    assert rules(tree) == []


def test_copy_under_another_name_close_to_threshold_fails(tree):
    # 2 * 24 / (80 + 40) = 40 %: the prefilter (an upper bound of the measure) must not drop it
    write(tree.parents[1] / HELPER / "reader.py", numbered("parse", 24) + numbered("own", 56))
    assert rules(tree) == [f"rule 5: {HELPER}reader.py copies {PLUGIN}parser.py (40 % of lines, another name)"]


def test_copy_under_another_name_below_threshold_passes(tree):
    # 2 * 22 / (80 + 40) = 37 %
    write(tree.parents[1] / HELPER / "reader.py", numbered("parse", 22) + numbered("own", 58))
    assert rules(tree) == []


HEADER = ('"""A module."""\n\nfrom __future__ import annotations\n\nimport json\nfrom . import engine as _engine\n'
          "from . import (\n    first,\n    second,\n)\n\n")


def spaced(prefix, count):
    """Short functions two blank lines apart, each with a call closed by a line that holds only a bracket."""
    return "".join(f"\n\ndef {prefix}_{index}(value):\n    return {prefix}(\n        value, {index}\n    )\n"
                   for index in range(count))


@pytest.mark.parametrize("name", ["reader.py", "short.py"])
def test_shared_blank_lines_imports_and_brackets_are_not_a_copy(tree, name):
    write(tree / "src/netops_core/plugins/one/short.py", HEADER + spaced("parse", 6))
    write(tree.parents[1] / HELPER / name, HEADER + spaced("other", 6))
    assert rules(tree) == []


@pytest.mark.parametrize("name", ["reader.py", "short.py"])
def test_modules_of_imports_only_are_not_a_copy(tree, name):
    imports = "".join(f"import module_{index}\n" for index in range(30))
    write(tree / "src/netops_core/plugins/one/short.py", imports)
    write(tree.parents[1] / HELPER / name, imports)
    assert rules(tree) == []


def test_few_lines_beside_a_list_of_imports_are_not_a_copy(tree):
    # 20 meaningful lines, 8 of them compared: 4 common lines would make 50 %
    imports = "".join(f"import module_{index}\n" for index in range(12))
    write(tree / "src/netops_core/plugins/one/short.py", imports + numbered("same", 4) + numbered("parse", 4))
    write(tree.parents[1] / HELPER / "reader.py", imports + numbered("same", 4) + numbered("other", 4))
    assert rules(tree) == []


def test_moved_function_with_renamed_imports_is_a_copy(tree):
    body = "\n\n" + numbered("moved", 30)
    write(tree / "src/netops_core/plugins/one/moved.py", "from ...rules import first\nfrom . import parser\n" + body)
    write(tree.parents[1] / HELPER / "reader.py", HEADER + body + spaced("own", 6))
    assert rules(tree) == [f"rule 5: {HELPER}reader.py copies {PLUGIN}moved.py (76 % of lines, another name)"]


def test_compatibility_exports_are_left_to_the_removal_check(tree):
    write(tree.parents[1] / HELPER / "parser.py", '"""Compatibility exports."""\n' + numbered("parse", 40))
    assert rules(tree) == []


def test_named_exception_passes(tree):
    relative = ADMIN + "save.py"
    write(tree.parents[1] / relative, "from netops_core.plugins.one import parser")
    assert rules(tree, [(relative, 2, "point", "V1")]) == []
    # the exception covers only its rule
    write(tree.parents[1] / relative, "from netops_core.plugins.one import parser\n"
          "from netops_helper.secret_syntax import exos")
    assert rules(tree, [(relative, 2, "point", "V1")]) == [
        f"rule 3: {relative}:2 role imports or names another role: netops_helper.secret_syntax.exos"]


def test_stale_exceptions_fail(tree):
    write(tree.parents[1] / ADMIN / "save.py", "from netops_core import rules")
    exceptions = [(ADMIN + "save.py", 2, "point", "V1"), (ADMIN + "gone.py", 2, "point", "V1")]
    assert rules(tree, exceptions) == [
        f"stale exception: {ADMIN}save.py rule 2 (point, V1): the file no longer violates the rule",
        f"stale exception: {ADMIN}gone.py rule 2 (point, V1): the file does not exist",
    ]


@pytest.mark.parametrize("source", ["from netops_auditor import collect\n",
                                    "def load():\n    from netops_auditor.management import coverage\n    return coverage\n",
                                    "import importlib\nmodule = importlib.import_module('netops_auditor.collect')\n"])
def test_a_role_importing_another_role_is_never_excepted(tree, source):
    write(tree.parents[1] / ADMIN / "access.py", source)
    errors = rules(tree, [(ADMIN + "access.py", 3, "point", "V1")])
    assert errors == [f"rule 3: {ADMIN}access.py may not be excepted: a role imports no other role"]
    assert any("imports or names another role: netops_auditor" in error for error in rules(tree))


def test_findings_are_reported_under_roles(tree):
    write(tree.parents[1] / ADMIN / "save.py", "from netops_helper import sanitize")
    results = gates.check(tree, exceptions=[(ADMIN + "gone.py", 2, "point", "V2")])
    assert set(results) == {"core_stdlib", "roles", "runtime"}
    added = [error for error in results["roles"] if error.startswith(("rule ", "stale exception:"))]
    assert added == [f"rule 3: {ADMIN}save.py:1 role imports or names another role: netops_helper.sanitize",
                     f"stale exception: {ADMIN}gone.py rule 2 (point, V2): the file does not exist"]
    assert all(type(error) is str for error in results["roles"])


def test_exception_list_is_frozen():
    assert gates.EXCEPTIONS == (*EXPECTED_EXCEPTIONS, *gates._exceptions())
    assert len(gates.EXCEPTIONS) == len(gates.XT_INTERIM)


# The Cisco adapters and cycle now live in the plugin. No role copies remain.
REVIEWED_COPIES = ()
COPY_FINDINGS = sorted(f"rule 5: {file} copies {other} ({percent} % of lines, another name)"
                       for file, other, percent in REVIEWED_COPIES)


def test_tree_passes_with_exactly_the_named_exceptions():
    found = {(file, rule) for file, rule, _ in gates.violations(CORE)}
    expected = {(file, rule) for file, rule, _, _ in EXPECTED_EXCEPTIONS}
    assert found == expected | {(file, 5) for file, _, _ in REVIEWED_COPIES}
    assert sorted(gates.gate_boundaries(CORE)) == COPY_FINDINGS


def test_no_helper_copies_remain():
    found = [(file, other, round(100 * ratio), same) for file, other, ratio, same in gates.copies(REPO, CORE)]
    assert sorted(found) == sorted((*pair, False) for pair in REVIEWED_COPIES)


# Rule 7: inventory 9.1, enforced from gate G2.
REMOVAL_FILES = [
    *(HELPER + name for name in (
        "query_catalog/fortinet.py", "query_catalog/fortiadc.py", "fortios_monitoring.py", "adc_monitoring.py",
        "fortios_ipv6.py", "fortiadc_diagnostics.py", "config_fortiadc.py", "wifi_rest.py", "config_fortios.py",
        "schema_read.py", "fortiextender.py", "fortios_diagnostics.py", "triage_vpn.py", "sanitize_forti.py")),
    *(ADMIN + name + ".py" for name in (
        "fortiadc", "fortinet_cli", "fortios", "fortios_ap", "fortios_lease", "fortios_maintenance", "fortios_ntp",
        "fortios_path_profiles", "fortios_redact", "fortios_restore", "fortios_scoped_actions", "fortios_secrets",
        "fortios_tab_admin", "fortios_tab_ipv6", "fortios_tab_ntp", "fortios_tab_policy", "fortios_tab_services",
        "fortios_tab_snmp", "fortios_tab_users", "fortios_tab_vpn", "fortios_tab_webfilter", "fortios_tab_wifi",
        "fortios_tables", "fortios_write_scope", "schema_plan", "schema_policy", "schema_request", "schema_runtime")),
    CORE_SRC + "snmp.py", CORE_SRC + "transport_errors.py",
    *(HELPER + name + ".py" for name in (
        "fortigate_tables", "fortilink_tables", "fortiswitch_ports", "switch_managed", "switch_mclag",
        "fortios_vdom", "fortios_bgp_paths", "triage_slb")),
    AUDITOR + "l1_fortios.py",
    *(CORE_SRC + name for name in (
        "fortios.py", "fortiadc_https.py", "disclosure_strict/grammars/forti.py",
        "disclosure_strict/grammars/log_fortios.py", "disclosure_strict/tables/forti.py")),
]


def test_removal_list_is_frozen():
    assert [file for _, file in gates.REMOVAL] == REMOVAL_FILES
    assert len(REMOVAL_FILES) == 58


def test_removal_mode_confirms_every_listed_file_is_gone():
    result = subprocess.run([sys.executable, "-I", "-B", str(GATE_PATH), "--removal"],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    # Every move is done, so no line lists a waiting one.
    assert result.stdout.splitlines() == ["gate_removal=passed"]
    for file in REMOVAL_FILES:
        assert not (REPO / file).exists()


@pytest.mark.parametrize(("relative", "source"), [
    (HELPER + "gate_tables.py", "from . import plugin_host\n"
     "__getattr__ = plugin_host.shim(globals(), 'table.gate', 'fortinet')"),
    (ADMIN + "fos_tabs.py", "from netops_admin import plugin_host\n__getattr__ = plugin_host.shim('fortios_tab_ntp')"),
    (CORE_SRC + "snmp_usm.py", "from .transport_snmp import validate_snmp_usm\n__all__ = ('validate_snmp_usm',)"),
    (CORE_SRC + "fos.py", "from .plugins.ft.identity.fortios import parse, tokenize\n"
     "__all__ = ('parse', 'tokenize')"),
    (AUDITOR + "l1_forti.py", "from netops_core.fortios import ParseError, parse"),
])
def test_removal_finds_a_re_export_under_another_name(tree, relative, source):
    write(tree.parents[1] / relative, source)
    errors = gates.removal_errors(tree)
    assert len(errors) == 1 and errors[0].startswith(f"rule 7: {relative}") and "under another name" in errors[0]


def test_default_run_includes_the_removal_check(tree):
    # Plan section 4 rule 7: required from gate G2, so the default run (CI through release/check_source.py)
    # reports a listed module or a re-export under the roles gate, not only the opt-in --removal mode.
    write(tree.parents[1] / HELPER / "fortigate_tables.py", "")
    write(tree.parents[1] / AUDITOR / "l1_forti.py", "from netops_core.fortios import ParseError, parse")
    removal = [error for error in gates.check(tree)["roles"] if error.startswith("rule 7:")]
    assert removal == [f"rule 7: {HELPER}fortigate_tables.py is still present (Helper facade)",
                       f"rule 7: {AUDITOR}l1_forti.py re-exports netops_core.fortios under another name"]


def test_removal_passes_without_listed_modules(tree):
    write(tree.parents[1] / HELPER / "overview/fortiadc.py", "def __getattr__(name):\n"
          "    from .. import plugin_host\n    return plugin_host.shim(globals(), 'overview', 'fortiadc')(name)")
    assert gates.removal_errors(tree) == []
    write(tree.parents[1] / HELPER / "fortigate_tables.py", "")
    assert gates.removal_errors(tree) == [f"rule 7: {HELPER}fortigate_tables.py is still present (Helper facade)"]


def _role_gate(role, script="check_gates.py"):
    path = REPO / f"components/netops-{role}/tests/support" / script
    spec = importlib.util.spec_from_file_location(f"{role}_alias_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin_gate = _role_gate("admin")
ROLE_CHECKS = {
    "admin": admin_gate.import_errors,
    "auditor": _role_gate("auditor").gate_core_stdlib,
    "helper": _role_gate("helper", "check_public_release.py")._phase1_surface_errors,
}
CS = "src/netops_core/plugins/cs"
MOVES = [
    ("admin", "cisco_l2_guard.py", "plan.cisco_l2_guard"),
    ("helper", "overview/cisco.py", "read.overview.cisco"),
    ("auditor", "checks_cisco_ios.py", "audit.checks_cisco_ios"),
    ("core", "disclosure_strict/grammars/cisco_ios.py", "disclosure.disclosure_strict.grammars.cisco_ios"),
]


class CiscoMove:
    def __init__(self, core, role, file, name):
        self.core = core
        self.role = role
        self.root = core.parent / f"netops-{role}"
        self.old = self.root / f"src/netops_{role}" / file
        self.name = name
        self.target = (core / CS).joinpath(*name.split(".")).with_suffix(".py")
        self.link = (
            "import sys\n\n"
            "from netops_core import registry\n"
            "from netops_core.api import Family\n\n"
            f'sys.modules[__name__] = registry.layer(Family.CISCO, "{name}")\n'
        ).encode()

    def findings(self):
        if self.role == "core":
            yield gates.gate_core_stdlib(self.core)
        else:
            yield ROLE_CHECKS[self.role](self.root)
            yield gates.gate_roles(self.core)

    def passes(self):
        for errors in self.findings():
            assert errors == []

    def rejects_old_path(self):
        for errors in self.findings():
            assert any(f"{self.old.relative_to(self.root)}: retired Cisco path" in e for e in errors), errors

    def target_errors(self):
        if self.role == "core":
            return gates.gate_core_stdlib(self.core)
        return ROLE_CHECKS[self.role](self.root)


def _target(tree, role, file, name):
    case = CiscoMove(tree, role, file, name)
    if case.role == "helper":
        write(case.root / "src/netops_helper/server.py")
    if case.role == "admin":
        for path in admin_gate.SWITCHES.PATHS.values():
            write(tree / "src" / path)
    write(case.target, 'raise AssertionError("executed target")\n')
    return case


@pytest.fixture(params=MOVES, ids=[role for role, _, _ in MOVES])
def move(tree, request):
    return _target(tree, *request.param)


@pytest.mark.parametrize(("platform", "extra", "reason"), [
    ("ios", 'OTHER = "show full-configuration"', "configuration export pattern"),
    ("xe", "client.save_config()", "a write implementation"),
    ("nxos", 'OTHER = "show running-config"', "configuration export pattern"),
])
def test_cisco_helper_target_keeps_command_limits(tree, platform, extra, reason):
    module = f"config_cisco_{platform}_adapter"
    case = _target(tree, "helper", module + ".py", "read." + module)
    diff = ("show running-config diff" if platform == "nxos"
            else "show archive config differences nvram:startup-config system:running-config")
    reviewed = ('COMMAND = "show running-config"\nSTARTUP_COMMAND = "show startup-config"\n'
                f'DIFF_COMMAND = "{diff}"\n')
    write(case.target, reviewed)
    case.passes()
    write(case.target, reviewed + extra + "\n")
    errors = ROLE_CHECKS["helper"](case.root)
    relative = case.target.relative_to(tree.parent)
    assert len(errors) == 1 and f"{reason}: {relative}:" in errors[0], errors


def test_cisco_helper_only_masks_the_nxos_capture_header(tree):
    root = tree.parent / "netops-helper"
    write(root / "src/netops_helper/server.py")
    path = tree / CS / "disclosure/disclosure_strict/grammars/cisco_nxos.py"
    header = '_NXOS_PATTERNS = {"header": (r"!Command: show running-config[ ]*", 0)}\n'
    write(path, header)
    assert ROLE_CHECKS["helper"](root) == []
    for source in (header + 'cmd = "show running-config"\n', header * 2,
                   header.replace("header", "command"), header.replace("!Command: ", "")):
        write(path, source)
        errors = ROLE_CHECKS["helper"](root)
        assert errors == ["phase-1 source contains configuration export pattern: "
                          f"{path.relative_to(tree.parent)}: show running-config"]


@pytest.mark.parametrize(("extra", "reason"), [
    ("import subprocess", "imports subprocess"),
    ("eval(value)", "uses eval"),
    ("client.system(value)", "calls system"),
    ("from decimal import Context", "imports Context from decimal"),
])
def test_cisco_admin_target_keeps_import_and_call_rules(tree, extra, reason):
    case = _target(tree, *MOVES[0])
    reviewed = "from decimal import Decimal\nimport re\n"
    write(case.target, reviewed)
    case.passes()
    write(case.target, reviewed + extra + "\n")
    relative = case.target.relative_to(tree / "src")
    assert admin_gate.import_errors(case.root) == [f"{relative}:3 {reason}"]


def test_cisco_auditor_target_keeps_import_rules(tree):
    case = _target(tree, *MOVES[2])
    case.passes()
    write(case.target, "import requests\n")
    relative = case.target.relative_to(tree.parent)
    assert ROLE_CHECKS["auditor"](case.root) == [
        f"{relative}:1 imports a module outside the standard library: requests"
    ]


@pytest.mark.parametrize(("role", "layer", "source", "reason"), [
    ("helper", "read", 'cmd = "show running-config"', "configuration export pattern"),
    ("helper", "disclosure", "client.save_config()", "a write implementation"),
    ("admin", "plan", "import subprocess", "imports subprocess"),
    ("admin", "adapter", "eval(value)", "uses eval"),
    ("auditor", "audit", "import requests", "outside the standard library"),
])
def test_cisco_new_layers_are_checked_without_links(tree, role, layer, source, reason):
    root = tree.parent / f"netops-{role}"
    if role == "helper":
        write(root / "src/netops_helper/server.py")
    if role == "admin":
        for path in admin_gate.SWITCHES.PATHS.values():
            write(tree / "src" / path)
    path = tree / CS / layer / "nested/new.py"
    write(path, source + "\n")
    errors = ROLE_CHECKS[role](root)
    assert any(reason in error and f"cs/{layer}/nested/new.py" in error for error in errors), errors


# Independently reviewed imports. Exercise each grant against the real checker
# and compare the entire per-path inventory, including names with no current caller.
CONNECTORS = {
    "adapter/aacct.py": {"functools": {"partial"}},
    "adapter/aapply.py": {},
    "adapter/aback.py": {"functools": {"partial"}, "netops_core.api": {"Rejected"}, "netops_core.domain": {"Role"}},
    "adapter/acli.py": {"netops_core.changeset": {"check_trunk_addition", "refuse"}},
    "adapter/aprep.py": {"types": {"ModuleType"}, "netops_core.domain": {"Role"}},
    "adapter/bindings.py": {
        "collections.abc": {"Iterable"}, "netops_core": {"api"}, "netops_core.domain": {"Operation", "Role"},
        "netops_core.platforms": {"MANIFEST"}, "netops_core.profile_request": {"BATCH", "ProfileBatch", "Request"},
    },
    "plan/aplan.py": {"functools": {"partial"}, "types": {"SimpleNamespace"}},
    "plan/aread.py": {
        "functools": {"partial"}, "types": {"SimpleNamespace"}, "netops_core.domain": {"Role"},
        "netops_core.api": {"Rejected", "STATE_UNREADABLE"},
    },
    "plan/areq.py": {
        "netops_core.domain": {"Role"}, "netops_core.api": {"Rejected", "VALUE_INVALID"},
        "netops_core.admin_gate": {"NOT_GATED"},
    },
    "plan/bindings.py": {"collections.abc": {"Iterable"}},
}
CONNECTOR_HOST = {"netops_core.host": {"Role", "current_host"}}


@pytest.fixture
def cisco_admin(tree):
    """Admin findings for one new Cisco module that has no former role path."""
    for path in admin_gate.SWITCHES.PATHS.values():
        write(tree / "src" / path)

    def findings(file, source):
        write(tree / CS / file, source)
        return admin_gate.import_errors(tree.parent / "netops-admin")

    return findings


@pytest.mark.parametrize("file", [*CONNECTORS, "adapter/other.py", "plan/other.py", "plan/nested/aread.py"])
def test_cisco_new_admin_modules_cannot_take_core_transport(cisco_admin, file):
    source = ("from netops_core import ssh\nimport netops_core.ssh\nimport netops_core\n"
              "from netops_core.transport import run\nfrom netops_core.transport_rest import request\n")
    where = f"netops_core/plugins/cs/{file}"
    assert cisco_admin(file, source) == [
        f"{where}:1 imports ssh from netops_core",
        f"{where}:2 imports netops_core.ssh",
        f"{where}:3 imports netops_core",
        f"{where}:4 imports run from netops_core.transport",
        f"{where}:5 imports request from netops_core.transport_rest",
    ]


@pytest.mark.parametrize(("file", "module", "names"), [
    (file, module, names) for file, grants in CONNECTORS.items() for module, names in (CONNECTOR_HOST | grants).items()
])
def test_cisco_connector_names_belong_to_one_path(cisco_admin, file, module, names):
    source = f"from {module} import {', '.join(sorted(names))}\n"
    assert cisco_admin(file, source) == []
    # The same file name deeper in the layer is another module and has no grant.
    layer, name = file.split("/")
    nested = f"{layer}/nested/{name}"
    assert cisco_admin(nested, source) == [
        f"netops_core/plugins/cs/{nested}:1 imports {member} from {module}" for member in sorted(names)
    ]


def test_cisco_connector_grants_match_the_reviewed_imports():
    prefix = "netops_core/plugins/cs/"
    actual = {path.removeprefix(prefix): rule for path, rule in admin_gate.PATH_RULES.items()
              if path.startswith(prefix)}
    assert admin_gate.CS_CONNECTORS == CONNECTORS
    assert CONNECTORS.keys() <= actual.keys()
    moved = set(actual) - CONNECTORS.keys()
    assert len(moved) == 64
    assert {Path(file).name for file in moved} == gates.CS_SOURCES.RETIRED["netops_admin"]
    assert set(actual) == {
        path.relative_to(CORE / CS).as_posix() for layer in ("plan", "adapter")
        for path in (CORE / CS / layer).glob("*.py") if path.name != "__init__.py"}
    for file, (modules, allowed) in actual.items():
        tree = ast.parse((CORE / CS / file).read_bytes())
        plain, members = set(), {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                plain.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                module = "." * node.level + (node.module or "")
                members.setdefault(module, set()).update(item.name for item in node.names)
        if file in CONNECTORS:
            for module, names in (CONNECTOR_HOST | CONNECTORS[file]).items():
                assert members.get(module, set()) <= names
                members[module] = names
        assert modules == plain, file
        assert allowed == members, file


@pytest.mark.parametrize("source", ["from netops_core import ssh\n", "import netops_core.ssh\n"])
@pytest.mark.parametrize(("file", "name"), [
    ("cisco_l2_guard.py", "plan.cisco_l2_guard"), ("exec_ios.py", "adapter.exec_ios"),
])
def test_cisco_admin_target_rejects_unreviewed_core_imports(tree, file, name, source):
    case = _target(tree, "admin", file, name)
    write(case.target, source)
    assert any("imports" in error for error in case.target_errors())


def test_cisco_retired_path_rejects_both_link_and_implementation(move):
    move.passes()
    write(move.old)
    move.old.write_bytes(move.link)
    move.rejects_old_path()
    move.old.write_bytes((CORE / move.target.relative_to(move.core)).read_bytes())
    move.rejects_old_path()
    move.target.unlink()
    move.rejects_old_path()


@pytest.mark.parametrize("change", [
    "statement", "import", "comment", "docstring", "space", "crlf", "no-lf", "extra-lf", "family",
    "plugin", "from-layer", "alias", "getattr", "concatenation", "assignment", "unknown", "other",
])
def test_cisco_retired_path_rejects_modified_aliases(move, change):
    link, name = move.link, move.name.encode()
    other = b"plan.cisco_bfd_profiles"
    if change == "other":
        write(move.core / CS / "plan/cisco_bfd_profiles.py")
    changed = {
        "statement": link + b"extra = 1\n",
        "import": b"import re\n" + link,
        "comment": link + b"# comment\n",
        "docstring": b'"""Alias."""\n' + link,
        "space": link.replace(b"import sys", b"import  sys"),
        "crlf": link.replace(b"\n", b"\r\n"),
        "no-lf": link[:-1],
        "extra-lf": link + b"\n",
        "family": link.replace(b"CISCO", b"ARISTA"),
        "plugin": b"import netops_core.plugins.cs." + name + b"\n",
        "from-layer": link.replace(b"from netops_core import registry", b"from netops_core.registry import layer")
                          .replace(b"registry.layer", b"layer"),
        "alias": link.replace(b"import registry", b"import registry as reg").replace(b"registry.layer", b"reg.layer"),
        "getattr": link + b"def __getattr__(name): return None\n",
        "concatenation": link.replace(name, name.replace(b".", b'." + "', 1)),
        "assignment": link.replace(b"sys.modules[__name__]", b"replacement"),
        "unknown": link.replace(name, b"plan.unknown"),
        "other": link.replace(name, other),
    }[change]
    assert changed != link
    write(move.old)
    move.old.write_bytes(changed)
    move.rejects_old_path()


@pytest.mark.parametrize("source", [
    "import netops_admin", "from netops_helper import engine", "import netops_auditor.engine",
    "from netops_core.plugins import ar", "import netops_core.plugins.xt.plan",
    "from netops_core.ssh import subprocess", "sys.modules[__name__] = replacement",
    'value = registry.layer(Family.CISCO, "read.tables")',
])
def test_cisco_target_rejects_boundary_violations(move, source):
    move.passes()
    write(move.target, source)
    errors = move.target_errors()
    assert any(move.target.name in error for error in errors), errors


def test_retired_inventory_covers_every_component():
    retired = gates.CS_SOURCES.RETIRED
    assert {key: len(rows) for key, rows in retired.items()} == {
        "netops_admin": 64, "netops_helper": 29, "netops_auditor": 3, "netops_core": 9}
    for package, files in retired.items():
        root = CORE.parent / package.replace("_", "-") / "src" / package
        for file in files:
            assert not (root / file).exists() and not (root / file).is_symlink()


def test_cisco_inventory_is_reread_from_the_checked_copy(move):
    for path in (CORE / CS).rglob("*.py"):
        write(move.core / path.relative_to(CORE))
    lookup = move.core / CS / "__init__.py"
    original = (CORE / CS / "__init__.py").read_text(encoding="utf-8")
    write(lookup, original)
    assert move.target_errors() == []
    branch = f'    elif name == "{move.name}":\n        import netops_core.plugins.cs.{move.name} as found\n'
    assert branch in original
    for changed in ("", branch.replace(move.name + " as found", "other as found")):
        write(lookup, original.replace(branch, changed))
        assert any("invalid Cisco module lookup" in error for error in move.target_errors())
    write(lookup, original)
    move.target.unlink()
    assert any(f"missing target {move.name}" in error for error in move.target_errors())


def test_cisco_sources_do_not_follow_symlinks(move):
    write(move.old)
    for path in (move.old, move.target, move.target.parent):
        outside = move.core.parents[1] / "outside"
        path.rename(outside)
        path.symlink_to(outside, target_is_directory=outside.is_dir())
        assert any("symlink" in error for error in move.target_errors())
        path.unlink()
        outside.rename(path)
        if path == move.old:
            path.unlink()


def test_cisco_alias_grants_nothing_to_ordinary_sources(tree):
    root = tree.parents[1]
    write(root / ADMIN / "ordinary.py", "from netops_core import registry\nfrom netops_core.api import Family\n")
    errors = admin_gate.import_errors(tree.parent / "netops-admin")
    assert "src/netops_admin/ordinary.py:1 imports registry from netops_core" in errors
    assert "src/netops_admin/ordinary.py:2 imports Family from netops_core.api" in errors
    write(root / HELPER / "server.py", 'command = "show running-config"\n')
    assert any("server.py: show running-config" in error for error in ROLE_CHECKS["helper"](tree.parent / "netops-helper"))
    write(root / AUDITOR / "ordinary.py", "import requests\n")
    assert "src/netops_auditor/ordinary.py:1 imports a module outside the standard library: requests" in (
        ROLE_CHECKS["auditor"](tree.parent / "netops-auditor"))
    write(root / CORE_SRC / "ordinary.py", "from netops_core.plugins.cs import identity\n")
    assert any("ordinary.py:1 forbidden plugin import" in error for error in gates.gate_core_stdlib(tree))


def test_core_does_not_accept_a_role_alias_in_the_wrong_component(tree):
    move = CiscoMove(tree, *MOVES[0])
    write(move.target)
    wrong = tree / move.old.relative_to(move.root)
    write(wrong)
    wrong.write_bytes(move.link)
    assert "src/netops_admin/cisco_l2_guard.py: retired Cisco path" in gates.gate_core_stdlib(tree)
    write(wrong, "import re")
    assert "src/netops_admin/cisco_l2_guard.py: retired Cisco path" in gates.gate_core_stdlib(tree)


def test_unrelated_core_aliases_and_registry_calls_are_not_cisco_links(tree):
    for file in ("pseudonym.py", "secret_classes.py"):
        write(tree / "src/netops_core" / file, (CORE / "src/netops_core" / file).read_text(encoding="utf-8"))
    write(tree / "src/netops_core/use.py", 'def load():\n    return registry.layer(Family.CISCO, "plan.ios")\n')
    write(tree / "src/netops_core/port_protection.py",
          'def __getattr__(name):\n    if name == "IOS_PORT_NAMES":\n'
          '        return registry.layer(Family.CISCO, "identity.ksys").IOS_PORT_NAMES\n')
    assert gates.gate_core_stdlib(tree) == []


@pytest.mark.parametrize("source", [
    'load = lambda: registry.layer(Family.CISCO, "read.tables")',
    'if enabled:\n    def load(): return registry.layer(Family.CISCO, "read.tables")',
    'class Reader:\n    def load(self): return registry.layer(Family.CISCO, "read.tables")',
])
def test_cisco_deferred_layer_calls_are_not_links(tree, source):
    root = tree.parent / "netops-helper"
    write(root / "src/netops_helper/server.py", source + "\n")
    assert ROLE_CHECKS["helper"](root) == []
    assert gates.gate_roles(tree) == []


@pytest.mark.parametrize("source", [
    'value = registry.layer(Family.CISCO, "read.tables")',
    'value = registry.layer(name="read.tables", family=Family.CISCO)',
    'from netops_core.registry import layer as get\nvalue = get(Family.CISCO, "read.tables")',
    'from sys import modules as table\ntable[__name__] = replacement',
    '@registry.layer(Family.CISCO, "read.tables")\ndef wrapped(): pass',
    'load = lambda value=registry.layer(Family.CISCO, "read.tables"): value',
    'def load(value=registry.layer(Family.CISCO, "read.tables")): return value',
    'sys.modules[__name__] = lambda: registry.layer(Family.CISCO, "read.tables")',
    'if enabled:\n    def replace(): sys.modules[__name__] = module',
])
def test_cisco_import_time_calls_and_module_replacements_are_rejected(tree, source):
    write(tree / "src/netops_core/use.py", source + "\n")
    errors = gates.gate_core_stdlib(tree)
    assert any("module replacement" in e or "Cisco layer called at import time" in e for e in errors), errors
