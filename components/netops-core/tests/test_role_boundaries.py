"""Direction of dependencies between Core, plugins and roles (rules 1-5), copies, named exceptions and removal."""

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


# These file pairs already shared lines before one side moved into the plugin.
# Pin both paths and the measured overlap, never an exception for an entire file.
REVIEWED_COPIES = (
    (HELPER + "config_cisco_ios_adapter.py", CORE_SRC + "plugins/ar/read/config_arista_eos_adapter.py", 44),
    (HELPER + "config_cisco_xe_adapter.py", CORE_SRC + "plugins/ar/read/config_arista_eos_adapter.py", 42),
    (ADMIN + "ios_cycle.py", CORE_SRC + "plugins/ar/adapter/eos_cycle.py", 55),
)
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
