"""Core module disclosure: secret classes and pseudonyms (1.0.24, moved from secret_classes, pseudonym and the common
part of failed_login). The behaviour stays that of 1.0.23: the old import paths are the same module objects, and the
common failed-login decision gives the platform wrapper's result for every captured fixture."""
import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from disclosure_modules import CLASS_MODULES

import netops_core
from netops_core import failed_login, pseudonym, secret_classes
from netops_core.disclosure import classes, failed_logins, pseudonyms
from netops_core.plugins.ar.identity import ksys as eos
from netops_core.plugins.cs.identity import ksys as cisco
from netops_core.plugins.ju.identity import ksys as junos

SOURCE = Path(__file__).resolve().parents[1] / "src"
PACKAGE = SOURCE / "netops_core" / "disclosure"
FAILED_LOGIN = Path(__file__).with_name("fixtures") / "failed-login"
GATES = Path(__file__).with_name("support") / "check_gates.py"
KEY = pseudonyms.PseudonymKey(bytes(range(32)), pseudonyms.ROOT_FILE_SOURCE)
NAME = "SYNTHETIC-FAILED-LOGIN-NAME"
ROLE_PACKAGES = {"netops", "netops_helper", "netops_auditor", "netops_admin"}


def test_old_paths_are_the_moved_modules():
    assert secret_classes is classes and netops_core.secret_classes is classes
    assert pseudonym is pseudonyms and netops_core.pseudonym is pseudonyms
    assert sys.modules["netops_core.secret_classes"] is classes
    assert sys.modules["netops_core.pseudonym"] is pseudonyms
    # Private names and module state stay reachable through the old path (tests and redactors use them).
    assert secret_classes._CLASS_RULES is classes._CLASS_RULES
    assert pseudonym._KEYS is pseudonyms._KEYS


@pytest.mark.parametrize("statement", [
    "from netops_core.secret_classes import classify, CLASS_IDS; import netops_core.disclosure.classes as m; "
    "assert classify is m.classify and CLASS_IDS is m.CLASS_IDS",
    "from netops_core.pseudonym import ROOT_BYTES, ROOT_FILE, key_for; import netops_core.disclosure.pseudonyms as m; "
    "assert (ROOT_BYTES, ROOT_FILE, key_for) == (m.ROOT_BYTES, m.ROOT_FILE, m.key_for)",
    "import netops_core.failed_login as f, netops_core.disclosure.failed_logins as m; "
    "assert f.LinePattern is m.LinePattern and f.Result is m.Result and f.is_placeholder is m.is_placeholder",
])
def test_old_paths_import_first_in_a_fresh_interpreter(statement):
    """An old path imported before anything else of the package (bootstrap, init, the roles) still works."""
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join([str(SOURCE), *filter(None, sys.path)])}
    subprocess.run([sys.executable, "-B", "-c", statement], env=environment, timeout=60, check=True)


def test_failed_login_keeps_its_public_names():
    for name in ("REASONS", "VISIBLE", "PSEUDONYM", "COMMON_NAMES", "PLACEHOLDERS", "LinePattern", "Decision",
                 "Result", "is_placeholder"):
        assert getattr(failed_login, name) is getattr(failed_logins, name), name


def fixtures():
    for platform_directory in sorted(FAILED_LOGIN.iterdir()):
        if platform_directory.is_dir():
            for path in sorted(platform_directory.glob("*.log")) + sorted(platform_directory.glob("*.txt")):
                yield platform_directory.name, path


@pytest.mark.parametrize(("platform", "path"), list(fixtures()), ids=lambda value: getattr(value, "name", value))
def test_common_decision_equals_the_platform_wrapper(platform, path):
    text = path.read_text(encoding="utf-8")
    selected = failed_login.patterns(platform)
    assert selected
    common = failed_logins.pseudonymize_failed_logins(text, selected, pseudonym=KEY.user)
    assert common == failed_login.pseudonymize_failed_logins(text, platform, pseudonym=KEY.user)
    assert failed_logins.successful_logins(selected, text) == failed_login.successful_logins(platform, text)
    assert any(decision.decision == failed_logins.PSEUDONYM for decision in common.decisions)


def test_fixture_set_covers_every_catalog_platform_with_a_captured_line():
    assert {platform for platform, _ in fixtures()} >= {"linux", "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos",
                                                        "juniper_junos", "fortios"}


def test_patterns_come_from_the_caller_without_a_platform():
    """The common part knows no platform: a plugin or adapter supplies the line patterns."""
    patterns = (
        failed_logins.LinePattern("synthetic-failed", "failed", re.compile(r"login failed user=(?P<name>\S+) ")),
        failed_logins.LinePattern("synthetic-success", "success", re.compile(r"login ok user=(?P<name>\S+) ")),
    )
    text = f"login failed user={NAME} from 192.0.2.1\nlogin failed user=kept from 192.0.2.1\nlogin ok user=kept x\n"
    result = failed_logins.pseudonymize_failed_logins(text, patterns, pseudonym=KEY.user)
    assert result.text == (f"login failed user={KEY.user(NAME)} from 192.0.2.1\n"
                           "login failed user=kept from 192.0.2.1\nlogin ok user=kept x\n")
    assert [(item.line, item.decision, item.reason) for item in result.decisions] == [
        (1, "pseudonym", "pseudonym"), (2, "visible", "success-in-answer")]
    assert failed_logins.pseudonymize_failed_logins(result.text, patterns, pseudonym=KEY.user).text == result.text
    assert failed_logins.pseudonymize_failed_logins(text, (), pseudonym=KEY.user) == failed_logins.Result(text, ())
    assert failed_logins.account_names(None, "username x") == frozenset()
    assert failed_logins.account_names(lambda lines: (line.split()[1] for line in lines), "user A\nuser b\n") == {
        "a", "b"}


def test_no_name_or_key_leaves_through_decisions_and_representations():
    patterns = failed_login.patterns("linux")
    text = f"sshd[1]: Invalid user {NAME} from 192.0.2.1 port 22\n"
    result = failed_logins.pseudonymize_failed_logins(text, patterns, pseudonym=KEY.user)
    assert NAME not in result.text and KEY.user(NAME) in result.text
    assert NAME not in repr(result.decisions)
    key_text = bytes(KEY._key).hex()
    for shown in (repr(KEY), str(KEY), repr(result)):
        assert key_text not in shown
    assert repr(KEY) == pseudonyms.HIDDEN


def imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name, ()
        elif isinstance(node, ast.ImportFrom):
            members = tuple(alias.name for alias in node.names)
            if node.level:
                base = ".".join(["netops_core", "disclosure"][:3 - node.level])
                yield node.lineno, base + ("." + node.module if node.module else ""), members
            else:
                yield node.lineno, node.module or "", members


def test_module_imports_only_the_standard_library_its_own_package_and_layer_lookup():
    # The narrow rule covers the four files of this part only; other modules of the package may import Core
    # (test_disclosure_output) and the whole package is held by the common Core boundary (next test).
    for module in CLASS_MODULES:
        path = PACKAGE / (module + ".py")
        for line, name, members in imports(path):
            top = name.split(".")[0]
            assert top not in ROLE_PACKAGES, (path.name, line, name)
            if module == "classes" and name in ("netops_core.api", "netops_core.registry"):
                assert members == (("Family",) if name == "netops_core.api" else ("layer",))
                continue
            assert top in sys.stdlib_module_names or name.startswith("netops_core.disclosure"), (path.name, line, name)


def test_the_whole_package_passes_the_common_core_boundary():
    # Every module of netops_core.disclosure: standard library and Core only, no role, no plugin, no dynamic import.
    spec = importlib.util.spec_from_file_location("core_check_gates_classes", GATES)
    gates = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gates)
    modules = sorted(PACKAGE.glob("*.py"))
    assert len(modules) > 4
    errors = gates.gate_core_stdlib(SOURCE.parent)
    assert [error for error in errors if "netops_core/disclosure/" in error] == []


def test_common_failed_login_part_holds_no_platform_syntax():
    source = (PACKAGE / "failed_logins.py").read_text(encoding="utf-8").lower()
    for platform in ("linux", *cisco.LOGIN_PATTERNS, *eos.LOGIN_PATTERNS, *junos.LOGIN_PATTERNS):
        assert platform not in source, platform
    for word in ("fortios", "exos", "sshd", "sec_login", "logdesc", "authfail"):
        assert word not in source, word
