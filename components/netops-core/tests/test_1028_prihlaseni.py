"""The login lines and account readers of FortiOS and EXOS live in their plugins; Core asks the registry for them."""

import ast
from pathlib import Path
import subprocess
import sys

import pytest

from netops_core import failed_login, registry
from netops_core.disclosure.failed_logins import LinePattern
from netops_core.plugins.cs.identity import ksys as cisco
from netops_core.plugins.ft.disclosure import failed_login_fortios
from netops_core.plugins.xt.disclosure import failed_login_exos

CORE = Path(failed_login.__file__)
MOVED = {
    "fortios": (failed_login_fortios, {"_fortios_failed", "_FORTIOS", "_FORTIOS_EDIT", "_fortios_accounts"},
                ["fortios-admin-login-failed-name-invalid", "fortios-admin-login-failed-passwd-invalid",
                 "fortios-admin-login-successful"],
                'config system admin\n    edit "Some One"\n    next\nend\n', {"some one"}),
    "exos": (failed_login_exos, {"_EXOS", "_EXOS_ACCOUNT"},
             ["exos-aaa-auth-fail", "exos-ssh-key-auth-fail", "exos-login-passed"],
             'create account admin "Some One" encrypted "x"\n', {"some one"}),
}
ALIASES = {"fortios": "fortinet", "exos": "extreme_exos"}


def defined(path):
    names = set()
    for node in ast.parse(Path(path).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.FunctionDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


@pytest.mark.parametrize("os", MOVED)
def test_the_plugin_defines_the_symbols_and_core_does_not(os):
    module, symbols, *_ = MOVED[os]
    assert symbols <= defined(module.__file__)
    assert not symbols & defined(CORE)
    assert os not in cisco.LOGIN_PATTERNS
    assert os not in cisco._ACCOUNTS
    assert not {"CATALOG", "_ACCOUNTS"} & defined(CORE)


@pytest.mark.parametrize("os", MOVED)
def test_core_answers_with_the_rows_of_the_plugin(os):
    module, _, identifiers, configuration, accounts = MOVED[os]
    patterns, reader = registry.login_patterns(os)
    assert (patterns, reader) == module.LOGIN_PATTERNS[os]
    for name in (os, os.upper(), ALIASES[os]):
        assert failed_login.patterns(name) is patterns
        assert failed_login.account_names(name, configuration) == accounts
    assert [pattern.id for pattern in patterns] == identifiers


@pytest.mark.parametrize("os", MOVED)
def test_core_asks_the_plugin_at_every_use(monkeypatch, os):
    module = MOVED[os][0]
    row = (LinePattern("other", "failed", module.LOGIN_PATTERNS[os][0][0].regex),)
    monkeypatch.setitem(module.LOGIN_PATTERNS, os, (row, lambda lines: ["Other"]))
    assert failed_login.patterns(os) is row
    assert failed_login.account_names(os, "") == {"other"}


def test_shared_openssh_and_other_platforms():
    assert registry.login_patterns("linux") == (failed_login._OPENSSH, None)
    assert failed_login.patterns("arista_eos") is failed_login._OPENSSH
    assert failed_login.patterns("linux") is failed_login._OPENSSH
    for os, (patterns, reader) in cisco.LOGIN_PATTERNS.items():
        assert failed_login.patterns(os) is patterns
        assert registry.login_patterns(os)[1] is reader
    for os in ("fabric_engine", "fortiadc", "no-such-platform", None):
        assert failed_login.patterns(os) == ()
        assert failed_login.account_names(os, "username someone") == frozenset()


@pytest.mark.parametrize("first", ["netops_core.failed_login", "netops_core.registry",
                                   "netops_core.plugins.lx.identity.login_patterns",
                                   "netops_core.plugins.ft.disclosure.failed_login_fortios",
                                   "netops_core.plugins.xt.disclosure.failed_login_exos"])
def test_any_import_order_works_in_a_fresh_interpreter(first):
    code = (f"import {first}\nfrom netops_core import failed_login\n"
            "assert failed_login.patterns('linux') and failed_login.patterns('fortios') and failed_login.patterns('exos')\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
