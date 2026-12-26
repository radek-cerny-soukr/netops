from __future__ import annotations

import json
import time
from functools import wraps
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def request_bytes(**fields) -> bytes:
    body = {
        "table": "firewall address",
        "op": "create",
        "key": "new-host",
        "changes": {"subnet": "192.0.2.30/32"},
        "reason": "operator asked for a host object",
        "user_request": "create an address object for the new host",
        "request_id": "req-0001-example",
    }
    body.update(fields)
    return json.dumps(body).encode("utf-8")


@pytest.fixture
def fortios_snapshot() -> bytes:
    return (FIXTURES / "fortios_8_0_0.conf").read_bytes()


@pytest.fixture
def exos_snapshot() -> bytes:
    return (FIXTURES / "exos_33_7_1.conf").read_bytes()


WARN_MODES = {"schema": "netops-security-modes-1", "admin_gate": "warn"}


def _provide_admin_configuration():
    """Production starts the Admin role through the application boundary (netops.bootstrap.role_environment), which
    supplies the configuration group of the Admin host; the tests run the Admin in process and supply it the same way,
    on import, as test modules (also those of Core that load this file) build the host at collection."""
    from netops.bootstrap import provide_admin_configuration

    provide_admin_configuration()


_provide_admin_configuration()


@pytest.fixture(autouse=True)
def admin_gate_warn_unless_set(monkeypatch):
    """A test that sets no security modes runs as 1.0.18 did (admin_gate=warn); the gate tests set the mode of each
    call themselves (test_admin_gate.py). Production calls always carry the input of the gateway or the operator
    command, and without it Admin applies the strictest default (enforce)."""
    from netops_admin import gate

    monkeypatch.setitem(gate._FALLBACK, "input", gate.Input(document=dict(WARN_MODES)))


@pytest.fixture(autouse=True)
def approval_off_unless_set(monkeypatch):
    """A test that sets no approval mode runs as 1.0.21 did (an MCP apply binds only the plan_sha256 of its preview);
    the approval tests set the production default (enforce) themselves (test_admin_approval.py). Production without
    an approval mode file applies enforce."""
    from netops_admin import approval

    monkeypatch.setattr(approval, "DEFAULT", approval.OFF)


@pytest.fixture
def watch_export_status(monkeypatch):
    """Keep the simulated export status fresh before each operation on a wired device."""
    from netops_admin import execute

    exports = {}

    def with_fresh_export(operation):
        @wraps(operation)
        def run(runtime, *args, **kwargs):
            export = exports.get(runtime.config.export_status_file)
            if export is not None:
                status = json.loads(export.read_text())
                status["updated_at"] = time.time()
                export.write_text(json.dumps(status))
            return operation(runtime, *args, **kwargs)

        return run

    for name in ("preview", "apply", "preview_undo", "undo", "recover"):
        monkeypatch.setattr(execute, name, with_fresh_export(getattr(execute, name)))

    def watch(export):
        exports[str(export)] = export

    return watch


# Modules that change what load_profiles() reads or checks (profile files, parse_profile, the registries it
# validates against) or that test its errors: they always use the uncached loader.
REAL_PROFILE_LOADING = frozenset({
    "test_admin_gate", "test_areg_slots", "test_exos_aaa", "test_exos_port_admin_poe",
    "test_exos_switch_port_controls", "test_fabric_engine_mcp_workflows", "test_fabric_engine_profiles",
    "test_firewall_policy", "test_firewall_service_custom", "test_fortios_admin_trusthost", "test_fortios_ntp",
    "test_fortios_oneshot", "test_fortios_tables_registry", "test_request_and_profiles",
})


# Tests that run exactly as before this cache (not to be touched by test speed-ups): the whole module
# test_except_branches_execute and test_af7b_ports::test_recovery_journal_boundaries.
UNTOUCHED_MODULES = frozenset({"test_except_branches_execute"})
UNTOUCHED_TESTS = frozenset({("test_af7b_ports", "test_recovery_journal_boundaries")})


def profiles_cached_in(module_name, test_name):
    """True when the test with this function name (without parameters) in this test module gets the cached
    load_profiles() of profiles_loaded_once."""
    module = module_name.rpartition(".")[2]
    return not (module in REAL_PROFILE_LOADING or module in UNTOUCHED_MODULES
                or (module, test_name) in UNTOUCHED_TESTS)


@pytest.fixture(autouse=True)
def profiles_loaded_once(request, monkeypatch):
    """The packaged profiles are read and checked by the real load_profiles() at the first call of a test; every
    later call in the same test gets a copy of that result instead of parsing all profile files again (they do not
    change during a test). Every netops_admin module
    that imported the function by name is covered; a test that patches load_profiles itself still wins. Modules in
    REAL_PROFILE_LOADING and the untouched tests keep the uncached loader."""
    from netops_admin import profiles

    if not profiles_cached_in(request.module.__name__, request.node.originalname):
        monkeypatch.setattr(profiles, "_checked_profiles", profiles._checked_profiles.__wrapped__)
        yield
        return
    import sys

    # A test may patch what the loader checks: the result kept by the process must not outlive the test.
    profiles._checked_profiles.cache_clear()
    request.addfinalizer(profiles._checked_profiles.cache_clear)
    original = profiles.load_profiles
    loaded = []

    def load_profiles():
        if not loaded:
            loaded.append(original())
        return dict(loaded[0])

    initial = sys.modules.copy()
    for name, module in initial.items():
        if (name == "netops_admin" or name.startswith("netops_admin.")) and \
                getattr(module, "load_profiles", None) is original:
            monkeypatch.setattr(module, "load_profiles", load_profiles)

    yield

    # A module first imported by this test can bind the wrapper via "from ... import load_profiles".
    # It was absent from the monkeypatch list, so restore just that binding at teardown.
    for name in sys.modules.keys() - initial.keys():
        if name.startswith("netops_admin."):
            module = sys.modules.get(name)
            if getattr(module, "load_profiles", None) is load_profiles:
                module.load_profiles = original


import importlib.util as _sandbox_import  # noqa: E402
import sys as _sandbox_sys  # noqa: E402
from pathlib import Path as _SandboxPath  # noqa: E402

_sandbox_spec = _sandbox_import.spec_from_file_location(
    "netops_sandbox_guard", _SandboxPath(__file__).with_name("_sandbox_guard.py")
)
_sandbox = _sandbox_import.module_from_spec(_sandbox_spec)
_sandbox_sys.modules[_sandbox_spec.name] = _sandbox
_sandbox_spec.loader.exec_module(_sandbox)
pytest_configure = _sandbox.pytest_configure
pytest_runtest_setup = _sandbox.pytest_runtest_setup
pytest_runtest_call = _sandbox.pytest_runtest_call
pytest_runtest_teardown = _sandbox.pytest_runtest_teardown


@pytest.fixture
def timed_return(monkeypatch):
    """The FortiOS safeguard itself returns a failed change, as when Admin cannot return it at once."""
    from netops_admin.fortinet_execution import exec_fortios

    monkeypatch.setattr(exec_fortios, "revert_now", None)
