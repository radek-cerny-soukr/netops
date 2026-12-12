"""The profile cache of conftest.profiles_loaded_once: which tests get it, and that it returns the real profiles."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

from conftest import REAL_PROFILE_LOADING, profiles_cached_in


def test_profile_cache_selection():
    # test_except_branches_execute and recovery_journal_boundaries run exactly as before the cache
    assert not profiles_cached_in("test_except_branches_execute", "test_anything")
    assert not profiles_cached_in("tests.test_except_branches_execute", "test_anything")
    assert not profiles_cached_in("test_af7b_ports", "test_recovery_journal_boundaries")
    assert not profiles_cached_in("tests.test_af7b_ports", "test_recovery_journal_boundaries")
    # the other tests of that module and the modules that change profile inputs: as listed
    assert profiles_cached_in("test_af7b_ports", "test_exos_requires_a_readable_path_for_the_separate_check_address")
    assert all(not profiles_cached_in(module, "test_anything") for module in REAL_PROFILE_LOADING)
    assert profiles_cached_in("test_changeset", "test_maximum_preview_audit_with_32_real_batch_items_on_each_of_8_devices")


def test_a_cached_test_reads_the_profiles_once_and_gets_independent_copies():
    from netops_admin import execute, profiles

    assert profiles.load_profiles is execute.load_profiles
    first = execute.load_profiles()
    second = profiles.load_profiles()
    assert first == second and first is not second and len(first) > 100
    assert all(first[key] is second[key] for key in first)
    first.clear()
    assert profiles.load_profiles() == second


def test_the_untouched_tests_keep_the_uncached_loader(tmp_path):
    # Start with a clean import state and let pytest collect the actual protected items.
    recovery = "test_recovery_journal_boundaries[change_start-rejected-port-bounce-eos]"
    run = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q", "-s", "--tb=short", "-p", "no:cacheprovider",
         "-p", "tests.support.check_profile_loaders", "--basetemp", str(tmp_path / "inner"),
         "tests/test_profiles_cache_fixture.py::test_a_cached_test_reads_the_profiles_once_and_gets_independent_copies",
         f"tests/test_af7b_ports.py::{recovery}", "tests/test_except_branches_execute.py"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=300,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    assert f"original loader tests/test_af7b_ports.py::{recovery}" in run.stdout
    assert "original loader tests/test_except_branches_execute.py::" in run.stdout
