"""The shared steps of the Helper and the Admin compare no platform name beyond the listed exceptions."""

import importlib.util
from pathlib import Path

import pytest


SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

STEP = "components/netops-admin/src/netops_admin/execute.py"


def check(root, text, exceptions):
    for path, content in ((STEP, text), (
            "components/netops-core/src/netops_core/platforms.py",
            '_PLATFORMS = (Platform("one", "vendor", "one", helper="first", aliases=("other",)),)\n')):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(content, encoding="utf-8")
    return gates.gate_common_steps(root / "components/netops-core", {STEP: exceptions})


def test_the_shared_steps_compare_only_the_listed_platforms():
    assert gates.gate_common_steps(gates.ROOT) == []


def test_every_exception_names_its_reason():
    assert all(platforms and len(reason) > 20
               for functions in gates.COMMON_STEPS.values() for platforms, reason in functions.values())


@pytest.mark.parametrize("condition", [
    'platform == "one"', 'platform != "first"', 'platform in ("two", "other")', 'platform not in {"one"}',
    'getattr(device, "platform", None) == "one"', 'ready and (platform == "one" or late)',
])
def test_a_new_comparison_fails(tmp_path, condition):
    errors = check(tmp_path, f"def step(platform):\n    return {condition}\n", {})
    assert len(errors) == 1 and STEP in errors[0] and "step" in errors[0]


def test_a_listed_comparison_passes_and_a_gone_one_has_to_leave_the_list(tmp_path):
    exceptions = {"step": (("one",), "why")}
    assert check(tmp_path, 'def step(platform):\n    return platform == "one"\n', exceptions) == []
    assert len(check(tmp_path, "def step(platform):\n    return platform in family.PLATFORMS\n", exceptions)) == 1
    assert len(check(tmp_path, 'def step(platform):\n    return platform == "one" or platform == "one"\n', exceptions)) == 1


def test_another_text_is_no_platform(tmp_path):
    assert check(tmp_path, 'def step(op):\n    return op == "create"\n', {}) == []


def test_an_unreadable_step_fails_closed(tmp_path):
    assert len(check(tmp_path, "def step(:\n", {})) == 1
