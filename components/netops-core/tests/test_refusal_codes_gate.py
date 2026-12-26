"""No file gains a refusal without a reason code, and the shared codes are used by their names."""

import importlib.util
from pathlib import Path

import pytest


SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

FILE = "components/netops-admin/src/netops_admin/sample.py"
CORE_API = "components/netops-core/src/netops_core/api.py"
LAYER = "components/netops-core/src/netops_core/plugins/layer.py"


# two functions of the scanned trees: the first can answer None
FUNCTIONS = ('def none_codes(p):\n    return ["own"] if p else None\n'
             'def codes(p):\n    return ["own"] if p else [VALUE_INVALID]\n')


def check(root, text, limits):
    api = 'VALUE_INVALID = SharedCode("value_invalid")\nOBJECT_PROTECTED = SharedCode("port_protected")\n'
    for path, content in ((FILE, text), (CORE_API, api), (LAYER, FUNCTIONS)):
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(content, encoding="utf-8")
    return gates.gate_refusal_codes(root / "components/netops-core", limits)


def test_the_tree_holds_no_more_refusals_without_a_code_than_listed():
    assert gates.UNCODED_REFUSALS == {}
    assert gates.gate_refusal_codes(gates.ROOT) == []


def test_the_shared_codes_are_read_from_core():
    repo = gates.ROOT.parents[1]
    from netops_core import api

    assert gates._shared_codes(repo) == {*api.SHARED_CODES, api.UNSPECIFIED}
    assert gates.OWN_SHARED_CODES < set(api.SHARED_CODES)


@pytest.mark.parametrize("call", [
    'Rejected(["x"])', 'errors.Rejected(["x"])', 'Rejected(["x"], reason_codes=None)',
    'Rejected(["x"], reason_details=[])', 'Rejected(["x"], reason_codes=["own"] if y else None)',
    'Rejected(["x"], reason_codes=y or None)', 'Rejected(["x"], reason_codes=y and None)',
    'Rejected(["x"], reason_codes=layer.none_codes(y))',
])
def test_a_new_refusal_without_a_code_fails(tmp_path, call):
    assert len(check(tmp_path, f"raise {call}\n", {})) == 1
    assert check(tmp_path, f"raise {call}\n", {FILE: 1}) == []
    errors = check(tmp_path, f"raise {call}\nraise {call}\n", {FILE: 1})
    assert len(errors) == 1 and FILE in errors[0] and "lines 1, 2" in errors[0]


@pytest.mark.parametrize("codes", [
    "layer.codes(y)", "layer.none_codes(y) or [VALUE_INVALID]", "y or [VALUE_INVALID]", '["own"] if y else [VALUE_INVALID]',
    "error.reason_codes",
])
def test_a_refusal_with_a_replacement_code_passes(tmp_path, codes):
    assert check(tmp_path, f'raise Rejected(["x"], reason_codes={codes})\n', {}) == []


@pytest.mark.parametrize("call", [
    'execute.finish(runtime, record, "rejected")', 'ex._finish(runtime, record, "rejected", "x")',
    'finish(runtime, record, "reverted" if y else "rejected")', 'finish(runtime, record, result="rejected")',
    'finish(runtime, record, "rejected", "x", reason_code=None)', 'finish(runtime, record, "rejected", "x", None, None)',
    'finish(runtime, record, "rejected", reason_code=error.reason_codes[0] if y else None)',
    'finish(runtime, record, "rejected", reason_code=(error.reason_codes or [None])[0])',
    'finish(runtime, record, "rejected", reason_code=getattr(error, "reason_codes", [None])[0])',
    'finish(runtime, record, "rejected", reason_codes=layer.none_codes(y))',
])
def test_a_rejected_record_without_a_code_fails(tmp_path, call):
    errors = check(tmp_path, call + "\n", {})
    assert len(errors) == 1 and FILE in errors[0] and "lines 1" in errors[0]


@pytest.mark.parametrize("call", [
    'finish(runtime, record, "rejected", "x", reason_code="own")', 'finish(runtime, record, "rejected", "x", None, "own")',
    'finish(runtime, record, "rejected", reason_codes=error.reason_codes)',
    'finish(runtime, record, "rejected", reason_code=error.reason_codes[0] if y else UNREADABLE)',
    'finish(runtime, record, "rejected", reason_code=None, reason_codes=["own"])',
    'finish(runtime, record, "rejected", "x", **refusal)',
    'finish(runtime, record, "reverted")', 'finish(runtime, record, "confirmed" if y else "unknown")', 'finish(document)',
])
def test_a_rejected_record_with_a_code_and_another_result_pass(tmp_path, call):
    assert check(tmp_path, call + "\n", {}) == []


def test_a_rejected_record_names_a_shared_code_by_its_name(tmp_path):
    errors = check(tmp_path, 'finish(runtime, record, "rejected", reason_code="value_invalid")\n', {})
    assert len(errors) == 1 and "value_invalid" in errors[0]


def test_a_file_may_hold_fewer_than_its_limit(tmp_path):
    assert check(tmp_path, 'raise Rejected(["x"], reason_codes=[VALUE_INVALID])\n', {FILE: 5}) == []


def test_a_shared_code_is_used_by_its_name(tmp_path):
    errors = check(tmp_path, 'raise Rejected(["x"], reason_codes=["value_invalid"])\n', {})
    assert len(errors) == 1 and "value_invalid" in errors[0]
    # the own code of a check that the vocabulary shares stays a literal
    assert check(tmp_path, 'raise Rejected(["x"], reason_codes=["port_protected"])\n', {}) == []


def test_an_unreadable_file_fails_closed(tmp_path):
    assert len(check(tmp_path, "raise Rejected(:\n", {})) == 1
