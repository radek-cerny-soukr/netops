"""The stream and store units in Core and the Fortinet plugin answer as the Helper `configuration` module did (1.0.23).

The reference results were recorded once from the Helper (`fixtures/k_parity/configuration2.json`, inputs and results);
this test does not import the Helper module. The services that stay in the role (the stream redactor, the metadata
normalizer) are test doubles in `support/configuration2_cases.py`.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from netops_core import api, config_stream, formats, ssh
from netops_core.plugins.ft.disclosure import config_store
from support import configuration2_cases as cases

PINNED = cases.pinned()
FILES = [(name, index) for name, rows in sorted(PINNED.items()) for index in range(len(rows))]


def test_every_unit_has_inputs_and_results():
    assert set(PINNED) == set(cases.CASES)
    assert all(len(PINNED[name]) == len(cases.CASES[name]) for name in cases.CASES)


@pytest.mark.parametrize("name,index", FILES)
def test_unit_matches_the_pinned_result(name, index):
    args, expected = PINNED[name][index]
    assert cases.call_k(name, args) == expected


def test_main_branches_are_pinned_not_only_refusals():
    stored = [out for _, out in PINNED["store"]]
    assert any(out[:2] == ["value", "stored"] for out in stored) and any(out[0] == "error" for out in stored)
    # a stored snapshot keeps the normalized metadata: none for no metadata, the sorted pairs for the good ones
    kept = {json.dumps(out[2]) for out in stored if out[:2] == ["value", "stored"]}
    assert kept == {"[]", '[["config_scope", "all"], ["configuration_complete", "True"], '
                          '["visibility_limitations", "[]"]]'}
    texts = {out[1] for out in stored if out[0] == "error"}
    assert {"invalid configuration capture options", "invalid configuration visibility metadata",
            "full configuration cannot cache secret-derived records", "invalid configuration profile",
            "configuration platform is outside target policy"} <= texts
    redacted = [out for _, out in PINNED["redact"]]
    assert any(out[0][0] == "value" for out in redacted) and any(out[0][0] == "error" for out in redacted)
    # the whole answer of the redactor is pinned, not a marker
    assert {json.dumps(out[0][1]) for out in redacted if out[0][0] == "value"} == {'["content", "hidden", 3]'}
    # the non-ASCII input reaches the redactor as UTF-8 bytes
    unicode_case = [out for args, out in PINNED["redact"] if args[0] == "unicode"]
    assert unicode_case and ["feed", "set description é中\n".encode().hex()] in unicode_case[0][1]
    consumed = [out[1] for _, out in PINNED["bounded_consumer"]]
    assert ["returned"] in consumed and ["output-limit"] in consumed and any(c[0] == "redaction" for c in consumed)


def test_capture_limit_becomes_the_output_limit_of_the_transport():
    def consumer(data):
        raise formats.ConfigurationRedactionError("capture-limit-exceeded")
    with pytest.raises(ssh.OutputLimitError) as caught:
        config_stream.bounded_consumer(consumer)(b"x")
    assert caught.value.__suppress_context__ and caught.value.__cause__ is None


def test_redact_closes_the_redactor_after_a_failure():
    log = []
    with pytest.raises(ValueError, match="finish refused"):
        config_stream.redact("x", [], "all", redactor=cases._fed(log, "finish"))
    assert log[-1] == ["close"]
    with pytest.raises(ValueError, match="redaction could not be verified; output withheld"):
        config_stream.redact(b"x", [], "all", redactor=cases._fed([], "ok"))


def test_check_store_errors_are_plugin_errors_with_the_original_text():
    with pytest.raises(api.Unparsed) as caught:
        config_store.check_store("fortios-minimal-4", cases._hidden(formats, 0), True, None,
                                 capture_metadata=cases._good_metadata)
    assert isinstance(caught.value, ValueError) and str(caught.value) == "invalid configuration capture options"


def test_the_minimal_profile_with_secret_derived_records_is_stored():
    """The refusal of cached secret-derived records is for the full profiles only (as in the original)."""
    assert config_store.check_store("fortios-minimal-4", cases._hidden(formats, 2), False, None,
                                    capture_metadata=cases._good_metadata) == ()


def test_fortinet_line_diff_platforms():
    assert config_store.LINE_DIFF_PLATFORMS == {"fortios", "fortiadc"}


def test_modules_import_no_role_and_no_other_plugin():
    roots = {"netops_helper", "netops_admin", "netops_auditor", "netops"}
    for module in (config_stream, config_store):
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = ([item.name for item in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            assert not [name for name in names if name.split(".")[0] in roots], module.__name__
