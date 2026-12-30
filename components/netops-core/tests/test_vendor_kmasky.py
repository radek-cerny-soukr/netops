"""Contracts of the strict masking rules supplied by family layers."""

from copy import deepcopy
import subprocess
import sys

import pytest

from netops_core.disclosure import derived_strict, secret_syntax_indented as syntax
from netops_core.disclosure_strict import markers


def test_vpc_masks_both_sides_before_projecting_quotes():
    hidden = markers.OPAQUE_LINE
    row = {"local": "local-sample", "state": "different", "peer": ["peer-sample", 0]}
    parameters = {"first": row, "second": "non-row", "empty": {}, "absent": None}
    result = {"peers": [{"consistency": {"parameters": parameters}}], "differences": ["first"],
              "detail": "saw peer-sample", "text": "saw local-sample", "state": "different"}
    original = deepcopy(result)
    view = derived_strict.vpc_compare(result)
    assert result == original
    assert list(view) == [*result, "strict_layer", "strict_coverage"]
    rows = view["peers"][0]["consistency"]["parameters"]
    assert list(rows) == list(parameters)
    assert list(rows["first"]) == list(row)
    assert rows == {"first": {"local": hidden, "state": "different", "peer": [hidden, 0]},
                    "second": hidden, "empty": {}, "absent": None}
    assert view["text"] == view["detail"] == hidden
    assert view["differences"] == ["first"] and view["state"] == "different"
    assert view["strict_coverage"] == "opaque"


@pytest.mark.parametrize("peers", [None, [], {}, [None, {}, {"consistency": []}],
                                   [{"consistency": {"parameters": []}}],
                                   [{"consistency": {"parameters": {"x": {"peer": "", "local": None}}}}]])
def test_vpc_empty_or_malformed_fields(peers):
    result = {"peers": peers}
    assert derived_strict.vpc_compare(result) == {**result, **derived_strict.coverage_fields("facts")}
    assert derived_strict.vpc_compare(None) is None


@pytest.mark.parametrize(("platform", "stored", "near"), [
    ("arista_eos", " " + markers.EOS_MARKER, "\t" + markers.EOS_MARKER),
    ("juniper_junos", "+ " + markers.JUNOS_MARKER, "++ " + markers.JUNOS_MARKER),
    ("juniper_junos_els", "- " + markers.JUNOS_MARKER, "-" + markers.JUNOS_MARKER),
    ("fortios", "\t edit " + markers.FORTI_UNCLASSIFIED, "edit  " + markers.FORTI_UNCLASSIFIED),
    ("fortiadc", "  set name " + markers.FORTI_UNSUPPORTED, " set a b " + markers.FORTI_UNSUPPORTED),
    ("ruckus_unleashed", markers.WITHHELD + " name", markers.WITHHELD + " "),
])
def test_stored_markers_and_near_misses(platform, stored, near):
    for check in (markers.is_v1_marker_line, markers.is_hidden_line):
        assert check(platform, stored)
        assert not check(platform, near)
        assert not check("exos", stored)
    assert markers.FORTI_EDIT not in markers.value_markers("fortios")


@pytest.mark.parametrize(("family", "platform", "line"), [
    ("ar", "arista_eos", " " + markers.EOS_MARKER),
    ("cs", "cisco_xe", " " + markers.IOS_MARKER),
    ("ju", "juniper_junos", "+ " + markers.JUNOS_MARKER),
    ("ft", "fortios", "edit " + markers.FORTI_UNCLASSIFIED),
    ("ru", "ruckus_unleashed", markers.WITHHELD + " section"),
])
def test_individual_marker_loads_only_its_family(family, platform, line):
    code = """
import sys
from netops_core.disclosure_strict import markers
from netops_core import plugins
family, platform, line = sys.argv[1:]
def loaded():
    return {m.split('.')[2] for m in sys.modules if m.startswith('netops_core.plugins.')}
assert not loaded()
assert markers.is_hidden_line(platform, line)
assert markers.is_v1_marker_line(platform, line)
assert loaded() == {family}
assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
assert not {"netops_helper", "netops_admin", "netops_auditor"}.intersection(sys.modules)
"""
    subprocess.run([sys.executable, "-B", "-c", code, family, platform, line], check=True, timeout=120)


@pytest.mark.parametrize("dialect", ("ios", "nxos", "eos"))
@pytest.mark.parametrize(("statement", "one", "rest"), [
    ("password 7 two words  ", "two", "two words"),
    ('username user secret 9 "two words" tail\t', '"two words"', '"two words" tail'),
    ("key 0A1B 8a sample extra", "sample", "0A1B 8a sample extra"),
    ("key-octet-string 7 sample cryptographic-algorithm name", "sample", "sample"),
])
def test_exact_command_ranges(statement, one, rest, dialect):
    value = rest if dialect == "ios" else one
    start = statement.index(value)
    end = start + len(value)
    assert syntax.command_spans(statement, dialect) == [(start, end)]
    prefix = "\t no  "
    assert syntax.mask_command(prefix + statement, dialect) == (
        prefix + statement[:start] + syntax.REDACTED + statement[end:], 1)


@pytest.mark.parametrize("opening", [" certificate ca 1A ", "\tkey-string", " CERTIFICATE self-signed 0"])
@pytest.mark.parametrize("dialect", ("ios", "nxos", "eos"))
def test_public_block_boundaries(opening, dialect):
    masker = syntax.Masker(dialect)
    value = " password sample"
    masked = (" password " + syntax.REDACTED, 1)
    assert masker.command(opening) == (opening, 0)
    assert masker.command(value) == ((value, 0) if dialect == "ios" else masked)
    assert masker.command("\tQuit  ") == ("\tQuit  ", 0)
    assert masker.command(value) == masked
    masker.command(opening)
    assert masker.command("password sample") == ("password " + syntax.REDACTED, 1)
    assert masker.command(value) == masked


def test_concurrent_first_use_sees_the_same_marker_tables_and_command_ranges():
    code = """
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from netops_core.disclosure import secret_syntax_indented as syntax
from netops_core.disclosure_strict import markers, strict_layer

start = Barrier(4, timeout=30)
registry = markers.REGISTRY
def read(index):
    start.wait()
    if index % 2:
        assert markers.is_hidden_line("fortios", markers.FORTI_EDIT)
    else:
        assert syntax.command_spans("key-string 7 two words", "ios") == [(13, 22)]
    table = markers.MARKERS_1_0_17
    assert table["forti"][-1] == markers.FORTI_EDIT
    assert syntax.command_spans("key-string 7 two words", "nxos") == [(13, 16)]
    return table, strict_layer()

with ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(read, range(4)))
assert all(table is registry.family_markers for table, _ in results)
assert all(fingerprint == strict_layer() for _, fingerprint in results)
"""
    subprocess.run([sys.executable, "-B", "-c", code], check=True, timeout=120)


def test_standalone_fortinet_grammar_without_plugin_registry():
    code = r'''
import importlib.util
import sys
import netops_core

spec = importlib.util.find_spec("netops_core.plugins")
netops_core.plugins = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
from netops_core.disclosure.strict_projection import Layer
from netops_core.plugins.ft.disclosure import forti

layer = Layer(forti.GRAMMARS, markers=forti.REGISTRY)
for platform, model in (("fortios", "FortiGate-Unknown"), ("fortiadc", "FortiADC-Unknown")):
    version = next(iter(forti.POLICY_TABLES[platform]["policies"]))
    meta = {"firmware": (model, version, "0001")}
    text = "config example\n    edit sample\n    next\nend\n"
    result = layer.project(platform, "config", text, meta)
    assert result.refused is None and result.text == text.replace("edit sample", forti.EDIT)
    assert layer.project(platform, "config", result.text, meta).text == result.text
    assert forti.REGISTRY.is_hidden_line(platform, forti.EDIT)
    if platform == "fortios":
        script = 'config system auto-script\n    edit sample\n    set script "get system status"\n    next\nend\n'
        result = layer.project(platform, "config", script, meta)
        assert result.refused is None and 'set script "get system status"' in result.text
assert {m.split(".")[2] for m in sys.modules if m.startswith("netops_core.plugins.")} == {"ft"}
'''
    subprocess.run([sys.executable, "-B", "-S", "-c", code], check=True, timeout=120)
