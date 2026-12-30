"""Junos masking and strict projection without registry dispatch."""

import subprocess
import sys

import pytest

from netops_core.disclosure_strict import Layer, markers
from netops_core.disclosure_strict.tables.indented import TABLES as INDENTED
from netops_core.plugins.ju.disclosure.disclosure import secret_syntax_junos as syntax
from netops_core.plugins.ju.disclosure.disclosure_strict.grammars import junos, log_junos
from netops_core.plugins.ju.disclosure.disclosure_strict.tables.junos import TABLES

PLATFORMS = ("juniper_junos", "juniper_junos_els")
LAYER = Layer((junos.JUNOS, log_junos.GRAMMAR))


def test_direct_projection_in_isolation():
    script = """
import sys
from netops_core import plugins
from netops_core.disclosure_strict import Layer
from netops_core.plugins.ju.disclosure.disclosure import secret_syntax_junos as syntax
from netops_core.plugins.ju.disclosure.disclosure_strict.grammars import junos, log_junos

def other_plugins():
    return {name for name in sys.modules if name.startswith("netops_core.plugins.") and name.split(".")[2] != "ju"}

assert not other_plugins()
layer = Layer((junos.JUNOS, log_junos.GRAMMAR))
# Computing the shared strict-layer fingerprint enumerates every family's markers.
markers = {"netops_core.plugins.cs", "netops_core.plugins.cs.disclosure", "netops_core.plugins.cs.disclosure.kmask"}
for family in ("ar", "ft", "ru"):
    package = "netops_core.plugins." + family
    markers.update({package, package + ".disclosure", package + ".disclosure.marker_rules"})
assert other_plugins() == markers
assert layer.project("juniper_junos", "config", "set version 1").text == "set version 1"
assert layer.project("juniper_junos_els", "log", "unknown").text == log_junos.OPAQUE_LINE
assert syntax.mask_line("set system host-name edge") == ("set system host-name edge", 0)
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert other_plugins() == markers
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_released_tables():
    assert LAYER.strict_layer == "strict-allowlist-1:597e7106cd7e"
    assert junos.JUNOS.platforms == log_junos.GRAMMAR.platforms == PLATFORMS
    for key, value in TABLES.items():
        assert junos.JUNOS.tables[key] is value
    for key in ("secret_text", "secret_tokens", "token_split", "crypt_hash", "type7"):
        assert junos.JUNOS.tables[key] is INDENTED[key]


def test_masker_keeps_state_and_statement_boundaries():
    masker = syntax.Masker()
    assert masker.line('+  encrypted-password "first') == ('+  encrypted-password "' + syntax.MASK, 1)
    assert masker.open
    assert masker.line('  last";') == ('  ' + syntax.MASK + '";', 1)
    assert not masker.open
    assert masker.line("host-name edge;") == ("host-name edge;", 0)


@pytest.mark.parametrize("platform", PLATFORMS)
def test_display_set_and_signed_comparison(platform):
    config = "set version 1\nset system host-name edge\n"
    result = LAYER.project(platform, "config", config + "set system login message hidden")
    assert result.refused is None
    assert result.text == config + markers.JUNOS_MARKER
    diff = "[edit system]\n+ host-name edge;\n"
    result = LAYER.project(platform, "diff", diff + "- login message hidden;")
    assert result.refused is None
    assert result.text == diff + "- " + markers.JUNOS_MARKER


@pytest.mark.parametrize(("line", "reason"), [
    ("set system host-name edge", "missing-set-version"),
    ('set version 1\nset system host-name "edge', "unverified-quoting"),
    ("set version 1\n--More--", "unverified-format"),
])
def test_unverified_config_hides_the_entire_stream(line, reason):
    result = LAYER.project(PLATFORMS[0], "config", line)
    assert result.refused == reason
    assert result.text.splitlines() == [markers.JUNOS_MARKER] * len(line.splitlines())


@pytest.mark.parametrize("platform", PLATFORMS)
def test_log_event_must_match_process(platform):
    local = "Jan  2 03:04:05 edge rpd[42]: RPD_OSPF_NBRUP: "
    structured = "<14>1 2025-01-02T03:04:05Z edge rpd 42 RPD_OSPF_NBRUP "
    for header in (local, structured):
        other = header.replace("rpd", "kernel")
        text = header + "neighbor up\n" + other + "private\ncontinuation"
        result = LAYER.project(platform, "log", text)
        assert result.refused is None
        assert result.text == header + "neighbor up\n" + other + markers.LOG_BODY + "\n" + markers.OPAQUE_LINE


@pytest.mark.parametrize("kind", ["config", "diff", "log"])
def test_grammar_exception_hides_every_line(monkeypatch, kind):
    def fail(lines, kind, meta):
        raise RuntimeError(lines[0])

    platform = PLATFORMS[1]
    monkeypatch.setattr(LAYER.grammar(platform, kind), "decide", fail)
    result = LAYER.project(platform, kind, "withheld\r\nprivate\n")
    assert result.refused == "grammar-error"
    assert result.text == markers.JUNOS_MARKER + "\r\n" + markers.JUNOS_MARKER + "\n"
