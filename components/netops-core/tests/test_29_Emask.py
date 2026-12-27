"""Exercise the EOS strict grammars without selecting a plugin through the registry."""

import subprocess
import sys

import pytest

from netops_core.disclosure_strict import Layer, Refusal, markers
from netops_core.disclosure_strict.grammars.indented import IndentedStream
from netops_core.disclosure_strict.tables.indented import TABLES as INDENTED
from netops_core.plugins.ar.disclosure.disclosure_strict.grammars import arista_eos, log_arista_eos

EOS = "arista_eos"
LAYER = Layer((arista_eos.GRAMMAR, log_arista_eos.GRAMMAR))


def test_direct_import_and_projection_in_isolation():
    script = """
import sys
from netops_core.plugins.ar.disclosure.disclosure_strict.grammars import arista_eos, log_arista_eos
from netops_core import plugins

assert arista_eos.GRAMMAR.decide(["end"], "config", {})[0].action == "keep"
assert log_arista_eos.GRAMMAR.decide(["unknown"], "log", {})[0].action == "hide"
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
assert not plugins._ROLES
assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_released_tables_and_shared_stream():
    assert LAYER.strict_layer == "strict-allowlist-1:9a8f0348b60a"
    assert issubclass(arista_eos._Stream, IndentedStream)
    assert arista_eos.TABLES["eos_local_statements"] is INDENTED["eos_local_statements"]


def test_indentation_and_opaque_block_boundaries():
    lines = [
        "interface Ethernet1", "   description valid", "  description wrong", "   description nested",
        "banner motd", " EOF", "hostname inside", "EOF",
        "comment", "hostname hidden", "   EOF", "hostname outside", "end",
    ]
    result = LAYER.project(EOS, "config", "\n".join(lines))
    marker = markers.EOS_MARKER
    assert result.refused is None
    assert result.text.splitlines() == [
        *lines[:2], " " + marker, " " + marker, *([marker] * 7), *lines[-2:],
    ]


@pytest.mark.parametrize(("lines", "reason"), [
    (["banner login", " EOF", "end"], "stream-incomplete"),
    (["hostname leaf", "   end"], "stream-incomplete"),
    (["end", "hostname extra"], "data-after-end"),
])
def test_stream_refusal_hides_every_line(lines, reason):
    assert arista_eos.GRAMMAR.decide(lines, "config", {}) == Refusal(reason)
    result = LAYER.project(EOS, "config", "\n".join(lines))
    assert result.refused == reason
    assert result.text.splitlines() == [markers.marker_line(EOS, line) for line in lines]


def test_log_requires_a_known_event_and_a_complete_body_match():
    header = "Nov  8 22:12:52 leaf1 Lag: %LAG-5-MEMBER_REMOVED: "
    unknown = header.replace("MEMBER_REMOVED", "OTHER")
    body = "Interface Ethernet6 has left Port-Channel1"
    text = "\n".join([header + body, header + body + " extra", unknown + body, "continuation"])
    result = LAYER.project(EOS, "log", text)
    assert result.refused is None
    assert result.text.splitlines() == [
        header + body, header + markers.LOG_BODY, unknown + markers.LOG_BODY, markers.LOG_BODY,
    ]


@pytest.mark.parametrize("kind", ["config", "log"])
def test_grammar_error_never_returns_input(monkeypatch, kind):
    def fail(lines, kind, meta):
        raise RuntimeError(lines[0])

    monkeypatch.setattr(LAYER.grammar(EOS, kind), "decide", fail)
    result = LAYER.project(EOS, kind, "hostname withheld\r\nend\n")
    assert result.refused == "grammar-error"
    assert result.text == markers.EOS_MARKER + "\r\n" + markers.EOS_MARKER + "\n"
