"""Shared masking rules and strict grammar order for Arista and Juniper."""

import subprocess
import sys

import pytest

from netops_core import credential_attributes as attributes, registry, secret_classes
from netops_core.api import Family
from netops_core.disclosure import classes, secret_syntax_indented as indented
from netops_core.disclosure_strict import markers, projection
from netops_core.plugins.ar.disclosure import kmask as eos, marker_rules as eos_markers
from netops_core.plugins.ar.disclosure.disclosure_strict.grammars import arista_eos, log_arista_eos
from netops_core.plugins.cs.disclosure import kmask as cisco
from netops_core.plugins.ju.disclosure import kmask as junos, marker_rules as junos_markers
from netops_core.plugins.ju.disclosure.disclosure_strict.grammars import junos as config_junos, log_junos


@pytest.mark.parametrize(("family", "probe"), [
    ("ar", "assert kmask.macsec_context('macsec-key', 'mac security')"),
    ("ju", "assert kmask.mask_junos_leaf('key 1;', str) == ('key 1;', 0)"),
])
def test_direct_import_without_registration(family, probe):
    script = f"""
import sys
from netops_core.plugins.{family}.disclosure import kmask
from netops_core import plugins
{probe}
assert not plugins._ROLES and 'PACKAGES' not in vars(plugins) and 'PLUGINS' not in vars(plugins)
assert not {{'netops_admin', 'netops_helper', 'netops_auditor'}}.intersection(sys.modules)
assert all(m.split('.')[2] == '{family}' for m in sys.modules if m.startswith('netops_core.plugins.'))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def layers(monkeypatch):
    modules = {
        (Family.ARISTA, "disclosure.marker_rules"): eos_markers,
        (Family.JUNIPER, "disclosure.marker_rules"): junos_markers,
        (Family.ARISTA, "disclosure.kmask"): eos,
        (Family.CISCO, "disclosure.kmask"): cisco,
        (Family.JUNIPER, "disclosure.kmask"): junos,
        (Family.ARISTA, "disclosure.disclosure_strict.grammars.arista_eos"): arista_eos,
        (Family.JUNIPER, "disclosure.disclosure_strict.grammars.junos"): config_junos,
        (Family.ARISTA, "disclosure.disclosure_strict.grammars.log_arista_eos"): log_arista_eos,
        (Family.JUNIPER, "disclosure.disclosure_strict.grammars.log_junos"): log_junos,
    }
    original = registry.layer
    for key, module in modules.items():
        assert original(*key) is module

    def lookup(family, name):
        if family in (Family.ARISTA, Family.JUNIPER, Family.CISCO) and (family, name) not in modules:
            raise KeyError((family, name))
        return original(family, name)

    monkeypatch.setattr(registry, "layer", lookup)
    caches = (classes._rules, indented._rules, projection.default_layer)
    for cached in caches:
        cached.cache_clear()
    yield modules
    for cached in caches:
        cached.cache_clear()


def test_word_positions_and_quoted_leaf(layers):
    words = attributes._words('system license keys key "synthetic value" ## SECRET-DATA')
    assert junos.set_attribute(words) == (words[:-2], "key", 4)
    for rest in ("single", "## SECRET-DATA", "key [ a b ]", "key {", "key a ;"):
        assert junos.set_attribute(attributes._words(rest)) is None
    line = '+    inactive: key "synthetic value"; ## SECRET-DATA'
    assert junos.mask_junos_leaf(line, lambda: "<M>") == (line.replace("synthetic value", "<M>"), 1)
    assert junos.mask_junos_leaf("key 1;", str) == ("key 1;", 0)


def test_platform_free_set_and_fortinet_context(layers):
    line = 'set system license keys key "synthetic value" ## SECRET-DATA'
    expected = line.replace("synthetic value", "<REDACTED>")

    def mask():
        return "<REDACTED>"

    assert attributes.mask_set_line(line, mask) == (expected, 1)
    assert attributes.hits(line) == [(1, "key", line.index('"'))]
    assert attributes.mask_set_line(expected, mask) == (expected, 0)
    assert attributes.mask_set_line("  " + line, mask) == ("  " + line, 0)
    assert attributes.mask_set_line("  " + line, mask, platform="junos") == ("  " + expected, 1)
    forti = 'config system global\n    set ddns-key "synthetic value"\nend'
    assert attributes.mask_credential_attributes(forti, mask) == (forti.replace("synthetic value", mask()), 1)


def test_hierarchical_community_offsets_and_context(layers):
    quoted = '"synthetic value"'
    text = "snmp { /* } */ group { # ignore {\n community " + quoted + " { } } }\ncommunity other { }"
    start = text.index(quoted)
    end = start + len(quoted)
    assert list(junos.junos_snmp_communities(text)) == [(start, end)]
    assert all(classes.secret_at(text, i) for i in range(start, end))
    assert junos.snmp_verdict(text, start - 1) is None
    assert junos.snmp_verdict(text, end) is None
    assert not classes.secret_at(text, text.index("other"))
    line = "snmp { community " + quoted + " { } }"
    assert classes.classify("snmp { community ", quoted, line=line).rule == "junos-community"
    assert classes.classify("set snmp community ", "sample").rule == "junos-community"
    assert classes.classify("set snmp v3 usm privacy-key ", "sample").rule == "junos-usm"
    assert classes.classify("community ", "65000:1").verdict != "secret"


@pytest.mark.parametrize("dialect", ["ios", "nxos", "eos"])
def test_protocol_precedence_and_ios_extent(layers, dialect):
    line = "key 0A1B 8a sample extra"
    assert indented.command_spans(line, dialect) == ([(4, len(line))] if dialect == "ios" else [(12, 18)])
    line = "isis authentication key 8a sample level-1"
    start = line.index("sample")
    assert indented.command_spans(line, dialect) == [(start, start + 6)]
    assert classes.classify("key 0A1B 8a ", "sample", section="mac security").rule == "macsec-key"
    assert classes.classify("key 0A1B 8a ", "sample").rule != "macsec-key"
    assert secret_classes is classes
    assert len(classes._POSITIONAL_TYPE_RULES) == 10
    labels = [label for label, _, _ in indented._RULES]
    assert labels.index("macsec-key") + 1 == labels.index("key")
    assert labels.index("isis-key") + 1 == labels.index("ikev2-psk")


def test_missing_rules_cannot_yield_a_partial_table(layers):
    arista = layers.pop((Family.ARISTA, "disclosure.kmask"))
    with pytest.raises(KeyError):
        indented.mask_command("key 0A1B 8a sample", "nxos")
    with pytest.raises(KeyError):
        classes.classify("key 0A1B 8a ", "sample", section="mac security")
    assert not classes._rules.cache_info().currsize
    assert not indented._rules.cache_info().currsize
    layers[Family.ARISTA, "disclosure.kmask"] = arista
    del layers[Family.CISCO, "disclosure.kmask"]
    with pytest.raises(KeyError):
        _ = classes._CLASS_RULES
    assert not classes._rules.cache_info().currsize


def test_released_layer_identity_order_and_provenance(layers):
    grammars = projection.default_grammars()
    ios, nxos, log_ios, log_nxos = cisco.grammars()
    for i, grammar in ((0, ios), (1, nxos), (7, log_ios), (8, log_nxos),
                       (2, arista_eos.GRAMMAR), (4, config_junos.JUNOS),
                       (9, log_arista_eos.GRAMMAR), (10, log_junos.GRAMMAR)):
        assert grammars[i] is grammar
        assert sum(item is grammar for item in grammars) == 1
    layer = projection.default_layer()
    assert projection.default_layer() is layer
    assert layer.strict_layer == "strict-allowlist-1:ddd506aa88f0"
    assert layer.grammar("cisco_ios", "config") is grammars[0]
    assert layer.grammar("cisco_nxos", "config") is grammars[1]
    result = layer.project("juniper_junos", "config", "set version 1\nset system login message hidden")
    assert result.text == "set version 1\n" + markers.JUNOS_MARKER
    assert [origin.kind for origin in result.provenance] == ["same", "marker"]
    assert layer.project("juniper_junos", "config", result.text).text == result.text
    assert "hidden" not in layer.project("unknown", "config", "hidden").text


def test_mandatory_grammar_failure_never_returns_input(layers, monkeypatch):
    key = Family.ARISTA, "disclosure.disclosure_strict.grammars.arista_eos"
    grammar = layers.pop(key)
    with pytest.raises(KeyError) as error:
        projection.project("arista_eos", "config", "hostname withheld\nend")
    assert error.value.args == (key,)
    layers[key] = grammar

    def fail(lines, kind, meta):
        raise RuntimeError

    monkeypatch.setattr(grammar.GRAMMAR, "decide", fail)
    result = projection.project("arista_eos", "config", "hostname withheld\nend")
    assert result.refused == "grammar-error"
    assert result.text == markers.EOS_MARKER + "\n" + markers.EOS_MARKER
