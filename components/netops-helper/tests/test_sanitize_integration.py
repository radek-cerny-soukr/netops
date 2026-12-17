"""The response redaction of the Helper over the Core chain and the Fortinet plugin."""
import pytest

from netops_core.disclosure import credential_steps, response_chain, response_floor, spans, tracked_spans
from netops import redaction, redaction_spans
from netops_helper import plugin_host, sanitize


def test_marked_and_track_are_one_class_in_the_role_and_the_product_redaction():
    assert redaction_spans.Marked is spans.Marked is sanitize.Marked
    assert sanitize.Track is tracked_spans.Track
    assert sanitize._Origin is response_floor._Origin and sanitize._Floor is response_floor._Floor
    assert sanitize.edits is tracked_spans.edits and sanitize.sub is tracked_spans.sub
    # The tracked copy of the product redaction carries the same classes.
    assert sanitize._tracked_product().__module__.endswith("_tracked_redaction")
    marked = spans.Marked("set community secret1", [(14, 21, "community")])
    assert isinstance(sanitize._mark_snmp("snmp-server community secret1 RO"), spans.Marked)
    assert isinstance(redaction.redact(marked, ())[0], str)


def test_the_credential_step_of_the_dispatcher_is_the_core_step_with_the_fortinet_context():
    text = "config system admin\n    edit a\n        set password hunter2value\n    next\nend\n"
    assert sanitize._credential_attributes is credential_steps.credential_attributes
    masked = sanitize._redact_current(text, ())
    assert "hunter2value" not in masked and "<REDACTED" in masked
    # The Fortinet plugin's own step gives the same text (the context is read from the text before any edit).
    assert plugin_host.plugin_call("credential_steps.forti_credential_attributes", "fortios",
                                   dict(value=credential_steps.redact_labeled_values(text))) == masked


def test_the_snmp_spans_take_a_new_section_context_for_every_text():
    inside = "config system snmp community\n    edit 1\n        set name verysecretname\n    next\nend\n"
    first = sanitize._snmp_spans(inside)
    assert any(value is None and inside[start:end].strip() == "verysecretname" for start, end, value in first)
    # A text that ends inside a section must not leave its section for the next text: the attribute that is secret
    # inside the section (`set name`) is no community range in the text that follows it.
    unterminated = "config system snmp community\n    edit 1\n"
    assert sanitize._snmp_spans(unterminated) == []
    attribute = "    set name verysecretname\n"
    assert sanitize._snmp_spans(attribute) == []
    assert sanitize._snmp_spans(inside) == first


def test_the_layers_are_built_once_and_lazily():
    first = sanitize._layers()
    assert sanitize._layers() is first
    assert isinstance(first, response_chain.Layers)
    text = "snmp-server community Sup3rSecretCommunity RO\n"
    assert first.snmp_spans(text) == sanitize._snmp_spans(text) != []


@pytest.mark.parametrize("text", [
    "snmp-server community Sup3rSecretCommunity RO\n",
    '{"password": "hunter2value", "name": "x"}',
    "Authorization: Bearer abcdefghijklmnop\n",
    "config system snmp community\n    edit 1\n        set name verysecretname\n    next\nend\n",
])
def test_the_response_chain_hides_the_synthetic_secret(text):
    out = sanitize.redact_response(text, ())
    for secret in ("Sup3rSecretCommunity", "hunter2value", "abcdefghijklmnop", "verysecretname"):
        assert secret not in out


def test_the_json_response_stays_valid_json_with_the_public_field_and_the_masked_password():
    import json
    text = json.dumps({"config": "username admin secret 9 $9$abc\nhostname r1", "name": "x"})
    out = sanitize.redact_response(text, ())
    document = json.loads(out)  # a damaged or empty result is not valid JSON
    assert document["name"] == "x"
    assert document["config"] == "username admin secret 9 <REDACTED>\nhostname r1"
    assert "$9$abc" not in out


def test_an_unavailable_fortinet_capability_is_an_error_never_an_unmasked_text(monkeypatch):
    """The SNMP section context comes from the plugin; without it the value of `set name` inside
    `config system snmp community` would pass. The call fails instead (fail-closed)."""
    inside = "config system snmp community\n    edit 1\n        set name verysecretname\n    next\nend\n"

    real = plugin_host.capability
    seen = []
    sanitize._forti_rule.cache_clear()

    def unavailable(name, platform, **context):
        if name != "sanitize.SnmpSections":
            return real(name, platform, **context)
        seen.append(name)
        raise ValueError("unsupported platform: fortios")

    monkeypatch.setattr(plugin_host, "capability", unavailable)
    for check in (lambda: sanitize.redact_response(inside, ()), lambda: sanitize._snmp_spans(inside)):
        seen.clear()
        with pytest.raises(ValueError, match="^unsupported platform: fortios$"):
            check()
        assert seen == ["sanitize.SnmpSections"]


def test_sanitize_import_does_not_resolve_rules():
    import subprocess
    import sys
    subprocess.run([sys.executable, "-B", "-c", """
from netops_helper import plugin_host
seen = []
real = plugin_host.capability
def observe(name, *args, **kwargs):
    seen.append(name)
    return real(name, *args, **kwargs)
plugin_host.capability = observe
from netops_helper import sanitize
assert not seen
assert sanitize.FORTI_ENC
assert "sanitize.FORTI_ENC" in seen
"""], check=True)


def test_the_enc_rule_is_the_plugins_and_asked_when_it_runs_not_when_the_module_loads(monkeypatch):
    import re
    pattern = plugin_host.capability("sanitize.FORTI_ENC", "fortios")
    assert sanitize.FORTI_ENC is pattern and isinstance(pattern, re.Pattern)
    match = pattern.search("set password ENC SGVsbG9Xb3JsZEFiY2Q=")
    assert sanitize._replace_forti_enc(match) == "ENC <REDACTED>"
    assert sanitize._wtp_128_length_password_capability(pattern.search("128-length passwd: ENC xyz")) is False
    out = sanitize.redact_response("config user local\n    set passwd ENC SGVsbG9Xb3JsZEFiY2Q=\n", ())
    assert "SGVsbG9Xb3JsZEFiY2Q" not in out
    sanitize._forti_rule.cache_clear()
    monkeypatch.setattr(plugin_host, "capability", lambda *a, **k: (_ for _ in ()).throw(ValueError("unavailable")))
    with pytest.raises(ValueError):
        sanitize._replace_forti_enc(match)
    sanitize._forti_rule.cache_clear()
