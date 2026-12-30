"""Cross-platform credential rules in the shared classifier and both output paths."""
from hashlib import sha256

import pytest

from netops import redaction as gateway
from netops_core import credential_attributes as attributes, registry
from netops_core.api import Family
from netops_core.disclosure import classes, redaction as core


PROBE = "SyntheticProbe"
MASK = "<REDACTED>"


def test_ordered_class_patterns():
    # Fingerprint includes every original name, expression and flag in first-match order.
    rows = [(name, rule, pattern.pattern, pattern.flags) for name, rule, pattern in classes._CLASS_RULES]
    assert sha256(repr(rows).encode()).hexdigest() == "15bdfa4dc81f2be9439b28174de3800cde4d8a73311bb4555b8ffc41d9e2b3b8"


@pytest.mark.parametrize("prefix, name, rule", [
    ("SK_ai: ", "ipsec-sa-key", "fortios-sk"),
    ("key=32", "ipsec-sa-key", "fortios-key="),
    ("auth-trunc hmac(sha256) 0x", "ipsec-sa-key", "linux-xfrm"),
    ("Authentication Pass Phrase = ", "snmp-v3-key", "ruckus-phrase"),
    ("RO Community = ", "snmp-community", "ruckus-community"),
    ("auth(p) secret: ", "aaa-shared-secret", "zoneflex-radius"),
    ("Accounting secret = ", "aaa-shared-secret", "ruckus-radius"),
    ('Key 1: 64-bit hex "', "psk", "zoneflex-wep-key"),
    ("WEP Key = ", "psk", "ruckus-key"),
    ("Dynamic PSK = ", "psk", "preshared"),
    ("configure snmp add community readonly ", "snmp-community", "exos-snmp-community"),
    ("configure snmpv3 add community idx name ", "snmp-community", "exos-snmpv3-community"),
    ("configure account operator encrypted ", "password-hash", "exos-account"),
    ("configure account operator ", "password-hash", "exos-account-clear"),
    ("configure account operator password ", "password-hash", "password-label"),
    ("set system license keys key ", "credential-attribute", "attribute-name"),
    ("set key ENC ", "password-hash", "enc"),
    ("set secret ENC ", "password-hash", "enc"),
    ("snmp-server community ", "snmp-community", "snmp-server-community"),
])
def test_first_match_even_inside_another_output(prefix, name, rule):
    line = prefix + PROBE
    assert classes.classify(prefix, PROBE, line=line) == classes.Verdict("secret", name, rule)
    embedded = "show running-config\n" + line + "\nend"
    start = embedded.index(PROBE)
    assert all(classes.secret_at(embedded, i) for i in range(start, start + len(PROBE)))


@pytest.mark.parametrize("prefix, value, suffix", [
    ("configure account operator ", "password-policy", " min-length 8"),
    ("configure account operator ", "encrypted", " " + PROBE),
    ("configure account operator ", "password", " " + PROBE),
    ("set key ", "column", ""),
    ("set vlans ENC ", "vlan-id", " 30"),
    ("address ENC ", "192.0.2.5/32", ""),
    ('set description "ENC ', "uplink", '"'),
    ("set community ", "65000:1", ""),
])
def test_non_values(prefix, value, suffix):
    line = prefix + value + suffix
    assert classes.classify(prefix, value, line=line).verdict != "secret"
    assert not classes.secret_at(line, len(prefix))


def test_nested_section_boundaries():
    text = ("end\r\nconfig SYSTEM   snmp community\r\n config child\r\n  set name inner\r\n end\r\n"
            " set community outer\r\nend\r\nconfig system snmp user\n set name public\nend\n set community outside")
    for word, hidden in (("inner", True), ("outer", True), ("public", False), ("outside", False)):
        assert classes.secret_at(text, text.index(word)) is hidden
    assert classes.classify(" set community ", "65000:1", section="system snmp") == classes.Verdict(
        "secret", "snmp-community", "snmp-set-community")


@pytest.mark.parametrize("platform, prefix, suffix, name", [
    ("fortios", "set ddns-key ENC ", "", "ddns-key"),
    ("fortiadc", "  set client-secret ", " second", "client-secret"),
    (None, 'config system global\r\n  set ddns-key ENC "', '"\r\nend', "ddns-key"),
    (None, "set system license keys key '", "' ## SECRET-DATA", "key"),
    ("junos", '  set system license keys key "', '" ## SECRET-DATA', "key"),
    (None, "  set ddns-key ", "", None),
    ("ios", "config system global\n  set ddns-key ", "", None),
    ("fortios", "  set key ", "", None),
    ("fortios", '  set ddns-key "', "", None),
    ("junos", "set authentication-order [ password ", " ]", None),
])
def test_audit_and_mask_use_the_same_attribute(platform, prefix, suffix, name):
    text = prefix + PROBE + suffix
    last = prefix.split("\n")[-1]
    expected = [(prefix.count("\n") + 1, name, len(last.rstrip("\"'")))] if name else []
    assert attributes.hits(text, platform=platform) == expected
    masked, count = attributes.mask_credential_attributes(text, lambda: MASK, platform=platform)
    assert count == len(expected)
    assert masked == (prefix + MASK + suffix.removeprefix(" second") if name else text)
    assert attributes.mask_credential_attributes(masked, lambda: MASK, platform=platform) == (masked, 0)
    assert not attributes.hits(masked, platform=platform)


@pytest.mark.parametrize("module", [core, gateway])
def test_both_redactors_mask_only_the_value(module):
    prefix = "configure snmp add community readonly hex "
    line = prefix + '"' + PROBE + '"'
    assert module.common_secret_form_redaction_spans(line, module.SNMP_COMMUNITY_VALUE) == [
        (0, len(line), len(prefix) + 1, len(line) - 1)]
    public = ["passphrase-mode = visible", "set community 65000:1"]
    data = {"platform": "ios", "output": [line, "passphrase = " + PROBE, *public]}
    cleaned, paths = module.redact(data)
    assert list(cleaned) == list(data)
    assert cleaned["output"] == [prefix + '"[REDACTED]"', "passphrase = [REDACTED]", *public]
    assert paths == [["output", "0"], ["output", "1"]]
    assert module.redact(cleaned) == (cleaned, [])


def test_malformed_fields_and_mask_failure():
    for field in (None, [], "", 0):
        assert not attributes.attribute_masked(field, [PROBE], fortinet=True)

    def fail():
        raise ValueError("mask failure")

    with pytest.raises(ValueError, match="mask failure"):
        attributes.mask_set_line("set ddns-key " + PROBE, fail, platform="fortios")
    line = "set ddns-key ENC"
    assert attributes.mask_set_line(line, fail, platform="fortios") == (line, 0)


def test_legacy_forwarding_and_plugin_predicates():
    ft = registry.layer(Family.FORTINET, "disclosure.class_rules")
    steps = registry.layer(Family.FORTINET, "disclosure.credential_steps")
    assert classes.FORTINET_SNMP_SECTION.match("system snmp").re is ft.FORTINET_SNMP_SECTION
    assert ft.snmp_section("switch-controller snmp-community")
    assert not ft.snmp_section("system global")
    assert attributes.forti_context("  config system global") is steps.forti_context("  config system global") is True
    assert not steps.forti_context("  set key column")
    assert not attributes.attribute_masked("key", [PROBE], fortinet=True)
    assert attributes.attribute_masked("key", [PROBE])


@pytest.mark.parametrize("family, key", [
    (Family.FORTINET, "disclosure.class_rules"),
    (Family.EXTREME, "disclosure.secret_syntax_exos"),
    (Family.LINUX, "disclosure.class_rules"),
    (Family.RUCKUS, "disclosure.class_rules"),
])
def test_missing_layer_cannot_cache_incomplete_rules(monkeypatch, family, key):
    original = registry.layer

    def lookup(selected, name):
        if (selected, name) == (family, key):
            raise KeyError((selected, name))
        return original(selected, name)

    classes._rules.cache_clear()
    monkeypatch.setattr(registry, "layer", lookup)
    with pytest.raises(KeyError) as error:
        classes._rules()
    assert error.value.args == ((family, key),)
    assert not classes._rules.cache_info().currsize
