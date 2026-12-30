"""Embedded configuration has the same credential boundaries with or without a Fortinet role."""
from functools import cache
from types import SimpleNamespace

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_core.disclosure import embedded_credentials, sanitize_rules


@pytest.fixture(params=["fortios", "junos"])
def helper(request, monkeypatch):
    from netops_helper import plugin_host, sanitize

    # Start with an empty rule cache in each case and leave the caller's cache untouched.
    monkeypatch.setattr(sanitize, "_forti_rule", cache(sanitize._forti_rule.__wrapped__))
    if request.param == "junos":
        monkeypatch.setattr(plugin_host, "registry", lambda: SimpleNamespace(systems={"junos"}))
        monkeypatch.setattr(plugin_host, "capability", lambda *a, **kw: pytest.fail("unexpected role lookup"))
    return sanitize


def test_compatibility_names_refer_to_the_registered_rules():
    rules = registry.layer(Family.FORTINET, "disclosure.sanitize")
    assert rules.SnmpSections.__module__ == rules._forti_enc.__module__ == rules.__name__
    for name in ("FORTI_ENC", "_forti_enc", "_replace_forti_enc", "_wtp_128_length_password_capability", "SnmpSections"):
        assert getattr(embedded_credentials, name) is getattr(rules, name)


@pytest.mark.parametrize("text, expected", [
    ("set data ENC demo\r\nnext", "set data ENC <REDACTED>\r\nnext"),
    ("set data ENC\nprobe tail", "set data ENC\n<REDACTED> tail"),
    ("set key ENC demo suffix", "set key ENC <REDACTED> suffix"),
    ("set data ENC SyntheticProbe suffix", "set data ENC <REDACTED> suffix"),
    (r'{"text":"ENC demo\nnext","id":7}', r'{"text":"ENC <REDACTED>\nnext","id":7}'),
    (r'["ENC\tprobe","next"]', r'["ENC\t<REDACTED>","next"]'),
    (r'{"text":"ENC \nprobe"}', r'{"text":"ENC \n<REDACTED>"}'),
    ('{"text":"ENC "}', '{"text":"ENC "}'),
    ("address ENC 2001:db8::1", "address ENC 2001:db8::1"),
])
def test_enc_preserves_separators_and_following_fields(helper, text, expected):
    pattern = helper._forti_enc_pattern()
    assert pattern.sub(helper._replace_forti_enc, text) == expected
    assert pattern.sub(helper._replace_forti_enc, expected) == expected


def test_capability_is_only_exempt_on_its_own_line(helper):
    status = " 128-length passwd : enabled\r\n"
    text = status + "128-length passwd: probe\nother 128-length passwd: enabled"
    expected = status + "128-length passwd: <REDACTED>\nother 128-length passwd: <REDACTED>"
    assert sanitize_rules.ASSIGNED_BARE_SECRET.sub(helper._replace_bare, text) == expected


@pytest.mark.parametrize("outer, inner", [
    ("switch-controller managed-switch", "snmp-community"),
    ("wireless-controller snmp", "community"),
])
def test_nested_sections_keep_exact_ranges_and_reset_per_text(helper, outer, inner):
    value = '"synthetic probe"'
    community = "65000:123"
    text = (f"end\r\nconfig {outer}\r\n set name public\r\n config {inner}\r\n  set name {value}\r\n"
            f"  config child\r\n   set community {community}\r\n  end\r\n end\r\nend\r\n"
            f"set name public\r\nset community {community}\r\n")
    first, second = text.index(value), text.index(community)
    assert helper._snmp_spans(text) == [(first, first + len(value), None),
                                        (second, second + len(community), "community")]
    assert helper._snmp_spans("config system snmp community\n") == []
    assert helper._snmp_spans("set name public\n") == []


def test_embedded_values_in_a_mixed_response(helper):
    facts = 'set vlans ENC vlan-id 30\naddress ENC 192.0.2.5/32\nset description "ENC uplink"\n'
    text = facts + "set data ENC probe\nconfig system snmp community\n set name synthetic\nend\nset name public"
    expected = (facts + "set data ENC <REDACTED>\nconfig system snmp community\n"
                " set name <REDACTED:credential#1>\nend\nset name public")
    for redact in (helper.redact, helper.redact_response):
        assert redact(text) == expected
        assert redact(expected) == expected
    with pytest.raises(ValueError, match="redacted output exceeds the explicit limit"):
        helper.redact(text, limit=len(expected) - 1)
