"""Text redaction in the proxy keeps the label and drops only the secret."""

from __future__ import annotations

from netops_helper.proxy_sanitize import sanitize_object, sanitize_text


def test_a_shadow_hash_is_hidden_and_the_account_name_kept() -> None:
    text = "root:$6$salt$hashvalue-x:19000:0:99999:7:::\nbob:!locked-hash:19001::\n"
    cleaned = sanitize_text(text)
    assert "hashvalue-x" not in cleaned and "locked-hash" not in cleaned
    # The scheme and the salt of a crypt hash stay, only the hash value is hidden.
    assert "root:$6$salt$<REDACTED>:19000:" in cleaned
    assert "bob:<REDACTED>:19001:" in cleaned
    # A grep listing is no account line.
    listing = "/etc/rsyslog.d/60-remote.conf:*.* @@192.0.2.50:514\n"
    assert sanitize_text(listing) == listing


def test_a_cisco_secret_is_hidden_and_its_command_kept() -> None:
    text = "enable secret 5 $1$abcd$cisco-hash-x\n password 7 0822455D0A16FF\n"
    cleaned = sanitize_text(text)
    assert "cisco-hash-x" not in cleaned and "0822455D0A16FF" not in cleaned
    assert "enable secret 5 <REDACTED>" in cleaned
    assert " password 7 <REDACTED>" in cleaned


def test_a_labelled_secret_field_keeps_the_label_and_drops_the_value() -> None:
    text = 'login ok, password: hunter2-value, "token"="tok-value-x"}'
    cleaned = sanitize_text(text)
    assert "hunter2-value" not in cleaned and "tok-value-x" not in cleaned
    assert 'password: "<REDACTED>"' in cleaned
    assert '"token"="<REDACTED>"' in cleaned
    assert cleaned.startswith("login ok, ")


# Secret classes (docs/security/secret-classes.md): `community` is a secret only in SNMP syntax. The two tests below
# kill both mutations of the community rules: one that lets an SNMP community through, one that hides a BGP community.

SNMP_COMMUNITY_TEXTS = (
    "snmp community snmp-secret-x",
    "SNMP community string is: snmp-secret-x",
    "community string configured: snmp-secret-x",
)
BGP_COMMUNITY_TEXTS = (
    "  Community: 65000:100 no-export",
    "      Extcommunity: RT:65000:20 ENCAP:8",
    "BGP community entries 2/80, BGP clusterlist entries 0/0",
    "Community list: 65000:100",
)


def _snmp_community_hidden() -> bool:
    return all("snmp-secret-x" not in sanitize_text(text) for text in SNMP_COMMUNITY_TEXTS) and all(
        sanitize_object(document) == {**document, "community": "<REDACTED>"} for document in (
            {"snmp": {"version": "v2c"}, "community": "snmp-secret-x"}, {"name": "snmp", "community": "snmp-secret-x"}))


def _bgp_community_kept() -> bool:
    document = {"prefix": "198.51.100.0/24", "community": "65000:100 no-export"}
    return all(sanitize_text(text) == text for text in BGP_COMMUNITY_TEXTS) and sanitize_object(document) == document


def test_an_snmp_community_is_hidden() -> None:
    assert _snmp_community_hidden()


def test_a_bgp_community_is_kept() -> None:
    assert _bgp_community_kept()


def test_both_community_mutations_are_killed(monkeypatch) -> None:
    from netops_helper import proxy_sanitize
    import re
    # Mutation 1: the SNMP community rule and keys removed (an SNMP community passes).
    monkeypatch.setattr(proxy_sanitize, "LABELED_COMMUNITY", re.compile(r"(?!)(x)(x)"))
    monkeypatch.setattr(proxy_sanitize, "_community_key", lambda name: False)
    monkeypatch.setattr(proxy_sanitize, "_SNMP_COMMUNITY_KEY", re.compile(r"(?!)"))
    assert not _snmp_community_hidden()
    monkeypatch.undo()
    # Mutation 2: the 1.0.17 rule, any word community and any key community (a BGP community is hidden).
    monkeypatch.setattr(proxy_sanitize, "LABELED_COMMUNITY", re.compile(
        r"""(?ix)(\b(?:snmp\s+)?community(?:\s+string\s+(?:configured|is)\s*[:=]\s*|\s+(?:configured|is)\s*[:=]\s*"""
        r"""|[ \t]*[:=][ \t]*|[ \t]+))("(?:[^"\\]|\\.)*"|\S+)"""))
    monkeypatch.setattr(proxy_sanitize, "_snmp_object", lambda item: True)
    assert not _bgp_community_kept()
    monkeypatch.undo()
    assert _snmp_community_hidden() and _bgp_community_kept()
