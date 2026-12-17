"""The Core home of the Helper redaction rules (1.0.24): the results are those pinned from H/sanitize of 1.0.23.

The expectations in fixtures/sanitize_rules/pins.json were taken from the original functions over the same inputs;
this test does not import the original role module. The HTTP pins carry the 1.0.24 security fix of the original
(fail-closed masking of Authorization and Cookie values), which the original and Core share.
"""
import ast
import json
from pathlib import Path

import pytest

from netops_core.disclosure import sanitize_rules as rules
from netops_core.disclosure.spans import Marked
from netops_core.plugins.ft.disclosure import sanitize as forti
from sanitize_pin_ops import encode, new_ns, run
from sanitize_protocol_cases import PROTOCOL_CASES

PINS = json.loads((Path(__file__).parent / "fixtures" / "sanitize_rules" / "pins.json").read_text(encoding="utf-8"))
PINS["cases"].extend(PROTOCOL_CASES)
NS = new_ns()
SRC = Path(__file__).resolve().parents[1] / "src" / "netops_core"
GROUPS = sorted({case["group"] for case in PINS["cases"]})


@pytest.mark.parametrize("group", GROUPS)
def test_results_equal_the_pinned_results_of_1_0_23(group):
    cases = [case for case in PINS["cases"] if case["group"] == group]
    assert cases
    bad = [(case["op"], case["args"], run(case["op"], case["args"], NS), case["out"])
           for case in cases if run(case["op"], case["args"], NS) != case["out"]]
    assert bad == []


@pytest.mark.parametrize("name", sorted(PINS["constants"]))
def test_constants_equal_the_pinned_constants_of_1_0_23(name):
    assert encode(getattr(NS, name)) == PINS["constants"][name]


# The text argument of an operation whose result is the changed text (other operations return spans, flags or
# matches): its index in the arguments of the operation, for "call" by the called function.
TEXT_ARGUMENT = {"sub": 2, "mask": 0, "log_secrets": 0, "forti_log": 1}
CALL_TEXT_ARGUMENT = {"_http_credentials": 1, "strip_terminal_controls": 1, "_assigned": 3}


def _text(item):
    if isinstance(item, dict) and "marked" in item:
        return item["marked"]
    return item if isinstance(item, str) else None


def _before_after(case):
    """(input text, pinned output text) of a text operation, else None."""
    args = case["args"]
    index = CALL_TEXT_ARGUMENT.get(args[0]) if case["op"] == "call" else TEXT_ARGUMENT.get(case["op"])
    if index is None or index >= len(args):
        return None
    before, after = _text(args[index]), _text(case["out"])
    return None if before is None or after is None else (before, after)


def _masks(before, after):
    return after != before and after.count("<REDACTED") + after.count("<PRIVATE-KEY") > (
        before.count("<REDACTED") + before.count("<PRIVATE-KEY"))


PAIRS = [(case["group"], *pair) for case in PINS["cases"] if (pair := _before_after(case)) is not None]


@pytest.mark.parametrize("group", ("assigned", "cli", "forti_enc", "forti_log", "http", "log_secrets", "mask", "pem"))
def test_the_pins_of_a_masking_group_mask_values(group):
    masked = [(before, after) for name, before, after in PAIRS if name == group and _masks(before, after)]
    assert masked, group


@pytest.mark.parametrize("group", ("assigned", "cli", "forti_enc", "forti_log", "http", "mask", "terminal"))
def test_the_pins_of_a_group_keep_texts_without_a_secret(group):
    assert any(before == after for name, before, after in PAIRS if name == group), group


def test_the_pins_change_texts_and_keep_the_facts():
    assert sum(_masks(before, after) for _, before, after in PAIRS) > 150
    assert sum(before != after for group, before, after in PAIRS if group == "terminal") >= 10
    # The facts next to the secrets stay wherever the input has them.
    # HTTP (fail closed, 1.0.24): Authorization keeps its scheme, Set-Cookie its standard attributes at the end;
    # parameters (realm, nonce) and cookie names are masked with the credential.
    facts = {"http": ("Path=/; HttpOnly", "Authorization: Bearer ", "Authorization: OAuth ", "&other=1",
                      "example.test/path"),
             "cli": ("65000:100 no-export", "65000:200 additive"),
             "forti_log": ("set hostname fw1",)}
    for group, before, after in PAIRS:
        for fact in facts.get(group, ()):
            if fact in before:
                assert fact in after, (group, fact, before, after)


SYNTHETIC_HTTP = (
    ('Set-Cookie: sid="synthcookie1"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly"),
    ('Cookie: sid="synthcookie2"; theme=dark', "Cookie: <REDACTED>"),
    ('{"h": "Set-Cookie: sid=\\"synthcookie3\\"; Path=/"}', '{"h": "Set-Cookie: <REDACTED>; Path=/"}'),
    ('Authorization: OAuth oauth_consumer_key="client", oauth_token="synthtok5", oauth_signature="synthsig3", '
     'oauth_nonce="n1"', "Authorization: OAuth <REDACTED>"),
    ('Authorization: Digest username="reader", realm="r", nonce="n1", uri="/x", response="synthresp4", opaque="o1"',
     "Authorization: Digest <REDACTED>"),
    ("authorization: Digest username=reader, nc=00000001, response=synthresp6", "authorization: Digest <REDACTED>"),
    ("Authorization: Bearer synthA1 and Proxy-Authorization: Basic synthB2 tail", "Authorization: Bearer <REDACTED>"),
)


@pytest.mark.parametrize(("text", "expected"), SYNTHETIC_HTTP)
def test_quoted_cookie_values_and_authorization_parameters_are_masked(text, expected):
    assert rules._http_credentials(text) == expected
    assert rules._http_credentials(expected) == expected


# Cookie and Authorization grammar (RFC 6265, RFC 7616/8187, RFC 6750): an apostrophe inside a cookie
# value, blanks around `=`, the quote around a JSON or shell field, an extended Digest parameter, a parameter list that
# does not parse, a Bearer token that reads like the next header. Fail closed (1.0.24): the whole value after the
# scheme (Cookie: the whole value) is one marker. Synthetic values only.
HTTP_GRAMMAR = (
    ("Cookie: pref=O'Brien; sid=synthck01", "Cookie: <REDACTED>"),
    ('Cookie: pref=O\'Reilly; sid="synthck02"', "Cookie: <REDACTED>"),
    ('Set-Cookie: sid= "synthck03"; Path=/', "Set-Cookie: <REDACTED>; Path=/"),
    ('Set-Cookie: sid = "synthck04"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly"),
    ('{"h": "Cookie: pref=O\'Brien; sid=synthck05", "n": 1}', '{"h": "Cookie: <REDACTED>", "n": 1}'),
    # An apostrophe never ends a value: the shell quote and what follows it on the line are masked with it.
    ("curl -H 'Cookie: sid=synthck06' https://h.example.test/x", "curl -H 'Cookie: <REDACTED>"),
    ('Authorization: Digest realm="r", username*=UTF-8\'\'J%C3%A1n, response="synthresp7"',
     "Authorization: Digest <REDACTED>"),
    ('Authorization: Digest realm="r", ;bad, response="synthresp8"', "Authorization: Digest <REDACTED>"),
    ("Authorization: Digest username=O'Brien, response=synthresp9", "Authorization: Digest <REDACTED>"),
    ('{"h": "Authorization: Digest realm=\\"r\\", ;bad, response=\\"synthresp10\\"", "n": 1}',
     '{"h": "Authorization: Digest <REDACTED>", "n": 1}'),
    ("Authorization: Bearer Proxy-Authorization=", "Authorization: Bearer <REDACTED>"),
    ("Proxy-Authorization: Bearer Authorization=", "Proxy-Authorization: Bearer <REDACTED>"),
    # An empty value at the end of a JSON string: the closing quote ends the field, it opens no value.
    ('{"h": "x Authorization="}', '{"h": "x Authorization="}'),
)


@pytest.mark.parametrize(("text", "expected"), HTTP_GRAMMAR)
def test_cookie_and_authorization_grammar_masks_the_whole_credential(text, expected):
    assert rules._http_credentials(text) == expected
    assert rules._http_credentials(expected) == expected


# HTTP regression cases use (text, the result of
# _http_credentials, the synthetic secrets). Fail closed: no secret survives, whatever the grammar of the value.
HTTP_REPRODUCTIONS = (
    ('Set-Cookie: sid="synthr1a"; Path=/; HttpOnly', "Set-Cookie: <REDACTED>; Path=/; HttpOnly", ("synthr1a",)),
    ('Cookie: sid="synthr1b"', "Cookie: <REDACTED>", ("synthr1b",)),
    ('Authorization: OAuth oauth_consumer_key="client", oauth_signature="synthr1c"', "Authorization: OAuth <REDACTED>",
     ("synthr1c",)),
    ('Authorization: Digest username="reader", realm="r", nonce="n1", uri="/x", response="synthr1d", opaque="o1"',
     "Authorization: Digest <REDACTED>", ("synthr1d",)),
    ('Cookie: pref=O\'Reilly; sid="synthr2a"', "Cookie: <REDACTED>", ("Reilly", "synthr2a")),
    ('Set-Cookie: sid= "synthr2b"; Path=/', "Set-Cookie: <REDACTED>; Path=/", ("synthr2b",)),
    ('Authorization: Digest realm="r", username*=UTF-8\'\'J%C3%A1n, response="synthr2c"',
     "Authorization: Digest <REDACTED>", ("synthr2c",)),
    ("Authorization: Bearer Proxy-Authorization=", "Authorization: Bearer <REDACTED>", ("Proxy-Authorization=",)),
    ("Cookie: pref=a')b; sid=synthr3a", "Cookie: <REDACTED>", ("synthr3a",)),
    ("Cookie: pref=a']b; sid=synthr3b", "Cookie: <REDACTED>", ("synthr3b",)),
    ("Cookie: pref=a'}b; sid=synthr3c", "Cookie: <REDACTED>", ("synthr3c",)),
    ("Cookie: sid=abc.Cookie:synthr3d; theme=light", "Cookie: <REDACTED>", ("synthr3d", "abc.")),
    ('Authorization: Digest realm="r", authorization=x, response="synthr3e"', "Authorization: Digest <REDACTED>",
     ("synthr3e",)),
    ("Authorization: Bearer Proxy-Authorization= status=200", "Authorization: Bearer <REDACTED>",
     ("Proxy-Authorization=",)),
    ('{"h":"Authorization: Digest realm=\\"r\\", nonce=\\"n\\", response=\\"synthr3f\\"","note":"x, y=z"}',
     '{"h":"Authorization: Digest <REDACTED>","note":"x, y=z"}', ("synthr3f",)),
)


def _http_forms(text):
    """The text, in a shell argument, in a quoted log field and as a JSON string (a valid JSON document)."""
    forms = [text, f"curl -H '{text}' https://h.example.test/x", f'msg="{text}" host=h1', json.dumps({"header": text})]
    if text.startswith("{"):
        forms.append(json.dumps({"log": text, "n": 1}))
    return forms


@pytest.mark.parametrize(("text", "expected", "secrets"), HTTP_REPRODUCTIONS)
def test_every_review_reproduction_is_masked_in_every_form(text, expected, secrets):
    assert rules._http_credentials(text) == expected
    for form in _http_forms(text):
        for result in (rules._http_credentials(form), str(rules._http_credentials(Marked(form, [])))):
            assert not [secret for secret in secrets if secret in result], (form, result)
            assert rules._http_credentials(result) == result
            if form.startswith("{"):
                json.loads(result)


# Where a value ends (fail closed): the line end; in a JSON document the closing quote of the JSON string or an
# escaped line break (an escaped quote is no end); in other text a double quote that closes the field. A double
# quote after `=` opens a quoted value; an apostrophe never ends a value.
HTTP_VALUE_END = (
    ('msg="Authorization: Bearer synthe1 rejected" host="h1"', 'msg="Authorization: Bearer <REDACTED>" host="h1"'),
    ('msg="Authorization: Digest realm="r", response="synthe2"" host="h1"',
     'msg="Authorization: Digest <REDACTED>" host="h1"'),
    ('msg="Authorization: Digest realm=\\"r\\", response=\\"synthe3\\"" host="h1"',
     'msg="Authorization: Digest <REDACTED>" host="h1"'),
    ("x 'Authorization: Bearer synthe4' y", "x 'Authorization: Bearer <REDACTED>"),
    ("Authorization: Bearer synthe5\nCookie: sid=synthe6", "Authorization: Bearer <REDACTED>\nCookie: <REDACTED>"),
    ('{"r": "Authorization: Bearer synthe7\\r\\nX-Site: s1", "a": "Cookie: sid=synthe8"}',
     '{"r": "Authorization: Bearer <REDACTED>\\r\\nX-Site: s1", "a": "Cookie: <REDACTED>"}'),
    ('{"authorization": "Basic synthe9", "Cookie": "sid=synthe10", "n": null}',
     '{"authorization": "Basic <REDACTED>", "Cookie": "<REDACTED>", "n": null}'),
    ('authorization="Basic synthe11" next="n1"', 'authorization="Basic <REDACTED>" next="n1"'),
    ("Authorization: synthe12 for user x", "Authorization: <REDACTED>"),
    ("Authorization: PVEAPIToken=root@pam!t=synthe13", "Authorization: <REDACTED>"),
    ("Authorization: none\nAuthorization: Bearer", "Authorization: none\nAuthorization: Bearer"),
    # A quote right after the label closes an empty value only before a separator, a bracket or the line end with no
    # list going on after it; in doubt the rest of the line is the value.
    ('(msg="x Authorization=") host="h1"', '(msg="x Authorization=") host="h1"'),
    ('msg="x Authorization=", host="h1"', 'msg="x Authorization="<REDACTED>'),
    ('msg="x Authorization=" host="h1"', 'msg="x Authorization="<REDACTED>'),
    # A quote before a list that goes on (`, name=`) does not close the field: an unclosed quoted parameter.
    ('Authorization: Digest u="open, realm="r", response="synthe14"', "Authorization: Digest <REDACTED>"),
    ('msg="Authorization: Digest u="open, realm="r", response=synthe15" host=h1', 'msg="Authorization: Digest <REDACTED>" host=h1'),
)


@pytest.mark.parametrize(("text", "expected"), HTTP_VALUE_END)
def test_the_value_ends_at_the_line_end_or_the_closing_quote_of_its_field(text, expected):
    assert rules._http_credentials(text) == expected
    assert rules._http_credentials(expected) == expected


# The `=` padding of a Basic or Bearer token68 before the quote that closes the field opened before the label opens no
# quoted parameter value: the field stays closed and the next fields stay. One and two `=`. Without a
# field opened before the label, with a list going on after the quote or after another scheme the value runs on.
TOKEN68_PADDING = (
    ('msg="Authorization: Basic dTpwYQ==" status=401 host=h1', 'msg="Authorization: Basic <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Basic dTpwYTE=" status=401 host=h1', 'msg="Authorization: Basic <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer synthP1==" status=401 host=h1',
     'msg="Authorization: Bearer <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer synthP2=" status=401 host=h1',
     'msg="Authorization: Bearer <REDACTED>" status=401 host=h1'),
    ('msg="Authorization: Bearer Proxy-Authorization=" host=h1', 'msg="Authorization: Bearer <REDACTED>" host=h1'),
    ('msg="Authorization: Bearer Proxy-Authorization==" host=h1', 'msg="Authorization: Bearer <REDACTED>" host=h1'),
    ('msg="GET /x Proxy-Authorization: Basic dTpwYQ==") host=h1',
     'msg="GET /x Proxy-Authorization: Basic <REDACTED>") host=h1'),
    ('authorization="Basic dTpwYQ==" next="n1"', 'authorization="Basic <REDACTED>" next="n1"'),
    ('a="x" msg="Authorization: Basic dTpwYQ==" host=h1', 'a="x" msg="Authorization: Basic <REDACTED>" host=h1'),
    ('Authorization: Basic synthP3==" status=401 host=h1', "Authorization: Basic <REDACTED>"),
    ('a="x" Authorization: Basic synthP6==" status=401 host=h1', 'a="x" Authorization: Basic <REDACTED>'),
    ('msg="Authorization: Basic synthP4==", realm=r host=h1', 'msg="Authorization: Basic <REDACTED>'),
    ('msg="Authorization: Digest synthP5==" status=401 host=h1', 'msg="Authorization: Digest <REDACTED>'),
)


@pytest.mark.parametrize(("text", "expected"), TOKEN68_PADDING)
def test_the_padding_of_a_basic_or_bearer_token_does_not_open_a_quoted_value(text, expected):
    assert rules._http_credentials(text) == expected
    assert rules._http_credentials(expected) == expected
    assert str(rules._http_credentials(Marked(text, []))) == expected


# A bearer token ends before the double quote that closes its JSON string or log field, an escaped quote that closes
# a nested string and an escaped line break: a marker an earlier rule left there keeps the quote, the
# JSON document stays valid. A quote inside the token does not end it.
BEARER_TOKEN_END = (
    ('{"h": "Authorization: Bearer <REDACTED>"}', '{"h": "Authorization: Bearer <REDACTED>"}'),
    ('{"h":"Bearer <REDACTED>","n":"public1"}', '{"h":"Bearer <REDACTED>","n":"public1"}'),
    ('{"r": "Bearer <REDACTED>\\r\\nX-Site: s1"}', '{"r": "Bearer <REDACTED>\\r\\nX-Site: s1"}'),
    ('{"log": "{\\"h\\": \\"Bearer <REDACTED>\\"}"}', '{"log": "{\\"h\\": \\"Bearer <REDACTED>\\"}"}'),
    ('msg="Bearer <REDACTED>" host=h1', 'msg="Bearer <REDACTED>" host=h1'),
    ('x Bearer <REDACTED>synthA7"', 'x Bearer <REDACTED>"'),
    ('{"h": "Bearer synthA8"}', '{"h": "Bearer <REDACTED>"}'),
    ('{"h":"Bearer synth\\/A10==","n":1}', '{"h":"Bearer <REDACTED>","n":1}'),
    ('msg="Bearer synthA13==" status=401 host=h1', 'msg="Bearer <REDACTED>" status=401 host=h1'),
    ('x Bearer synth"A14 y', "x Bearer <REDACTED> y"),
    ("Bearer <REDACTED> and bearer synthA9", "Bearer <REDACTED> and bearer <REDACTED>"),
)


def _bearer(text):
    return rules.sub(rules.BEARER_SECRET, lambda match: match.group(1) + "<REDACTED>", text)


@pytest.mark.parametrize(("text", "expected"), BEARER_TOKEN_END)
def test_a_bearer_token_ends_before_the_closing_quote_of_its_value(text, expected):
    assert _bearer(text) == expected
    assert str(_bearer(Marked(text, []))) == expected
    if text.startswith("{"):
        json.loads(_bearer(text))


@pytest.mark.parametrize("scalar", ["401", "true", "false", "null", "-7", "0.25", "-1.2E+3"])
def test_compact_json_after_bearer(scalar):
    document = '{"rows":[["Authorization: Bearer synthA1 and Proxy-Authorization: Basic synthB2 tail",' + scalar + ']]}'
    for text in (document, Marked(document, [])):
        result = _bearer(rules._http_credentials(text))
        assert json.loads(result) == {"rows": [["Authorization: Bearer <REDACTED>", json.loads(scalar)]]}


@pytest.mark.parametrize("suffix", ["SYNTHTAIL42", "401tail]", "trueX,", "FALSE]", "01]", "-2.", "null", "1e+]", "0.5x}"])
def test_invalid_scalar_does_not_end_bearer(suffix):
    assert _bearer('bearer SYNTHHEAD",' + suffix) == "bearer <REDACTED>"


# Set-Cookie: only standard attributes at the very end of the value stay; anything else at the end keeps the whole
# value masked.
SET_COOKIE_ATTRIBUTES = (
    ("Set-Cookie: sid=synthsc1; Path=/; Domain=h.example.test; Max-Age=60; Secure; HttpOnly; SameSite=Lax",
     "Set-Cookie: <REDACTED>; Path=/; Domain=h.example.test; Max-Age=60; Secure; HttpOnly; SameSite=Lax"),
    ("Set-Cookie: sid=synthsc2; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Partitioned",
     "Set-Cookie: <REDACTED>; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Partitioned"),
    ("Set-Cookie: sid=synthsc3; Secure; tok=synthsc4; Path=/", "Set-Cookie: <REDACTED>; Path=/"),
    ("Set-Cookie: sid=synthsc5; Path=/ and Set-Cookie: tok=synthsc6", "Set-Cookie: <REDACTED>"),
    ('Set-Cookie: sid="synthsc7; Secure"', "Set-Cookie: <REDACTED>"),
    ("Set-Cookie: sid=synthsc8; Expires=Wed, 21 Oct 2026 07:28:00 GMT synthsc9", "Set-Cookie: <REDACTED>"),
)


@pytest.mark.parametrize(("text", "expected"), SET_COOKIE_ATTRIBUTES)
def test_set_cookie_keeps_only_standard_attributes_at_the_end(text, expected):
    assert rules._http_credentials(text) == expected
    assert rules._http_credentials(expected) == expected


def test_set_community_is_a_core_rule_and_the_plugin_adds_the_fortinet_sections():
    route_map = "route-map x\n set community 65000:100\n set community synthcomm1\n"
    assert rules.snmp_line_spans(route_map) == [(route_map.index("synthcomm1"), route_map.index("synthcomm1") + 10,
                                                 "community")]
    section = 'config system snmp community\n edit 1\n  set name "synthcomm2"\n  set community 65000:100\n next\nend\n'
    # Without the plugin a `config` section is no context: the `set name` stays, a BGP-shaped value too.
    assert rules.snmp_line_spans(section) == []
    name = section.index('"synthcomm2"')
    bgp = section.index("65000:100")
    assert rules.snmp_line_spans(section, forti.SnmpSections()) == [
        (name, name + len('"synthcomm2"'), None), (bgp, bgp + len("65000:100"), "community")]


def test_core_has_no_linux_file_rules():
    for name in ("WIREGUARD_KEY", "XFRM_KEY", "NTP_KEY_FILE", "RADIUS_CLIENT_SECRET", "_RADIUS_CLIENT_FACT",
                 "_RADIUS_CLIENT_ADDRESS"):
        assert not hasattr(rules, name), name
    assert not hasattr(forti, "snmp_section_spans")


def test_the_rules_import_no_role_and_no_other_plugin():
    for path in (SRC / "disclosure" / "sanitize_rules.py", SRC / "disclosure" / "tracked_spans.py",
                 SRC / "plugins" / "ft" / "disclosure" / "sanitize.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] if not node.level else [""]
            else:
                continue
            for name in names:
                assert not name.startswith(("netops.", "netops_helper", "netops_auditor", "netops_admin")), (path, name)
                assert name == "netops" or not name.startswith("netops_core.plugins.") or "plugins.ft" in name, (path, name)


@pytest.mark.parametrize("prefix", ["", "https://example.org/?"])
@pytest.mark.parametrize("pattern", [rules.ASSIGNED_QUOTED_SECRET, rules.ASSIGNED_BARE_SECRET],
                         ids=["quoted", "bare"])
def test_empty_token_at_the_end_of_a_json_string(prefix, pattern):
    from netops_core.disclosure.redaction import redact

    empty = prefix + "token="
    for source in ([empty], [empty, 1, True, None, "adjacent"], {"text": empty, "count": 2}):
        text = json.dumps(source, separators=(",", ":"))
        assert redact(text)[0] == text
        for raw in (text, Marked(text)):
            assert rules._assigned(pattern, rules._replace_quoted, raw) == text
    assigned = "token=TOKEN_CANARY" if pattern is rules.ASSIGNED_BARE_SECRET else 'token=",TOKEN_CANARY"'
    assert "TOKEN_CANARY" not in rules._assigned(pattern, rules._replace_quoted, assigned)


def test_http_credentials_in_truncated_json():
    text = '["Authorization: Bearer HTTP_INPUT_CANARY"'
    for raw in (text, Marked(text)):
        masked = rules._http_credentials(raw)
        assert "HTTP_INPUT_CANARY" not in masked
        assert "<REDACTED>" in masked
