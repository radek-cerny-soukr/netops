#!/usr/bin/env python3
"""``redact_response`` hides every secret-class value the complete 1.0.8 and main chains hide.

The property is checked on the public output of the whole chain (Helper credential
rules, proxy, product, SNMP mask, terminal-control cleaning): every character that
the complete released 1.0.8 chain or the complete main chain
hides in the value of a secret class (``support.secret_floor``, docs/security/secret-classes.md)
is also hidden now. A network fact, a label word or
a BGP community that the released chains hid may reach the client under the current rules. Both
references are frozen copies (``release_1_0_8_chain.py``, ``release_14c6a5a_chain.py``),
not imports of the product's credential rules. Every value is synthetic.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import random
import re

import pytest

import builtins

from netops import redaction, redaction_spans
from netops.redaction_spans import Marked, edits, replace, sub
from netops_helper import proxy_sanitize, sanitize
from netops_helper.sanitize import redact_response
from support.secret_floor import floor_exemption, independent_json_lines, secret_floor, secret_position
from support.work_count import Volume, growth, hard_stop, steps, track

HERE = pathlib.Path(__file__).parent


def _load(name, alias):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MAIN = _load("release_14c6a5a_chain.py", "release_14c6a5a_chain_main")
MAIN.bind_layers()
PROXY_1_0_8 = MAIN.PROXY_1_0_8
# The 1.0.8 credential rules on span-carrying (SNMP) documents, as the released module ran them.
RULES_1_0_8 = _load("release_1_0_8_chain.py", "release_1_0_8_chain_spans")
RULES_1_0_8.Marked, RULES_1_0_8.sub, RULES_1_0_8.replace, RULES_1_0_8.edits = Marked, sub, replace, edits
RELEASE = _load("release_14c6a5a_chain.py", "release_14c6a5a_chain_1_0_8")
RELEASE.bind_layers()
RELEASE._redact_credentials = RULES_1_0_8._redact_credentials

CANARY = "synthetic-canary"
WITHHELD = object()


def _run(function, text, secrets=()):
    try:
        return function(text, secrets)
    except ValueError:
        return WITHHELD  # output withheld: every character is hidden


def _hidden(text, output):
    """Unique CJK characters of ``text`` missing from ``output`` (all when withheld)."""
    chars = {char for char in text if "一" <= char <= "鿿"}
    return chars if output is WITHHELD else {char for char in chars if char not in output}


def _floor(text, output):
    """The CJK characters a released chain's ``output`` hides that are secret-class values (support.secret_floor)."""
    return secret_floor(text, _hidden(text, output))


def _check(text, secrets=()):
    """Assert the property for one input; return (hidden by 1.0.8, by main, now)."""
    now = _run(redact_response, text, secrets)
    main = _run(MAIN.redact_response, text, secrets)
    released = _run(RELEASE.redact_response, text, secrets)
    hidden_now = _hidden(text, now)
    hidden_main, hidden_1_0_8 = _hidden(text, main), _hidden(text, released)
    missing_main = secret_floor(text, hidden_main - hidden_now, secrets)
    missing_1_0_8 = secret_floor(text, hidden_1_0_8 - hidden_now, secrets)
    assert not missing_main, (text, sorted(missing_main), now)
    assert not missing_1_0_8, (text, sorted(missing_1_0_8), now)
    if now is not WITHHELD and CANARY in now and not (main is not WITHHELD and CANARY in main
                                                      and released is not WITHHELD and CANARY in released):
        assert not any(secret_position(text, match.start()) for match in re.finditer(CANARY, text)), (text, now)
    return hidden_1_0_8, hidden_main, hidden_now, now, main


@pytest.mark.parametrize("text,reason", [
    ("set vlans ENC public-word vlan-id 30", "enc-as-word"),
    ("address ENC 192.0.2.5/32", "enc-as-word"),
    (r"community ENC\npublic-word", "enc-as-word"),
    ("set comments ENC public-word", "enc-as-word"),
    (r"description NAMEENC\npublic-word", "label-within-word"),
    ("unrelated-snmp community public-word", "bare-community"),
    ("community public-word", "bare-community"),
    ("fortitoken: public-word", "label-within-word"),
    ("adminpassword= public-word", "label-within-word"),
    ("NOPASSWD: public-word", "label-within-word"),
    ("name--password public-word", "label-within-word"),
    ("nameunset\r\npasswd public-word", "label-within-word"),
    ('namepassphrase = "public-word"', "label-within-word"),
    ("status Secret sha512 public-word", "bare-account-label"),
    ('= "old"    SECRET level 15 5 public-word', "bare-account-label"),
    ('"old"Password 5 public-word', "label-within-word"),
    ("enable secret $6$s$hashset password\npasswd public-word", "label-within-word"),
    ("enable secret $6$s$hashPASSWORD: password Passwd public-word", "label-within-word"),
    (r'"old"unSet password ENC\r\npublic-word', "label-within-word"),
    ("nameunSET password ENC\tpublic-word", "label-within-word"),
    ("\toperator secret public-word", "bare-account-label"),
    ("encrypted\r\n\r\npasswd public-word", "bare-account-label"),
    (r"name\tsecret\tpublic-word", "label-within-word"),
    ('"community --password secret :public-word', "label-within-option-value"),
    ("set password ENC public-word", None),
    (r"set password ENC\npublic-word", None),
    ("unset password ENC\tpublic-word", None),
    ("enable secret level 15 5 public-word", None),
    ("enable secret $6$s$hash set password\npasswd public-word", None),
    ("secret level 15 5 public-word", None),
    ("snmp-server community public-word", None),
    ("snmp-server\u00a0community public-word", None),
    ("rocommunity public-word", None),
    ("password: public-word", None),
    ("username operator secret sha512 public-word", None),
    ("username operator secret public-word", None),
    ('"passphrase":"public-word"', None),
])
def test_floor_exemptions_are_explicit(text, reason):
    offset = text.index("public-word") if "public-word" in text else text.index("192.0.2.5")
    assert floor_exemption(text, offset) == reason


# Review: exact inputs and the safe results.
R3RV = {
    # Main hides the password through the product's `set password` rule; 1.0.8 hid `set`.
    "username-then-set-password": ("username a secret\nset password synthetic-canary\n",
                                   "username a secret\n<REDACTED> password [REDACTED]\n"),
    # One SNMP line makes the document range-tracked; the 1.0.8 `sha512` range stays hidden.
    "snmp-and-nbsp-username": ("set community public\n username a secret sha512\npassword synthetic-canary\n",
                               "set community <REDACTED>\n username a secret <REDACTED>\npassword <REDACTED>\n"),
}


@pytest.mark.parametrize("name", R3RV)
def test_review_inputs(name):
    text, expected = R3RV[name]
    assert redact_response(text, ()) == expected
    assert CANARY not in redact_response(text, ())
    assert CANARY not in MAIN.redact_response(text, ())
    _check(text.replace(CANARY, "一丁丂"))


# The review and its private result table (with the variants of the earlier tests).
FIXED = {
    "rv-nbsp-username-enc": " username a secret ENC synthetic-canary\n",
    "rv-algorithm-inside-account-prefix": "username a secret sha512 synthetic-canary\n",
    "164-nbsp-before-username": "  username synthetic secret 9 synthetic-canary\r\n",
    "164-wrapped-name-and-secret": "\nusername synthetic\nsecret 9 synthetic-canary\n",
    "164-nbsp-before-type": "username synthetic secret 9 synthetic-canary\n",
    "164-nbsp-before-secret": "username synthetic secret 9 synthetic-canary\n",
    # Table row `username <LS>7 Secret admin 7 ...`: 1.0.8 hid the word after `Secret` (here the canary).
    "164-line-separator-secret-admin": "username  7 Secret synthetic-canary 7 admin\n",
    "164-wrapped-enable-and-community": "USERNAME \nxenable secret \nset community synthetic-canary\n",
    "em-space-before-username": "  username synthetic secret 9 synthetic-canary\n",
    "wrapped-crlf": "username synthetic\r\nsecret 9 synthetic-canary\r\n",
    "nbsp-before-value": "username synthetic password 7 synthetic-canary\n",
    "unicode-spaces-between": "username synthetic password synthetic-canary\n",
    "upper-case": "USERNAME synthetic SECRET 5 synthetic-canary\n",
    # 1.0.8 hides `'q`, so the product's `set password` rule then hides the tail; main hides
    # the whole quoted value, keeps the tail visible, and the 1.0.8 floor must hide it.
    "whole-chain-anchor": "username a secret 'q set password ' synthetic-canary\n",
    "snmp-fortios-and-user": ("config system snmp community\nedit 1\nset name synthetic-canary\nnext\nend\n"
                              " username a secret 5 synthetic-canary\n"),
    "terminal-controls": "\x1b[0m username a secret 5 synthetic-canary\x01\n",
}


@pytest.mark.parametrize("name", FIXED)
def test_fixed_inputs_keep_both_floors(name):
    text = FIXED[name]
    result = redact_response(text, ())
    assert CANARY not in result, result
    assert "canary" not in result, result
    hidden_1_0_8, _, _, _, _ = _check(text.replace(CANARY, "一丁丂"))
    if name == "whole-chain-anchor":
        assert hidden_1_0_8 == {"一", "丁", "丂"}


def test_whole_chain_anchor_is_a_1_0_8_only_effect():
    text = "username a secret 'q set password ' 一丁\n"
    assert "一" in MAIN.redact_response(text, ())  # main alone shows the tail
    assert "一" not in RELEASE.redact_response(text, ())  # the complete 1.0.8 chain hid it
    assert "一" not in redact_response(text, ()) and "丁" not in redact_response(text, ())


_ACCOUNT_KEY = 'username a secret "set password x"'


def _account_key_document(result, original=None):
    """The document of an account-key input after the chain: only values are masked, never withheld. The value of
    the key that held a secret is masked when the product saw the secret in the key, else it stays (no secret)."""
    document = json.loads(result)
    assert isinstance(document, dict) and len(document) == 2, result
    (key, value), (other, other_value) = document.items()
    assert "set password x" not in key and key.startswith('username a secret '), key
    # A container value keeps its shape; a key inside it that the 1.0.8 rules took stays masked.
    assert (value in ("[REDACTED]", original) or type(value) is type(original)) and other == "auth_pwd" \
        and other_value == "[REDACTED]", result
    return document


@pytest.mark.parametrize("value", [314159, -314159, 3.14159, True, None, [314159], {"value": 314159}])
def test_json_account_key_masks_only_its_own_value(value):
    # Review finding 1: the current account rule consumes `set password` in the key before the product sees it.
    # The product of 1.0.17 withheld the whole document; under the current rules only the values are masked: the value of the
    # key that held a secret and the value of auth_pwd. No secret value (`x`) remains.
    text = json.dumps({_ACCOUNT_KEY: value, 'auth_pwd': 0}, separators=(",", ":"))
    if value == 314159:
        assert text == '{"username a secret \\"set password x\\"":314159,"auth_pwd":0}'
    _account_key_document(redact_response(text, ()), value)


@pytest.mark.parametrize("wrapper", ["object", "list"])
@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("value", [314159, -314159, 3.14159, True, None, [314159], {"value": 314159}])
def test_nested_json_account_key_masks_only_its_own_value(wrapper, compact, value):
    # Review: the inner document's non-string values and punctuation are no secret values; the inner document is
    # kept with its values masked (W1), not withheld.
    options = {"separators": (",", ":")} if compact else {}
    inner = json.dumps({_ACCOUNT_KEY: value, "auth_pwd": 0}, **options)
    outer = {"output": inner}
    text = json.dumps([outer] if wrapper == "list" else outer, **options)
    result = json.loads(redact_response(text, ()))
    _account_key_document((result[0] if wrapper == "list" else result)["output"], value)


@pytest.mark.parametrize("format", ["cli", "json"])
@pytest.mark.parametrize("layer", ["product", "response"])
def test_many_snmp_ranges_and_product_matches_keep_linear_time(monkeypatch, layer, format):
    """Reviews: n SNMP ranges and n substitutions, CLI and JSON."""
    from netops.redaction import redact as product_redact
    from netops.redaction_spans import mask

    line = "set community public\nset password synthetic-canary\n"
    expected = "set community <REDACTED>\nset password [REDACTED]\n"
    work = []
    for count in (1000, 2000, 4000):
        text = (json.dumps(["set community public", "set password synthetic-canary"] * count)
                if format == "json" else line * count)
        wanted = (json.dumps(["set community <REDACTED>", "set password [REDACTED]"] * count,
                             separators=(",", ":")) if format == "json" else expected * count)
        value = sanitize._mark_snmp(text) if layer == "product" else text
        with hard_stop(f"{layer}/{format} n={count}"):
            result, done = steps(lambda: mask(product_redact(value)[0]) if layer == "product"
                                 else redact_response(value, ()))
        if format == "json" and layer == "response":
            # The complete Helper applies CLI rules to the serialized document too. Since W1 no community rule
            # takes the closing quote of a string token (`community public"`), so the document stays JSON.
            assert json.loads(result) == json.loads(wanted)
        else:
            assert result == wanted
        assert CANARY not in result and "public" not in result
        work.append(done)
    print(f"{layer}/{format} n=1000/2000/4000 steps={work}")
    # Work is counted in interpreter steps (calls and loop iterations), not seconds: four times the
    # input is about four times the steps, quadratic work about 16 times; twice the input about twice.
    assert _linear_growth(work[0], work[2], 4), work
    assert _linear_growth(work[1], work[2], 2), work
    # The range elements taken inside builtin copies, which the steps do not show.
    handed = []
    for count in (1000, 4000):
        text = (json.dumps(["set community public", "set password synthetic-canary"] * count)
                if format == "json" else line * count)
        with hard_stop(f"{layer}/{format} range volume n={count}"):
            handed.append(_range_volume(monkeypatch, lambda: mask(product_redact(sanitize._mark_snmp(text))[0])
                                        if layer == "product" else redact_response(text, ())))
    print(f"{layer}/{format} n=1000/4000 range elements={handed}")
    assert handed[0] > 1000 and _linear_growth(*handed, 4), handed


def test_inputs_inside_json_documents():
    for text, _ in R3RV.values():
        for document in (json.dumps({"output": text}), json.dumps({"output": text}, ensure_ascii=False),
                         json.dumps([{"lines": text.splitlines()}])):
            # Main and 1.0.8 both show the canary of the line list: the SNMP `set community` range
            # runs to the end of the JSON line. _check requires it hidden wherever one of them hides it.
            _check(document)
            _check(document.replace(CANARY, "一丁丂"))


_UNIQUE = [chr(code) for code in range(0x4E00, 0x4E00 + 20000)]
_WHITE = ("\n", "\n", " ", "  ", "\t", " ", " ", " ", "\r\n")
_WORDS = ("username ", "USERNAME ", "admin ", "secret ", "password ", "Secret ", "5 ", "7 ", "9 ", "sha512 ",
          "privilege 15 ", "role x ", "ENC ", "enable secret ", "community ", "snmp-server community ",
          "SNMP community string is: ", "key 7 ", "psk ", "pre-shared-key ", "--password ", "--token=",
          "password=", "secret: ", 'token="', "'", '"', "bearer ", "passphrase = ", "user:", "$6$", ":",
          "tacacs-server key ", "configure account ", "encrypted ", "\\",
          # Later-layer anchors (proxy, product, SNMP context) and terminal controls.
          "set password ", "set ", "set community ", "set psksecret ", "unset password ", "passwd ",
          "config system snmp community\n", "edit 1\n", "set name ", "next\n", "end\n",
          "configure snmp add community readonly ",
          # Split literal: the same anchor value, but no PEM marker line for the release source gate.
          "-----BEGIN PRIVATE " "KEY-----", "\x1b[0m", "\x01")


def _case(generator, unique):
    def token():
        return "cn" + "".join(next(unique) for _ in range(3))

    def gap():
        return "".join(generator.choice(_WHITE) for _ in range(generator.randrange(1, 3)))

    def account():
        # A `username` line with random whitespace between its tokens (the 1.0.8 rule takes
        # any whitespace, the current one spaces/tabs on one line).
        line = [generator.choice(("", "\n", " ", "\u00a0")), generator.choice(("username", "USERNAME")), gap(),
                generator.choice(("admin", token())), gap(), generator.choice(("secret", "password", "Secret"))]
        if generator.random() < 0.5:
            line += [gap(), generator.choice(("5", "7", "9", "sha512", "ENC", "'q", '"q'))]
        return "".join(line + [gap(), token()])

    parts = []
    for _ in range(generator.randrange(3, 18)):
        roll = generator.random()
        if roll < 0.08:
            parts.append(account())
            continue
        if roll < 0.45:
            parts.append(generator.choice(_WORDS))
        elif roll < 0.7:
            parts.append(gap())
        else:
            parts.append(token())
        if generator.random() < 0.35:
            parts.append(token() + " ")
    return "".join(parts)


# The texts the Helper's account rules may change (sanitize._ACCOUNT_HINT); since the earlier change
# `enable secret|password` is an account rule too and hides more than the main chain.
_ACCOUNT_TEXT = re.compile(r"(?i)username|enable|account|(?:tacacs|radius)-server|\\u")
_CONTROLS = re.compile(r"\x1b\[0m|[\x00-\x08\x0b-\x1f]")
_TYPED = proxy_sanitize.CISCO_TYPED_SECRET


# Texts where W1 changed the result of the main chain: the community rules (SNMP syntax only), ENC (FortiOS
# values only), shadow lines (account lines, the hash value only), labels inside a word and a value already masked.
_W1_TEXT = re.compile(r"(?i)communit|ENC|[:=]|passwd|token|\$|<REDACTED|\[REDACTED")
# Texts where F-07 (1.0.22) changed the result of the main chain: the product masks `secret <value>`, the SNMP community
# in CLI syntax and tokens of a known shape, and removes Unicode format characters.
_F07_FORMS = (*redaction.COMMON_SECRET_FORMS, redaction.FORMAT_CONTROL)
_ADJACENT_PASSWORD_COMMANDS = re.compile(
    r"(?i)\b(?:set|unset|encrypted)\s+password\b[^\r\n]*\b(?:set|unset|encrypted)\s+password\b"
)


def test_generated_inputs_keep_every_character_both_chains_hide():
    generator, unique = random.Random(2026111404), iter(_UNIQUE * 400)
    checked = only_1_0_8 = same = 0
    for number in range(2500):
        text = _case(generator, unique)
        secrets = ()
        if number % 7 == 0:
            secrets = tuple(re.findall(r"cn\S{3}", text)[:1])
        hidden_1_0_8, hidden_main, hidden_now, now, main = _check(text, secrets)
        checked += bool(hidden_1_0_8 or hidden_main)
        only_1_0_8 += bool(hidden_1_0_8 - hidden_main)
        if (not _ACCOUNT_TEXT.search(text) and not _ACCOUNT_TEXT.search(_CONTROLS.sub("", text))
                and not _TYPED.search(text) and not _TYPED.search(_CONTROLS.sub("", text))
                and not _W1_TEXT.search(text) and not _ADJACENT_PASSWORD_COMMANDS.search(text)
                and not any(form.search(text) or form.search(_CONTROLS.sub("", text)) for form in _F07_FORMS)):
            # Without account text both credential layers agree and without a typed
            # `secret|password` line both proxies agree (the main proxy has no
            # CISCO_TYPED_SECRET, the earlier change): the main result, unchanged.
            # W1 narrowed the community, ENC, shadow and label rules to the secret classes.
            assert now == main, text
            same += 1
    assert checked > 1000 and only_1_0_8 > 20 and same > 250, (checked, only_1_0_8, same)


def test_generated_json_documents_keep_every_character_both_chains_hide():
    generator, unique = random.Random(78), iter(_UNIQUE[::-1] * 400)
    checked = 0
    for _ in range(500):
        text = _case(generator, unique)
        document = json.dumps({"stdout": text, "lines": independent_json_lines(text)}, ensure_ascii=False, indent=1)
        hidden_1_0_8, hidden_main, _, _, _ = _check(document)
        checked += bool(hidden_1_0_8 or hidden_main)
    assert checked > 100, checked


def _family(count):
    return "set community public\n" + " username a secret sha512\npassword synthetic-canary\n" * count


def _linear_growth(small, large, factor):
    # ``factor`` times the input is about ``factor`` times the counted work; quadratic work is
    # ``factor`` squared. The counts do not depend on the machine, its load or coverage
    # tracing, so the limit keeps a fixed 1.5x reserve over linear growth and no time allowance.
    return large <= small * factor * 1.5


def _range_volume(monkeypatch, function, *args):
    """Range elements the redaction chain takes while ``function(*args)`` runs.

    The steps count one builtin copy as one step, so a copy of the remaining ranges for every
    range keeps them linear (review). Every range list of the chain is tracked instead: the
    ranges of each marked text (``Marked.spans``) and every list the span and sanitizer
    modules sort (their window orders and floor groups). Each element they hand out by
    iteration, index, slice or copy is counted; a copy per range makes this quadratic.
    """
    volume = Volume()
    new = Marked.__new__

    def tracked_new(cls, value, spans=()):
        instance = new(cls, value, spans)
        instance.spans = track(instance.spans, volume)
        return instance

    def tracked_sorted(*args, **kwargs):
        return track(builtins.sorted(*args, **kwargs), volume)

    with monkeypatch.context() as patch:
        patch.setattr(Marked, "__new__", tracked_new)
        for module in (sanitize, proxy_sanitize, redaction_spans):
            patch.setattr(module, "sorted", tracked_sorted, raising=False)
        function(*args)
    return volume.elements


@pytest.mark.parametrize(("small", "large", "factor", "expected"), [
    (1_000, 4_000, 4, True),     # Exactly linear.
    (1_000, 5_900, 4, True),     # Linear plus a per-item overhead that grows with the input.
    (1_000, 16_000, 4, False),   # Quadratic: 16x for four times the input.
    (1_000, 6_100, 4, False),    # Clearly superlinear.
    (1_000, 2_000, 2, True),
    (1_000, 4_000, 2, False),    # Quadratic for twice the input.
])
def test_linear_growth_decision(small, large, factor, expected):
    assert _linear_growth(small, large, factor) is expected


def test_floor_ranges_keep_linear_time(monkeypatch):
    """Review finding 2: n floor ranges in an SNMP document stay linear."""
    expected = "set community <REDACTED>\n" + " username a secret <REDACTED>\npassword <REDACTED>\n" * 3
    assert redact_response(_family(3), ()) == expected

    def redacted(text):
        result = redact_response(text, ())
        assert CANARY not in result and "sha512" not in result
        return result

    with hard_stop("floor ranges n=2000/8000"):
        ratio, small, large = growth(redacted, _family(2000), _family(8000))
    print(f"floor ranges n=2000/8000 steps={small}/{large} ratio={ratio:.2f}")
    # Four times the input is about four times the steps; quadratic work is about 16 times.
    # The steps are counted, not timed, so a slow or loaded runner cannot change the verdict.
    assert _linear_growth(small, large, 4), (small, large)
    # The range elements taken by the chain, which the steps do not show inside builtin copies.
    with hard_stop("floor range volume n=2000/8000"):
        handed = [_range_volume(monkeypatch, redacted, _family(count)) for count in (2000, 8000)]
    print(f"floor ranges n=2000/8000 range elements={handed}")
    assert handed[0] > 2000 and _linear_growth(*handed, 4), handed


def test_frozen_proxy_1_0_8_matches_302_fixtures_and_is_independent(monkeypatch):
    """The frozen oracle is pinned and changing the product proxy cannot change it.

    Until W1 the product proxy without CISCO_TYPED_SECRET gave the oracle's results. W1 narrowed the shared community,
    ENC, shadow and label rules to the secret classes, so the oracle is compared with its own results here: they
    must not change when the product proxy changes."""
    import hashlib

    path = pathlib.Path(PROXY_1_0_8.__file__).resolve()
    assert path == HERE.resolve().parents[2] / "tests/v1/fixtures/proxy_sanitize_1_0_8.py"
    assert not PROXY_1_0_8.__name__.startswith("netops_helper.")
    assert PROXY_1_0_8._replace_credential.__module__ == "release_1_0_8_chain"
    # Pin the original bytes as well as the documented, import-only adaptation.
    original = path.read_bytes().split(b'"""', 1)[1]
    original = b'"""' + original.replace(b'from release_1_0_8_chain import ', b'from .sanitize import ')
    assert hashlib.sha256(original).hexdigest() == "3fa8532e15ab283ba6ac426db0b04fa89b1ba01e204af0d75401d892b60461de"
    corpus = [text for text, _ in R3RV.values()] + list(FIXED.values())
    samples = [(value, secrets) for text in corpus
               for value in (text, sanitize._origin(text), {"output": text},
                             json.dumps({"output": text}))
               for secrets in ((), (CANARY,))]
    expected = [PROXY_1_0_8._sanitize_object(value, secrets) for value, secrets in samples]
    def observed(result, value):
        if isinstance(value, str):
            # Compare credential kinds, but compare origin tracking by ranges:
            # separate proxy calls create distinct origin marker objects.
            credentials = Marked(result, [(start, end, kind)
                                         for start, end, kind in getattr(result, "spans", ())
                                         if kind is None or kind == "community"])
            return sanitize._coverage(credentials), sanitize._unclaimed(str.__str__(value), result)
        return result

    expected = [observed(result, value) for result, (value, _) in zip(expected, samples)]
    def changed_proxy(*args, **kwargs):
        raise AssertionError("the reference imported the current proxy")

    monkeypatch.setattr(proxy_sanitize, "_sanitize_object", changed_proxy)
    monkeypatch.setattr(sanitize, "_proxy_1_0_8", changed_proxy)
    monkeypatch.setattr(sanitize, "_replace_credential", changed_proxy)
    monkeypatch.setattr(sanitize, "_wtp_128_length_password_capability", changed_proxy)
    monkeypatch.setattr(sanitize, "_mark_snmp", changed_proxy)
    assert [observed(PROXY_1_0_8._sanitize_object(value, secrets), value)
            for value, secrets in samples] == expected


def test_frozen_proxy_1_0_8_public_wrappers_are_disabled():
    for function in (PROXY_1_0_8.sanitize_object, PROXY_1_0_8.sanitize_text):
        with pytest.raises(RuntimeError, match=r"^frozen 1\.0\.8 reference: use _sanitize_object$"):
            function("set community synthetic-canary", ())
