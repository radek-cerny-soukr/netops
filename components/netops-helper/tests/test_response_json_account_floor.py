#!/usr/bin/env python3
"""verification: JSON documents with CLI account lines and the complete chains of ``redact_response``.

(9) A JSON document whose string values hold CLI account lines keeps its structure;
only the credential values (and every character the complete 1.0.8 chain hid in a
key or string value) are hidden. Since W1 a document is no longer withheld where a
legacy rule consumed JSON punctuation, a sibling value, a number or a literal: the
floor keeps only the contents of string tokens and only those values are masked.

(10) After the rules differ, the plain current chain stops as soon as the floor is
known to be partial: its remaining work could only repeat the text of the
floor-tracking chain. The result is the same as before (``_previous``) except for
documents that were withheld only because of structure (9).

Every value is synthetic.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import random

import pytest

from netops.redaction_spans import Marked
from netops_helper import proxy_sanitize as P
from netops_helper import sanitize as S
from netops_helper.sanitize import redact, redact_response
from support.secret_floor import independent_json_lines

HERE = pathlib.Path(__file__).parent


def _load(name, alias):
    spec = importlib.util.spec_from_file_location(alias, HERE / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Frozen 1.0.8 and main references and the property check of verification.
FLOOR = _load("test_response_floor_1_0_8_and_main.py", "response_floor_reference_account")
CANARY = "synthetic-canary"
WITHHELD = FLOOR.WITHHELD


def _previous(text, secrets=()):
    """``redact_response`` before verification: three complete chains when the floor is partial.

    With the floor rules of verification: a proxy step that differs from the released
    proxy starts the floor as a Helper step does, and the 1.0.8 chain runs the released
    proxy fixture. The differential below compares the chain stop (10)
    and the JSON reduction (9).
    """
    secrets = tuple(secrets)
    differs = []  # the settle of the masked result is applied below as in redact_response

    def watched(value, normalized):
        result = S._redact_current(value, normalized)
        if not differs and S._coverage(FLOOR.RULES_1_0_8._redact_credentials(value, normalized)) != S._coverage(result):
            differs.append(True)
        return result

    def watched_proxy(value, proxy_secrets):
        changes = []
        result = P._sanitize_object(value, proxy_secrets, typed_changes=changes)
        frozen = FLOOR.PROXY_1_0_8._sanitize_object
        if changes and not differs and not S._same_coverage(frozen(value, proxy_secrets), result):
            differs.append(True)
        return result

    result = S._response_chain(text, secrets, watched, watched_proxy)
    if not differs:
        return result
    floor = S._hidden_ranges(text, lambda marked: FLOOR.RELEASE.redact_response(marked, secrets))
    if not floor:
        return result
    if floor == [(0, len(text))]:
        return S.dumps('[REDACTED]')
    plain = str.__str__(text)
    tracked = S._response_chain(Marked(plain, [(start, end, S._FLOOR) for start, end in floor]),
                                secrets, S._redact_current)
    if plain.lstrip()[:1] in ("{", "["):
        # The previous algorithm withheld a document whose floor lay outside its string tokens (the former
        # _UnrepresentableFloor of sanitize.loads).
        tokens = [(match.start(), match.end()) for match in S._spans._JSON_STRING.finditer(plain)]
        if any(True for start, end in floor for _ in S._outside(plain, start, end, tokens)):
            raise ValueError('redaction could not be verified; output withheld')
    if str.__str__(tracked) != str.__str__(result):
        raise ValueError('redaction could not be verified; output withheld')
    # verification: the masked result runs through the current chain to its fixed point.
    return S._settle_floor_result(S._mask_floor(tracked), secrets)


def _run(function, text, secrets=()):
    try:
        return function(text, secrets)
    except ValueError:
        return WITHHELD


def _shape(value):
    if isinstance(value, dict):
        return {"dict": [_shape(child) for child in value.values()]}
    if isinstance(value, list):
        return [_shape(child) for child in value]
    return type(value).__name__ if isinstance(value, str) else value


# --- (9) -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("separators", [None, (",", ":")])
@pytest.mark.parametrize("layer", ["response", "redact"])
def test_a_username_secret_hash_hidden_hostname_kept(layer, separators):
    text = json.dumps({"config": "username admin secret 9 $9$abc\nhostname r1"}, separators=separators)
    result = (redact_response if layer == "response" else redact)(text, ())
    assert "$9$abc" not in result
    assert json.loads(result) == {"config": "username admin secret 9 <REDACTED>\nhostname r1"}


@pytest.mark.parametrize("line", ["enable secret 5 $1$xyz", "enable password synthetic-canary"])
@pytest.mark.parametrize("separators", [None, (",", ":")])
def test_b_enable_secret_hash_hidden_hostname_kept(line, separators):
    text = json.dumps({"config": line + "\nhostname r1", "next": "visible"}, separators=separators)
    result = redact_response(text, ())
    value = line.split()[-1]
    assert value not in result
    assert json.loads(result) == {"config": line[:-len(value)] + "<REDACTED>\nhostname r1", "next": "visible"}


# Withheld before verification: the complete 1.0.8 chain re-serialized the document (its
# product rule hid `set password ...`), so the document punctuation counted as hidden.
NARROWED = {
    "set-password": "username admin secret 9 set password synthetic-canary\nhostname r1",
    "set-password-last": "username admin secret 9 set password synthetic-canary",
    "privilege-set-password": "username u privilege 15 secret 5 set password synthetic-canary\nhostname r1",
    "password-set-password": "username admin password 0 set password synthetic-canary\nhostname r1",
    "token-assignment": "username admin secret 9 token=synthetic-canary\nhostname r1",
    "password-assignment": "username admin secret 9 password=synthetic-canary\nhostname r1",
    "secret-colon": "username admin secret 9 secret: synthetic-canary\nhostname r1",
}


# verification: the 1.0.8 rules do not hide this account value (`privilege` stands before `secret`), so the
# account rule keeps the anchor `set` of the product rule, which hides the value as in 1.0.8; the reference
# (_previous runs the current Helper rules) then needs no withholding either.
KEPT_ANCHOR = ("privilege-set-password",)


@pytest.mark.parametrize("separators", [None, (",", ":")])
@pytest.mark.parametrize("name", NARROWED)
def test_json_account_value_with_legacy_anchor_is_redacted_not_withheld(name, separators):
    document = {"config": NARROWED[name], "next": "visible", "count": 3, "flag": True, "none": None}
    text = json.dumps(document, separators=separators)
    result = redact_response(text, ())
    assert CANARY not in result
    decoded = json.loads(result)
    assert _shape(decoded) == _shape(document)
    assert {key: decoded[key] for key in ("next", "count", "flag", "none")} == {
        "next": "visible", "count": 3, "flag": True, "none": None}
    assert decoded["config"].startswith("username ")
    if "hostname r1" in NARROWED[name] and "=" not in NARROWED[name] and ":" not in NARROWED[name]:
        assert decoded["config"].endswith("\nhostname r1")
    # Every character the complete 1.0.8 and main chains hide stays hidden.
    FLOOR._check(text.replace(CANARY, "一丁丂"))
    FLOOR._check(json.dumps(document, separators=separators, ensure_ascii=False).replace(CANARY, "一丁丂"))


def test_narrowed_document_keeps_value_level_result():
    text = json.dumps({"config": NARROWED["set-password"], "next": "visible"})
    assert redact_response(text, ()) == (
        '{"config": "username admin secret 9 <REDACTED> password <REDACTED>\\nhostname r1", "next": "visible"}')


# (c) A legacy rule that crosses a JSON token: withheld before W1, now only the values it took are masked.
ACROSS_TOKENS = {
    # FortiOS `ENC` takes `abc","next":"visible"}`: a sibling key and value.
    "enc-crosses-siblings": '{"config":"username admin secret 9 ENC abc","next":"visible"}',
    # It takes `abc",` here: the 1.0.8 result is no JSON document any more.
    "enc-takes-separator": '{"config": "username admin secret 9 ENC abc", "next": "visible"}',
    "enc-in-list": '["username admin secret 9 ENC abc","visible"]',
}


@pytest.mark.parametrize("name", ACROSS_TOKENS)
def test_legacy_rule_across_json_tokens_masks_only_values(name):
    # Since W1 the ENC rule ends a value at the closing quote of its string token and replaces only the value, so
    # the document keeps its structure and the sibling value.
    text = ACROSS_TOKENS[name]
    result = redact_response(text, ())
    assert "abc" not in result and "username admin secret 9 " in result
    assert _shape(json.loads(result)) == _shape(json.loads(text)) and "visible" in result
    FLOOR._check(text.replace("abc", "一丁丂"))


@pytest.mark.parametrize("value", [314159, True, None, [314159], {"value": 314159}])
def test_account_key_documents_mask_only_values(value):
    # verification/217: the whole and the nested account-key document keep their structure since W1.
    text = json.dumps({'username a secret "set password x"': value, 'auth_pwd': 0}, separators=(",", ":"))
    FLOOR._account_key_document(redact_response(text, ()), value)
    FLOOR._account_key_document(json.loads(redact_response(json.dumps({"output": text}), ()))["output"], value)


def test_floor_reduction_keeps_every_string_character():
    text = json.dumps({"a": "x", "b": ["y", 5]})
    tokens = [(start, start + len(token)) for token, start in (('"a"', 1), ('"x"', 6), ('"b"', 11), ('"y"', 17))]
    assert [text[start:end] for start, end in tokens] == ['"a"', '"x"', '"b"', '"y"']
    contents = [(2, 3), (7, 8), (12, 13), (18, 19)]
    released = json.dumps({"[REDACTED]": "z", "b": ["w", 5]}, separators=(",", ":"))
    for floor in ([(0, len(text) - 4)], [(0, len(text))], [(0, 3), (4, 8), (9, 25)]):
        assert S._json_value_floor(text, floor, released) == contents
    floor = [(0, len(text) - 4)]
    assert S._json_value_floor(text, [(4, 6), (22, 23)], released) == []
    # A different shape, a changed number or literal, a released text that is no JSON or no released result: the
    # floor keeps the contents of the original string tokens and masks just the values.
    for other in (json.dumps({"a": "x", "b": ["y"]}), json.dumps({"a": "x", "b": ["y", 6]}),
                  json.dumps({"a": "x", "b": ["y", "5"]}), json.dumps({"a": "x", "b": ["y", 5.0]}),
                  json.dumps({"a": "x", "b": "y"}), '{"a": "x", "b": ["y", 5]', '"[REDACTED]"', None):
        assert S._json_value_floor(text, floor, other) == contents, other
    # Without a floor between string tokens nothing changes (a quote is part of its token).
    assert S._json_value_floor(text, [(7, 9)], released) == [(7, 9)]
    # Not a JSON document: unchanged.
    assert S._json_value_floor("x: " + text, floor, released) == floor


# --- (10) and the differential with the previous algorithm --------------------------------------

def _corpus():
    texts = [text for text, _ in FLOOR.R3RV.values()] + list(FLOOR.FIXED.values())
    texts += [json.dumps({"config": line}) for line in NARROWED.values()] + list(ACROSS_TOKENS.values())
    generator, unique = random.Random(302), iter(FLOOR._UNIQUE * 400)
    for number in range(900):
        text = FLOOR._case(generator, unique)
        texts.append(text)
        if number % 3 == 0:
            texts.append(json.dumps({"stdout": text, "lines": independent_json_lines(text), "n": number},
                                    ensure_ascii=bool(number % 2), separators=(",", ":") if number % 4 else None))
    return texts


def test_same_result_as_previous_algorithm_except_structure_only_withholding():
    narrowed = same = 0
    for text in _corpus():
        before, now = _run(_previous, text), _run(redact_response, text)
        if before != now:
            # A frozen run may hide public text. Independently check all classified credential values.
            FLOOR._check(text)
            narrowed += 1
        else:
            same += 1
    print(f"differential: {same} identical outputs, {narrowed} differences checked against the released credential floor")
    assert narrowed >= len(NARROWED) and same > 500, (narrowed, same)


class _Counter:
    def __init__(self, monkeypatch):
        self.started = self.completed = self.current = 0
        from netops_core.disclosure import response_chain as core_chain

        chain, current = core_chain._response_chain, S._redact_current

        def counted_chain(*args):
            self.started += 1
            result = chain(*args)
            self.completed += 1
            return result

        def counted_current(*args):
            self.current += 1
            return current(*args)

        # The chain is the Core's: its internal calls go through the module of the Core.
        monkeypatch.setattr(core_chain, "_response_chain", counted_chain)
        monkeypatch.setattr(S, "_redact_current", counted_current)


PASSES = {
    # rules agree: one chain
    "no-difference": ("username admin secret 9 synthetic-canary\nhostname r1\n", 1, 1, 1, 1),
    # the 1.0.8 chain hides nothing more: the current chain is the result
    # (1.0.22: the product rule `secret <type> <value>` hides `$9$abc` of `username admin secret 9 $9$abc` in the 1.0.8
    # chain too, which makes that former example a partial floor; a typed password keeps the floor empty)
    "difference-empty-floor": (json.dumps({"config": "username admin password 5 $1$abc$def\nhostname r1"}), 2, 2, 2, 2),
    # partial floor: before, the current chain ran to its end only to be compared with the tracked one
    # (verification: one more chain in both, the masked result runs to its fixed point)
    "difference-partial-floor": ("username a secret sha512 synthetic-canary\nhostname r1\n", 4, 4, 4, 3),
    # withheld before: the floor lay on the punctuation (since W1 the previous algorithm withholds it after its
    # tracked chain; the floor now keeps only string contents)
    "json-structure-floor": (json.dumps({"config": NARROWED["set-password"], "next": "visible"}), 3, 3, 4, 3),
    # a whole floor until W1 (the product withheld the document); since W1 a partial floor: values only
    "difference-whole-floor": (json.dumps({'username a secret "set password x"': 1, 'auth_pwd': 0},
                                          separators=(",", ":")), 3, 3, 4, 3),
}


@pytest.mark.parametrize("name", PASSES)
def test_complete_chain_count(name, monkeypatch):
    text, _, _, started_now, completed_now = PASSES[name]
    counter = _Counter(monkeypatch)
    now = _run(redact_response, text)
    assert (counter.started, counter.completed) == (started_now, completed_now)
    if name == "difference-partial-floor":
        assert now == "username a secret <REDACTED> <REDACTED>\nhostname r1\n"
    elif name in ("json-structure-floor", "difference-whole-floor"):
        assert CANARY not in now and "set password x" not in now
        json.loads(now)
