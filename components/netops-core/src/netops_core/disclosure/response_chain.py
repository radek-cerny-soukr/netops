"""The complete response chain of the Helper redaction (Core home, 1.0.24; the logic is that of H/sanitize of 1.0.23).

The composition of the passes (credential rules, proxy, product, SNMP mask) with the floor of the released 1.0.8 chain:
pure functions with no state. The layers of a role (its credential rules in both rule orders, the proxy, the SNMP
context, the account rules, the product redaction) are passed in ``Layers``; the role keeps the locks, the cache of the
tracked product copy and the translation of errors. A chain that cannot be verified raises ``ValueError``.

The functions keep the names and the order of the passes of the 1.0.23 module, with the layers as the first argument.
"""
from __future__ import annotations

import importlib.util
import json
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from . import redaction as _product
from .redaction import json_envelope
from .response_floor import (
    _FLOOR, _atomize, _coverage, _covering_floor, _cut, _floored, _hidden_ranges,
    _json_value_floor, _mask_floor, _mask_kept, _mask_origin, _origin, _same_coverage, _subtract, _tracks, _unclaimed,
    _union, _unique_pairs,
)
from .sanitize_rules import _replace_credential, strip_terminal_controls
from .spans import Marked, _JSON_STRING, _boundaries, dumps, loads, mask
from .tracked_spans import Track, edits, replace, sub


@dataclass(frozen=True)
class AccountRules:
    """The account rules of a role: the hint that a text may hold one, the patterns, their replacements (a pattern
    without one uses ``_replace_credential``) and the edits of one plain line text (the grammar of the role)."""
    hint: re.Pattern
    patterns: tuple
    replacements: Mapping
    line_edits: Callable[[str], list]


@dataclass(frozen=True)
class Layers:
    """The layers of a role under the response chain.

    ``current`` and ``released`` are the credential rules of today and of the released 1.0.8 order, ``(value, normalized)``;
    ``proxy`` is the current proxy ``(value, secrets, *, typed=True, typed_changes=None)`` and ``proxy_released`` the released
    1.0.8 proxy ``(value, secrets)``; ``contains_snmp(value, *, document=False)``; ``snmp_spans(value)``; ``account``;
    ``product`` the product redaction ``(value, secrets) -> (value, ...)`` and ``tracked_product()`` its copy that carries
    the tracked ranges (``build_tracked_product``; the role caches it)."""
    current: Callable
    released: Callable
    proxy: Callable
    proxy_released: Callable
    contains_snmp: Callable
    snmp_spans: Callable
    account: AccountRules
    product: Callable
    tracked_product: Callable


def build_tracked_product(module=_product):
    """The product redaction ``module`` with the span operations of the tracked ranges (a private instance of the module
    file: the same code and expressions, only ``edits/sub/replace/loads/dumps`` carry tracked ranges in one pass). The
    imported module itself is not changed. Not cached: the role keeps the instance."""
    parent = module.__package__
    spec = importlib.util.spec_from_file_location(f"{parent}._tracked_redaction", module.__file__)
    copy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copy)
    copy.edits, copy.sub, copy.replace, copy.loads, copy.dumps = edits, sub, replace, loads, dumps
    return copy.redact


def _mark_snmp(snmp_spans, value):
    if isinstance(value, str):
        if value.lstrip()[:1] in ('{', '['):
            try:
                decoded = loads(value, object_pairs_hook=_unique_pairs)
            except (ValueError, RecursionError):
                decoded = None
            if isinstance(decoded, (dict, list)):
                # Keep the original serialization: only translate string-token ranges.
                spans = []
                for token in _JSON_STRING.finditer(value):
                    child = _mark_snmp(snmp_spans, loads(token.group()))
                    if isinstance(child, Marked):
                        bounds = _boundaries(token.group())
                        spans.extend((token.start() + bounds[a], token.start() + bounds[b], kind)
                                     for a, b, kind in child.spans)
                return Marked(value, spans) if spans else value
        spans = snmp_spans(value)
        return Marked(value, spans) if spans else value
    if isinstance(value, dict):
        return {_mark_snmp(snmp_spans, key): _mark_snmp(snmp_spans, child) for key, child in value.items()}
    if isinstance(value, list):
        return [_mark_snmp(snmp_spans, child) for child in value]
    return value


def _mask_snmp(value):
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, dict):
        return {_mask_snmp(key): _mask_snmp(child) for key, child in value.items()}
    if isinstance(value, list):
        return [_mask_snmp(child) for child in value]
    return value


def redact_snmp_credentials(snmp_spans, value: str) -> str:
    return _mask_snmp(_mark_snmp(snmp_spans, value))


def _account_edits(rules: AccountRules, text: str, cache: dict) -> list:
    """Account-rule edits of one decoded string as (start, end, replacement).

    Every rule match stays its own edit in the string's own offsets, so text between
    two edits (and any original range in it) is kept exactly; a nested JSON document
    is edited inside its own string tokens only. Each distinct string is cleaned once.
    """
    if text not in cache:
        changes = []
        if rules.hint.search(text):
            changes = _json_account_edits(rules, text, cache)
            if changes is None:
                changes = rules.line_edits(text)
        cache[text] = sorted(changes)
    return cache[text]


def _json_account_edits(rules: AccountRules, text: str, cache: dict) -> list | None:
    """Translate the edits of each JSON string token into document offsets.

    None when ``text`` is not a JSON object or array. The line rules never run over
    the raw text of a document (verification): `enable` may follow a space inside a
    string, and its value would take the closing quote (`{"c": "  enable secret 5 x"}`).
    The rules anchored to a line start cannot match the raw text of a valid document.
    """
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(decoded, (dict, list)):
        return None
    changes = []
    for token in _JSON_STRING.finditer(text):
        inner = _account_edits(rules, json.loads(token.group()), cache)
        if inner:
            bounds, ascii_only = _boundaries(token.group()), token.group().isascii()
            changes.extend((token.start() + bounds[start], token.start() + bounds[end],
                            json.dumps(replacement, ensure_ascii=ascii_only)[1:-1])
                           for start, end, replacement in inner)
    return changes


def _account_credentials(rules: AccountRules, value):
    """Account, `enable secret|password` and AAA credential lines, also inside JSON string tokens.

    The rules are anchored to a CLI line start (`enable` also after whitespace or a
    prompt), which a JSON-escaped newline or a string's opening quote is not. In a
    JSON object or array only the matched credential text inside a string token is
    re-encoded, so the rest of the document and its original ranges are kept.
    """
    if not rules.hint.search(value):
        return value
    try:
        changes = _json_account_edits(rules, value, {})
    except RecursionError:
        raise ValueError('redaction could not be verified; output withheld') from None
    if changes is None:
        for pattern in rules.patterns:
            value = sub(pattern, rules.replacements.get(pattern, _replace_credential), value)
        return value
    return edits(value, changes) if changes else value


def _known_in_document(value, normalized):
    """Leave known values in a JSON document to the structured proxy and worker rules."""
    if not normalized or not json_envelope(value):
        return False
    if not any(secret in value or json.dumps(secret)[1:-1] in value for secret in normalized):
        return False
    try:
        return isinstance(json.loads(value), (list, dict))
    except (ValueError, RecursionError):
        return False


def _replace_known(value, normalized):
    if not _known_in_document(value, normalized):
        for secret in normalized:
            value = replace(value, secret, "<REDACTED>")
    return value


def _floor_1_0_8_ranges(layers: Layers, value: str, normalized: tuple[str, ...]) -> list:
    """Original-input ranges the released 1.0.8 credential rules hide."""
    return _hidden_ranges(value, lambda marked: layers.released(marked, normalized))


def _later_layers(layers: Layers, value, normalized: tuple[str, ...], typed: bool):
    """The layers after ``redact()`` on the way to the AI client: the proxy (released 1.0.8
    rules when ``typed`` is false) and the product, with tracked ranges."""
    proxied = _atomize(layers.proxy(_atomize(value), normalized, typed=typed))
    return layers.tracked_product()(proxied, normalized)[0]


def _redact_credentials(layers: Layers, value: str, normalized: tuple[str, ...], cut_bytes: int | None = None) -> str:
    """Current credential rules for ``redact``, never weaker than the 1.0.8 chain (verification).

    The output of ``redact()`` goes on through the proxy and the product (e.g. a
    diagnostic's ``untrusted_device_output``). The released 1.0.8 chain of that path
    (Helper 1.0.8 rules, proxy 1.0.8, product) runs over the input with origin ranges;
    every character it hides is hidden on this path too (_covering_floor):
    - the floor of the Helper 1.0.8 rules alone is carried as before: the current rules
      run over the original input with it as floor ranges and the surviving ones are
      masked at the end, so no rule loses an anchor to an earlier mask;
    - a character that the 1.0.8 proxy or product hid and that the current chain
      (this output, the current proxy, the product) leaves visible joins that floor, so
      ``redact()`` masks it itself; if that is not enough, the whole 1.0.8 chain floor;
    - when the current rules give the text of the 1.0.8 Helper rules, nothing is computed:
      the later layers get the input they got in 1.0.8.
    In a JSON document whose 1.0.8 result keeps its shape, the floor of the later layers
    keeps only string contents (_json_value_floor), as in redact_response.

    ``cut_bytes`` (verification): the caller sends only the first ``cut_bytes`` UTF-8 bytes of
    the output on (a diagnostic's ``max_bytes``). A cut can remove context that a later layer
    needs (the END line of a private key), so the floor must not depend on the later layers
    seeing the whole output:
    - the floor also takes what the 1.0.8 chain hid with the same cut (the 1.0.8 Helper
      output cut to ``cut_bytes``, then the 1.0.8 proxy and the product);
    - when the output is longer than ``cut_bytes``, every floor character is masked in the
      output itself, so every prefix hides the whole floor, whatever the later layers do;
    - an output within ``cut_bytes`` is not cut and keeps the guarantee above.
    The fast path gives the 1.0.8 Helper text: the same cut gives the 1.0.8 prefix.
    """
    plain = str.__str__(value)
    current = layers.current(plain, normalized)
    if not layers.account.hint.search(plain) or current == layers.released(plain, normalized):
        # The same text as the 1.0.8 rule order gives, or no account text: without an account rule the current
        # rules differ from that order only by the secret-class rules of 1.0.18, which replace values only; the proxy
        # keeps its own floor of the 1.0.8 proxy and the product (proxy_sanitize._sanitize_text).
        return current
    helper = layers.released(_origin(plain), normalized)
    base = _unclaimed(plain, helper)
    released_result = _later_layers(layers, helper, normalized, False)
    released = _json_value_floor(plain, _unclaimed(plain, released_result), released_result)
    released = _union(base, released)
    if cut_bytes is not None:
        cut = _cut(helper, cut_bytes)
        if cut is not helper:
            # What the 1.0.8 proxy and product hid of the cut 1.0.8 Helper output.
            released = _union(released, _subtract(_unclaimed(plain, _later_layers(layers, cut, normalized, False)),
                                                   _unclaimed(plain, cut)))

    def layer(text):
        if not base:
            return layers.current(text, normalized)
        return _mask_kept(layers.current(_floored(text, base, _FLOOR), normalized), _FLOOR)

    if not _subtract(released, base):
        # The output itself hides the whole floor (base): every prefix does too.
        return str.__str__(layer(plain))
    covered = _covering_floor(plain, released, layer(_origin(plain)),
                              lambda text: _later_layers(layers, text, normalized, True))
    if cut_bytes is not None and _cut(covered, cut_bytes) is not covered:
        # The output will be cut: it hides the whole floor itself, not through later layers.
        covered = _mask_origin(covered, released)
    return str.__str__(covered)


def _settle_response(layers: Layers, value, secrets, *, helper=False, credentials=None, proxy=None):
    """Run the pre-SNMP layers to a fixed point on the same document."""
    credentials = credentials or layers.current
    proxy = proxy or layers.proxy
    normalized = tuple(sorted({str(item) for item in secrets if len(str(item).encode("utf-8")) >= 3}, key=len, reverse=True))
    for _ in range(8):
        original = credentials(value, normalized) if helper else value
        proxied = _atomize(proxy(_atomize(original), secrets))
        product = layers.tracked_product() if _tracks(proxied) else layers.product
        cleaned = product(proxied, secrets)[0]
        if cleaned == value:
            return value
        value = cleaned
    raise ValueError('redaction could not be verified; output withheld')


_SIMPLE_SNMP_VALUE = re.compile(r"([\"']?)([A-Za-z0-9_-]+)\1")


_WORKER_ANCHOR_ENDS = ('password', 'passwd', 'secret', 'token', 'community',
                       'set', 'encrypted', 'passphrase', 'auth-pwd', 'priv-pwd')


def _needs_worker_before_mask(value, secrets):
    # A single alphanumeric CLI value cannot contain a worker rule's syntax or
    # remove a line boundary. Exclude even suffixes that could be an anchor for
    # a cross-line worker match; all complex values keep the complete raw floor.
    if secrets:
        return True
    if isinstance(value, Marked):
        for start, end, _ in value.spans:
            match = _SIMPLE_SNMP_VALUE.fullmatch(value[start:end])
            if match is None or match.group(2).lower().endswith(_WORKER_ANCHOR_ENDS):
                return True
    elif isinstance(value, dict):
        return any(_needs_worker_before_mask(key, secrets) or _needs_worker_before_mask(child, secrets)
                   for key, child in value.items())
    elif isinstance(value, list):
        return any(_needs_worker_before_mask(child, secrets) for child in value)
    return False


def _mark_tracked(snmp_spans, value):
    """``_mark_snmp`` that keeps the tracked (floor/origin) ranges of a string."""
    tracks = _tracks(value)
    if not tracks:
        return _mark_snmp(snmp_spans, value)
    plain = str.__str__(value)
    marked = _mark_snmp(snmp_spans, plain)
    return Marked(plain, (marked.spans if isinstance(marked, Marked) else ()) + tracks)


def _mask_tracked(value):
    """``_mask_snmp`` that keeps the tracked ranges of a string: the same text, the
    credential ranges masked exactly as ``mask`` masks them."""
    tracks = _tracks(value)
    if not tracks:
        return _mask_snmp(value)
    plain = str.__str__(value)
    regular = [span for span in value.spans if not isinstance(span[2], Track)]
    merged = []
    for start, end, kind in sorted(regular, key=lambda span: span[:2]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]),
                          'community' if 'community' in (kind, merged[-1][2]) else None)
        else:
            merged.append((start, end, kind))
    result = edits(Marked(plain, tracks), [
        (a, b, '<REDACTED>' if kind == 'community' else '<REDACTED:credential#%d>' % index)
        for index, (a, b, kind) in enumerate(merged, 1)])
    if str.__str__(result) != mask(Marked(plain, regular)):
        raise ValueError('redaction could not be verified; output withheld')
    return result


def _snmp_response(layers: Layers, value, secrets, *, helper=False, credentials=None, proxy=None):
    # Context is captured before legacy rules can consume quotes or block headers.
    # Track only actual credential ranges through their unchanged legacy chain.
    original = _mark_tracked(layers.snmp_spans, value) if layers.contains_snmp(value, document=True) else value
    if not helper:
        cleaned = layers.proxy(original, secrets)
        if (isinstance(original, Marked) and original.spans and cleaned == original
                and not _needs_worker_before_mask(cleaned, secrets)):
            return _mask_snmp(cleaned)
    settled = _settle_response(layers, original, secrets, helper=helper, credentials=credentials, proxy=proxy)
    for _ in range(8):
        cleaned = _mask_tracked(settled)
        if cleaned == settled:
            return cleaned
        # Legacy matches can remove a CR/newline and extend a community's
        # remaining line. Recheck only after a change, after preserving its floor.
        settled = _mark_tracked(layers.snmp_spans, _settle_response(layers, cleaned, secrets, helper=helper, credentials=credentials,
                                                 proxy=proxy))
    raise ValueError('redaction could not be verified; output withheld')


def _response_chain(layers: Layers, text, secrets, credentials, proxy=None):
    """The complete response chain (Helper credential rules, proxy, product, SNMP mask)."""
    text = _snmp_response(layers, text, secrets, helper=True, credentials=credentials, proxy=proxy)
    cleaned = strip_terminal_controls(text)
    return (_snmp_response(layers, cleaned, secrets, helper=True, credentials=credentials, proxy=proxy)
            if cleaned != text else text)


def redact_response(layers: Layers, text: str, secrets: Iterable[str] = ()) -> str:
    """Capture original SNMP ranges and preserve the secret-class floor of the 1.0.8 rule order.

    Preserve the raw-input floor before cleaning terminal controls; repeat the
    complete chain on the cleaned text so controls cannot disguise a label.

    The chain runs with the current credential and proxy rules. Where the 1.0.8 rule
    order gives the same text and ranges at every Helper step and every proxy step
    (verification: the proxy has a new rule too), the complete 1.0.8 chain reaches the
    same result. Otherwise the characters the complete 1.0.8 chain
    hides are found by original offset and masked after the last layer of the
    current chain, which itself runs unchanged (verification). Since 1.0.18 both chains
    share the secret-class expressions, so the floor holds secret-class values only.
    In a JSON document the floor keeps only string contents (``_json_value_floor``):
    the document is not withheld for a floor on its structure (1.0.18).
    """
    secrets = tuple(secrets)
    state = {}

    # Complete chains (verification): (1) the current chain; once the rules differ,
    # (2) the complete 1.0.8 chain with origin ranges, computed at the first
    # difference; (3) the current chain carrying the floor, only for a partial
    # floor. Until verification, (1) always ran to its end and, with a partial floor,
    # its text served only to be compared with the text of (3). (3) runs the same
    # functions on the same text: the span operations give the text of the plain
    # operations and a floor range never changes text (since 1.0.18 a floor part that
    # cannot follow a JSON string token is dropped by ``loads``). So
    # (1) now stops at the first difference when the floor is partial; the
    # differential test in test_response_json_account_floor.py compares both
    # algorithms. Without a floor or with a floor over the whole input, (1) is the
    # result and runs to its end as before. No other complete chain repeats work.
    #
    # The 1.0.8 chain uses the released Helper rules and the released proxy rules
    # (_proxy_1_0_8, verification): a new proxy rule that removes an anchor of a later
    # rule cannot weaken the reference. A difference at a proxy step starts it as a
    # difference at a Helper step does; the proxy is compared only after its new rule
    # changed text (otherwise both proxies give the same result). The masked result of
    # (3) runs through the current chain to its fixed point (_settle_floor_result).
    def reference():
        released = []

        def chain(marked):
            released.append(_response_chain(layers, marked, secrets, layers.released, layers.proxy_released))
            return released[0]

        floor = state["floor"] = _hidden_ranges(text, chain)
        if floor and floor != [(0, len(text))]:
            state["released"] = released[0] if released else None
            raise _PartialFloor

    def watched(value, normalized):
        result = layers.current(value, normalized)
        if "floor" not in state and _coverage(layers.released(value, normalized)) != _coverage(result):
            reference()
        return result

    def watched_proxy(value, proxy_secrets):
        changes = []
        result = layers.proxy(value, proxy_secrets, typed_changes=changes)
        if changes and "floor" not in state and not _same_coverage(layers.proxy_released(value, proxy_secrets), result):
            reference()
        return result

    try:
        result = _response_chain(layers, text, secrets, watched, watched_proxy)
    except _PartialFloor:
        return _floor_response(layers, text, secrets, state["floor"], state["released"])
    if state.get("floor") == [(0, len(text))]:
        # The released chain withheld the complete input (e.g. a JSON key with
        # `set password`). Keep that decision before JSON decoding can discard
        # floor ranges on numbers, booleans, null or document punctuation.
        return dumps('[REDACTED]')
    return result


class _PartialFloor(Exception):
    """Internal: stop the plain current chain, the floor-tracking chain follows."""


def _floor_response(layers: Layers, text, secrets, floor, released):
    """The current chain carrying the 1.0.8 floor, masked after its last layer."""
    plain = str.__str__(text)
    floor = _json_value_floor(plain, floor, released)
    tracked = _response_chain(layers, Marked(plain, [(start, end, _FLOOR) for start, end in floor]), secrets, layers.current)
    return _settle_floor_result(layers, _mask_floor(tracked), secrets)


def _settle_floor_result(layers: Layers, text, secrets):
    """The masked floor result, run through the current chain to its fixed point (verification).

    The floor is masked after the last layer, so a layer can still change the masked
    text (`set passwd <REDACTED>` for the product, a line joined by a masked line break
    for the proxy, a renumbered SNMP token). Each pass only replaces text with redaction
    tokens; a result that does not settle is withheld.
    """
    for _ in range(8):
        again = str.__str__(_response_chain(layers, text, secrets, layers.current))
        if again == text:
            return text
        text = again
    raise ValueError('redaction could not be verified; output withheld')
