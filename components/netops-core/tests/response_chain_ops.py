"""Operations of the pinned expectations of the Core home of the response chain (disclosure.response_floor,
disclosure.response_chain, disclosure.credential_steps).

``fixtures/response_chain/pins.json`` holds inputs and the outputs of the dev-1.0.24 functions of ``netops_helper.sanitize``
(taken once by ``gen_pins_chain.py``, which patches the layers of the original with the stand-ins below). The stand-ins
(credential rules of both orders, proxy, SNMP context, account rules) are small, deterministic and carry the tracked
ranges through the span operations like the layers of the role; the product redaction is the real one on both sides
(``netops.redaction`` of the original, the Core home in the new modules). The original is not imported here.
"""
from __future__ import annotations

import re
from types import SimpleNamespace

from netops_core.disclosure import redaction as product, response_chain as chain, response_floor as floor
from netops_core.disclosure.spans import Marked, dumps, loads
from netops_core.disclosure import tracked_spans as tracked
from netops_core.disclosure.tracked_spans import Track
from netops_core.disclosure import credential_steps as steps
from netops_core import credential_attributes as _attributes

# ---- stand-ins of the layers of a role (the original is patched with the same functions)
CURRENT_RULE = re.compile(r"(?i)((?<![\w-])(?:password|token)=)(\S+)")
RELEASED_RULE = re.compile(r"(?i)((?<![\w-])(?:password|legacy)=)(\S+)")
PROXY_RULE = re.compile(r"(?i)((?<![\w-])secret:[ \t]*)([^\s,\"]+)")
PROXY_TYPED_RULE = re.compile(r"(?i)((?<![\w-])typed=)(\S+)")
SNMP_WORD = re.compile(r"(?i)snmp")
SNMP_VALUE = re.compile(r"(?i)(?<![\w-])community[ \t]+([^\s\"]+)")
ACCOUNT_HINT = re.compile(r"(?i)username|enable|\\u")
ACCOUNT_USER = re.compile(r"(?im)^([ \t]*username[ \t]+\S+[ \t]+password[ \t]+)(\S+)")
ACCOUNT_ENABLE = re.compile(r"(?im)(?<![^\s#>])(enable[ \t]+secret[ \t]+)(\S+)")


def stand_ins(sub, replace, loads, dumps):
    """The stand-in layers over the span operations of one implementation (the original's or Core's)."""
    def _hide(match):
        return match.group(1) + "<REDACTED>"


    def current(value, normalized):
        """Today's credential rules (stand-in)."""
        value = sub(CURRENT_RULE, _hide, value)
        for secret in normalized:
            value = replace(value, secret, "<REDACTED>")
        return value


    def released(value, normalized):
        """The credential rules of the released 1.0.8 order (stand-in): hides what today's rules leave (`legacy=`)."""
        value = sub(RELEASED_RULE, _hide, value)
        for secret in normalized:
            value = replace(value, secret, "<REDACTED>")
        return value


    def proxy(value, secrets=(), *, snmp=False, typed=True, typed_changes=None):
        if isinstance(value, str):
            if value.lstrip()[:1] in ("{", "["):
                try:
                    decoded = loads(value)
                except (ValueError, RecursionError):
                    decoded = None
                if isinstance(decoded, (dict, list)):
                    return dumps(proxy(decoded, secrets, typed=typed, typed_changes=typed_changes))
            result = sub(PROXY_RULE, _hide, value)
            if typed:
                typed_result = sub(PROXY_TYPED_RULE, _hide, result)
                if typed_changes is not None and str.__str__(typed_result) != str.__str__(result):
                    typed_changes.append(True)
                result = typed_result
            return result
        if isinstance(value, dict):
            return {proxy(key, secrets, typed=typed, typed_changes=typed_changes):
                    proxy(child, secrets, typed=typed, typed_changes=typed_changes) for key, child in value.items()}
        if isinstance(value, list):
            return [proxy(child, secrets, typed=typed, typed_changes=typed_changes) for child in value]
        return value


    def proxy_released(value, secrets=()):
        return proxy(value, secrets, typed=False)


    def contains_snmp(value, *, document=False):
        if isinstance(value, str):
            if SNMP_WORD.search(value):
                return True
            if value.lstrip()[:1] in ("{", "["):
                try:
                    decoded = loads(value)
                except (ValueError, RecursionError):
                    return False
                return isinstance(decoded, (dict, list)) and contains_snmp(decoded, document=True)
            return False
        if isinstance(value, dict):
            return any(contains_snmp(key, document=document) or contains_snmp(child, document=document)
                       for key, child in value.items())
        if isinstance(value, list):
            return any(contains_snmp(child, document=document) for child in value)
        return False


    def snmp_spans(value):
        return [(match.start(1), match.end(1), "community") for match in SNMP_VALUE.finditer(value.replace("\r", "\n"))
                if match.group(1) != "<REDACTED>"]


    def line_edits(text):
        changes = []
        for pattern in (ACCOUNT_USER, ACCOUNT_ENABLE):
            changes.extend((match.start(2), match.end(2), "<REDACTED>") for match in pattern.finditer(text))
        return changes

    return SimpleNamespace(current=current, released=released, proxy=proxy, proxy_released=proxy_released,
                           contains_snmp=contains_snmp, snmp_spans=snmp_spans, line_edits=line_edits)


def _hide(match):
    return match.group(1) + "<REDACTED>"


STAND = stand_ins(tracked.sub, tracked.replace, loads, dumps)
current, released, proxy, proxy_released = STAND.current, STAND.released, STAND.proxy, STAND.proxy_released
contains_snmp, snmp_spans, line_edits = STAND.contains_snmp, STAND.snmp_spans, STAND.line_edits
ACCOUNT_PATTERNS = (ACCOUNT_USER, ACCOUNT_ENABLE)
ACCOUNT_REPLACEMENTS = {ACCOUNT_ENABLE: lambda match: match.group(1) + "<REDACTED>"}
ACCOUNT_RULES = chain.AccountRules(ACCOUNT_HINT, ACCOUNT_PATTERNS, ACCOUNT_REPLACEMENTS, line_edits)
LAYERS = chain.Layers(current=current, released=released, proxy=proxy, proxy_released=proxy_released,
                      contains_snmp=contains_snmp, snmp_spans=snmp_spans, account=ACCOUNT_RULES,
                      product=product.redact, tracked_product=lambda: _tracked())
_TRACKED = []


def _tracked():
    if not _TRACKED:
        _TRACKED.append(chain.build_tracked_product(product))
    return _TRACKED[0]


FLOOR_NAMES = ("_FLOOR", "_FLOOR_DERIVED", "_PROXY_FLOOR", "_PROXY_FLOOR_DERIVED")


def new_ns():
    """The names of H/sanitize of 1.0.23 (the pins' vocabulary) as the new modules provide them."""
    ns = SimpleNamespace(**{name: getattr(floor, name) for name in dir(floor) if not name.startswith("__")})
    ns.Marked, ns.Track = Marked, Track
    ns.pin_mark_snmp = lambda value: chain._mark_snmp(snmp_spans, value)
    ns.pin_redact_snmp_credentials = lambda value: chain.redact_snmp_credentials(snmp_spans, value)
    ns.pin_mask_snmp = chain._mask_snmp
    ns.pin_mark_tracked = lambda value: chain._mark_tracked(snmp_spans, value)
    ns.pin_mask_tracked = chain._mask_tracked
    ns.pin_account_edits = lambda text: chain._account_edits(ACCOUNT_RULES, text, {})
    ns.pin_json_account_edits = lambda text: chain._json_account_edits(ACCOUNT_RULES, text, {})
    ns.pin_account_credentials = lambda value: chain._account_credentials(ACCOUNT_RULES, value)
    ns.pin_known_in_document = chain._known_in_document
    ns.pin_replace_known = chain._replace_known
    ns.pin_needs_worker = chain._needs_worker_before_mask
    ns.pin_floor_1_0_8_ranges = lambda value, normalized: chain._floor_1_0_8_ranges(LAYERS, value, normalized)
    ns.pin_later_layers = lambda value, normalized, typed: chain._later_layers(LAYERS, value, normalized, typed)
    ns.pin_redact_credentials = lambda value, normalized, cut=None: chain._redact_credentials(LAYERS, value, normalized, cut)
    ns.pin_settle_response = lambda value, secrets, helper=False: chain._settle_response(LAYERS, value, secrets, helper=helper)
    ns.pin_snmp_response = lambda value, secrets, helper=False: chain._snmp_response(LAYERS, value, secrets, helper=helper)
    ns.pin_response_chain = lambda text, secrets: chain._response_chain(LAYERS, text, secrets, current, proxy)
    ns.pin_redact_response = lambda text, secrets=(): chain.redact_response(LAYERS, text, secrets)
    ns.pin_floor_response = lambda text, secrets, floor_ranges, released_text: chain._floor_response(
        LAYERS, text, secrets, floor_ranges, released_text)
    ns.pin_settle_floor_result = lambda text, secrets: chain._settle_floor_result(LAYERS, text, secrets)
    ns.pin_hidden = lambda text, rules: floor._hidden_ranges(text, lambda marked: _RULES[rules](marked, ()))
    ns.pin_labeled = steps.redact_labeled_values
    ns.pin_attributes = steps.credential_attributes
    ns.pin_key_rests = lambda plain: steps.private_key_rests(plain, _attributes.forti_context(plain))
    return ns


_RULES = {"current": current, "released": released}


def decode_kind(kind, ns):
    if isinstance(kind, dict):
        if "ref" in kind:
            return getattr(ns, kind["ref"])
        if "origin" in kind:
            return ns._Origin(kind["origin"], kind["atom"])
    return ns.Track() if kind == "track" else kind


def decode(item, ns):
    if isinstance(item, dict):
        if "marked" in item:
            return ns.Marked(item["marked"], [(a, b, decode_kind(kind, ns)) for a, b, kind in item["spans"]])
        if "ref" in item:
            return getattr(ns, item["ref"])
        if "tuple" in item:
            return tuple(decode(value, ns) for value in item["tuple"])
        if "pairs" in item and len(item) == 1:
            return {decode(key, ns): decode(value, ns) for key, value in item["pairs"]}
        return {key: decode(value, ns) for key, value in item.items()}
    if isinstance(item, list):
        return [decode(value, ns) for value in item]
    return item


def encode_kind(kind, ns):
    for name in FLOOR_NAMES:
        if kind is getattr(ns, name):
            return {"ref": name}
    name = type(kind).__name__
    if name == "Track":
        return "track"
    if name == "_Origin":
        return {"origin": kind.offset, "atom": kind.atom}
    return kind


def encode(item, ns):
    if isinstance(item, str) and hasattr(item, "spans"):
        return {"marked": str(item), "spans": [[a, b, encode_kind(kind, ns)] for a, b, kind in item.spans]}
    if isinstance(item, dict):
        if any(hasattr(key, "spans") for key in item):   # ranges on a key are part of the result: ordered pairs
            return {"pairs": [[encode(key, ns), encode(value, ns)] for key, value in item.items()]}
        return {str(key): encode(value, ns) for key, value in item.items()}
    if isinstance(item, tuple):
        return [encode(value, ns) for value in item]
    if isinstance(item, list):
        return [encode(value, ns) for value in item]
    if item is None or isinstance(item, (str, int, float, bool)):
        return item
    return encode_kind(item, ns)


def run(operation, args, ns):
    """Apply ``operation`` to the decoded ``args``; the result in the encoded (JSON) form, or the error name."""
    args = decode(args, ns)
    try:
        if operation == "call":  # [function name, *arguments]
            function, *rest = args
            result = getattr(ns, function)(*rest)
            if hasattr(result, "__next__"):
                result = list(result)
        else:
            result = getattr(ns, "pin_" + operation)(*args)
    except Exception as error:  # the same refusal is the same behavior
        return {"error": type(error).__name__}
    return encode(result, ns)
