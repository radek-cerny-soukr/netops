"""Defense-in-depth secret redaction for MCP tool-call responses."""

from __future__ import annotations

from collections.abc import Iterable
import json
import re
from typing import Any
from netops.redaction import ENABLE_CRYPT_VALUE, PASSPHRASE_ASSIGNMENT, distinct_dict, json_envelope
from netops.redaction_spans import Marked
from netops_core.secret_classes import JUNOS_SNMP_BLOCK, SNMP_HOST_START, SNMP_LABELED_COMMUNITY_PREFIX

# The Helper's span operations: the same results as netops.redaction_spans for
# credential ranges, linear in the number of ranges, and they carry tracked ranges.
from .sanitize import edits, sub, replace, loads, dumps
from .sanitize import _wtp_128_length_password_capability, redact_snmp_credentials, _replace_credential, _SNMP_PREFIX
from .sanitize import _LINE_CREDENTIAL, _SECRET_WORD_TYPE, _replace_forti_enc, _replace_value, SHADOW_HASH
from .sanitize import _URL_TOKEN_PREFIX, _URL_TOKEN_VALUE


FORTI_ENC = re.compile(r"\bENC\s+[^\s\\]+")
PRIVATE_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)
_CISCO_SECRET_SUFFIX = r"(?:enable\s+)?(?:secret|password)(?:\s+\d+)?\s+)\S+"
CISCO_SECRET = re.compile(r"(?im)^([^\S\n]*" + _CISCO_SECRET_SUFFIX)
_CISCO_SECRET_AFTER_CR = re.compile(r"(?i)(?<=\r)([^\S\r\n]*" + _CISCO_SECRET_SUFFIX)
_SECRET_AFTER_EMPTY_ACCOUNT_LABEL = re.compile(
    r"(?im)((?:^|(?<=\r))[ \t]*(?:secret|password)(?:[ \t]+\d+)?[ \t]*[\r\n]+[ \t]*"
    r"(?:secret|password)(?:[ \t]+(?:\d+|" + _SECRET_WORD_TYPE + r")(?=[ \t]+\S))?[ \t]+)"
    + _LINE_CREDENTIAL
)
_WRAPPED_ENCRYPTED_PASSWORD = re.compile(
    r"(?im)((?:^|(?<=\r)|(?<![ \t])(?=[ \t]*\t))[ \t]*encrypted"
    r"(?:[^\S\r\n]*[\r\n]+[^\S\r\n]*(?:password|passwd)[^\S\r\n]+"
    r"|[^\S\r\n]+(?:password|passwd)[^\S\r\n]*[\r\n]+[^\S\r\n]*))"
    + _LINE_CREDENTIAL
)
_TYPED_WRAPPED_ENCRYPTED_PASSWORD = re.compile(
    r"(?i)((?<![\w-])(?:secret|password)[ \t]+(?:\d+|" + _SECRET_WORD_TYPE + r")[ \t]+"
    r"encrypted(?=[^\S\r\n]*[\r\n])\s+(?:password|passwd)[^\S\r\n]+)" + _LINE_CREDENTIAL
)
_INLINE_CISCO_ENABLE_SECRET = re.compile(
    r"(?i)(?<=[\t#>])(enable[ \t]+(?:secret|password)(?:[ \t]+\d+(?=[ \t]+\S))?[ \t]+)"
    + _LINE_CREDENTIAL
)
# The value after a secret/password type word, a level or an algorithm (verification): EOS
# `enable password sha512 $6$...`, IOS `enable secret level 15 5 $1$...`, IOS XE
# `enable algorithm-type scrypt secret ...`. It hides only the value token (the hash or
# password after the type), like CISCO_SECRET: what follows on the line stays (verification).
# A later rule of the 1.0.8 chain that took text after an anchor inside the value keeps what
# it hid hidden through the floor of the 1.0.8 proxy and the product (_sanitize_text, see the
# review). A numeric type alone is left to CISCO_SECRET, which is kept verbatim (1.0.6
# floor), runs afterwards and still hides its first token. The response chain computes its
# 1.0.8 floor without this rule (typed=False, sanitize._proxy_1_0_8).
CISCO_TYPED_SECRET = re.compile(
    r"(?im)((?:^|(?<=\r)|(?<![^\s#>])(?=enable[ \t]))[^\S\n]*"
    r"(?:enable[ \t]+(?P<algorithm>algorithm-type[ \t]+\S+[ \t]+)?)?(?:secret|password)"
    r"(?:[ \t]+(?P<level>level)[ \t]+\d+)?(?:[ \t]+(?:(?P<word>" + _SECRET_WORD_TYPE + r")|\d+(?=[ \t]+\S)))?[ \t]+)"
    r"(?(word)|(?(level)|(?(algorithm)|(?!))))\S+"
)
# SHADOW_HASH is the Helper rule (sanitize.SHADOW_HASH): an account line, only the hash value.
# An SNMP community only in SNMP syntax (`snmp community X`, `snmp-server community X`, `SNMP community string is: X`,
# `community string is: X`);
# a BGP community or route target (`Community: 65000:100`, `Extcommunity: RT:2:20`) is a routing fact.
LABELED_COMMUNITY = re.compile(
    r"""(?ix)
    (
      (?<![\w-])snmp(?:-server)?\s+community
      (?:
        \s+string\s+(?:configured|is)\s*[:=]\s*
        |\s+(?:configured|is)\s*[:=]\s*
        |[ \t]*[:=][ \t]*
        |[ \t]+(?!string\b|add[ \t]+[^\r\n]*\bname[ \t]*=|create[ \t]+(?=\S))
      )
      |\bcommunity\s+string\s+(?:configured|is)\s*[:=]\s*
    )
    ("(?:[^"\\]|\\.)*"|\S+)
    """
)
# A label inside a word stays a label (`fortitoken`, `adminpassword`) except sudoers `NOPASSWD:` and Proxmox
# `PVEAPIToken=` (the HTTP rule of the Helper masks its value); a
# vault reference `<vault-secret:NAME>` names a vault entry. A value that is already `<REDACTED>` is not taken again,
# also not with the blank before it when nothing follows on its line (`PrivateKey = <REDACTED>`).
SENSITIVE_TEXT_FIELD = re.compile(
    rf"""(?ix)
    ((?P<url_token>{_URL_TOKEN_PREFIX})
    |(?<!<vault-)(?<!NO)(?<!PVE)(?<!PVEAPI)"?(?:password|passwd|secret|(?:api[_-]?|access[_-]?)?token|private[_-]?key)"?[ \t]*[:=][ \t]*)
    (?(url_token){_URL_TOKEN_VALUE}
    |(?!<REDACTED>(?:[\s,}}\]\\]|$)|[ \t]*<REDACTED>[ \t]*(?:[\r\n]|$))(?:"(?:[^"\\]|\\.)*"|[^,}}\]\n]+))
    """
)
SENSITIVE_KEYS = {
    "password", "passwd", "secret", "token", "api_token", "access_token", "private_key", "auth_context",
}
# The key `community` (also `*_community`, `community_*`) names an SNMP credential only in an SNMP object: an object
# or an enclosing object with SNMP fields or a protocol discriminator. A BGP path keeps it.
# Keys that are SNMP words themselves are always credentials.
_SNMP_COMMUNITY_KEY = re.compile(r"(?:.*snmp.*community.*|.*community.*snmp.*|r[ow]_?community6?|"
                                 r"(?:read|write|read_only|read_write|readonly|readwrite|trap)_community|"
                                 r"community_string)")


def _community_key(name: str) -> bool:
    return name == "community" or name.endswith("_community") or name.startswith("community_")


def _snmp_object(item: dict) -> bool | None:
    """True for an SNMP record, false for a routing record, or inherit the parent context."""
    fields = {str(key).lower().replace("-", "_"): value for key, value in item.items()}
    protocols = {str(fields.get(key, "")).lower() for key in ("type", "protocol", "name")}
    if "bgp" in protocols or fields.keys() & {"bgp", "as_path", "local_pref", "route_target", "nlri"}:
        return False
    version = fields.get("version")
    if ("snmp" in protocols or any(key == "snmp" or key.startswith("snmp_") for key in fields)
            or (isinstance(version, (str, int)) and str(version).lower() in {"1", "v1", "2c", "v2c", "v3"})):
        return True
    if "prefix" in fields and "next_hop" in fields:
        return False
    return None


def _replace_typed(match):
    value = match.group(0)[len(match.group(1)):]
    return match.group(0) if value == "<REDACTED>" else match.group(1) + "<REDACTED>"


_COMMUNITY_AFTER_SNMP = re.compile(r"(?i)[ \t]+community\b")
_PASSWORD_AFTER_SET = re.compile(r"(?i)\s+(?:password|passwd)\s+\S")
_WRAPPED_COMMAND_AT_FIELD_END = re.compile(r"(?i)(?<![ \t])[ \t]+(?:set|unset|encrypted)(?=[ \t]*\r?$)")


def _replace_cisco_secret(match):
    prefix = match.group(1)
    value = match[0][len(prefix):].lower()
    if value in {":", "="}:
        return match[0]
    if value == "set" and _PASSWORD_AFTER_SET.match(match.string, match.end()):
        return match[0]
    if (("\n" in prefix or "\r" in prefix) and value in {"snmp", "snmp-server"}
            and _COMMUNITY_AFTER_SNMP.match(match.string, match.end())):
        return match[0]
    return prefix + "<REDACTED>"


def _replace_sensitive_text_field(match):
    if match["url_token"]:
        return match[1] + "<REDACTED>"
    if _wtp_128_length_password_capability(match):
        return match[0]
    suffix = _WRAPPED_COMMAND_AT_FIELD_END.search(match[0], len(match[1]))
    if suffix and _PASSWORD_AFTER_SET.match(match.string, match.start() + suffix.end()):
        return match[1] + '"<REDACTED>"' + match[0][suffix.start():]
    return match[1] + '"<REDACTED>"'


def _normalize_secrets(secrets: Iterable[object]) -> tuple[str, ...]:
    values = {str(value) for value in secrets if len(str(value).encode("utf-8")) >= 3}
    forms = {
        form for value in values for form in (
            value, dumps(value)[1:-1], dumps(value, ensure_ascii=False)[1:-1],
        )
    }
    return tuple(sorted(forms, key=len, reverse=True))


def _sanitize_text(value: str, secrets: Iterable[object] = (), *, typed=True, typed_changes=None) -> str:
    """Proxy text rules with optional typed account masking.

    ``typed_changes`` records changes from typed account masking for the complete response chain.

    The product redacts the proxy's output on its way to the AI client. When the new rule
    changed the text, every character that the released 1.0.8 proxy rules and the product
    hide of this text stays hidden (verification): both chains run over the text with origin
    ranges, and a character that the current chain leaves visible is masked in the proxy's
    output (sanitize._covering_floor). A text that carries ranges of an outer chain (the
    response chain, SNMP) gets the whole 1.0.8 floor carried through the rules instead.
    """
    from .sanitize import _origin
    changed, plain, output = [], str.__str__(value), None
    if typed and not isinstance(value, Marked) and CISCO_TYPED_SECRET.search(plain):
        # One pass with origin ranges gives the text and, if needed, the floor check.
        output = _proxy_rules(_origin(plain), secrets, True, changed)
        result = str.__str__(output)
    else:
        result = _proxy_rules(value, secrets, typed, changed)
    if not changed:
        return result
    if typed_changes is not None:
        typed_changes.append(True)
    from .sanitize import _PROXY_FLOOR, _covering_floor, _floored, _hidden_ranges, _mask_kept, _tracked_product, _atomize

    def later(text):
        return _tracked_product()(_atomize(text), secrets)[0]

    released = _hidden_ranges(plain, lambda text: later(_proxy_rules(text, secrets, False)))
    if not released:
        return result
    if output is None:
        output = _proxy_rules(_origin(plain), secrets, True)
    covered = _covering_floor(plain, released, output, later)
    if covered is output:
        return result
    if not isinstance(value, Marked):
        return str.__str__(covered)
    return _mask_kept(_proxy_rules(_floored(value, released, _PROXY_FLOOR), secrets, True), _PROXY_FLOOR)


def _proxy_rules(value, secrets, typed: bool, changed=None):
    """Apply proxy text rules in order and track typed account changes."""
    for secret in _normalize_secrets(secrets):
        value = replace(value, secret, "<REDACTED>")
    value = sub(PRIVATE_PEM, "<PRIVATE-KEY-REDACTED>", value)
    value = sub(FORTI_ENC, _replace_forti_enc, value)
    value = sub(SHADOW_HASH, lambda match: match.group(1) + "<REDACTED>", value)
    # A wrapped account rule can take the leading `snmp` of the next line as a value.
    # Mask the explicitly labeled community before applying those rules.
    value = sub(LABELED_COMMUNITY, _replace_credential, value)
    value = sub(PASSPHRASE_ASSIGNMENT, _replace_value, value)
    value = sub(_WRAPPED_ENCRYPTED_PASSWORD, _replace_credential, value)
    value = sub(_TYPED_WRAPPED_ENCRYPTED_PASSWORD, _replace_credential, value)
    value = sub(_SECRET_AFTER_EMPTY_ACCOUNT_LABEL, _replace_credential, value)
    if typed:
        typed_value = sub(ENABLE_CRYPT_VALUE, _replace_value, value)
        typed_value = sub(CISCO_TYPED_SECRET, _replace_typed, typed_value)
        typed_value = sub(_INLINE_CISCO_ENABLE_SECRET, _replace_credential, typed_value)
        if changed is not None and str.__str__(typed_value) != str.__str__(value):
            changed.append(True)
        value = typed_value
    value = sub(CISCO_SECRET, _replace_cisco_secret, value)
    value = sub(_CISCO_SECRET_AFTER_CR, _replace_cisco_secret, value)
    return sub(SENSITIVE_TEXT_FIELD, _replace_sensitive_text_field, value)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate key")
    return document


def _sanitize_object(value: Any, secrets: Iterable[object] = (), *, snmp=False, typed=True, typed_changes=None) -> Any:
    normalized = _normalize_secrets(secrets)

    def sensitive_key(key: object, snmp_context: bool) -> bool:
        name = str(key).lower().replace("-", "_")
        if _SNMP_COMMUNITY_KEY.fullmatch(name) or (snmp_context and _community_key(name)):
            return True
        return (
            name in SENSITIVE_KEYS
            or name.endswith(("_password", "_secret", "_token", "_private_key"))
            or name.startswith(("password_", "secret_", "token_", "private_key_"))
        )

    def walk(item: Any, snmp_context: bool = False) -> Any:
        if isinstance(item, str):
            return walk_text(item)
        if isinstance(item, (int, float)) and not isinstance(item, bool):
            number = dumps(item)
            return "<REDACTED>" if any(secret in number for secret in normalized) else item
        if isinstance(item, list):
            return [walk(child, snmp_context) for child in item]
        if isinstance(item, dict):
            context = _snmp_object(item)
            if context is None:
                context = snmp_context
            return distinct_dict([
                (walk(key), "<REDACTED>" if sensitive_key(key, context) else walk(child, context))
                for key, child in item.items()
            ])
        return item

    def walk_text(text: str) -> str:
        if text.lstrip()[:1] in ("{", "["):
            try:
                decoded = loads(text, object_pairs_hook=_unique_pairs)
            except (ValueError, RecursionError):
                decoded = None
            if isinstance(decoded, (dict, list)):
                cleaned = walk(decoded)
                if cleaned == decoded:
                    return text
                return dumps(cleaned, separators=(",", ":"), ensure_ascii=False)
        cleaned = _sanitize_text(text, normalized, typed=typed, typed_changes=typed_changes)
        return redact_snmp_credentials(cleaned) if snmp else cleaned

    return walk(value)


_SNMP_CANDIDATE = re.compile(
    r"^" + _SNMP_PREFIX + r"(?:config[ \t]+(?:system[ \t]+snmp[ \t]+(?:community|user)"
    r"|switch-controller[ \t]+snmp-community|wireless-controller[ \t]+snmp|snmp-community)\b"
    r"|set[ \t]+community[ \t]+|configure[ \t]+snmp(?:v3)?[ \t]+(?:add|delete)[ \t]+community\b)"
    r"|^" + SNMP_HOST_START + r"|^" + SNMP_LABELED_COMMUNITY_PREFIX, re.I | re.M)
_SNMP_DOCUMENT_VALUE = re.compile(r"(?i)(?<![\w-])(?:snmp(?:-server)?[ \t]+community|r[ow]community6?)[ \t]+")


def _contains_snmp(value, *, document=False):
    if isinstance(value, str):
        if _SNMP_CANDIDATE.search(value.replace("\r", "\n")) or JUNOS_SNMP_BLOCK.search(value):
            return True
        if document and _SNMP_DOCUMENT_VALUE.search(value):
            return True
        if value.lstrip()[:1] in ("{", "["):
            try:
                decoded = loads(value, object_pairs_hook=_unique_pairs)
            except (ValueError, RecursionError):
                return False
            if isinstance(decoded, (dict, list)):
                return _contains_snmp(decoded, document=True)
        return False
    if isinstance(value, dict):
        return any(_contains_snmp(key, document=document) or _contains_snmp(child, document=document)
                   for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_snmp(child, document=document) for child in value)
    return False


def sanitize_object(value: Any, secrets: Iterable[object] = ()) -> Any:
    if _contains_snmp(value, document=True):
        from .sanitize import _snmp_response
        return _snmp_response(value, tuple(secrets))
    return _sanitize_object(value, secrets)


def sanitize_text(value: str, secrets: Iterable[object] = ()) -> str:
    if _contains_snmp(value, document=True):
        return sanitize_object(value, secrets)
    if json_envelope(value):
        cleaned = _sanitize_object(value, secrets)
        if cleaned != value:
            return cleaned
        # Schema probes also ask the raw rules about suffix fields such as '"fortitoken":'.
    return _sanitize_text(value, secrets)
