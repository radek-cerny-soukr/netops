"""The response redaction of every output (Core home, 1.0.24; the logic is that of netops.redaction of 1.0.23).

``redact`` hides the value of every secret that a released chain hid (docs/security/redaction-versions.md): a secret
field of a JSON object, a label and its value in text, a private key, a value of a secret class, the value of a
credential attribute (the final pass) and every known secret passed by the caller, also where it runs across several
tokens of an embedded JSON document. Markers of original ranges (``spans.Marked``) follow every substitution.
"""
import bisect
from functools import cache
import json
import re
from .spans import edits, sub, replace, loads, dumps, _JSON_STRING, _boundaries
from .. import credential_attributes
from ..secret_classes import (_exos_rules, _ruckus_rules, CREDENTIAL_HEADS, PLACEHOLDER_STARTS, SECRET_VALUE_LABELS, WEBHOOK_PATH_SECRETS, WEBHOOK_PATH_WORDS,
                              labeled_redaction_spans)

SECRET_FIELDS = frozenset(("authorization", "password", "passphrase", "secret", "token", "access_token", "refresh_token", "auth_context", "private_key", "passwd", "psksecret", "snmp_community", "credentials", "proxy_authorization", "cookie", "set_cookie", "x_api_key", "api_key", "mcp_session_id", "url_query", "auth_pwd", "priv_pwd"))
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
PVE_TOKEN = re.compile(r"""(?i)((?<![\w-])PVEAPIToken=[^=\s,;"']+=)(?!<REDACTED>(?=$|[\s,;"']+))([^\s,;"']+)""")
PASSPHRASE_ASSIGNMENT = re.compile(
    r"""(?i)((?:"passphrase"|'passphrase'|(?<![\w-])passphrase)[ \t]*[=:][ \t]*)"""
    r"""("(?:[^"\\\r\n]|\\[^\r\n])*"|'[^'\r\n]*'|[^\s,;"']+)"""
)
ENABLE_CRYPT_VALUE = re.compile(
    r"""(?i)(?<![\w-])(enable[ \t]+(?:algorithm-type[ \t]+\S+[ \t]+)?(?:secret|password)[ \t]+"""
    r"""(?:level[ \t]+\d+[ \t]+)?(?:[\w.-]+[ \t]+)?(?:[^$\s:"']+:)?\$(?:1|5|6|apr1)\$"""
    r"""(?:rounds=\d+\$)?[^$\s"']+\$)(?!\[REDACTED\]|<REDACTED>)([^\s,;"']+)"""
)
_ENABLE_TYPED_VALUE = re.compile(
    r"""(?i)(?<![\w-])(enable[ \t]+(?:algorithm-type[ \t]+\S+[ \t]+)?(?:secret|password)[ \t]+"""
    r"""(?:level[ \t]+\d+[ \t]+)?(?:sha512|sha256|sha1|scrypt|pbkdf2|md5)[ \t]+)"""
    r"""(?!\[REDACTED\]|<REDACTED>)[^\s,;"']+"""
)
_ENCRYPTED_SECRET_VALUE = re.compile(
    r"""(?im)(^[ \t]*(?:configure[ \t]+(?:\S+[ \t]+)*?)?encrypted[ \t]+secret[ \t]+(?:ENC[ \t]+(?=\S))?)"""
    r"""(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'[^'\r\n]*'|[^\s"']+|["'][^\r\n]*)"""
)
_URL_TOKEN_PREFIX = r"(?<=[?&])(?:api[_-]?|access[_-]?)?token="
_URL_TOKEN_VALUE = r"""[^&#\s"']+"""

# The Unicode format characters (general category Cf): bidi embeddings, overrides, isolates and marks, zero-width
# characters, the BOM, the invisible operators, the interlinear annotation and the tag characters. They are removed
# before any rule reads a text: inside a label they would hide it from the rules (`pass\u200bword=`), and a bidi
# override makes a reader see the text in another order. The ranges are those of the Unicode database of the runtime
# (test_redaction_common_secret_forms compares them).
FORMAT_CONTROL = re.compile(
    r"[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    r"\u2066-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]"
)
# A value that is already a placeholder of a redaction layer (this module, the Helper, FortiOS `ENC <redacted>`).
PLACEHOLDER = re.compile(r"\[REDACTED\]|<REDACTED(?::credential(?:#[0-9]+)?)?>|<redacted>|<PRIVATE-KEY-REDACTED>")
# A placeholder can also be cut at the end of a text: a page of a paged read ends inside a long line (`<REDA`).
# A placeholder in quotes (`secret 9 "<REDACTED>"`, the Helper masks inside the quotes) is a placeholder too.
_NOT_PLACEHOLDER = (r"""(?!["']?[^\s,;"']*(?:\[REDACTED\]|<REDACTED|<redacted|<PRIVATE-KEY-REDACTED>))"""
                    r"""(?!["']?[<\[][\w:#-]*\Z)""")
_QUOTED_VALUE = r'"(?:[^"\\\r\n]|\\[^\r\n])*"' + r"|'[^'\r\n]*'"
# `secret <value>` in the CLI syntax of the vendors (IOS/IOS XE `enable secret 9 …`, `username … secret 5 …`, EOS
# `username … secret sha512 …`, Junos `secret "…"`, Switch Engine `shared-secret encrypted "…"`) and in free text of
# a log. After a type (a number, a hash name, `encrypted`) or in quotes any value is the secret. A bare value is taken
# when it looks like a credential (a digit, a symbol or a change of case inside it), so prose (`the secret is`,
# `shared secret mismatch`) and an address (`secret 192.0.2.1`) stay as they are. The level and the type are atomic: a
# type before a placeholder (`secret 5 <REDACTED:credential#1>`) is never taken for the value, and neither is a type
# word at the end of a text (a page that ends with `secret sha512`).
SECRET_WORD_VALUE = re.compile(
    r"""(?i)((?<![A-Za-z0-9])(?:[A-Za-z]+[-_])?secret[ \t]+(?>(?:level[ \t]+\d+[ \t]+)?"""
    r"""(?:(?P<typed>(?:\d{1,2}|sha512|sha256|sha1|scrypt|pbkdf2|md5|encrypted)[ \t]+)(?=\S))?))"""
    + _NOT_PLACEHOLDER +
    r"""(?:""" + _QUOTED_VALUE + r"""|(?(typed)|"""
    # a bare value: no address, no type word, and the look of a credential
    r"""(?!\d{1,3}(?:\.\d{1,3}){3}(?![\w.]))"""
    r"""(?!(?:\d{1,2}|sha512|sha256|sha1|scrypt|pbkdf2|md5|encrypted|level)(?![^\s,;"']))"""
    r"""(?=[^\s,;"']*(?:[0-9$!@#%^&*+/\\_~]|(?-i:[a-z][A-Z]))))"""
    r"""[^\s,;"'=:|][^\s,;"']*)"""
)


# The SNMP v1/v2c community in CLI syntax: IOS, IOS XE, NX-OS, EOS and Fabric Engine `snmp-server community <value>`,
# Junos `set snmp community <value>`, net-snmp `rocommunity`/`rwcommunity`, Switch Engine `configure snmp add
# community readonly|readwrite [encrypted|hex] <value>`. `community` alone is a BGP word (`set community 65000:100`,
# `policy-options community NAME members …`) and stays.
@cache
def _snmp_community_value():
    return re.compile(
        r"""(?i)((?<![\w-])(?>snmp(?:-server)?[ \t]+community|r[ow]community6?"""
        rf"""|{_exos_rules().COMMUNITY_COMMAND})[ \t]+)"""
        r"""(?!string\b|add[ \t]+[^\r\n]*\bname[ \t]*=|create[ \t]+(?=\S))""" + _NOT_PLACEHOLDER +
        r"""(?:""" + _QUOTED_VALUE + r"""|[^\s,;"'|][^\s,;"']*)"""
    )


# Tokens of a known shape, wherever they stand (also without a label): GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
# `github_pat_`), GitLab (`glpat-`) and Slack (`xoxb-`, `xoxp-` …). The prefix names the kind and stays; the rest is
# the value. An AWS access key ID (`AKIA…`, `ASIA…`) names an account and stays (secret class credential-attribute,
# netops_core.secret_classes `access-key-id`); the secret key is masked by its label.
KNOWN_TOKENS = (
    re.compile(r"(?<![A-Za-z0-9])(gh[pousr]_)[A-Za-z0-9]{30,}"),
    re.compile(r"(?<![A-Za-z0-9])(github_pat_)[A-Za-z0-9_]{30,}"),
    re.compile(r"(?<![A-Za-z0-9])(glpat-)[A-Za-z0-9_.-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])(xox[abposr]-)[A-Za-z0-9-]{10,}"),
)


@cache
def _common_secret_forms():
    return (SECRET_WORD_VALUE, _snmp_community_value(), *KNOWN_TOKENS)


# One scan decides whether a string can hold any of them or a format character: the rules run only then.
COMMON_CANDIDATE = re.compile(r"(?i:secret|community)|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|"
                              + FORMAT_CONTROL.pattern)


# The label stays, only the value is hidden (`password: [REDACTED]`). A label inside a word stays a label
# (`fortitoken`), except sudoers `NOPASSWD:` and the Proxmox token ID handled below.
# A vault reference `<vault-secret:NAME>` names a vault entry, not a value. `community` is a secret
# only in SNMP syntax, which the Helper masks; a BGP community stays.
_LABELED_VALUE = re.compile(
    rf"""(?i)((?P<url_token>{_URL_TOKEN_PREFIX})"""
    r"""|(?<!<vault-)(?<!NO)(?<!PVEAPI)(?:password|passwd|secret|token|snmp[-_ ]?community)"""
    rf"""\s*(?:=|:)\s*(?:ENC[ \t]+(?=\S))?)(?(url_token){_URL_TOKEN_VALUE}|[^\s,;]+)"""
)


@cache
def _patterns():
    return (
        _LABELED_VALUE,
        # a standalone `unset password` carries no value: the rule does not start inside the word `unset` and take the next
        # line (`next`/`end`); inside other words (`sunset`) the 1.0.6 rule stays. A value on the line of `unset password` is still replaced, as in 1.0.6.
        re.compile(r"(?im)((?:(?:(?<!un)|(?<=\wun))set|encrypted)\s+(?:password|passwd)\s+"
                   r"|(?<=(?<!\w)un)set\s+(?:password|passwd)[^\S\r\n]+)"
                   r"(?![ \t]*(?:set|unset|encrypted)\s+(?:password|passwd)\s+)[^\r\n]+?"
                   r"(?=(?<![ \t])[ \t]+(?:set|unset|encrypted)\s+(?:password|passwd)\s+|[\r\n]|\Z)"),
        # The line anchor distinguishes the command from prose. The legacy trailing form can follow other command words.
        _ENCRYPTED_SECRET_VALUE,
        re.compile(r"(?im)((?:set|encrypted(?=[ \t]+\S+[ \t]+(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|ENC[ \t]+\S+|\S+)[ \t]*\r?$))"
                   r"[ \t]+(?:psksecret|secret|passphrase|auth-pwd|priv-pwd)[ \t]+)[^\r\n]+"),
        re.compile(r'(?i)("(?:password|passwd|passphrase|secret|token)"\s*:\s*")(?:[^"\\\r\n]|\\.)*(?=")'),
        _ruckus_rules().PASSPHRASE_ASSIGNMENT,
        PVE_TOKEN,
        PASSPHRASE_ASSIGNMENT,
        ENABLE_CRYPT_VALUE,
        _ENABLE_TYPED_VALUE,
    )


def __getattr__(name):
    # Keep the original tables accessible without loading other families at import time.
    if name == "SNMP_COMMUNITY_VALUE":
        return _snmp_community_value()
    if name == "COMMON_SECRET_FORMS":
        return _common_secret_forms()
    if name == "PATTERNS":
        return _patterns()
    raise AttributeError(name)


# A vault reference names a vault entry (`<vault-secret:NAME>`, `<vault-passphrase:NAME>`); it is no secret value,
# also as the value of a secret key.
VAULT_REFERENCE = re.compile(r"<vault-[a-z][a-z-]*:[^<>\s]{1,256}>")
# The same as the whole value of a text rule, quoted or not, stays too (an Admin preview line
# `set psksecret "<vault-secret:NAME>"`); a value that holds anything beside the reference is still hidden.
_VAULT_REFERENCE_VALUE = re.compile(r"""("?)<vault-[a-z][a-z-]*:[^<>\s"]{1,256}>\1[ \t]*""")

# The values of three secret classes that the value rules of 1.0.19 (secret-class-values-3) mask and those of 1.0.18
# published (docs/security/redaction-versions.md, rule 4): the token in the path of an incoming webhook URL, the JSON
# integration keys routing_key and service_key and the FortiToken activation code. The rules, the labels and the words
# that select the strings that can hold such a value are those of Core (netops_core.secret_classes: WEBHOOK_PATH_SECRETS
# and WEBHOOK_PATH_WORDS, SECRET_VALUE_LABELS and labeled_redaction_spans).
SECRET_CLASS_CANDIDATES = (*SECRET_VALUE_LABELS, *WEBHOOK_PATH_WORDS)
# The members of a JSON object that hold such a value; an empty value names no secret.
SECRET_CLASS_FIELDS = frozenset(label.replace("-", "_") for label in SECRET_VALUE_LABELS)
# The last words of an attribute name that class credential-attribute (netops_core.credential_attributes) masks: a line
# `set authentication-text X` or `set auth-key X` holds no other candidate word, and the step runs only on a string
# that the scan selected.
CREDENTIAL_CANDIDATES = tuple(sorted(CREDENTIAL_HEADS))
# `auth-string`, `authentication-text` (secret_classes.credential_name: auth or authentication before string or text);
# the separator may be any of - _ . or none (camelCase).
CREDENTIAL_PHRASE = r"auth(?:entication)?[-_. ]?(?:string|text)"
# A value that is already a placeholder or a vault reference.
_PLACEHOLDER_START = PLACEHOLDER_STARTS

# The prefixes of KNOWN_TOKENS; `secret` and `community` are candidates already.
TOKEN_CANDIDATES = ("gh[pousr]_", "github_pat_", "glpat-", "xox[abposr]-")

CANDIDATE = re.compile(
    r"\\|-----BEGIN |passwd|community|" + CREDENTIAL_PHRASE + "|" + "|".join(TOKEN_CANDIDATES) + "|"
    + FORMAT_CONTROL.pattern + "|"
    + "|".join(re.escape(field).replace("_", "[-_]")
               for field in (*sorted(SECRET_FIELDS), *SECRET_CLASS_CANDIDATES, *CREDENTIAL_CANDIDATES)),
    re.I,
)

# The shortest word candidate; a format character (one character) is checked apart in has_candidate.
MIN_CANDIDATE_LENGTH = min(map(len, (*SECRET_FIELDS, *SECRET_CLASS_CANDIDATES, *CREDENTIAL_CANDIDATES, "authstring", "-----BEGIN ", "passwd", "community", "ghp_", "glpat-", "xoxb-")))


# The name contains redact, so CodeQL does not take its result for a secret (see
# netops_core.secret_classes.labeled_redaction_spans).
def redact_secret_class_values(text, mask="[REDACTED]"):
    """``text`` with the values of the secret classes of SECRET_CLASS_CANDIDATES replaced by ``mask``: the token of
    every recognized webhook URL path (Core WEBHOOK_PATH_SECRETS) and the value after routing_key, service_key or
    activation-code that Core classifies as a secret (secret_classes.labeled_redaction_spans, plain and escaped JSON and
    free text). The label, the host, the IDs and every other word stay; a placeholder stays as it is, so a second pass
    changes nothing."""
    for pattern in WEBHOOK_PATH_SECRETS:
        text = sub(pattern, lambda match: match[1] + mask, text)
    changes = [(start, end, mask) for start, end in labeled_redaction_spans(text)]
    return edits(text, changes) if changes else text

# The names of this function and of redact_common_secret_forms contain redact, so CodeQL does not take their result
# for a secret (see netops_core.secret_classes.labeled_redaction_spans): it reaches every output of the response
# redaction and of the Helper device logs (1.0.22 candidate: result set over 2 GiB otherwise).
def common_secret_form_redaction_spans(text, pattern):
    """The positions of every match of ``pattern`` (one of COMMON_SECRET_FORMS) in ``text``, in order, as ``(start,
    end, low, high)``: the match and the range ``text[low:high]`` of its value that a mask replaces (inside its quotes
    for a value in quotes). The label, the type and the token prefix before ``low`` and a closing quote stay. A vault
    reference stays as it is: ``low`` and ``high`` are None. Only positions, no text: each caller builds the edits of
    the match with its own mask (redaction_spans.edits)."""
    spans = []
    for match in pattern.finditer(text):
        start, end = match.span()
        low = start + len(match.group(1))
        if _VAULT_REFERENCE_VALUE.fullmatch(text, low, end):
            spans.append((start, end, None, None))
        elif end - low >= 2 and text[low] in "\"'" and text[end - 1] == text[low]:
            spans.append((start, end, low + 1, end - 1))
        else:
            spans.append((start, end, low, end))
    return spans

def redact_common_secret_forms(text, mask="[REDACTED]"):
    """``text`` with the value of every COMMON_SECRET_FORMS match replaced by ``mask``: `secret <value>`, the SNMP
    community in CLI syntax and the tokens of a known shape. The label, the type and the token prefix stay; a vault
    reference and a placeholder stay as they are, so a second pass changes nothing. A value in quotes is masked inside
    its quotes, as the Helper masks a log value. The Helper applies the same rules to device logs
    (netops_helper.sanitize.redact_device_log) with its own mask, from the same positions
    (common_secret_form_redaction_spans)."""
    if COMMON_CANDIDATE.search(text) is None:
        return text
    for pattern in _common_secret_forms():
        changes = [(start, end, text[start:end] if low is None else text[start:low] + mask + text[high:end])
                   for start, end, low, high in common_secret_form_redaction_spans(text, pattern)]
        if changes:
            text = edits(text, changes)
    return text


def strip_format_controls(text):
    """``text`` without the Unicode format characters of FORMAT_CONTROL."""
    return sub(FORMAT_CONTROL, "", text)


def mask_credential_attribute_values(text, mask="[REDACTED]"):
    """The final credential-attribute pass of the gateway response redaction chain (netops_core.credential_attributes),
    as the Helper applies it (netops_helper.sanitize._credential_attributes): the value of a ``set <attribute> <value>``
    configuration line whose attribute names a credential. Idempotent: a placeholder is never masked again."""
    plain = str.__str__(text)
    if "set" not in plain:
        return text
    forti = credential_attributes.forti_context(plain)
    return sub(credential_attributes.SET_LINE,
               lambda match: credential_attributes.mask_set_line(match.group(0), lambda: mask, forti=forti)[0], text)

# The envelope of an embedded JSON document: the first and the last character that is not whitespace (`\s` is the
# whitespace of str.strip). The patterns read the string in place; lstrip()/rstrip() would copy a whole device output
# that starts or ends with a line break before the document is even recognised.
JSON_START = re.compile(r"\s*[\[{]")
JSON_END = re.compile(r"[\]}]\s*\Z")

def json_envelope(item):
    if type(item) is str:
        return JSON_START.match(item) is not None and JSON_END.search(item) is not None
    # A str subclass keeps the reference path, including its own lstrip() (test_redaction_short_string_contract).
    return item.lstrip().startswith(("{", "[")) and str.rstrip(item).endswith(("}", "]"))

class DuplicateKey(Exception):
    """An embedded JSON object names a key twice: the decoder would keep only the last value."""

def unique_keys(pairs):
    # object_pairs_hook of the single parse of an embedded document. A repeated key would let the decoder drop an
    # earlier value (`{"password": "...", "password": null}`) that the original string still carries.
    document = dict(pairs)
    if len(document) != len(pairs):
        raise DuplicateKey
    return document

class Pairs(list):
    """An embedded JSON object with a repeated key, as its (key, value) pairs in document order."""

def distinct_dict(pairs):
    """Keep entries whose keys became equal during redaction, in document order."""
    original = dict(pairs)
    if len(original) == len(pairs):
        return original
    reserved = original.keys()
    result, next_number = {}, {}
    for key, value in pairs:
        if key in result:
            number = next_number.get(key, 2)
            while f"{key} ({number})" in reserved:
                number += 1
            next_number[key] = number + 1
            key = edits(key, [(len(key), len(key), f" ({number})")])
        result[key] = value
    return result

def _encode(value):
    # The compact encoding of dumps(…, separators=(",", ":"), ensure_ascii=False), also for Pairs.
    if isinstance(value, Pairs):
        return "{" + ",".join(_encode(str(key)) + ":" + _encode(part) for key, part in value) + "}"
    if isinstance(value, dict):
        return "{" + ",".join(_encode(str(key)) + ":" + _encode(part) for key, part in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode(part) for part in value) + "]"
    return json.dumps(value, ensure_ascii=False)

_JSON_VALUE_TOKEN = re.compile(
    rf"(?P<string>{_JSON_STRING.pattern})|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null",
    re.S,
)


def _mask_spanning(text, ranges):
    """Mask overlapping string contents and whole scalar tokens, preserving the JSON delimiters."""
    tokens = list(_JSON_VALUE_TOKEN.finditer(text))
    starts = [token.start() for token in tokens]
    pieces = []
    for low, high in ranges:
        for index in range(max(bisect.bisect_right(starts, low) - 1, 0), len(tokens)):
            token = tokens[index]
            start, end = token.span()
            if start >= high:
                break
            if not token["string"]:
                if end > low:
                    pieces.append((start, end, False))
                continue
            a, b = max(low, start + 1), min(high, end - 1)
            if a >= b:
                continue
            bounds = [start + offset for offset in _boundaries(text[start:end])]
            a = bounds[max(bisect.bisect_right(bounds, a) - 1, 0)]
            b = bounds[min(bisect.bisect_left(bounds, b), len(bounds) - 1)]
            if a < b:
                pieces.append((a, b, True))
    joined = []
    for start, end, string in sorted(pieces):
        if joined and start <= joined[-1][1] and string == joined[-1][2]:
            joined[-1] = (joined[-1][0], max(end, joined[-1][1]), string)
        else:
            joined.append((start, end, string))
    return edits(text, [(start, end, '[REDACTED]' if string else '"[REDACTED]"') for start, end, string in joined])

def _spanning_ranges(text, known):
    ranges, position = [], 0
    while True:
        begin = KEY_BEGIN.search(text, position)
        end = begin and KEY_END.search(text, begin.end())
        if not end:
            break
        ranges.append((begin.start(), end.end()))
        position = end.end()
    for secret in known:
        position = text.find(secret)
        while position >= 0:
            ranges.append((position, position + len(secret)))
            position = text.find(secret, position + len(secret))
    return ranges

def has_candidate(text):
    if len(text) < MIN_CANDIDATE_LENGTH and "\\" not in text and FORMAT_CONTROL.search(text) is None:
        return False
    for start in range(0, len(text), 16384):
        if CANDIDATE.search(text, start, start + 16448):
            return True
    return False

def private_keys(text):
    changes, position = [], 0
    while True:
        begin = KEY_BEGIN.search(text, position)
        end = begin and KEY_END.search(text, begin.end())
        if not end:
            break
        changes.append((begin.start(), end.end(), "[REDACTED]"))
        position = end.end()
    return edits(text, changes)

# A label after `set` or `encrypted` is itself the anchor of PATTERNS[1]: kept, that rule could take the rest of the
# line (across a line end) with the anchor of the next secret. There PATTERNS[0] hides the label too, as in 1.0.6.
_ANCHORED_LABEL = re.compile(r"(?i)(?:set|encrypted)\s+\Z")


def _replacement(match):
    prefix = match.group(1) if match.re.groups else ''
    if _VAULT_REFERENCE_VALUE.fullmatch(match[0][len(prefix):]):
        return match[0]
    if match.re is _LABELED_VALUE:
        if match["url_token"] and match[0][len(prefix):] == "<REDACTED>":
            return match[0]
        if _ANCHORED_LABEL.search(match.string, max(0, match.start() - 64), match.start()):
            return '[REDACTED]'
    # Only the complete, value-free canonical PSK label survives. Trailing text,
    # quotes, ENC, malformed labels and literal backslash-newlines still get hidden.
    if (prefix.split()[-1:] == ['psksecret'] and
            re.fullmatch(r'<REDACTED:credential#[1-9][0-9]*>', match.group(0)[len(prefix):])):
        return match.group(0)
    return prefix + '[REDACTED]'


def redact(value, secrets=()):
    paths = []
    known = tuple(item for item in secrets if isinstance(item, str) and item)
    def visit(item, path, encoded=False):
        if type(item) is str and not has_candidate(item) and not any(secret in item for secret in known):
            return item
        if isinstance(item, (dict, Pairs)):
            cleaned = []
            for key, part in (item if isinstance(item, Pairs) else item.items()):
                clean_key = visit(key if isinstance(key, str) else str(key), path + ['$key']) if encoded else key
                field_path = path + [str(clean_key)]
                # In an embedded document a key that redaction changed, or one that a text rule would continue past
                # its colon (`"set password ":`), hides its own value; the rest of the document stays.
                if clean_key != key or (encoded and any(pattern.search(dumps(str(key)) + ':') for pattern in _patterns()[:2])):
                    cleaned.append((clean_key, '[REDACTED]'))
                    paths.append(field_path)
                    continue
                if (str(key).lower().replace("-", "_") in SECRET_FIELDS and part is not None
                        and not (isinstance(part, str) and VAULT_REFERENCE.fullmatch(part))):
                    cleaned.append((key, "[REDACTED]"))
                    paths.append(field_path)
                elif (str(key).lower().replace("-", "_") in SECRET_CLASS_FIELDS and isinstance(part, str) and part
                        and not VAULT_REFERENCE.fullmatch(part) and not part.startswith(_PLACEHOLDER_START)):
                    cleaned.append((key, "[REDACTED]"))
                    paths.append(field_path)
                else:
                    cleaned.append((key, visit(part, field_path, encoded)))
            return Pairs(cleaned) if isinstance(item, Pairs) else distinct_dict(cleaned)
        if isinstance(item, list):
            return [visit(part, path + [str(index)], encoded) if encoded or isinstance(part, (dict, list, str)) else part for index, part in enumerate(item)]
        if encoded and not isinstance(item, (dict, list, str)) and any(secret in dumps(item) for secret in known):
            paths.append(path)
            return '[REDACTED]'
        if isinstance(item, str):
            if item in known:
                paths.append(path)
                return '[REDACTED]'
            output = item
            if json_envelope(item):
                duplicate = False
                try:
                    decoded = loads(item, object_pairs_hook=unique_keys)
                except DuplicateKey:
                    if type(item) is not str:
                        # A string with tracked ranges (the Helper's verification) has no pair decoder that keeps
                        # them: withhold that document.
                        paths.append(path)
                        return dumps('[REDACTED]')
                    # Every pair of the document, also each value of a repeated key, in document order.
                    decoded, duplicate = json.loads(item, object_pairs_hook=Pairs), True
                except (ValueError, RecursionError):
                    decoded = None
                if isinstance(decoded, (dict, list)):
                    cleaned = visit(decoded, path + ["$json"], True)
                    if cleaned == decoded:
                        output = item
                    elif duplicate:
                        output = _encode(cleaned)
                    else:
                        output = dumps(cleaned, separators=(",", ":"), ensure_ascii=False)
                    # A private key or a known secret can run across several JSON tokens.
                    spanning = _spanning_ranges(output, known)
                    if spanning:
                        output = _mask_spanning(output, spanning)
                        if private_keys(output) != output or any(secret in output for secret in known):
                            # The secret lies in the punctuation between tokens: no value can be masked alone.
                            output = dumps('[REDACTED]')
                    if output != item:
                        paths.append(path)
                    return output
            common = COMMON_CANDIDATE.search(output) is not None
            if common:
                output = sub(FORMAT_CONTROL, "", output)
            for secret in sorted(known, key=len, reverse=True):
                output = replace(output, secret, "[REDACTED]")
            output = private_keys(output)
            for pattern in _patterns():
                output = sub(pattern, _replacement, output)
            if common:
                # COMMON_CANDIDATE already selected this string: the rules run without a second scan (no rule matches
                # a text without a candidate, so the result is that of redact_common_secret_forms).
                for pattern in _common_secret_forms():
                    changes = [(start, end, output[start:end] if low is None
                                else output[start:low] + "[REDACTED]" + output[high:end])
                               for start, end, low, high in common_secret_form_redaction_spans(output, pattern)]
                    if changes:
                        output = edits(output, changes)
            output = redact_secret_class_values(output)
            output = mask_credential_attribute_values(output)
            if output != item:
                paths.append(path)
            return output
        return item
    payload = visit(value, [])
    return payload, paths

def placeholder_paths(value):
    """The paths (named as redact names them, `$json` for an embedded JSON document) of the strings of ``value`` that
    hold a placeholder of a redaction layer (PLACEHOLDER), inner paths before the string that holds them. The worker
    adds them to `netops/redactions`: a value that an earlier layer (the Helper) already masked is a redaction of the
    response although this module leaves the string unchanged."""
    paths = []
    def visit(item, path):
        if isinstance(item, dict):
            for key, part in item.items():
                visit(part, path + [str(key)])
        elif isinstance(item, list):
            for index, part in enumerate(item):
                visit(part, path + [str(index)])
        elif isinstance(item, str) and PLACEHOLDER.search(item):
            if json_envelope(item):
                try:
                    decoded = json.loads(item)
                except (ValueError, RecursionError):
                    decoded = None
                if isinstance(decoded, (dict, list)):
                    visit(decoded, path + ["$json"])
            paths.append(path)
    visit(value, [])
    return paths

def terminal_safe(value):
    return dumps(value, ensure_ascii=True, sort_keys=True)
