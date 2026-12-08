"""Unoptimized reference for the current redaction contract; frozen 1.0.6 lives separately.

1.0.18 (docs/security/secret-classes.md): a label stays (`password: [REDACTED]`, except after `set`/`encrypted`), a word
that contains a label and a vault reference are no secret, `community` only as `snmp community`, an embedded
document is not withheld for one value (a repeated key, a key holding a secret, a private key or known secret across
string tokens masks only those values)."""
import json
import re

SECRET_FIELDS = frozenset(("authorization", "password", "passphrase", "secret", "token", "access_token", "refresh_token", "auth_context", "private_key", "passwd", "psksecret", "snmp_community", "credentials", "proxy_authorization", "cookie", "set_cookie", "x_api_key", "api_key", "mcp_session_id", "url_query", "auth_pwd", "priv_pwd"))
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
PATTERNS = (
    re.compile(r"(?i)((?<!<vault-)(?<!NO)(?<!PVEAPI)(?:password|passwd|secret|token|snmp[-_ ]?community)\s*(?:=|:)\s*)"
               r"[^\s,;]+"),
    re.compile(r"(?im)((?:(?:(?<!un)|(?<=\wun))set|encrypted)\s+(?:password|passwd)\s+|(?<=(?<!\w)un)set\s+(?:password|passwd)[^\S\r\n]+)[^\r\n]+"),
    re.compile(r"(?im)((?:set|encrypted(?=[ \t]+\S+[ \t]+(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|ENC[ \t]+\S+|\S+)[ \t]*\r?$))"
               r"[ \t]+(?:psksecret|secret|passphrase|auth-pwd|priv-pwd)[ \t]+)[^\r\n]+"),
    re.compile(r'(?i)("(?:password|passwd|passphrase|secret|token)"\s*:\s*")(?:[^"\\\r\n]|\\.)*(?=")'),
    re.compile(r"(?im)^([ \t]*passphrase[ \t]*=[ \t]*)[^\r\n]*"),
)
VAULT_REFERENCE = re.compile(r"<vault-[a-z][a-z-]*:[^<>\s]{1,256}>")
STRING_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)


class Pairs(list):
    """An object with a repeated key: its (key, value) pairs in document order."""


def _pairs(items):
    return dict(items) if len(dict(items)) == len(items) else Pairs(items)


def _encode(value):
    if isinstance(value, Pairs):
        return "{" + ",".join(_encode(str(key)) + ":" + _encode(child) for key, child in value) + "}"
    if isinstance(value, dict):
        return "{" + ",".join(_encode(str(key)) + ":" + _encode(child) for key, child in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode(child) for child in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def _char_starts(token):
    """Offsets in a JSON string token where a decoded character starts, and the closing quote."""
    starts, index = [], 1
    while index < len(token) - 1:
        starts.append(index)
        if token[index] == "\\":
            index += 12 if (token[index + 1] == "u" and 0xD800 <= int(token[index + 2:index + 6], 16) <= 0xDBFF
                            and token[index + 6:index + 8] == "\\u") else 6 if token[index + 1] == "u" else 2
        else:
            index += 1
    return starts + [len(token) - 1]


def _mask_across_tokens(text, ranges):
    """Every character of a string token's contents inside one of ``ranges`` (whole decoded characters) masked."""
    masked = []
    for match in STRING_TOKEN.finditer(text):
        starts = [match.start() + offset for offset in _char_starts(match.group())]
        for low, high in ranges:
            hit = [start for start, end in zip(starts, starts[1:]) if start < high and end > low]
            if hit:
                masked.append((hit[0], starts[starts.index(hit[-1]) + 1]))
    masked.sort()
    joined = []
    for start, end in masked:
        if joined and start <= joined[-1][1]:
            joined[-1] = (joined[-1][0], max(end, joined[-1][1]))
        else:
            joined.append((start, end))
    for start, end in reversed(joined):
        text = text[:start] + "[REDACTED]" + text[end:]
    return text


def _spanning(text, known):
    ranges, position = [], 0
    while True:
        begin = KEY_BEGIN.search(text, position)
        end = begin and KEY_END.search(text, begin.end())
        if not end:
            break
        ranges.append((begin.start(), end.end()))
        position = end.end()
    for secret in known:
        ranges += [(match.start(), match.end()) for match in re.finditer(re.escape(secret), text)]
    return ranges

def private_keys(text):
    parts, position = [], 0
    while True:
        begin = KEY_BEGIN.search(text, position)
        end = begin and KEY_END.search(text, begin.end())
        if not end:
            break
        parts += [text[position:begin.start()], "[REDACTED]"]
        position = end.end()
    if not parts:
        return text
    parts.append(text[position:])
    return "".join(parts)

def redact(value, secrets=()):
    paths = []
    known = tuple(item for item in secrets if isinstance(item, str) and item)

    def replacement(match):
        prefix = match[1] if match.re.groups else ''
        tail = match[0][len(prefix):]
        if re.fullmatch(r"""("?)<vault-[a-z][a-z-]*:[^<>\s"]{1,256}>\1[ \t]*""", tail):
            return match[0]  # a vault reference as the whole value (Admin preview `set psksecret "<vault-secret:N>"`)
        if match.re is PATTERNS[0] and re.search(r"(?i)(?:set|encrypted)\s+\Z", match.string[:match.start()]):
            return '[REDACTED]'
        if prefix.split()[-1:] == ['psksecret'] and re.fullmatch(r'<REDACTED:credential#[1-9][0-9]*>', tail):
            return match[0]
        return prefix + '[REDACTED]'

    def walk(node, location, document=False):
        if isinstance(node, (dict, Pairs)):
            result = []
            for key, child in (node if isinstance(node, Pairs) else node.items()):
                public_key = walk(str(key), location + ['$key']) if document else key
                child_location = location + [str(public_key)]
                key_value = public_key != key or (document and any(
                    pattern.search(json.dumps(str(key)) + ':') for pattern in PATTERNS[:2]))
                sensitive = (str(key).lower().replace('-', '_') in SECRET_FIELDS and child is not None
                             and not (isinstance(child, str) and VAULT_REFERENCE.fullmatch(child)))
                if key_value or sensitive:
                    result.append((public_key, '[REDACTED]'))
                    paths.append(child_location)
                else:
                    result.append((key, walk(child, child_location, document)))
            return Pairs(result) if isinstance(node, Pairs) else dict(result)
        if isinstance(node, list):
            return [walk(child, location + [str(index)], document)
                    if document or isinstance(child, (dict, list, str)) else child
                    for index, child in enumerate(node)]
        if not isinstance(node, str):
            if document and any(secret in json.dumps(node) for secret in known):
                paths.append(location)
                return '[REDACTED]'
            return node
        if node in known:
            paths.append(location)
            return '[REDACTED]'
        decoded = None
        if node.lstrip().startswith(('{', '[')) and str.rstrip(node).endswith(('}', ']')):
            try:
                decoded = json.loads(node, object_pairs_hook=_pairs)
            except (ValueError, RecursionError):
                pass
        if isinstance(decoded, (dict, list)):
            duplicate = _has_pairs(decoded)
            if duplicate and type(node) is not str:
                paths.append(location)
                return json.dumps('[REDACTED]')
            cleaned = walk(decoded, location + ['$json'], True)
            if cleaned == decoded:
                output = node
            else:
                output = _encode(cleaned) if duplicate else json.dumps(cleaned, separators=(',', ':'), ensure_ascii=False)
            ranges = _spanning(output, known)
            if ranges:
                output = _mask_across_tokens(output, ranges)
                if private_keys(output) != output or any(secret in output for secret in known):
                    output = json.dumps('[REDACTED]')
        else:
            output = node
            for secret in sorted(known, key=len, reverse=True):
                output = output.replace(secret, '[REDACTED]')
            output = private_keys(output)
            for pattern in PATTERNS:
                output = pattern.sub(replacement, output)
        if output != node:
            paths.append(location)
        return output

    return walk(value, []), paths


def _has_pairs(value):
    if isinstance(value, Pairs):
        return True
    if isinstance(value, dict):
        return any(_has_pairs(child) for child in value.values())
    if isinstance(value, list):
        return any(_has_pairs(child) for child in value)
    return False

def terminal_safe(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True)
