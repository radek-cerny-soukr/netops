"""VOSS / Fabric Engine ACLI: the secret-class syntax of netops_core.secret_classes (platform ``voss``).

Only the value of a secret is masked; the command, the label, the algorithm, the key id and every other operand stay
visible (docs/security/secret-classes.md). The same rules serve configuration lines, commands quoted in log records
(``User ran: …``) and the public texts of Admin, so the rules look for their keywords anywhere in a line.

Dialect rules (syntax -> what is masked; a value that is the last argument of its command is masked to the end of
the command):

- ``username U [level L] password|secret v`` -> ``v`` to the end
- ``cli password U <level>`` -> nothing (``U`` names an account; the device prompts for the password); a value after
  ``encrypted`` -> the value
- ``web-server password ro|rwa U`` -> nothing (the device prompts for the password)
- ``snmp-server community v [index I] [secname S]`` -> ``v``
- ``snmp-server host A [port N] [inform] v1|v2c v [filter F]`` -> ``v`` (positional community; v3 names a user)
- ``snmp-server user [engine-id E] U [group G] md5|sha… v aes|des|3des v`` -> the value after each algorithm
- ``radius|tacacs server host A key v [used-by …]``, also ``secret`` -> ``v``
- ``ntp authentication-key N [md5|sha…] v`` -> ``v`` to the end (``ntp server … authentication-key N`` is an id)
- ``isis hello-auth type hmac-md5|hmac-sha-256 key v [key-id N]`` -> ``v``
- ``ip ospf authentication-key v`` -> ``v`` to the end
- ``ip ospf message-digest-key N md5 v`` -> ``v`` to the end
- ``neighbor A password v`` (``router bgp``) -> ``v`` to the end
- ``ipsec … key|auth-key|encrpt-key|pre-shared-key|secret v`` -> ``v``
- ``community name (v)``, ``Community Name: v`` (logs, show output) -> ``v``
- crypt hashes ``$1$ $2$ $5$ $6$ $8$ $9$`` -> the hash
- PEM ``-----BEGIN … PRIVATE KEY-----`` block -> the body

A line that no dialect rule matches goes through the composite-keyword fallback: the value after ``password``,
``passwd``, ``passphrase``, ``secret``, ``key``, ``key-string``, ``psk`` and after any ``*-password``, ``*-key``,
``*secret*``, ``*passphrase*`` or ``*psk*`` keyword is masked. Explicit exceptions: ``key-chain``, ``keychain``,
``key-id`` and every other ``key-*`` metadata keyword, ``key N`` (an id), ``public-key``, host keys, ``*rekey``,
``primary-md5-key`` (an id), ``crypto key generate rsa modulus N``, algorithm and mode words such as
``authentication md5``, ``message-digest`` or ``hmac sha2-256`` (never a value), ``encrypted`` as a flag, the
password policy settings (``password hash sha2``, ``password min-passwd-len 8`` …) and BGP communities and route
targets (``community`` is a secret only in the SNMP rules above).
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Sequence

MASK = "<REDACTED>"

# A quoted operand (an unterminated quote runs to the end of the line) or a run of other characters.
_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?|[^\s"\']+')
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_HASH = re.compile(r"""(?<![^\s"'(=:,])\$(?:1|2[aby]?|5|6|8|9|y|sha512|sha256|pbkdf2[\w-]*)\$[^\s"'),;:]+""")
# Label forms of an SNMP community in show output and log records.
_COMMUNITY_NAME = re.compile(r"(?i)\bcommunity[ \t]+name[ \t]*(?:[:=][ \t]*\(?|\()[ \t]*(?P<v>[^\s()]+)")
# An assignment in one token: password=value.
_ASSIGNED = re.compile(
    r"""(?i)(?<![\w-])(?:password|passwd|passphrase|secret|psk|key-string)=(?P<v>"[^"\n]*"?|[^\s"']+)""")

_AUTH = frozenset((
    "md5", "sha", "sha1", "sha-1", "sha2", "sha-2", "sha224", "sha-224", "sha256", "sha-256", "sha384", "sha-384",
    "sha512", "sha-512",
    "hmac-md5", "hmac-sha", "hmac-sha1", "hmac-sha-1", "hmac-sha256", "hmac-sha-256", "hmac-sha2-256",
))
_PRIV = frozenset(("aes", "aes128", "aes-128", "aes192", "aes-192", "aes256", "aes-256", "des", "3des", "cfb128-aes"))
_KEY_SIZE = frozenset(("128", "192", "256"))
_FLAGS = frozenset(("encrypted", "hex", "hexadecimal", "ascii", "ascii-text", "0", "7"))
_SEPARATORS = frozenset((":", "="))
_HOST_OPTIONS = frozenset(("port", "vrf", "filter", "timeout", "retries", "mms", "source", "source-ip"))
_AAA = frozenset(("radius", "tacacs", "tacacs+", "radius-server", "tacacs-server"))
_AAA_SECRET = frozenset(("key", "secret", "shared-secret", "encrypted-key"))
# Options that can follow the key of a RADIUS or TACACS+ server (`… key 7 used-by cli`): after a flag word they mean
# that the flag word itself was the value.
_AAA_OPTIONS = frozenset(("used-by", "acct-enable", "acct-port", "port", "priority", "retry", "timeout", "enable",
                          "source-ip", "secured", "single-connection"))
_FALLBACK = frozenset(("password", "passwd", "passphrase", "secret", "key", "key-string", "psk", "pre-shared-key"))
_NOT_SECRET = frozenset(("key-chain", "keychain", "key-id", "public-key", "primary-md5-key", "hostkey"))
_METADATA_SUFFIX = re.compile(
    r"-(?:id|index|name|type|time|timer|length|len|size|interval|history|expiry|expire|policy|mode|level|method|"
    r"profile|enable|enabled|disable|chain|prompt|count|lifetime|rekey|algo|algorithm)$")
# `password hash sha2`, `password min-passwd-len 8` …: the Fabric Engine password policy, not a value.
_PASSWORD_SETTING = re.compile(
    r"(?i)^(?:access-level|aging-time|change-interval|complexity|create-default\S*|default-lockout-time|hash|"
    r"lockout|(?:min|max|minimum|maximum)-\S+|password-history|pre-expiry\S*|post-expiry\S*|expiry\S*|history|"
    r"policy|prompt|rules?|encryption|strength|security|change|reuse|recovery|required|default|"
    r"(?:min|max)-?passwd-len\S*)$")


@dataclass(frozen=True)
class _Word:
    start: int
    end: int
    text: str
    low: str      # unquoted, lower case
    label: str    # low without a trailing ':' or '='


def _unquote(text: str) -> str:
    if text[:1] in "\"'":
        text = text[1:-1] if len(text) > 1 and text[-1] == text[0] else text[1:]
    return text


def _words(line: str) -> list[_Word]:
    found = []
    for match in _TOKEN.finditer(line):
        low = _unquote(match.group()).casefold()
        found.append(_Word(match.start(), match.end(), match.group(), low, low.rstrip(":=")))
    return found


def _find(low: Sequence[str], *sequence: str) -> Iterable[int]:
    size = len(sequence)
    for index in range(len(low) - size + 1):
        if tuple(low[index:index + size]) == sequence:
            yield index


def _value(low: Sequence[str], index: int, skip=frozenset()) -> int | None:
    """Index of the value at or after ``index``: separators and flags before it are skipped."""
    while index < len(low) and (low[index] in _SEPARATORS or low[index] in skip and index + 1 < len(low)):
        index += 1
    return index if index < len(low) else None


def _to_end(low: Sequence[str], index: int | None) -> set[int]:
    return set() if index is None else set(range(index, len(low)))


def _one(index: int | None) -> set[int]:
    return set() if index is None else {index}


def _dialect(low: Sequence[str], labels: Sequence[str]) -> tuple[bool, set[int]]:
    """(a dialect rule recognized the command, the indexes of its secret values)."""
    found: set[int] = set()
    matched = False
    size = len(low)
    for index in _find(labels, "web-server", "password"):
        # web-server password ro|rwa <user>: the device prompts for the password.
        matched = True
        found |= set(range(index + 4, size))
    for index in _find(labels, "username"):
        matched = True
        password = next((k for k in range(index + 2, size) if labels[k] in ("password", "passwd", "secret")), None)
        if password is not None:
            found |= _to_end(low, _value(low, password + 1, _FLAGS))
    for index in _find(labels, "cli", "password"):
        # cli password WORD<1-20> <access level>: WORD names an account, the device prompts for the password. Only a
        # value after an `encrypted` flag (a stored form, as the comparison key of netops_core expects it) is masked.
        matched = True
        # The account name itself (index + 2) is never a flag: an account named `encrypted` keeps its level.
        found |= {k + 1 for k in range(index + 3, size - 1) if low[k] == "encrypted"}
    for index in _find(labels, "snmp-server", "community"):
        matched = True
        found |= _one(_value(low, index + 2))
    for index in _find(labels, "snmp-server", "host"):
        matched = True
        k = index + 3
        while k < size:
            if low[k] in _HOST_OPTIONS:
                k += 2
            elif low[k] in ("inform", "trap", "traps"):
                k += 1
            else:
                if low[k] in ("v1", "v2c") and k + 1 < size:
                    found.add(k + 1)
                break
    for index in _find(labels, "snmp-server", "user"):
        matched = True
        user = index + 4 if index + 2 < size and low[index + 2] == "engine-id" else index + 2
        k = user + 1
        while k < size:
            if low[k] == "group":
                k += 2
                continue
            if low[k] in _AUTH or low[k] in _PRIV:
                value = _value(low, k + 1, _KEY_SIZE | {"encrypted"})
                if value is not None and low[value] not in _AUTH and low[value] not in _PRIV:
                    found.add(value)
                    k = value
            k += 1
    if _AAA.intersection(labels):
        for index, label in enumerate(labels):
            if label in _AAA_SECRET:
                matched = True
                value = _value(low, index + 1, frozenset(("encrypted", "0", "7")))
                if value is not None and value > index + 1 and labels[value] in _AAA_OPTIONS:
                    value = _value(low, index + 1)   # `key 7 used-by cli`: 7 is the key
                found |= _one(value)
    for index in _find(labels, "ntp", "authentication-key"):
        matched = True
        value = _value(low, index + 3)
        if value is not None and low[value] in _AUTH:
            value = _value(low, value + 1)
        found |= _to_end(low, value)
    for index in _find(labels, "hello-auth"):
        matched = True
        key = next((k for k in range(index + 1, size) if labels[k] == "key"), None)
        if key is not None:
            found |= _one(_value(low, key + 1))
    ntp = "ntp" in labels
    for index, label in enumerate(labels):
        if label == "authentication-key" and not ntp:
            matched = True
            found |= _to_end(low, _value(low, index + 1, _FLAGS))
        elif label == "message-digest-key":
            matched = True
            value = _value(low, index + 2)
            while value is not None and low[value] in _AUTH:
                value = _value(low, value + 1)
            found |= _to_end(low, value)
    for index in _find(labels, "neighbor"):
        password = next((k for k in range(index + 2, size) if labels[k] == "password"), None)
        if password is not None:
            matched = True
            found |= _to_end(low, _value(low, password + 1, _FLAGS))
    if any(label.startswith("ipsec") or label in ("isakmp", "ike") for label in labels):
        for index, label in enumerate(labels):
            if (label in ("key", "secret", "password", "passphrase", "psk", "pre-shared-key")
                    or label.endswith("-key") and label not in _NOT_SECRET and not label.startswith("key-")):
                value = _value(low, index + 1, _FLAGS)
                matched = True
                if value is not None and not (label == "key" and low[value].isdigit() and value + 1 == size):
                    found.add(value)
    return matched, found


def _trigger(labels: Sequence[str], index: int) -> bool:
    label = labels[index]
    if label in _NOT_SECRET or "public-key" in label or "host-key" in label or label.startswith("hostkey"):
        return False
    if label.endswith("rekey") or (label.startswith("key-") and label != "key-string"):
        return False
    if label in _FALLBACK:
        return True
    if _METADATA_SUFFIX.search(label):
        return False
    return (label.endswith(("-password", "-passwd", "-key", "-secret", "-passphrase", "-psk"))
            or "secret" in label or "passphrase" in label or "psk" in label)


def _fallback(low: Sequence[str], labels: Sequence[str]) -> set[int]:
    found: set[int] = set()
    generate = "crypto" in labels and "generate" in labels
    for index, label in enumerate(labels):
        if not _trigger(labels, index):
            continue
        if label == "key" and (generate or index and labels[index - 1].endswith("host")):
            continue
        value = _value(low, index + 1, _FLAGS | _AUTH | _PRIV)
        if value is None or value in found:
            continue
        word = labels[value]
        if (label == "key" or label.endswith("-key")) and word.isdigit():
            continue  # key 1, authentication-key 1: a key id
        if label in ("password", "passwd") and _PASSWORD_SETTING.match(word):
            continue
        if "hostkey" in word:
            continue
        found.add(value)
    return found


def secret_indexes(words: Sequence[str]) -> set[int]:
    """Indexes of the words of one command that hold a secret value."""
    low = [_unquote(word).casefold() for word in words]
    labels = [word.rstrip(":=") for word in low]
    matched, found = _dialect(low, labels)
    if not matched:
        found = _fallback(low, labels)
    found |= {index for index, word in enumerate(words) if _HASH.fullmatch(_unquote(word))}
    return found


def _masked(word: str) -> str:
    if word[:1] in "\"'":
        quote = word[0]
        return quote + MASK + (quote if len(word) > 1 and word[-1] == quote else "")
    return MASK


def mask_words(words: Sequence[str]) -> list[str]:
    """The words of one command with each secret value replaced; the number of words is kept."""
    hidden = secret_indexes(words)
    return [_masked(word) if index in hidden else word for index, word in enumerate(words)]


def _known(line: str, known: Iterable[str]) -> list[tuple[int, int]]:
    spans = []
    for secret in known:
        if isinstance(secret, str) and len(secret) >= 3:
            pattern = r"(?<![A-Za-z0-9_.@-])" + re.escape(secret) + r"(?![A-Za-z0-9_.@-])"
            spans.extend(match.span() for match in re.finditer(pattern, line))
    return spans


def _merge(spans: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def mask_line(line: str, known: Iterable[str] = ()) -> str:
    """One configuration line, log record or command with every secret value masked."""
    words = _words(line)
    hidden = sorted(secret_indexes([word.text for word in words]))
    spans = []
    for index in hidden:
        word = words[index]
        start, end = word.start, word.end
        if word.text[:1] in "\"'":
            start += 1
            end -= int(len(word.text) > 1 and word.text[-1] == word.text[0])
        if spans and index - 1 in hidden and spans[-1][2] == index - 1 and word.text[:1] not in "\"'":
            spans[-1] = (spans[-1][0], end, index)  # one value to the end of the command
        else:
            spans.append((start, end, index))
    regions = [(start, end) for start, end, _ in spans]
    regions += [match.span("v") for pattern in (_COMMUNITY_NAME, _ASSIGNED) for match in pattern.finditer(line)]
    regions += [match.span() for match in _HASH.finditer(line)]
    regions += _known(line, known)
    for start, end in reversed(_merge(regions)):
        line = line[:start] + MASK + line[end:]
    return line


mask_command = mask_line


def mask_text(text: str, known: Iterable[str] = ()) -> str:
    """Every line of ``text`` through mask_line; the body of a PEM private key block is masked line by line."""
    lines = []
    private = False
    # Only a line feed ends a line (the readers split on it): str.splitlines would also split on \v, \f or \u2028
    # and could cut a value in two.
    for raw in re.findall(r"[^\n]*\n|[^\n]+$", text):
        body = raw.rstrip("\r\n")
        ending = raw[len(body):]
        if private:
            indent = body[:len(body) - len(body.lstrip())]
            end = _PEM_END.search(body)
            if end is not None:
                private = False
                before = body[len(indent):end.start()]
                lines.append(indent + (MASK + " " if before.strip() else "") + body[end.start():] + ending)
            else:
                lines.append((indent + MASK if body.strip() else body) + ending)
            continue
        begin = _PEM_BEGIN.search(body)
        if begin is not None:
            end = _PEM_END.search(body, begin.end())
            head = mask_line(body[:begin.start()], known) + begin.group()
            if end is not None:
                tail = body[end.start():]
                lines.append(head + (" " + MASK + " " if body[begin.end():end.start()].strip() else "") + tail + ending)
            else:
                private = True
                rest = body[begin.end():]
                lines.append(head + (" " + MASK if rest.strip() else "") + ending)
            continue
        lines.append(mask_line(body, known) + ending)
    return "".join(lines)


def masks(text: str) -> bool:
    """True when mask_text changes ``text``."""
    return mask_text(text) != text
