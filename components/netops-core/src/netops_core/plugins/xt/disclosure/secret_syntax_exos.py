"""Switch Engine (EXOS): the secret values of one configuration line or command.

The syntax comes from ``netops_core.secret_classes`` (platform ``exos``) and the review of the removal plan
(A1-A3). Only the value is masked; the command, its keywords, the user, index and key id, addresses, names and
everything else on the line stay as they are. The configuration capture (``config_exos``), logged commands and
the Admin texts (``netops_admin.exos_secrets``) use these rules.

| syntax | masked |
|---|---|
| ``create|configure account [admin|user] U [encrypted] V``, ``configure account U [encrypted] V``, ``configure account U password V`` | V to the end; a double-quoted V keeps its quotes (``"<REDACTED>"``) |
| ``configure snmp add|delete community readonly|readwrite [encrypted] V`` | V to the end |
| ``configure snmpv3 add community [hex] I [encrypted] name [hex] V user U`` | I and V (EXOS derives the index from the community) |
| ``configure snmpv3 delete community I``, ``enable|disable snmpv3 community I`` | I |
| ``configure snmpv3 add user U authentication [encrypted] ALG V privacy [encrypted] ALG [SIZE] V`` | each V (value after the algorithm) |
| ``configure snmp add trapreceiver IP community [hex] V ...`` | V up to ``from|vr|mode|port`` |
| ``configure radius|tacacs ... shared-secret [encrypted] V`` | V to the end |
| ``configure ntp key N md5|sha... V`` | V to the end (N is the key id) |
| ``configure ospf|vrrp ... authentication [encrypted] simple-password V`` | V to the end; a double-quoted V keeps its quotes |
| ``configure ospf|vrrp ... authentication [encrypted] md5 N V`` | V to the end |
| ``configure bgp neighbor IP|peer-group G password [encrypted] V`` | V to the end; a double-quoted V keeps its quotes |
| ``configure macsec ... cak [encrypted] V`` | V to the end |
| ``create|configure netlogin local-user U [encrypted] V`` | V |
| ``configure ssh2 key [pregenerated] [V]`` and the key block after it | V and the key lines |
| ``-----BEGIN ... PRIVATE KEY-----`` ... ``-----END ...-----`` | the lines between |
| ``$1$ $5$ $6$`` crypt hashes and ``#$...`` encrypted values anywhere | the hash |
| ``bad community name (V)`` of an SNMP authentication failure | V |
| ``Shared secret : V`` of ``show radius`` / ``show tacacs`` | V |
| other ``*password``, ``*passphrase``, ``*secret``, ``*psk``, ``*-key`` keywords (fallback) | the value after them, up to ``level``, ``authenticate-snp``, ``tx-only`` or ``vr`` |

Not secrets (never masked): ``key-chain``, ``keychain``, ``key-id``, ``key N`` as an id, ``user-key``,
``public-key``, ``host-key``, ``*rekey``, ``authentication md5`` without a value, ``encrypted`` as a flag,
``password-policy`` and other settings, SNMPv3 user and engine id, BGP communities.
"""
from __future__ import annotations

import re

MASK = "<REDACTED>"

# A token is a double-quoted value (a backslash escapes the next character; an unterminated value runs to the end
# of the text, also over a line end) or a run of other non-blank characters.
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*(?:"|\Z)|[^\s"]+', re.S)
_VERBS = frozenset(("configure", "create", "delete", "unconfigure", "enable", "disable"))
_ALGORITHM = re.compile(r"md5|sha|sha-?1|sha-?(?:224|256|384|512)|hmac-[a-z0-9-]+|des|3des|cbc-des|aes|"
                        r"aes-?(?:128|192|256)|cfb-aes(?:128|192|256)?")
_KEY_SIZES = frozenset(("128", "192", "256"))
_FLAGS = frozenset(("encrypted", "hex"))
_KEY_ID = re.compile(r"[0-9]{1,3}")
# Words after ``configure account U`` that start a setting, not a password (``password-policy min-length 8``).
_ACCOUNT_SETTINGS = frozenset(("password-policy",))
_NETLOGIN_OPTIONS = frozenset(("vlan-vsa", "security-profile", "mac", "encrypted", "password"))
# Fallback: a compound keyword that names a secret, only where no dialect rule matched the command.
_FALLBACK = re.compile(r"(?:[a-z0-9]+-)*(?:password|passphrase|secret|psk|key-string)|(?:[a-z0-9]+-)+key")
_NOT_SECRET_KEYWORDS = frozenset(("user-key", "public-key", "host-key", "ssh-key", "sshd2-key"))
_FALLBACK_SKIP = frozenset(("encrypted", "hex", "simple", "plain", "plaintext", "cleartext"))
_NOT_VALUES = frozenset(("none", "enable", "disable", "on", "off", "default"))
# Options that end a fallback value: the IS-IS level and SNP authentication of ``hello-password``, ``area-password``
# and ``domain-password`` and the virtual router of a command stay visible.
_FALLBACK_STOPS = frozenset(("level", "authenticate-snp", "tx-only", "vr"))
# A word after one of these keywords is a name (a VLAN ``guest-password``, a user key ``uplink-key``), never a keyword.
_NAME_BEFORE = frozenset(("vlan", "vr", "user-key", "account", "admin", "user", "profile", "domain", "area", "name",
                          "peer", "policy", "description", "display-string", "neighbor", "peer-group", "local-user",
                          "connectivity-association", "stpd", "eaps", "mlag", "access-list", "meter", "qosprofile",
                          "upm", "community", "server", "ports"))

_HASH = re.compile(r"(?<![\w$])\$(?:1|2[aby]?|5|6|8|9|y)\$[^\s\"]+|#\$[A-Za-z0-9+/=]+")
_BAD_COMMUNITY = re.compile(r"(?i)\bbad community name \(([^)\r\n]*)\)")
# The shared secret field of show radius / show tacacs (the switch prints the encrypted value, a typed value too).
_SHARED_SECRET_FIELD = re.compile(r"(?im)^[ \t]*shared[ \t]+secret[ \t]*:[ \t]*(\S(?:[^\r\n]*\S)?)")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*-----")
_PEM_INLINE = re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(.*?)(?=-----END [A-Z0-9 ]*-----)", re.S)
_KEY_LINE = re.compile(r"[ \t]*[A-Za-z0-9+/=:]+[ \t]*")
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)


def _skip(bare, index, words, pattern=None):
    while index < len(bare) and bare[index] is not None and (
            bare[index] in words or (pattern is not None and pattern.fullmatch(bare[index]))):
        index += 1
    return index


def _until(bare, index, stops):
    """The end (exclusive) of a value that starts at ``index`` and runs to the next keyword of ``stops``."""
    end = index + 1
    while end < len(bare) and bare[end] not in stops:
        end += 1
    return end


def _rules(bare):
    """[(first token, end token, class id)] of the dialect rules; ``opens`` when ``configure ssh2 key`` has no
    inline value (the key follows on the next lines)."""
    found, opens, size = [], False, len(bare)

    def add(first, end, class_id, quoted=False):
        if first < size:
            found.append((first, size if end is None else min(end, size), class_id, quoted))

    verb = next((index for index, word in enumerate(bare) if word in _VERBS), None)
    if verb is None:
        return found, opens
    snmpv3 = "snmpv3" in bare
    for k in range(verb + 1, size):
        word = bare[k]
        if word is None:
            continue
        before, before2 = bare[k - 1], bare[k - 2] if k > 1 else None
        if word == "account" and before in ("configure", "create"):
            typed = before == "create" and k + 1 < size and bare[k + 1] in ("admin", "user", "lawful-intercept")
            if typed or (before == "configure" and k + 1 < size and bare[k + 1] != "all"):
                # ``create account <type> <name> {encrypted} {<password>}``, ``configure account <name> {encrypted}
                # {<password>}`` and ``configure account <name> password <old> <new>`` (Admin): the value starts
                # right after the account name or its flag, so a password typed without a flag is masked too.
                value = k + 3 if typed else k + 2
                if value < size and bare[value] in ("encrypted", "password"):
                    value += 1
                if value < size and bare[value] not in _ACCOUNT_SETTINGS:
                    add(value, None, "password-hash", True)
            else:
                flag = next((index for index in range(k + 2, size) if bare[index] in ("encrypted", "password")), None)
                if flag is not None:
                    add(flag + 1, None, "password-hash", True)
        elif word == "community" and before in ("add", "delete") and before2 == "snmp":
            value = k + 1
            if value < size and bare[value] in ("readonly", "readwrite"):
                value += 1
            value = _skip(bare, value, _FLAGS)
            if not (before == "delete" and value < size and bare[value] == "all"):
                add(value, None, "snmp-community")
        elif word == "community" and before in ("add", "delete") and before2 == "snmpv3":
            index = _skip(bare, k + 1, {"hex"})
            if index < size and bare[index] != "all":
                add(index, index + 1, "snmp-community")
            name = next((position for position in range(index + 1, size) if bare[position] == "name"), None)
            if name is not None:
                value = _skip(bare, name + 1, _FLAGS)
                add(value, _until(bare, value, {"user", "store-encrypted", "volatile"}), "snmp-community")
        elif word == "community" and before == "snmpv3" and before2 in ("enable", "disable"):
            index = _skip(bare, k + 1, {"hex"})
            if index < size and bare[index] != "all":
                add(index, index + 1, "snmp-community")
        elif word == "community" and "trapreceiver" in bare[verb:k]:
            value = _skip(bare, k + 1, _FLAGS)
            add(value, _until(bare, value, {"from", "vr", "mode", "port"}), "snmp-community")
        elif word == "user" and before == "add" and before2 == "snmpv3":
            for position in range(k + 1, size):
                if bare[position] == "authentication":
                    value = _skip(bare, position + 1, _FLAGS, _ALGORITHM)
                    add(value, _until(bare, value, {"privacy", "engine-id", "volatile"}), "snmp-v3-key")
                elif bare[position] == "privacy":
                    value = _skip(bare, position + 1, _FLAGS | _KEY_SIZES, _ALGORITHM)
                    add(value, _until(bare, value, {"engine-id", "volatile"}), "snmp-v3-key")
        elif word == "authentication" and not snmpv3:
            value = _skip(bare, k + 1, {"encrypted"})
            if value < size and bare[value] == "simple-password":
                add(_skip(bare, value + 1, {"encrypted"}), None, "protocol-key", True)
            elif value < size and bare[value] is not None and _ALGORITHM.fullmatch(bare[value]):
                value = _skip(bare, value, {"encrypted"}, _ALGORITHM)
                if value < size and bare[value] is not None and _KEY_ID.fullmatch(bare[value]):
                    value = value + 1 if value + 1 < size else size  # md5 N without a key: nothing to mask
                add(value, None, "protocol-key")
        elif word == "shared-secret":
            add(_skip(bare, k + 1, {"encrypted"}), None, "aaa-shared-secret")
        elif word == "key" and before == "ntp":
            if k + 1 < size and bare[k + 1] is not None and bare[k + 1].isdigit():
                value = _skip(bare, k + 2, {"encrypted"}, _ALGORITHM)
                if value > k + 2:
                    add(value, None, "protocol-key")
        elif word == "password" and "bgp" in bare[verb:k]:
            value = _skip(bare, k + 1, {"encrypted"})
            if value < size and bare[value] != "none":   # `password none` removes the password
                add(value, None, "protocol-key", True)
        elif word == "cak":
            add(_skip(bare, k + 1, _FLAGS), None, "protocol-key")
        elif word == "key" and before == "ssh2" and before2 == "configure":
            value = _skip(bare, k + 1, {"pregenerated"})
            if value < size:
                add(value, None, "private-key")
            else:
                opens = True
        elif word == "local-user" and before == "netlogin" and before2 in ("create", "configure"):
            value = k + 2
            if value < size and bare[value] == "encrypted":
                add(value + 1, _until(bare, value + 1, _NETLOGIN_OPTIONS), "password-hash")
            elif before2 == "create" and value < size and bare[value] not in _NETLOGIN_OPTIONS:
                add(value, _until(bare, value, _NETLOGIN_OPTIONS), "password-hash")
    if not found:
        for k in range(verb + 1, size):
            word = bare[k]
            if (word is None or word in _NOT_SECRET_KEYWORDS or bare[k - 1] in _NAME_BEFORE or
                    not _FALLBACK.fullmatch(word)):
                continue
            value = _skip(bare, k + 1, _FALLBACK_SKIP, _ALGORITHM)
            if value < size and bare[value] not in _NOT_VALUES:
                add(value, _until(bare, value, _FALLBACK_STOPS), "password-hash")
                break
    return found, opens


def _inside_quotes(items, first, end):
    """An account password, a simple password or a BGP password that is one closed double-quoted value keeps its
    quotes around the mask (``create account admin U encrypted "<REDACTED>"``), as the switch prints it."""
    start, stop, token = items[first]
    if end == first + 1 and len(token) >= 2 and _QUOTED.fullmatch(token):
        return start + 1, stop - 1
    return start, items[end - 1][1]


def _spans(text):
    """Character ranges of the secret values of ``text`` (merged, in order) and whether a key block opens."""
    items = [(match.start(), match.end(), match.group()) for match in _TOKEN.finditer(text)]
    bare = [None if token.startswith('"') else token.lower() for _, _, token in items]
    found, opens = _rules(bare)
    ranges = [_inside_quotes(items, first, end) if quoted else (items[first][0], items[end - 1][1])
              for first, end, _, quoted in found]
    ranges += [match.span() for match in _HASH.finditer(text)]
    ranges += [match.span(1) for match in _BAD_COMMUNITY.finditer(text) if match.group(1)]
    ranges += [match.span(1) for match in _SHARED_SECRET_FIELD.finditer(text)]
    ranges += [match.span(2) for match in _PEM_INLINE.finditer(text) if match.group(2).strip()]
    merged = []
    for start, end in sorted(ranges):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged, opens


def mask_command(text: str, mask: str = MASK) -> tuple[str, int]:
    """``text`` (one line or one logical command, a quoted value may span lines) with every secret value replaced
    by ``mask``, and the number of masked values."""
    ranges, _ = _spans(text)
    for start, end in reversed(ranges):
        text = text[:start] + mask + text[end:]
    return text, len(ranges)


def mask_values(text: str, values, mask: str = MASK) -> tuple[str, int]:
    """``text`` with every known secret of the target (inventory, vault) replaced, longest first."""
    count = 0
    for value in sorted({value for value in values if value}, key=len, reverse=True):
        found = text.count(value)
        if found:
            text, count = text.replace(value, mask), count + found
    return text, count


class Masker:
    """The lines of one ExtremeXOS text in order (a configuration, a check answer, a log of commands).

    Single lines go through ``mask_command``. A private key that spans lines (``-----BEGIN ... PRIVATE KEY-----``
    up to ``-----END``) and the key material after ``configure ssh2 key [pregenerated]`` are masked line by line;
    their headers stay. ``count`` is the number of masked values, ``open`` tells that a private key block has not
    ended yet.
    """

    def __init__(self, mask: str = MASK):
        self.mask, self.block, self.count, self._key_lines = mask, None, 0, 0

    @property
    def open(self) -> bool:
        return self.block == "pem"

    def _body(self, text):
        if not text.strip():
            return text
        indent = text[:len(text) - len(text.lstrip(" \t"))]
        return indent + self.mask

    def line(self, text: str) -> str:
        if self.block == "pem":
            end = _PEM_END.search(text)
            if end is None:
                return self._body(text)
            self.block = None
            return self._body(text[:end.start()]) + text[end.start():]
        if self.block == "key":
            if "-----BEGIN" in text:
                self.block = None
            elif text.strip() and _KEY_LINE.fullmatch(text):
                if not self._key_lines:
                    self.count += 1
                self._key_lines += 1
                return self._body(text)
            else:
                self.block = None
        begin = _PEM_BEGIN.search(text)
        if begin is not None and _PEM_END.search(text, begin.end()) is None:
            head, count = mask_command(text[:begin.end()], self.mask)
            self.count += count + 1
            self.block = "pem"
            return head + self._body(text[begin.end():])
        ranges, opens = _spans(text)
        for start, end in reversed(ranges):
            text = text[:start] + self.mask + text[end:]
        self.count += len(ranges)
        if opens:
            self.block, self._key_lines = "key", 0
        return text


COMMUNITY_COMMAND = r"configure[ \t]+snmp[ \t]+add[ \t]+community[ \t]+(?:readonly|readwrite)(?:[ \t]+(?:encrypted|hex))?"


def community_rules(_rule):
    return (
        ("snmp-community", "exos-snmpv3-community",
         _rule(r"snmpv3\s+(?:add|delete)\s+community\s+(?:\"[^\"]*\"\s+|\S+\s+)?(?:encrypted\s+)?(?:name\s+)?\"?")),
        ("snmp-community", "exos-snmp-community",
         _rule(r"snmp\s+(?:add|delete)\s+community\s+(?:readonly|readwrite)\s+(?:encrypted\s+)?\"?")),
    )


def account_rules(_rule):
    return (
        ("password-hash", "exos-account", _rule(r"account\s+(?:(?:admin|user)\s+)?\S+\s+encrypted\s+\"?")),
        # EXOS `configure account <name> {encrypted} {<password>}`, `create account <type> <name> <password>` and the
        # Admin rotation `configure account <name> password <old> <new>`: a password typed right after the name.
        ("password-hash", "exos-account-clear",
         _rule(r"(?:^|\s)(?:configure\s+account\s+(?!all\s)|create\s+account\s+(?:admin|user|lawful-intercept)\s+)"
               r"[^\s\"]+\s+(?:password\s+(?:\S+\s+)?)?\"?")),
    )


def account_context(rule, head):
    return not (rule == "exos-account-clear" and head.lower() in ("password-policy", "encrypted", "password"))
