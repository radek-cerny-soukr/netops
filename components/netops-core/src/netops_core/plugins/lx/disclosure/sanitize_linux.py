"""Linux log and file credentials (moved from the Helper's sanitize, which keeps the order of the rules)."""

from __future__ import annotations

import re

from netops_core.disclosure.sanitize_rules import (
    _DOUBLE_QUOTED, _LOG_QUOTED, _SINGLE_QUOTED, _replace_credential, _replace_snmp_user, _replace_value,
)
from netops_core.disclosure.tracked_spans import sub


# Sudo and systemd join argv with spaces and keep no shell quoting, so ;&|<> can
# be part of a value. An argv value therefore extends to the next blank.
_LOG_ARGV_VALUE = rf"(?:{_LOG_QUOTED}|\S)+"
_LOG_ARGV_TOKEN = re.compile(_LOG_ARGV_VALUE)
_LOG_LINUX_OPTIONS = re.compile(
    rf"(?i)(?<![^\s=])(?:--password=|(?:PGPASSWORD|MYSQL_PWD)=)(?P<value>{_LOG_ARGV_VALUE})"
)
_LOG_MYSQL_CLIENTS = frozenset({"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mariadb-admin"})
_LOG_ARGV_SEPARATORS = frozenset({";", "&", "&&", "|", "||"})
_LOG_ARGV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# systemctl status prints the process tree as "└─1465 argv..." (or "`-1465" in ASCII).
_LOG_PROCESS_TREE = re.compile(r"(?:[├└]─|[|`]-)\d+")
_LOG_CURL_USER_OPTIONS = ("--user", "--proxy-user", "-u", "-U")
_LOG_SSHPASS_ARGUMENT_OPTIONS = frozenset({"-f", "-d", "-P"})
_LOG_ENV_ARGUMENT_OPTIONS = frozenset({"-u", "-C", "--unset", "--chdir"})
# `ip xfrm state add ... enc|auth|auth-trunc|aead <algorithm> <key>`: the key is 0x<hex> or text.
_LOG_XFRM_ALGORITHMS = frozenset({"enc", "auth", "auth-trunc", "aead"})


def _argv_edit(start, value, *, userinfo=False):
    """Mask an argv value; with ``userinfo`` only the part after the first colon."""
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        start, value = start + 1, value[1:-1]
    if userinfo:
        user, colon, value = value.partition(":")
        if not colon:
            return None  # curl prompts for the password
        start += len(user) + 1
    return (start, start + len(value), "<REDACTED>") if value else None


class _ArgvSegment:
    """Parser state of one command in a logged argv line."""

    def __init__(self):
        self.command = True  # the next token is in command position
        self.env = self.mysql_command = self.mysql = self.curl = self.sshpass = False
        self.ip = self.xfrm = False
        self.pending = None  # option whose value is the next token


def _linux_argv_edits(output: str) -> list:
    """Mask credential arguments in sudo COMMAND= and process listings token by token.

    A MySQL/MariaDB client is recognised as the command only in command position
    (line start, COMMAND=, a process-tree PID, after ; && | or after ``env`` and
    VAR=value). There a space-separated ``--password`` argument is the database
    name; elsewhere the generic ``--password <value>`` rule applies. An attached
    ``-p<value>`` is masked after a client name anywhere in the same command.
    """
    changes = []
    for line in re.finditer(r"[^\n]+", output):
        tokens = [(match.start() + line.start(), match[0]) for match in _LOG_ARGV_TOKEN.finditer(line[0])]
        state = _ArgvSegment()
        index = 0
        while index < len(tokens):
            start, text = tokens[index]
            index += 1
            if text in _LOG_ARGV_SEPARATORS:
                state = _ArgvSegment()
                continue
            pending, state.pending = state.pending, None
            if pending == "xfrm-algorithm":
                state.pending = "xfrm-key"
            elif pending == "xfrm-key":
                hexadecimal = 2 if text[:2].lower() == "0x" else 0
                changes.append(_argv_edit(start + hexadecimal, text[hexadecimal:]))
            elif pending and not (pending == "password" and text.startswith("--")):
                if pending != "skip":
                    changes.append(_argv_edit(start, text, userinfo=pending == "userinfo"))
            else:
                if text.startswith("COMMAND="):
                    start, text, state = start + 8, text[8:], _ArgvSegment()
                    if not text:
                        continue
                if _LOG_PROCESS_TREE.fullmatch(text):
                    state = _ArgvSegment()
                    continue
                if state.sshpass and _sshpass_option(state, start, text, changes):
                    continue
                if state.command and _argv_command_prefix(state, text):
                    continue
                _argv_option(state, start, text, changes)
            if text.endswith((";", "&", "|")):
                state = _ArgvSegment()
    return [change for change in changes if change]


def _sshpass_option(state, start, text, changes):
    """Handle an sshpass option; return False at the command that sshpass runs."""
    if text == "-p":
        state.pending = "value"
    elif text.startswith("-p"):
        changes.append(_argv_edit(start + 2, text[2:]))
    elif text in _LOG_SSHPASS_ARGUMENT_OPTIONS:
        state.pending = "skip"
    elif not text.startswith("-") or text == "-":
        state.sshpass, state.command = False, True
        return False
    return True


def _argv_command_prefix(state, text):
    """Consume env and VAR=value before a command; classify the command itself."""
    if state.env and text.startswith("-"):
        state.pending = "skip" if text in _LOG_ENV_ARGUMENT_OPTIONS else None
        return True
    if _LOG_ARGV_ASSIGNMENT.match(text):
        return True
    name = text.rsplit("/", 1)[-1]
    state.env = name == "env"
    state.command = state.env
    state.mysql_command = name in _LOG_MYSQL_CLIENTS
    return state.env


def _argv_option(state, start, text, changes):
    name = text.rsplit("/", 1)[-1]
    if name in _LOG_MYSQL_CLIENTS:
        state.mysql = True
    elif name == "ip":
        state.ip = True
    elif state.ip and text == "xfrm":
        state.xfrm = True
    elif state.xfrm and text in _LOG_XFRM_ALGORITHMS:
        state.pending = "xfrm-algorithm"
    elif name == "curl":
        state.curl = True
    elif name == "sshpass":
        state.sshpass = True
    elif state.curl and text in _LOG_CURL_USER_OPTIONS:
        state.pending = "userinfo"
    elif state.curl and text.startswith(("--user=", "--proxy-user=")):
        offset = text.index("=") + 1
        changes.append(_argv_edit(start + offset, text[offset:], userinfo=True))
    elif state.curl and text.startswith(("-u", "-U")) and len(text) > 2:
        changes.append(_argv_edit(start + 2, text[2:], userinfo=True))
    elif text == "--password" and not state.mysql_command:
        state.pending = "password"
    elif state.mysql and text.startswith("-p") and len(text) > 2:
        changes.append(_argv_edit(start + 2, text[2:]))


# net-snmp `com2sec[6] [-Cn CONTEXT] NAME SOURCE COMMUNITY`.
NET_SNMP_COM2SEC = re.compile(
    r"(?im)((?<![\w-])com2sec6?(?:[ \t]+-Cn[ \t]+\S+)?[ \t]+\S+[ \t]+\S+[ \t]+)(?:" + _DOUBLE_QUOTED + "|"
    + _SINGLE_QUOTED + r"|\S+)"
)
# net-snmp `createUser [-e ENGINE] NAME (MD5|SHA…) AUTH [(DES|AES…) PRIV]`: both passphrases, the algorithms stay.
NET_SNMP_CREATE_USER = re.compile(
    r"(?im)((?<![\w-])createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+[ \t]+(?:MD5|SHA[\w-]*)[ \t]+)(\S+)"
    r"(?:([ \t]+(?:DES|AES[\w-]*)[ \t]+)(\S+))?"
)
# WireGuard `PrivateKey = …` and `PresharedKey = …` (wg showconf, wg-quick files).
WIREGUARD_KEY = re.compile(r"(?im)^([ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)(\S+)")
# Linux `ip xfrm state`: `enc|auth|auth-trunc|aead <algorithm> 0x<key> [<bits>]`; the algorithm, 0x and the bits stay.
XFRM_KEY = re.compile(r"(?im)^([ \t]*(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x)([0-9a-f]+)")
# chrony and ntpd key files: `<id> <algorithm> [HEX:|ASCII:]<key>`.
NTP_KEY_FILE = re.compile(
    r"(?im)^([ \t]*\d{1,5}[ \t]+(?:M|MD5|SHA1?|SHA256|SHA384|SHA512|SHA3-\d+|AES\w*|RMD160)[ \t]+(?:HEX:|ASCII:)?)(\S+)")
# A RADIUS client record of a clients file (`<client prefix> <shared secret>`, aaa-shared-secret): a line of exactly
# a CIDR prefix and one more field. The format is Linux file syntax, so only a Linux read applies the rule
# (redact_linux_radius_clients, engine._ssh_read); the generic chain never does, because network devices print
# forwarding facts in the same shape (IOS `show ip cef` `224.0.0.0/4  drop`, `ipset list` `192.0.2.0/24 nomatch`).
# On the Linux read a second field that is a network fact stays too: an address, a bracketed or parenthesized state
# (IOS `[VALID]`, EXOS `(Tentative)`), a statement or block end (`;`, `,`, `{`, `}`) and route-filter, prefix-list
# and address keywords (Junos `203.0.113.1/32 exact`).
_RADIUS_CLIENT_FACT = (r"(?:exact|longer|orlonger|upto|through|prefix-length-range|address-mask|except|accept|reject|"
                       r"permit|deny|any|eui-64|anycast|secondary|primary|tentative|duplicate|deprecated|preferred|"
                       r"valid)[ \t]*\r?$")
_RADIUS_CLIENT_ADDRESS = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)(?:/\d{1,3})?[ \t]*\r?$"
RADIUS_CLIENT_SECRET = re.compile(
    r"(?im)^([ \t]*(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)/\d{1,3}[ \t]+)"
    r"(?!" + _RADIUS_CLIENT_FACT + r"|" + _RADIUS_CLIENT_ADDRESS + r")"
    r"([^\s\[\](){};,][^\s;{}]*(?<=[^\s;,{}]))[ \t]*\r?$")


# Key material that programs of a service were measured to print into its log (journalctl -u, systemctl status). A line
# of the journal starts with `<time> <host> <program>[<pid>]: `, a continuation line does not.
_LOG_JOURNAL = r"^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ [^\n:]+:)?[ \t]*"
_LOG_WG_KEY = r"[A-Za-z0-9+/]{43}="
LOG_LINUX_KEYS = tuple(map(re.compile, (
    # `ip xfrm state`: the algorithm, 0x and the length stay.
    r"(?im)" + _LOG_JOURNAL + r"(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x(?P<value>[0-9a-f]+)",
    # the same inside a line (`ip -o xfrm state`): only a key of at least 64 bits, so that short hex numbers stay
    r"(?i)(?<![\w-])(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x(?P<value>[0-9a-f]{16,})",
    # `ip xfrm state add` quotes a key with an invalid digit or a key that is too long
    r"Error: argument \"(?:0x)?(?P<value>[^\n]+)\" is wrong: ALGO-KEYMAT",
    # `wg showconf`
    r"(?im)" + _LOG_JOURNAL + r"(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*(?P<value>\S+)",
    # `wg show` with WG_HIDE_KEYS=never
    r"(?im)" + _LOG_JOURNAL + r"(?:private|preshared) key:[ \t]*(?P<value>" + _LOG_WG_KEY + r")",
    # `wg setconf`, also inside wg-quick, quotes a malformed key and a line it does not know, without the blanks of the
    # line: a whole key anywhere in it (`PrivateKey<key>`, `Privat=<key>`), then what follows a name with `key` (a
    # damaged key). The value itself can hold quotes.
    r"Key is not the correct length or format: `(?P<value>[^\n]+)'",
    r"Line unrecognized: `[^\n]*?(?P<value>" + _LOG_WG_KEY + r")",
    r"(?i)Line unrecognized: `[^\n]*?key[\"']?[:=]*(?P<value>[^\n]+)'",
    # `wg show <interface> dump`: the private key of the interface and the preshared key of a peer
    r"(?m)(?<!\S)(?P<value>" + _LOG_WG_KEY + r")(?=[ \t]+" + _LOG_WG_KEY + r"[ \t]+\d{1,5}[ \t]+(?:off|0x[0-9a-f]+)[ \t]*$)",
    r"(?m)(?<!\S)" + _LOG_WG_KEY + r"[ \t]+(?P<value>" + _LOG_WG_KEY + r")(?=(?:[ \t]+\S+){2}(?:[ \t]+\d+){3}[ \t]+\S+[ \t]*$)",
    # `wg show <interface> preshared-keys`: the public key of the peer stays
    r"(?m)(?<!\S)" + _LOG_WG_KEY + r"[ \t]+(?P<value>" + _LOG_WG_KEY + r")[ \t]*$",
    # FreeRADIUS quotes a clients record in the old format `<client address or prefix> <shared secret>`
    r"(?i)Expecting section start brace '\{' after \"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)(?:/\d{1,3})?"
    r"[ \t]+(?P<value>[^\n]+)\"",
    # the same with a client name; the listed words of a clients file carry no secret
    r"(?i)clients\.conf\[\d+\]: Expecting section start brace '\{' after \""
    r"(?!(?:client|ipaddr|ipv4addr|ipv6addr|shortname|nas_type|proto|limit)[ \t])"
    r"[^\s\"]+[ \t]+(?P<value>[^\n]+)\"",
    # `secret = <two words>` without quotes: the message does not name the item, so both parts are hidden
    r"(?i)clients\.conf\[\d+\]: Syntax error: Expected comma after '(?P<value>[^\n]+)",
)))


def redact_linux_radius_clients(text: str) -> str:
    """The shared secret of each RADIUS clients record of a Linux read (the prefix stays); only Linux reads call it."""
    return sub(RADIUS_CLIENT_SECRET, _replace_value, text)


def _linux_credentials(value):
    value = sub(WIREGUARD_KEY, _replace_value, value)
    value = sub(XFRM_KEY, _replace_value, value)
    value = sub(NTP_KEY_FILE, _replace_value, value)
    value = sub(NET_SNMP_COM2SEC, _replace_credential, value)
    return sub(NET_SNMP_CREATE_USER, _replace_snmp_user, value)
