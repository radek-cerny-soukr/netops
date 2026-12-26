"""Linux log and file credentials (moved from the Helper's sanitize, which keeps the order of the rules)."""

from __future__ import annotations

import re
from bisect import bisect_left

from netops_core.disclosure.sanitize_rules import (
    _DOUBLE_QUOTED, _LOG_QUOTED, _SINGLE_QUOTED, _log_value_edit, _replace_credential, _replace_snmp_user, _replace_value,
)
from netops_core.disclosure.tracked_spans import edits, sub


# Sudo and systemd join argv with spaces and keep no shell quoting, so ;&|<> can
# be part of a value. An argv value therefore extends to the next blank outside of
# quotes; a quote that nothing closes on the line is a character like any other.
_LOG_ARGV_BLANK = re.compile(r"\s*")
_LOG_ARGV_PLAIN = re.compile(r"""[^\s"']*""")
_LOG_ARGV_QUOTED = {'"': re.compile(r'"(?:\\[^\r\n]|[^"\\\r\n])*+("?)'), "'": re.compile(r"'(?:\\[^\r\n]|[^'\\\r\n])*+('?)")}
_LOG_LINUX_OPTIONS = re.compile(r"(?i)(?<![^\s=])(?:--password=|(?:PGPASSWORD|MYSQL_PWD)=)(?=\S)")
_LOG_WHOLE_VALUE = re.compile(r"(?s)(?P<value>.+)")
_LOG_MYSQL_CLIENTS = frozenset({"mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "mariadb-admin"})
_LOG_SHELLS = frozenset({"sh", "bash", "dash"})
_LOG_ARGV_SEPARATORS = frozenset({";", "&", "&&", "|", "||"})
_LOG_ARGV_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
# systemctl status prints the process tree as "└─1465 argv..." (or "`-1465" in ASCII).
_LOG_PROCESS_TREE = re.compile(r"(?:[├└]─|[|`]-)\d+")
_LOG_CURL_USER_OPTIONS = ("--user", "--proxy-user", "-u", "-U")
_LOG_SSHPASS_ARGUMENT_OPTIONS = frozenset({"-f", "-d", "-P"})
_LOG_ENV_ARGUMENT_OPTIONS = frozenset({"-u", "-C", "--unset", "--chdir"})
# `ip xfrm state add ... enc|auth|auth-trunc|aead <algorithm> <key>`: the key is 0x<hex> or text.
_LOG_XFRM_ALGORITHMS = frozenset({"enc", "auth", "auth-trunc", "aead"})
# net-snmp clients: -c COMMUNITY, -A and -X PASSPHRASE, -3m, -3M, -3k and -3K KEY. The daemons are not listed: there
# -c is the configuration file. `snmpusm passwd OLD NEW` has both passphrases as arguments.
_LOG_SNMP_CLIENTS = frozenset({
    "snmpget", "snmpgetnext", "snmpbulkget", "snmpwalk", "snmpbulkwalk", "snmpset", "snmptable", "snmpstatus", "snmpdf",
    "snmpdelta", "snmpnetstat", "snmptest", "snmptrap", "snmpinform", "snmpusm", "snmpvacm", "net-snmp-create-v3-user"})
_LOG_SNMP_SECRET_OPTIONS = ("-c", "-A", "-X", "-3m", "-3M", "-3k", "-3K")
# FreeRADIUS clients: the options with an argument and the positions of the secrets among the other arguments,
# `radtest USER PASSWORD SERVER PORT SECRET` and `radclient SERVER COMMAND SECRET`.
_LOG_RADIUS_CLIENTS = {
    "radtest": (frozenset({"-d", "-t", "-P"}), (2, 5)),
    "radclient": (frozenset({"-c", "-d", "-D", "-f", "-n", "-p", "-r", "-t", "-P"}), (3,)),
}


def _argv_word_end(text, at, unclosed):
    """The end of the argv value at ``at``; the values of a text are read from left to right.

    ``unclosed`` keeps for each kind of quote how far a search for the closing one went in vain. An opening quote before
    that place is one that the search passed as escaped, so its own search would take the same way and is left out.
    """
    while True:
        at = _LOG_ARGV_PLAIN.match(text, at).end()
        quote = text[at:at + 1]
        if quote not in _LOG_ARGV_QUOTED:
            return at
        if at >= unclosed.get(quote, 0):
            quoted = _LOG_ARGV_QUOTED[quote].match(text, at)
            if quoted[1]:
                at = quoted.end()
                continue
            unclosed[quote] = quoted.end()
        at += 1


def _argv_words(line):
    """The words of a logged argv line: (start, word)."""
    unclosed = {}
    end = 0
    while (start := _LOG_ARGV_BLANK.match(line, end).end()) < len(line):
        end = _argv_word_end(line, start, unclosed)
        yield start, line[start:end]


def _linux_option_edits(output):
    """Mask the value of ``--password=`` and of the password variables of the database clients."""
    changes, unclosed, end = [], {}, 0
    for match in _LOG_LINUX_OPTIONS.finditer(output):
        if match.start() >= end:  # not inside the value before
            end = _argv_word_end(output, match.end(), unclosed)
            changes.append(_log_value_edit(_LOG_WHOLE_VALUE.match(output, match.end(), end)))
    return changes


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
        self.ip = self.xfrm = self.snmp = self.snmpusm = False
        self.first = False  # the token is the command itself
        self.shell = False  # a shell runs in this command
        self.previous = ""  # the token before this one
        self.radius = None  # the client of _LOG_RADIUS_CLIENTS
        self.position = 0  # its arguments so far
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
        tokens = [(start + line.start(), text) for start, text in _argv_words(line[0])]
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
            elif pending == "snmpusm-old":
                changes.append(_argv_edit(start, text))
                state.pending = "value"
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
    state.first = not state.env
    return state.env


def _radius_argument(state, start, text, changes):
    """Mask the password and the shared secret by their position in the command line of a FreeRADIUS client."""
    options, secrets = _LOG_RADIUS_CLIENTS[state.radius]
    if text == "-S" or text.startswith("(code="):  # the secret is in a file; systemd ends the command line
        state.radius = None
    elif text in options:
        state.pending = "skip"
    elif not text.startswith("-") or state.position + 1 in secrets:
        state.position += 1
        if state.position in secrets:
            changes.append(_argv_edit(start, text))


def _argv_option(state, start, text, changes):
    first, state.first = state.first, False
    previous, state.previous = state.previous, text
    if previous == "CMD" and text.startswith("("):  # cron logs `(<user>) CMD (<command>)`
        first, start, text = True, start + 1, text[1:]
        if not text:  # a system crontab with more blanks before the command: cron logs them
            state.first = True
            return
    first = first or (state.shell and previous == "-c")  # systemd and sudo drop the quotes of `sh -c '<command>'`
    name = text.rsplit("/", 1)[-1]
    if state.radius:
        _radius_argument(state, start, text, changes)
    elif state.shell and previous == "-c" and text[:1] in ("'", '"') and text.rfind(text[0]) > 0:  # cron keeps quotes
        changes.extend((start + 1 + left, start + 1 + right, new)
                       for left, right, new in _linux_argv_edits(text[1:text.rfind(text[0])]))
    elif name in _LOG_RADIUS_CLIENTS and (first or "/" in text):  # not the word in a message
        state.radius = name
    elif name in _LOG_SHELLS:
        state.shell = True
    elif name in _LOG_SNMP_CLIENTS:
        state.snmp, state.snmpusm = True, name == "snmpusm"
    elif state.snmp and text in _LOG_SNMP_SECRET_OPTIONS:
        state.pending = "value"
    elif state.snmp and text.startswith(_LOG_SNMP_SECRET_OPTIONS):
        offset = 3 if text.startswith("-3") else 2
        changes.append(_argv_edit(start + offset, text[offset:]))
    elif state.snmpusm and text == "passwd":
        state.pending = "snmpusm-old"
    elif name in _LOG_MYSQL_CLIENTS:
        state.mysql = True
    elif name == "ip":
        state.ip = True
    elif state.ip and text and "xfrm".startswith(text):  # ip takes any abbreviation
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
# A value that ends at the last quote or bracket of the line is there once at most. Its rule is tied to the start of the
# line and takes the first label only: where that one finds no end, a later one finds none either.
_LOG_JOURNAL = r"^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S+ [^\n:]+:)?[ \t]*"
_LOG_WG_KEY = r"[A-Za-z0-9+/]{43}="
_LOG_CREATE_USER = r"createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+[ \t]+(?:MD5|SHA[\w-]*)[ \t]+"
LOG_LINUX_KEYS = tuple(map(re.compile, (
    # `ip xfrm state`: the algorithm, 0x and the length stay.
    r"(?im)" + _LOG_JOURNAL + r"(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x(?P<value>[0-9a-f]+)",
    # the same inside a line (`ip -o xfrm state`): only a key of at least 64 bits, so that short hex numbers stay
    r"(?i)(?<![\w-])(?:enc|auth|auth-trunc|aead)[ \t]+[\w.-]+(?:\(\S*\))?[ \t]+0x(?P<value>[0-9a-f]{16,})",
    # `ip xfrm state add` quotes a key with an invalid digit or a key that is too long
    r"(?m)^(?>[^\n]*?Error: argument \")(?:0x)?(?P<value>[^\n]+)\" is wrong: ALGO-KEYMAT",
    # `wg showconf`
    r"(?im)" + _LOG_JOURNAL + r"(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*(?P<value>\S+)",
    # `wg show` with WG_HIDE_KEYS=never
    r"(?im)" + _LOG_JOURNAL + r"(?:private|preshared) key:[ \t]*(?P<value>" + _LOG_WG_KEY + r")",
    # `wg setconf`, also inside wg-quick, quotes a malformed key and a line it does not know, without the blanks of the
    # line: a whole key anywhere in it (`PrivateKey<key>`, `Privat=<key>`), then what follows a name with `key` (a
    # damaged key). The value itself can hold quotes. A key is looked for up to the next message on the line.
    r"(?m)^(?>[^\n]*?Key is not the correct length or format: `)(?P<value>[^\n]+)'",
    r"Line unrecognized: `(?:(?!Line unrecognized: `)[^\n])*?(?P<value>" + _LOG_WG_KEY + r")",
    r"(?im)^(?>[^\n]*?Line unrecognized: `)(?>[^\n]*?key)(?=[^\n]+')[\"']?[:=]*(?P<value>[^\n]+)'",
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
    # `echo <key> | wg pubkey` and `| wg set <interface> private-key /dev/stdin` in the command line of a shell
    r"(?P<value>" + _LOG_WG_KEY + r")[\"']?[ \t]*\|[ \t]*(?:\S*/)?wg[ \t]+(?:pubkey|set)\b",
    # FreeRADIUS with auth_badpass or auth_goodpass: `Login incorrect (<reason>): [<user>/<password>] (from client`,
    # the same for `Invalid user (<reason>)`, `Multiple logins (max <n>)` and `Rejected in post-auth`.
    # Without them the brackets hold the user only, also the name of a computer account `host/<name>`. The line is read
    # from slash to slash: the value starts behind the first one with a user before it.
    r"(?m)^(?>[^\n]*?(?:Login (?:OK|incorrect)|Invalid user|Multiple logins|Rejected in post-auth)\b)"
    r"(?>(?:[^/\n]*+/)*?(?:(?<=: \[host/)|(?>[^/\n]*?: \[)(?!host/))[^/\n]++/"
    r"(?!<(?:via Auth-Type = |CHAP-Password>|no User-Password attribute>)))(?P<value>[^\n]+)\] \(from client ",
    # the debug output of FreeRADIUS (-X, -xxx)
    r"(?<![\w-])(?:User|Cleartext)-Password(?:[ \t]*[:+=]?=)?[ \t]+(?P<value>" + _LOG_QUOTED + r")",
    r"(?<![\w-])Login attempt with password (?P<value>" + _LOG_QUOTED + r")",
    # lines of a chrony or ntpd key file (`<id> <algorithm> <key>`) and of net-snmp files that a program prints
    r"(?m)" + _LOG_JOURNAL + r"\d{1,5}[ \t]+(?:MD5|SHA1?|SHA(?:256|384|512)|SHA3-\d+|AES\w*|RMD160)[ \t]+"
    r"(?:HEX:|ASCII:)?(?P<value>\S+)[ \t]*(?:#[^\n]*)?$",
    r"(?im)" + _LOG_JOURNAL + r"com2sec6?(?:[ \t]+-Cn[ \t]+\S+)?[ \t]+\S+[ \t]+\S+[ \t]+(?P<value>" + _LOG_QUOTED
    + r"|\S+)[ \t]*$",
    r"(?im)" + _LOG_JOURNAL + _LOG_CREATE_USER + r"(?P<value>" + _LOG_QUOTED + r"|\S+)",
    r"(?im)" + _LOG_JOURNAL + _LOG_CREATE_USER + r"(?:" + _LOG_QUOTED + r"|\S+)[ \t]+(?:DES|AES[\w-]*)[ \t]+(?P<value>"
    + _LOG_QUOTED + r"|\S+)",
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


def redact_log(output: str, platform: str, *, mask_log_values) -> str:
    """The Linux part of the role's device log redaction; `mask_log_values` is the role's log masking."""
    if platform == "linux":
        output = edits(output, _linux_argv_edits(output))
        output = edits(output, _linux_option_edits(output))
        output = mask_log_values(output, *LOG_LINUX_KEYS)
    return output


# The additional pass over a log that every other rule has masked (the role runs it last). It only puts the marker in
# place of more text, so no rule loses a label or a value to it: the command of a shell behind a group of short options
# (`bash -lc '<command>'`), a client whose path is in quotes and a password variable right after a quote or a parenthesis.
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "ksh", "zsh"})
_SHELL_CLIENTS = frozenset({"curl", "sshpass", "ip", *_LOG_MYSQL_CLIENTS, *_LOG_SNMP_CLIENTS, *_LOG_RADIUS_CLIENTS})
_SHELL_VARIABLE = re.compile(r"(?i)(?<=[\"'(])(?:(?P<option>--password=)|(?:PGPASSWORD|MYSQL_PWD)=)")
# The text before the quote of a variable that is one whole argument: its value can hold blanks.
_SHELL_ARGUMENT = re.compile(r"(?:(?<![\w-])(?:-e|--env|export)[ \t]+|--env=|[,\[][ \t]?)\Z")
_SHELL_HINT = re.compile(r"(?i)(?<![\w.-])(?:%s)[\"'\\]*\s|[\"'(](?:--password|PGPASSWORD|MYSQL_PWD)=|/(?:%s)[\"'\\]"
                         % ("|".join(sorted(_SHELLS)), "|".join(sorted(_SHELL_CLIENTS))))
# A quote with the backslashes before it, or one of the two ways to write ' inside '...'.
_SHELL_QUOTE = re.compile(r"""'(?:\\'|"'")'|(?<!\\)\\*["']""")
_SHELL_PLAIN = re.compile(r"""[^\s"'\\]+|[^\s]""")
_SHELL_SPECIAL = re.compile(r"""[\s;&|"']""")
_SHELL_WORD_END = frozenset(");&|<>")
_SHELL_MARKER = re.compile(r"<(?:REDACTED|user-redacted)>")


def _shell_quotes(line):
    """The quotes of a line: start -> (end, start of the quote that closes it or None).

    The backslashes before a quote are its level (`"`, `\\"`, `\\\\\\"`). A quote is closed by the next one of its level,
    unless a quote of a lower level, which ends the text around it, comes first.
    """
    quotes, later = {}, {'"': [], "'": []}
    for match in reversed(list(_SHELL_QUOTE.finditer(line))):
        start, end = match.span()
        level = 1 if match[0][0] == "'" and end - start > 1 else end - start - 1
        if level % 2 == 0:  # each two backslashes are one backslash of the text
            start, level = end - 1, 0
        waiting = later[line[end - 1]]
        while waiting and waiting[-1][0] > level:
            waiting.pop()
        quotes[start] = end, waiting[-1][1] if waiting and waiting[-1][0] == level else None
        waiting.append((level, start))
    return quotes


class _ShellOptions:
    """The options of a shell up to its command: `-c`, `-lc`, `-ceo pipefail`, `-c -o pipefail`."""

    def __init__(self):
        self.shell = self.command = False
        self.names = 0  # the next words are names of options (`pipefail`)

    def command_is_next(self):
        return self.command and not self.names

    def read(self, word, name):
        if self.names:
            self.names -= 1
        elif self.shell and word[:1] in ("-", "+"):
            if word[1:].isalpha():
                self.command = self.command or (word[0] == "-" and "c" in word)
                self.names = word.lower().count("o")
            elif word in ("--rcfile", "--init-file"):
                self.names = 1
        else:
            self.__init__()
            self.shell = name in _SHELLS


def _shell_word_ends(line, at, end):
    """Whether a word ends behind the closing quote before ``at`` (`'<command>'>/dev/null`); a marker belongs to it."""
    return (at >= end or line[at].isspace()
            or (line[at] in _SHELL_WORD_END and not line.startswith("<REDACTED>", at)))


def _shell_command(line, quotes, begin, end):
    """Whether the word at ``begin`` is a command in quotes, and the start of the quote that ends it (None: no such quote).

    The word can go on behind the first closing quote (`'mysqldump -p'<value>' shop'`). The quotes of a part of the path
    are not those of a command: systemd and sudo drop the outer ones (`-c "$DIR"/bin/mysqldump ...`).
    """
    after, closing = quotes.get(begin, (begin, None))
    if after == begin or closing is None or closing >= end:
        return after > begin, None
    path = line.startswith("/", quotes[closing][0]) and not line[closing - 1].isspace()
    at, blank = begin, False
    while at < end and not line[at].isspace():
        after, following = quotes.get(at, (at, None))
        if following is None or following >= end:
            at = _SHELL_PLAIN.match(line, at, end).end()
            continue
        blank = blank or re.search(r"\s", line[after:following]) is not None
        closing, at = following, quotes[following][0]
        if _shell_word_ends(line, at, end):
            return True, closing
    return blank and not path, None


def _shell_word(line, view, quotes, begin, end):
    """Write one word into ``view`` without its quotes, and what they hold without blanks; return its end."""
    at = begin
    while at < end and not line[at].isspace():
        if at not in quotes:
            at = _SHELL_PLAIN.match(line, at, end).end()
            continue
        if line.endswith("<REDACTED>", begin, at):  # the marker holds the whole value
            view[at - 1] = " "
            break
        after, closing = quotes[at]
        if closing is None or closing >= end:
            view[at:after] = (" " if at > begin and _shell_word_ends(line, after, end) else "_") * (after - at)
            at = after
            continue
        rest = quotes[closing][0]
        content = _SHELL_SPECIAL.sub("_", line[after:closing])
        last = _shell_word_ends(line, rest, end)
        # A quote inside a word (`-pab"cd shop | curl -H "...`) can be a part of the password: the word ends at the next one.
        if (not last and at > begin and line[at - 1].isalnum() and (at - begin > 3 or line[begin] != "-")
                and re.search(r"\s", line[after:closing])):
            last = True
        view[at:after] = (" " if at == begin and content[:1] == "-" else "_") * (after - at)
        view[after:closing] = content
        view[closing:rest] = (" " if last and content else "_") * (rest - closing)
        at = rest
        if last:
            break
    return at


def _shell_view(line, quotes):
    """The line as `_linux_argv_edits` can read it, each character at its position; None without a form of this pass.

    Quotes are blank or a part of the word, a quoted value is one word, and the command of a shell starts after `;`.
    """
    view, options, found = list(line), _ShellOptions(), False
    ends = [(len(line), len(line))]  # the closing quote of each open command: its start and end
    at = 0
    while at < len(line):
        if at >= ends[-1][0]:
            closing, at = ends.pop()
            view[closing:at] = " " * (at - closing)
            options = _ShellOptions()
            continue
        if line[at].isspace():
            at += 1
            continue
        end = ends[-1][0]
        after = quotes.get(at, (at, None))[0]
        if options.command_is_next() and line[after:after + 1] not in ("-", "+"):
            options, found = _ShellOptions(), True
            view[at - 2] = ";"  # the last character of the option before it
            opened, closing = _shell_command(line, quotes, at, end)
            if opened:
                view[at:after] = " " * (after - at)
                if closing is not None:
                    ends.append((closing, quotes[closing][0]))
                at = after
                continue
        begin, at = at, _shell_word(line, view, quotes, at, end)
        word = "".join(view[begin:at]).strip()
        if word[:1] == "-":  # an option is no path (`-p'<text>/ip'`)
            view[begin:at] = "".join(view[begin:at]).replace("/", "_")
        name = re.split("[/=]", word)[-1].strip("(_")  # sudo: `COMMAND=<path>`
        options.read(word, name)
        found = found or ("/" in word and name in _SHELL_CLIENTS and word != line[begin:at])
    return "".join(view) if found else None


def _shell_variables(line, quotes):
    """The values of the password variables right after a quote or a parenthesis; they end at that quote at the latest."""
    opening = {end: start for start, (end, _closing) in quotes.items()}
    # Many variables can stand in one word, and the value of one can end behind the next one: the blanks are read once.
    blanks = [match.start() for match in re.finditer(r"\s", line)] + [len(line)]
    for match in _SHELL_VARIABLE.finditer(line):
        start, quote = match.end(), opening.get(match.start())
        closing = None if quote is None else quotes[quote][1]
        limit = len(line) if closing is None else closing
        if start == closing:  # `"PGPASSWORD="value`
            start = quotes[closing][0]
            end = re.compile(r"""[^\s"'\\);,&|<>\]}]*""").match(line, start).end()
        elif closing is not None and (match["option"] or _SHELL_ARGUMENT.search(line[max(0, quote - 16):quote])):
            end = limit
        else:
            _after, inner = quotes.get(start, (start, None))
            end = quotes[inner][0] if inner is not None and inner < limit else start
            end = min(blanks[bisect_left(blanks, end)], limit)
        yield start, end


def _shell_ranges(line):
    """The ranges of a line that the additional pass masks, in order and outside of the markers that are there."""
    quotes = _shell_quotes(line)
    ranges = list(_shell_variables(line, quotes))
    if (view := _shell_view(line, quotes)) is not None:
        ranges.extend((start, end) for start, end, _new in _linux_argv_edits(view))
    masked = 0
    for start, end in sorted(ranges):
        if line.endswith("<REDACTED", start, end):  # `_shell_word` ends the word at a marker
            end += 1
        after, closing = quotes.get(start, (start, None))
        if closing is not None and end in (closing, quotes[closing][0]):
            start, end = after, closing
        start = max(start, masked)
        if start >= end:
            continue
        masked = end
        markers = [match.span() for match in _SHELL_MARKER.finditer(line, start, end)]
        for left, right in zip([start, *(marker[1] for marker in markers)], [*(marker[0] for marker in markers), end]):
            if left < right and not (markers and not line[left:right].strip("\"'\\()[]{};,")):
                yield left, right


def mask_shell_commands(output: str) -> str:
    """Mask the credentials that the other rules leave in the command of a shell; it only replaces text with the marker."""
    return edits(output, [(line.start() + start, line.start() + end, "<REDACTED>")
                          for line in re.finditer(r"[^\n]+", output) if _SHELL_HINT.search(line[0])
                          for start, end in _shell_ranges(line[0])])
