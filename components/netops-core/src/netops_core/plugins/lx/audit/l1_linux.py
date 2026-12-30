"""Linux audit snapshot: fixed read-only sources, their exit status and redacted output.

A snapshot is UTF-8 text. It starts with MAGIC and holds one block per source:

    ### netops-linux <source> rc=<exit status> stderr=<class>
    <standard output of the command, redacted>

The SSH collector writes it and `run --platform linux` reads the same text from a file, so a
collected and an imported snapshot are evaluated alike; `import-snapshot` stores canonical(), the
bytes the collector stores for the same sources. Standard error is never kept: the
collector stores only its class (STDERR_CLASSES). Secret values are replaced by REDACTED here,
before any rule, digest or store sees them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote

from netops_core.formats import ParseError

MAGIC = "# netops-linux-snapshot 1"
HEADER_PREFIX = "### netops-linux "
HEADER = re.compile(r"### netops-linux ([a-z0-9-]+) rc=([0-9]{1,3}) stderr=([a-z-]+)")
REDACTED = "NETOPS_REDACTED"
STDERR_CLASSES = ("none", "command-missing", "file-missing", "denied", "other")

# dnf with throwaway home, cache and state directories: nothing stays on the host, and --cacheonly downloads nothing.
_DNF = ('d=$(mktemp -d) || exit 1; trap "rm -rf \\"$d\\"" EXIT; '
        'export HOME="$d" XDG_CACHE_HOME="$d/cache" XDG_STATE_HOME="$d/state"; ')
_AUTOMATIC = "/usr/share/dnf5/dnf5-plugins/automatic.conf"

# Source name -> (command, exit statuses that carry a complete answer). Read-only commands only;
# the privileged ones run through `sudo -n` and need a fixed sudoers entry without wildcards. They
# name the program by its path: sudo then reports a program that is not installed as "command not
# found" instead of asking for a password, and sbin tools work for an account whose PATH lacks sbin.
SOURCES = {
    "os-release": ("cat /etc/os-release", (0,)),
    "kernel": ("uname -r", (0,)),
    "sshd": ("sudo -n /usr/sbin/sshd -T", (0,)),
    "passwd": ("getent passwd", (0,)),
    "group": ("getent group", (0,)),
    "passwd-status": ("sudo -n /usr/bin/passwd -S -a", (0,)),
    # Without an input file cvtsudoers reads standard input; /etc/sudoers is read with its includes. Ubuntu 26.04 has
    # the program only as cvtsudoers.ws. The message for neither one is classified as command-missing.
    "sudoers": ("sh -c 'p=$(command -v cvtsudoers || command -v cvtsudoers.ws) || "
                '{ echo "cvtsudoers: command not found" >&2; exit 1; }; '
                """exec sudo -n "$p" -f sudoers /etc/sudoers'""", (0,)),
    "sudoers-files": ("sudo -n /usr/bin/find /etc/sudoers /etc/sudoers.d -maxdepth 1 -ls", (0,)),
    "timedatectl": ("timedatectl show", (0,)),
    # --all prints empty properties too (SystemNTPServers= when only fallback servers are set).
    "timesync": ("timedatectl show-timesync --all", (0,)),
    # SELinux on Fedora does not let chronyc use the pipes that sshd gives a command: the answer is empty, with exit
    # status 0, and each inherited pipe is logged as a denial. The shell reads the answer through a pipe of its own and
    # keeps the exit status. A warning must not become part of the answer, so standard error is not joined to it.
    "chrony": ("sh -c 'out=$(chronyc -n sources </dev/null 2>/dev/null); rc=$?; "
               """printf "%s\\n" "$out"; exit $rc'""", (0,)),
    # Each line carries its file name: only files that an include of rsyslog.conf names are loaded.
    "rsyslog": ("grep -rsHZ -e '' /etc/rsyslog.conf /etc/rsyslog.d", (0, 1)),
    "journald": ("systemd-analyze cat-config systemd/journald.conf", (0,)),
    "journal-dir": ("stat -c %F /var/log/journal", (0,)),
    "nft": ("sudo -n /usr/sbin/nft list ruleset", (0,)),
    "iptables-legacy": ("sudo -n /usr/sbin/iptables-legacy-save", (0,)),
    "pve-firewall": ("sudo -n /usr/sbin/pve-firewall status", (0,)),
    "snmpd": ("sudo -n /usr/bin/cat /etc/snmp/snmpd.conf", (0,)),
    "listeners": ("sudo -n /usr/bin/ss -lntupH", (0,)),
    "unit-files": ("systemctl list-unit-files --type=service,timer --no-legend --no-pager", (0,)),
    "running": ("systemctl list-units --type=service --state=running --no-legend --no-pager --plain", (0,)),
    "sysctl": ("/usr/sbin/sysctl -e net.ipv4.ip_forward net.ipv6.conf.all.forwarding"
               " net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects"
               " net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects"
               " net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects"
               " net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route"
               " net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route"
               " net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter", (0,)),
    # rp_filter of every interface: the value in effect is the higher of `all` and the interface.
    "rp-filter": ("/usr/sbin/sysctl -a -r '[./]rp_filter$'", (0,)),
    "apt-upgradable": ("apt list --upgradable", (0,)),
    "apt-lists": ("stat -c %Y /var/lib/apt/lists", (0,)),
    "apt-config": ("apt-config dump", (0,)),
    "reboot-required": ("stat -c %n /var/run/reboot-required", (0,)),
    "clock": ("date -u +%s", (0,)),
    # The dnf-* sources are read only on Fedora (linux_collect).
    "dnf-security": ("sh -c '%sdnf -q --cacheonly updateinfo list --security --json'" % _DNF, (0,)),
    # The directory of a repository is <id>-<16 characters>; the pattern leaves out updates-testing.
    "dnf-lists": ("stat -c %Y /var/cache/libdnf5/updates-????????????????/repodata/repomd.xml", (0,)),
    # The files in the order dnf5-automatic(8) applies them. They may hold mail credentials: only one key is printed.
    # read=<n> tells a configuration without the key from one that was not read.
    "dnf-automatic": (
        "sh -c 'n=0; for d in %s.d /etc/dnf/automatic.conf.d; do "
        '[ ! -d "$d" ] || { [ -r "$d" ] && [ -x "$d" ]; } || exit 1; done; '
        "for f in %s %s.d/*.conf /etc/dnf/dnf5-plugins/automatic.conf /etc/dnf/automatic.conf "
        "/etc/dnf/automatic.conf.d/*.conf; do "
        '[ -e "$f" ] || [ -L "$f" ] || continue; [ -f "$f" ] && [ -r "$f" ] || exit 1; '
        r'awk "/^[ \t]*\[/ {s=\$0} s ~ /^[ \t]*\[commands\]/ && /^[ \t]*apply_updates[ \t]*=/" "$f" || exit 1; '
        """n=$((n+1)); done; echo "read=$n"'""" % (_AUTOMATIC, _AUTOMATIC, _AUTOMATIC), (0,)),
    # Without repositories: the check compares installed packages with the boot time, and with them dnf needs file
    # lists that `dnf makecache` does not store.
    "dnf-reboot": ("""sh -c '%sdnf --cacheonly --disablerepo="*" needs-restarting -r; printf "\\nrc=%%s\\n" "$?"'"""
                   % _DNF, (0,)),
}
FEDORA_SOURCES = frozenset({"dnf-security", "dnf-lists", "dnf-automatic", "dnf-reboot"})
# A refused read of these sources creates no audit (the identity and the SSH daemon of the host).
REQUIRED = ("os-release", "sshd")
# Every source runs in the C locale. Debian and Ubuntu load the system locale into an SSH session
# (pam_env, /etc/default/locale): a host installed in another language translates apt, stat and sudo,
# and the rules and the standard error classes read the English text. sudo keeps LC_ALL by default.
LOCALE = "env LC_ALL=C "
SOURCE_NAMES = frozenset(SOURCES)

CONTENT = "content"
RAW_FILE_EVIDENCE = "content"
FAMILY_DEBIAN = "debian"
FAMILY_RHEL = "rhel"
FAMILY_UNKNOWN = "unknown"


@dataclass(frozen=True)
class Source:
    name: str
    rc: int
    stderr: str
    text: str = field(repr=False)
    line: int = 0

    @property
    def state(self):
        """content, or the reason the answer is not complete (command-missing, file-missing, denied, other)."""
        if self.rc in SOURCES[self.name][1]:
            return CONTENT
        if self.rc == 127:
            return "command-missing"
        return self.stderr if self.stderr != "none" else "other"

    @property
    def lines(self):
        return tuple(line for line in self.text.split("\n") if line.strip())


@dataclass(frozen=True)
class Identity:
    distribution: str
    version: str
    family: str
    kernel: str
    pve: bool


@dataclass(frozen=True)
class Snapshot:
    sources: dict = field(repr=False)
    identity: Identity | None = None

    def source(self, name):
        return self.sources.get(name)

    def section(self, name):
        """The engine's presence probe: a source that answered completely."""
        item = self.sources.get(name)
        return item if item is not None and item.state == CONTENT else None

    @property
    def sections(self):
        return frozenset(name for name, item in self.sources.items() if item.state == CONTENT)


def remote_command(name):
    """The command line the collector sends for a source: the fixed command in the C locale."""
    return LOCALE + SOURCES[name][0]


def sshd_settings(source):
    """Parse effective sshd settings; callers select and validate the pairs their rules understand."""
    values = {}
    for line in source.lines:
        key, _, value = line.strip().partition(" ")
        values.setdefault(key.lower(), []).append(value.strip())
    return values


def classify_stderr(rc, stderr):
    """The class of a command's standard error; the text itself is never kept."""
    if rc == 0:
        return "none"
    text = stderr.decode("utf-8", "replace") if isinstance(stderr, (bytes, bytearray)) else str(stderr)
    lowered = text.lower()
    if rc == 127 or "command not found" in lowered:
        return "command-missing"
    # "i'm afraid i can't do that" is how sudo-rs (Ubuntu 25.10 and later) refuses a command.
    if any(mark in lowered for mark in ("a password is required", "is not allowed to execute",
                                        "not in the sudoers", "may not run sudo", "permission denied",
                                        "operation not permitted", "access denied",
                                        "i'm afraid i can't do that")):
        return "denied"
    if "no such file or directory" in lowered:
        return "file-missing"
    return "other"


def os_release(text):
    values = {}
    for line in text.split("\n"):
        key, separator, value = line.strip().partition("=")
        if not separator or not re.fullmatch(r"[A-Z0-9_]+", key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def family(values):
    ids = {values.get("ID", "").lower(), *values.get("ID_LIKE", "").lower().split()}
    if ids & {"debian", "ubuntu"}:
        return FAMILY_DEBIAN
    if ids & {"rhel", "fedora", "centos"}:
        return FAMILY_RHEL
    return FAMILY_UNKNOWN


def identity(sources):
    release = sources.get("os-release")
    if release is None or release.state != CONTENT:
        return None
    values = os_release(release.text)
    if not values.get("ID"):
        return None
    kernel = sources.get("kernel")
    release_name = kernel.lines[0].strip() if kernel is not None and kernel.state == CONTENT and kernel.lines else ""
    version = values.get("DEBIAN_VERSION_FULL") or values.get("VERSION_ID", "")
    if values.get("ID") == "ubuntu" and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", values.get("VERSION", "").split(" ")[0]):
        version = values["VERSION"].split(" ")[0]
    return Identity(values["ID"], version, family(values), release_name, release_name.endswith("-pve"))


# --- redaction -----------------------------------------------------------------------------------

_SNMP_COMMUNITY_FIRST = frozenset({"rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6",
                                   "trapcommunity"})
_SNMP_COMMUNITY_THIRD = frozenset({"com2sec", "com2sec6", "com2secunix"})
_SNMP_SINK = frozenset({"trapsink", "trap2sink", "informsink"})
# Directives that take snmpcmd(1) options: -c community, -A/-X passphrases, -3m/-3M/-3k/-3K keys.
_SNMP_COMMAND_ARGS = frozenset({"trapsess", "proxy"})
_SNMP_SECRET_OPTIONS = ("-c", "-A", "-X", "-3m", "-3M", "-3k", "-3K")
_SNMP_PROTOCOLS = frozenset({"md5", "sha", "sha-1", "sha-224", "sha-256", "sha-384", "sha-512",
                             "des", "aes", "aes128", "aes-128", "aes192", "aes256"})
RSYSLOG_FILE = re.compile(r"(/etc/rsyslog\.conf|//?etc/rsyslog\.d/[^:]+):(.*)")
_RSYSLOG_SPACE = " \t\r\f\v"  # isspace() of rsyslogd within a line
_RSYSLOG_SECRET = re.compile(r'(?i)\b(pwd|pass|password|passphrase|secret|token|apikey|api_key|key)(\s*=\s*)"[^"]*"')
_RSYSLOG_DATABASE = re.compile(r"(?i)(:om(?:my|pg)sql:[^,\s]*,[^,\s]*,[^,\s]*,)([^;\s]*)")
_APT_PROXY = re.compile(r'(?i)^Acquire::(?:http|https|ftp)::Proxy(?:::.*?)?[ \t]+"')
_URL_USERINFO = re.compile(r'''(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s"']+@''')


def _redact_snmpd(text):
    lines = []
    for line in text.split("\n"):
        stripped = line.strip()
        words = stripped.split()
        if not words or stripped.startswith("#"):
            lines.append(line)
            continue
        directive = words[0].lower()
        if directive in _SNMP_COMMUNITY_FIRST and len(words) > 1:
            words = _redact_snmp_word(words, 1)
        elif directive in _SNMP_COMMUNITY_THIRD:
            # com2sec [-Cn CONTEXT] NAME SOURCE COMMUNITY
            position = 5 if len(words) > 1 and words[1] == "-Cn" else 3
            if len(words) > position:
                words = _redact_snmp_word(words, position)
        elif directive in _SNMP_SINK and len(words) > 2:
            words = _redact_snmp_word(words, 2)
        elif directive in _SNMP_COMMAND_ARGS:
            words = _redact_snmp_options(words)
        elif directive in ("createuser", "usmuser"):
            # Everything after the user name except protocol names is a passphrase or a key.
            start = 2
            if len(words) > 2 and words[1] == "-e":
                start = 4
            words = words[:start] + [word if word.lower() in _SNMP_PROTOCOLS else REDACTED
                                     for word in words[start:]]
        elif re.search(r"(?i)(pass|secret|key)", directive):
            words = words[:1] + [REDACTED for _ in words[1:]]
        lines.append(" ".join(words))
    return "\n".join(lines)


def _redact_snmp_word(words, position):
    # snmpd reads a quoted value as one word ("my secret"): it spans words up to its closing quote.
    value, end = words[position], position + 1
    quote = value[0]
    if quote in "\"'" and (len(value) == 1 or not value.endswith(quote)):
        while end < len(words):
            end += 1
            if words[end - 1].endswith(quote):
                break
    return words[:position] + [REDACTED] + words[end:]


def _redact_snmp_options(words):
    # The value follows the option as the next word or attached to it (-cpublic); a quoted value
    # ("pass phrase") spans words up to its closing quote.
    result, secret_next, quote = [], False, ""
    for word in words:
        if quote:
            quote = "" if word.endswith(quote) else quote
            continue
        value = None
        if secret_next:
            result.append(REDACTED)
            secret_next, value = False, word
        elif word in _SNMP_SECRET_OPTIONS:
            result.append(word)
            secret_next = True
        else:
            attached = next((option for option in _SNMP_SECRET_OPTIONS if word.startswith(option)), None)
            result.append(attached + REDACTED if attached else word)
            value = word[len(attached):] if attached else None
        if value and value[0] in "\"'" and (len(value) == 1 or not value.endswith(value[0])):
            quote = value[0]
    return result


def _redact_account_field(text):
    # getent passwd/group: a field 2 other than an empty value or a placeholder may be a hash.
    lines = []
    for line in text.split("\n"):
        parts = line.split(":")
        if len(parts) >= 3 and parts[1] not in ("", "x", "*", "!", "!!", "!*"):
            parts[1] = REDACTED
        lines.append(":".join(parts))
    return "\n".join(lines)


def _rsyslog_snapshot_lines(text):
    """Convert grep -Z records to file:line before redaction. A file name can itself contain LF."""
    records = iter(text.split("\0"))
    path = next(records)
    for record in records:
        body, _, following = record.partition("\n")
        # grep always starts paths with a single slash. Reserve // for escaped names only,
        # so literal percent escapes in ordinary paths (including old snapshots) stay literal.
        if any(c in path for c in ":\r\n"):
            path = "/" + quote(path)
        yield path + ":" + body.removesuffix("\r")
        path = following
    if path:
        # Preserve unexpected trailing bytes for validation.
        yield path


def _redact_rsyslog(text):
    """Mask secrets and keep only the structure of commented lines.

    A line starting with "#" and the lines that continue it with a backslash become "#" and the backslash. Inside a
    block comment "#" has no meaning and "*/" ends the block, so the first "*/" of a comment stays. Text after it is
    REDACTED: it is active only if a block was open.
    """
    lines, comments = [], {}
    for line in text.split("\n"):
        match = RSYSLOG_FILE.fullmatch(line)
        path, body = match.groups() if match else ("", line)
        body = body.strip(_RSYSLOG_SPACE)
        ended, star = comments.pop(path, (None, ""))
        if body and (ended is not None or body.startswith("#")):
            continued = body.endswith("\\")
            body = star + (body[:-1] if continued else body)
            marker = "#"
            if ended == 1:
                marker = REDACTED if body else ""
                ended = 2 if body else 1
            elif not ended:
                _, end, rest = body.partition("*/")
                rest = rest.strip(_RSYSLOG_SPACE)
                ended = 0 if not end else 2 if rest else 1
                marker += end + (" " + REDACTED if rest else "")
            if continued:
                comments[path] = ended, "*" if body.endswith("*") else ""
                marker += "\\"
            line = (path + ":" if path else "") + marker
        lines.append(line)
    # Only discarded comment bytes may be non-UTF-8. Validate before even a password or URL can hide a bad byte.
    text = "\n".join(lines)
    text.encode("utf-8")
    text = _RSYSLOG_SECRET.sub(lambda match: '%s%s"%s"' % (match[1], match[2], REDACTED), text)
    text = _RSYSLOG_DATABASE.sub(lambda match: match[1] + REDACTED, text)
    return mask_url_userinfo(text)


def mask_url_userinfo(text):
    return _URL_USERINFO.sub(lambda match: match[1] + REDACTED + "@", text)


def _keep_apt_periodic_and_proxy(text):
    return "\n".join(mask_url_userinfo(line) for line in text.split("\n")
                     if line.startswith("APT::Periodic::") or _APT_PROXY.match(line))


def _keep_apply_updates(text):
    return "\n".join(line for line in text.split("\n")
                     if re.match(r"[ \t]*apply_updates[ \t]*=", line) or re.fullmatch(r"read=[0-9]+", line))


_REDACTORS = {
    "snmpd": _redact_snmpd,
    "passwd": _redact_account_field,
    "group": _redact_account_field,
    "rsyslog": _redact_rsyslog,
    "apt-config": _keep_apt_periodic_and_proxy,
    "dnf-automatic": _keep_apply_updates,
}


def redact(name, text):
    redactor = _REDACTORS.get(name)
    return text if redactor is None else redactor(text)


# --- snapshot text --------------------------------------------------------------------------------

def header(name, rc, stderr):
    return "%s%s rc=%d stderr=%s" % (HEADER_PREFIX, name, rc, stderr)


def block(name, rc, stderr, text):
    """One redacted source block; the text must not contain a header line."""
    body = redact(name, text)
    if body and not body.endswith("\n"):
        body += "\n"
    return header(name, rc, stderr) + "\n" + body


def collected_block(name, rc, stderr, output):
    """Keep undecodable rsyslog bytes only until comment redaction. Check headers against the original answer."""
    errors = "surrogateescape" if name == "rsyslog" else "strict"
    text = output.decode("utf-8", errors)
    normalized = text.replace("\r\n", "\n")
    body = "\n".join(_rsyslog_snapshot_lines(text)) if name == "rsyslog" and "\0" in text else normalized
    return block(name, rc, stderr, body), has_marker(normalized)


def compose(blocks):
    """The snapshot text the collector stores: MAGIC and the source blocks (block()) in order."""
    return MAGIC + "\n" + "".join(blocks)


IMPORT_ERROR = "Invalid Linux audit snapshot"


def accepts_snapshot(platform, text):
    """Only the first line identifies a Linux snapshot when the platform was omitted."""
    if platform is not None:
        return platform == "linux"
    return text.split("\n", 1)[0].rstrip("\r") == MAGIC


def canonical(text):
    """A snapshot rewritten as the collector stores the same sources: redacted blocks in SOURCES order.

    The body of a source is the text between its header and the next one, each line ending with a
    newline. Like the collector, which turns each CRLF of a source's output into LF and keeps any other
    carriage return, it does the same for the whole text. Raises ParseError for a text that parse() refuses.
    """
    parse(text)
    text = text.replace("\r\n", "\n")
    if text.endswith("\n"):
        text = text[:-1]
    bodies = {name: (rc, stderr, "".join(line + "\n" for line in body))
              for name, rc, stderr, _, body in _sections(text)}
    return compose(block(name, *bodies[name]) for name in SOURCES if name in bodies)


def has_marker(text):
    return any(line.startswith(HEADER_PREFIX) or line == MAGIC for line in text.split("\n"))


def _sections(text):
    """(name, rc, stderr, header line number, raw body lines) of each source block, in file order.

    The one place that splits a snapshot at its headers (parse() and canonical()). The body lines are
    unchanged, a carriage return before the newline included. Raises ParseError for the structure."""
    if not isinstance(text, str):
        raise ParseError("a Linux snapshot is text")
    lines = text.split("\n")
    if lines[0].rstrip("\r") != MAGIC:
        raise ParseError("the file does not start with %r" % MAGIC)
    found, current = [], None
    names = set()
    for number, raw in enumerate(lines[1:], 2):
        line = raw.rstrip("\r")
        if line.startswith(HEADER_PREFIX):
            match = HEADER.fullmatch(line)
            if match is None or match[1] not in SOURCES or match[3] not in STDERR_CLASSES:
                raise ParseError("line %d is not a known Linux source header" % number)
            if match[1] in names:
                raise ParseError("line %d repeats source %s" % (number, match[1]))
            names.add(match[1])
            current = (match[1], int(match[2]), match[3], number, [])
            found.append(current)
        elif current is not None:
            current[4].append(raw)
        elif line.strip():
            raise ParseError("line %d precedes the first source header" % number)
    return found


def parse(text):
    sources = {}
    for name, rc, stderr, number, body in _sections(text):
        sources[name] = Source(name, rc, stderr, redact(name, "\n".join(line.rstrip("\r") for line in body)), number)
    for name in REQUIRED:
        item = sources.get(name)
        if item is None or item.state != CONTENT:
            raise ParseError("required source %s is missing or unreadable" % name)
    found = identity(sources)
    if found is None:
        raise ParseError("os-release carries no ID")
    return Snapshot(sources, found)
