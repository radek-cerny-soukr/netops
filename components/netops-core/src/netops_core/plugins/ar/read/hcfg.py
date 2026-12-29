"""EOS configuration streams, snapshot rules and log reads."""

from __future__ import annotations

import re

from netops_core.disclosure import secret_syntax_indented

from .query_catalog.arista import LOG_WINDOW_QUERIES as EOS_LOG_WINDOW_QUERIES


def _rule_modules():
    from . import family_eos_config_rules
    return (family_eos_config_rules,)


_VERSION_MODULES = {
    'arista_eos': ('config_arista_eos_adapter',),
}
_OTHER_LINE_DIFF_PLATFORMS = frozenset(('arista_eos',))
_IDENTITY_METADATA_PLATFORMS = frozenset(('arista_eos',))
_OTHER_LOG_QUERIES = {
    "arista_eos": {"log_messages", "log_messages_last", "log_messages_range"},
}
_UNPARSED_LINES_COVERAGE = {
    **{("arista_eos", query): "log_summary" for query in EOS_LOG_WINDOW_QUERIES},
}
_MOVED_PARTS = ('eos_management_status',)


EOS_MARKER = secret_syntax_indented.REDACTED
_END = re.compile(r'end[ ]*')
_EOS_BANNER = re.compile(r'banner (?:login|motd)[ ]*')
_HEREDOC = re.compile(r'(?:action bash|comment)[ ]*')


def block_line(block: str, line: str, end: str) -> bool:
    if block == 'eof':
        return line == end
    if block == 'heredoc':
        return line.strip(' ') == end
    return False


class EosStreamRedactor:
    """Arista EOS ``show running-config``: three-space indentation, ``!`` separators, final ``end``."""

    MARKER = EOS_MARKER
    DIALECT = 'arista-eos'
    RULES = 'eos'
    UNIT = 3

    def _preamble(self, line, end):
        return False  # the '! Command:' / '! device:' comment frame is an ordinary comment

    def _end(self, line, end):
        if not _END.fullmatch(line):
            return False
        self._phase = 'ended'
        self._out(self._masker.text(line), end)
        return True

    def _banner(self, line, end):
        if not _EOS_BANNER.fullmatch(line):
            raise ValueError('unknown banner form')
        # EOS ends the banner text with an exact, unindented 'EOF' line.
        self._commands = False
        self._open('eof', line, end)

    def _heredoc(self, body):
        return _HEREDOC.fullmatch(body) is not None

    def _last_line(self):
        self._line('')

    def _complete(self):
        return self._phase == 'ended'


class EosComparisonRedactor(EosStreamRedactor):
    """Read a framed EOS capture and omit the command-specific transport header from comparisons."""

    def __init__(self, forbidden, section, *, limits, command):
        super().__init__(forbidden, section, limits=limits)
        self._command = command
        self._header = re.compile(r'! Command: ' + re.escape(command) + r'(?: at line [0-9]+)?')
        self._frame = 'start'

    def _logical(self, line, end):
        if self._frame == 'body':
            super()._logical(line, '\n')
            return
        if self._frame == 'start':
            if self._BLANK.fullmatch(line):
                return
            if line == '> ' + self._command:
                self._frame = 'command'
                return
        if self._frame in ('start', 'command') and self._header.fullmatch(line):
            self._frame = 'device'
            return
        if self._frame == 'device':
            if line.startswith(('! Startup-config last modified at ', '! Time: ')):
                return
            if re.fullmatch(r'! device: [^ ]+ \([A-Za-z0-9_.+-]+, EOS-[^\r\n]+\)', line):
                self._frame = 'body'
                return
        if line.lstrip(' ').startswith('%'):
            raise self.ConfigurationRefusedError()
        raise self._failure('stream-incomplete')

    def _last_line(self):
        raise self._failure('stream-incomplete')


_EOS_LOG_LINE = re.compile(r"([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^\s:]+): (.*)")
_EOS_LOG_TAG = re.compile(r"%([A-Z0-9_]+)-([0-7])-([A-Z0-9_]+): ?(.*)")
_EOS_LOG_INTERFACE = (
    r"((?:Ethernet|Port-Channel|Management|Recirc-Channel)\d+(?:/\d+){0,2}(?:\.\d+)?"
    r"|(?:Vlan|Loopback|Vxlan|Tunnel)\d+)(?![\w/-]|\.\d)")
# Match local interface fields in the EOS message formats, keeping neighbor-supplied text out of the captures.
_EOS_LOG_LOCAL_FIELDS = {
    "ETH": re.compile(r"Failed to (?:poll link status|set pause parameters) on interface " + _EOS_LOG_INTERFACE),
    "LAG": re.compile(r"Interface " + _EOS_LOG_INTERFACE + r" has (?:joined|left) " + _EOS_LOG_INTERFACE),
    "LINEPROTO": re.compile(r"Line protocol on Interface " + _EOS_LOG_INTERFACE),
    "LLDP": re.compile(r'LLDP neighbor with chassisId \S+ and portId "(?:[^"\\]|\\.)*" '
                       r"(?:added|timed out) on interface " + _EOS_LOG_INTERFACE),
    "SPANTREE": re.compile(r"(?:Interface |MSTP region border detected on )" + _EOS_LOG_INTERFACE),
}


def _eos_log_local_interfaces(tag):
    pattern = _EOS_LOG_LOCAL_FIELDS.get(tag[1]) if tag else None
    match = pattern.match(tag[4]) if pattern else None
    return match.groups() if match else ()


class EosUnreadableLines(int):
    """The count of unreadable EOS log lines that also carries their (already redacted) text.

    `eos_filter_log_interface` keeps its `(text, count)` result for `engine.py`; the lines reach
    `eos_log_summary` through the same count, so they appear only in the coverage (`unparsed_lines_text`).
    """

    lines: tuple[str, ...]

    def __new__(cls, lines):
        count = super().__new__(cls, len(lines))
        count.lines = tuple(lines)
        return count


def eos_filter_log_interface(text, interface):
    """Select complete messages whose local interface fields identify the requested interface.

    Returns the selected text and the count of unreadable lines; the count is an `EosUnreadableLines`
    carrying those lines, which the filter removes from the text.
    """
    selected, unreadable = [], []
    for raw in text.splitlines(keepends=True):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        found = _EOS_LOG_LINE.fullmatch(line)
        if not found:
            unreadable.append(line)
            continue
        tag = _EOS_LOG_TAG.fullmatch(found[4])
        if interface in _eos_log_local_interfaces(tag):
            selected.append(raw)
    return "".join(selected), EosUnreadableLines(unreadable)


def eos_log_summary(text, start, end, parameters=None, *, EOS_SEVERITIES, _HELPER_NOTE,
                    dropped_lines=0, unreadable=0):
    """Summarize `show logging last|time-range ... threshold <severity>` (cEOS 4.36.1F).

    One message per line `<Mon dd hh:mm:ss> <host> <process>: %<FACILITY>-<severity>-<MNEMONIC>: <text>`, oldest
    first, no header. Counts cover all selected lines across pages. Entries are those whose line
    starts in [start, end) of the page. Truncation and unrecognized lines make the state incomplete. A timestamped
    line without a %FACILITY-n-MNEMONIC tag is kept with severity null. Empty output is a valid empty selection.
    `unparsed_lines_text` lists the unreadable lines that the interface filter removed from the text; unreadable
    lines of the text itself stay in the text and are only counted.
    """
    unparsed_text = list(getattr(unreadable, "lines", ()))
    unreadable = int(unreadable)
    total, untagged, position = 0, 0, 0
    by_severity = {name: 0 for name in EOS_SEVERITIES}
    by_interface, entries = {}, []
    first = last = None
    for raw in text.splitlines(keepends=True):
        line_start, position = position, position + len(raw.encode("utf-8"))
        line = raw.rstrip("\r\n")
        if not line.strip() or _HELPER_NOTE.fullmatch(line.strip()):
            continue
        found = _EOS_LOG_LINE.fullmatch(line)
        if not found:
            unreadable += 1
            continue
        total += 1
        first = first or found[1]
        last = found[1]
        tag = _EOS_LOG_TAG.fullmatch(found[4])
        severity = int(tag[2]) if tag else None
        if tag:
            by_severity[EOS_SEVERITIES[severity]] += 1
        else:
            untagged += 1
        message = tag[4] if tag else found[4]
        interfaces = sorted(set(_eos_log_local_interfaces(tag)))
        for name in interfaces:
            item = by_interface.setdefault(name, {"interface": name, "messages": 0, "first_time": found[1],
                                                  "last_time": None, "most_severe": None})
            item["messages"] += 1
            item["last_time"] = found[1]
            if severity is not None and (item["most_severe"] is None
                                         or severity < EOS_SEVERITIES.index(item["most_severe"])):
                item["most_severe"] = EOS_SEVERITIES[severity]
        if start <= line_start < end:
            entries.append({"time": found[1], "host": found[2], "process": found[3],
                            "facility": tag[1] if tag else None, "severity": EOS_SEVERITIES[severity] if tag else None,
                            "mnemonic": tag[3] if tag else None, "interfaces": interfaces, "text": message})
    state = "incomplete" if unreadable or dropped_lines else "ok" if total else "empty"
    window = {key: value for key, value in (parameters or {}).items()
              if key in ("minutes", "severity", "begin_date", "begin_time", "end_date", "end_time", "interface")}
    return {"state": state, "window": window, "total_messages": total, "unreadable_lines": unreadable,
            "unparsed_lines_text": unparsed_text, "dropped_lines": dropped_lines,
            "messages_without_severity": untagged, "first_time": first, "last_time": last,
            "by_severity": by_severity,
            "by_interface": sorted(by_interface.values(), key=lambda item: (-item["messages"], item["interface"])),
            "entries": entries,
            "time_note": "Times are the EOS device clock as printed, without a year; the window was applied by the "
                         "switch in its own clock and time zone."}
