"""Compare native ExtremeXOS configuration differences."""

from collections import Counter
import re


# Plan fields also needed by readers before the planning layer is loaded.
EXOS_SAVE_MODE = "exos_save_mode"
EXOS_SAVE_MODES = ("startup-config", "running-configuration-only")
SAVE_PREVIEW_REQUIRED = {"exos": "exos_save_preview_required"}
EXOS_AAA_REST = "exos_aaa_rest_sha256"


def legacy_rest_options(legacy_port):
    return {"port_description": False} if legacy_port else {}


_HUNK = re.compile(r"@@ -([0-9]{1,8})(?:,([0-9]{1,8}))? "
                   r"\+([0-9]{1,8})(?:,([0-9]{1,8}))? @@")
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufffd]")
_MODULE = re.compile(r"# Module ([A-Za-z0-9_]+) configuration\.[ \t]*")
_UPM_PROFILE = re.compile(r"[ \t]*create[ \t]+upm[ \t]+profile(?:[ \t]|$)", re.IGNORECASE)
_NAME = r"[A-Za-z0-9_.:+-]{1,128}"
_KEY = re.compile(rf"(?:create sshd2 user-key {_NAME} [A-Za-z0-9+/]{{16,}}={{0,2}}"
                  rf"|configure sshd2 user-key {_NAME} add user {_NAME})[ \t]*")


def comparison_command(saved):
    """Request a bounded window around changes to show their module boundaries."""
    return "show configuration difference " + saved.removesuffix(".cfg") + " context 256"


# The one-shot (SSH exec) answer of show configuration difference is empty both when the files match and when the
# comparison is longer than about 8 KB: X440-G2 with ExtremeXOS 33.7.1.6-patch1-11 answered 7988 bytes and, one context
# line more, nothing (lab, 2026-12-06, netops-admin tests/fixtures/exos_live_1018/x440g2-33.7.1.6__difference-exec.txt).
# With the output filter | count the same read printed the complete comparison (also 12220 bytes) and a last line
# Total lines: N that counts its lines, Total lines: 0 when the files match. Every reader (Admin save and restore,
# Helper config_diff, Auditor saved readback) sends this form and accepts the answer only with that last line and the
# matching number of lines, so an empty answer is never taken as no difference.
COUNTED = " | count"
_TOTAL_LINES = re.compile(r"Total lines: (0|[1-9][0-9]{0,6})")


class IncompleteComparison(ValueError):
    """The counted comparison did not end with a Total lines line that matches the lines of the answer."""


def counted_comparison_command(saved):
    """comparison_command with the output filter | count (counted_body reads its answer)."""
    return comparison_command(saved) + COUNTED


def counted_body(text):
    """The comparison of a | count answer: every line before the last line Total lines: N, whose number must equal
    the number of those lines (IncompleteComparison otherwise, also for an empty answer)."""
    body, newline, last = text.rstrip("\r\n").rpartition("\n")
    if not newline:
        body, last = "", text.strip("\r\n")
    match = _TOTAL_LINES.fullmatch(last.strip())
    if match is None or len(body.splitlines()) != int(match[1]):
        raise IncompleteComparison("the comparison was not confirmed by its line count")
    return body + "\n" if body else ""


class _Side:
    """Track module boundaries in the visible prefix of one configuration."""

    def __init__(self):
        self.position = 1
        self.contiguous = True
        self.module = None
        self.in_upm = False

    def begin_hunk(self, start, count):
        first = int(start) + (count == 0)
        self.contiguous = self.contiguous and self.position == first
        self.position = first

    def consume(self, line):
        self.position += 1
        if not self.contiguous:
            return False
        if self.in_upm:
            self.in_upm = line.strip() != "."
            return False
        if _UPM_PROFILE.match(line):
            self.in_upm = True
            return False
        if line.startswith("# Module"):
            header = _MODULE.fullmatch(line)
            self.module = header[1] if header else None
        return self.module == "exsshd" and _KEY.fullmatch(line) is not None


def _without_ssh_key_moves(changes):
    removed = Counter(line[1:] for line, eligible in changes if eligible and line.startswith("-"))
    added = Counter(line[1:] for line, eligible in changes if eligible and line.startswith("+"))
    moves = removed & added
    remaining = {"-": moves, "+": moves.copy()}
    kept = []
    for line, eligible in changes:
        counts = remaining[line[0]]
        key = line[1:]
        if eligible and counts[key]:
            counts[key] -= 1
        else:
            kept.append(line)
    return tuple(kept)


def difference_lines(text, saved, *, allow_untimed_header=False):
    """Validate the native diff and keep changes except exact moves within exsshd.

    A gap in a side's prefix can hide a module boundary or an open UPM script.
    Changed lines are private input for comparison and must be redacted before display.
    """
    if not text:
        return ()
    error = "unverified Switch Engine difference"
    if not text.endswith("\n") or _CONTROL.search(text):
        raise ValueError(error)
    lines = iter(text.splitlines())
    old_header, separator, new_header = (next(lines, None) for _ in range(3))
    running_header = "+++ Running Configuration"
    if (old_header is None or not old_header.startswith("--- " + saved + " ") or separator != ""
            or new_header is None or not (new_header.startswith((running_header + " ", running_header + "\t"))
                                          or (allow_untimed_header and new_header == running_header))):
        raise ValueError(error)
    changes = []
    previous, running = _Side(), _Side()
    for line in lines:
        if not line.strip():
            continue
        hunk = _HUNK.fullmatch(line)
        if hunk is None:
            raise ValueError(error)
        old_start, old_count, new_start, new_count = hunk.groups()
        old = 1 if old_count is None else int(old_count)
        new = 1 if new_count is None else int(new_count)
        if not old and not new:
            raise ValueError(error)
        previous.begin_hunk(old_start, old)
        running.begin_hunk(new_start, new)
        start = len(changes)
        adding = False
        while old or new:
            body = next(lines, "")
            sign = body[:1]
            if sign == "-" and old and not adding:
                old -= 1
                changes.append((body, previous.consume(body[1:])))
            elif sign == "+" and new:
                new -= 1
                adding = True
                changes.append((body, running.consume(body[1:])))
            elif sign == " " and old and new:
                old -= 1
                new -= 1
                adding = False
                previous.consume(body[1:])
                running.consume(body[1:])
            else:
                raise ValueError(error)
        if len(changes) == start:
            raise ValueError(error)
    if not changes:
        raise ValueError(error)
    return _without_ssh_key_moves(changes)
