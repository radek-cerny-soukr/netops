"""Checks of a strict configuration comparison against the standard texts of its two sides.

The strict ``config_diff``/``config_drift`` compares the strict views of both sides. ``side`` projects the standard
text of one side as the Helper does (``config_visibility``: an NX-OS startup/running capture with its frame) and
checks the projection with the Core subset check; ``assert_diff_subset`` maps every line of the strict diff to its
line of the strict view of its side and runs ``assert_subset`` over the diff lines and the standard lines they stand
for.
"""
from dataclasses import dataclass

from netops_core import disclosure_strict
from netops_core.disclosure_strict import Provenance
from netops_core.disclosure_strict.projection import split_lines
from netops_helper import config_visibility

HEADER = "--- base\n+++ other\n"
# Lines a change of the test must not touch: the identity and the frame of a capture.
SKIPPED = ("version ", "set version ", "!", "#", "Current configuration", "Building configuration", "config ", "end",
           "next")
# DERIVED: a statement the strict view hides, inserted after an anchor line of a real capture that has no hidden line
# a test can change (the anonymized captures replaced most of them with opaque fixture lines).
HIDDEN_LINES = {
    "extreme_exos": ("configure vlan default delete ports all", "configure fixture-opaque-statement 1"),
    "cisco_nxos": ("hostname host01", "fixture-opaque-statement 1"),
    "arista_eos": ("hostname host01", "fixture-opaque-statement 1"),
    "juniper_junos_els": ("set version 26.2R1.7", "set system fixture-opaque-statement 1"),
}


@dataclass(frozen=True)
class Side:
    standard: str
    provenance: tuple
    view: str


def side(platform, standard, meta, *, framed=False):
    """The strict view of one stored standard text, checked with ``assert_projection``."""
    frame = config_visibility.NXOS_FRAME if framed else ""
    projection = disclosure_strict.assert_projection(platform, "config", frame + standard, meta=meta)
    if not frame:
        return Side(standard, projection.provenance, projection.text)
    assert projection.provenance[0] == Provenance("same", (0, 1), "allowlist"), projection.provenance[0]
    provenance = tuple(Provenance(item.kind, (item.source[0] - 1, item.source[1] - 1), item.reason)
                       for item in projection.provenance[1:])
    return Side(standard, provenance, projection.text.split("\n", 1)[1])


def assert_diff_subset(platform, base, other, diff):
    """Every line of the strict diff is a line of the strict view of its side (in order), and the diff lines are a
    subset of the standard lines they come from (``assert_subset`` with the provenance of the view lines)."""
    if not diff:
        return
    assert diff.startswith(HEADER), diff[:80]
    views = {"-": base, "+": other}
    positions = {"-": 0, "+": 0}
    standard, strict, provenance = [], [], []
    for body, _ in split_lines(diff[len(HEADER):]):
        sign, line = body[:1], body[1:]
        current = views[sign]
        lines = split_lines(current.view)
        index = next(number for number in range(positions[sign], len(lines)) if lines[number][0] == line)
        positions[sign] = index + 1
        item = current.provenance[index]
        start, end = item.source
        sources = split_lines(current.standard)[start:end]
        provenance.append(Provenance(item.kind, (len(standard), len(standard) + end - start), item.reason))
        standard.extend(source for source, _ in sources)
        strict.append(line)
    disclosure_strict.assert_subset("".join(line + "\n" for line in standard), "".join(line + "\n" for line in strict),
                                    provenance, platform=platform)


def bumped(line, letters=False):
    """The changed forms of the line: its last digit changed and, with ``letters``, its last lower-case letter."""
    forms = []
    for index in range(len(line) - 1, -1, -1):
        if line[index].isdigit():
            forms.append(line[:index] + ("3" if line[index] == "7" else "7") + line[index + 1:])
            break
    for index in range(len(line) - 1, -1, -1):
        if letters and "a" <= line[index] <= "z":
            forms.append(line[:index] + ("a" if line[index] == "z" else chr(ord(line[index]) + 1)) + line[index + 1:])
            break
    return forms


def with_hidden_line(platform, raw):
    """The device text with the hidden statement of the platform inserted (unchanged without one)."""
    if platform not in HIDDEN_LINES:
        return raw
    anchor, line = HIDDEN_LINES[platform]
    assert ("\n" + raw).count("\n" + anchor + "\n") == 1, anchor
    return ("\n" + raw).replace("\n" + anchor + "\n", "\n" + anchor + "\n" + line + "\n", 1)[1:]


def replaced(text, number, line):
    return "".join((line if index == number else body) + ending
                   for index, (body, ending) in enumerate(split_lines(text)))


def edits(raw, standard, platform, meta):
    """(visible, hidden): (line number, line, changed line) of one line of the standard text that the strict view
    shows and of one it hides, each changed in its last digit or letter and occurring once in the device text; the
    strict view of the changed text differs only in the changed visible line and not at all for the hidden one.
    hidden is None when no hidden line can change so."""
    before = disclosure_strict.project(platform, "config", standard, meta)
    assert before.refused is None, before.refused
    lines = split_lines(standard)
    output = split_lines(before.text)
    found = {}
    # A visible line changes in a digit first; only a capture without such a line changes one in a letter.
    for letters in (False, True):
        for number, item in enumerate(before.provenance):
            start, end = item.source
            kind = "visible" if item.kind == "same" else "hidden"
            if end - start != 1 or kind in found or item.reason in ("placeholder", "v1-marker"):
                continue
            old = lines[start][0]
            if old.lstrip(" ").startswith(SKIPPED) or ("\n" + raw).count("\n" + old + "\n") != 1:
                continue
            for new in bumped(old, letters=letters or kind == "hidden"):
                after = disclosure_strict.project(platform, "config", replaced(standard, start, new), meta)
                expected = before.text
                if kind == "visible":
                    expected = "".join((new if index == number else body) + ending
                                       for index, (body, ending) in enumerate(output))
                if after.refused is None and after.text == expected:
                    found[kind] = (start, old, new)
                    break
        if "visible" in found:
            break
    return found.get("visible"), found.get("hidden")


def edited(raw, *changes):
    """The device text with each (number, old, new) line replaced."""
    for change in changes:
        if change is not None:
            _, old, new = change
            raw = ("\n" + raw).replace("\n" + old + "\n", "\n" + new + "\n", 1)[1:]
    return raw
