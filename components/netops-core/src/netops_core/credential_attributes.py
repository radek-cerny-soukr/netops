"""Class credential-attribute (1.0.19): the final pass of the response redaction chains
(docs/security/secret-classes.md).

The value of a configuration line ``set <attribute> <value>`` whose attribute names a credential by its last word
(``secret_classes.credential_name``) is masked, unless the value gate lets it through
(``secret_classes.credential_value_exception``: a setting, an algorithm, a key id, a reference, public material, a
network address or an own placeholder).  Only configuration lines of the ``set`` syntax:

* FortiOS, FortiSwitch (through FortiOS) and FortiADC: ``set <attribute> [ENC] <value>...`` inside a ``config``
  block; the attribute is the word after ``set``, the value every word after it (an ``ENC`` prefix stays);
* Junos display set: ``set <path...> <attribute> <value> [## SECRET-DATA]``; the attribute is the word before the value;
* Junos hierarchical leaf of the same configuration (a ``show | compare`` diff line): ``<attribute> <value>;``.

JSON keys, ``NAME=value`` files, XML, positional CLI (IOS, NX-OS, EOS, EXOS, VOSS), free text and logs are not read.
The step is deterministic, local to a line, only adds masks and is idempotent (a placeholder is never masked again),
so ``D(record of 1.0.18) == record of 1.0.19`` for the same configuration: readers apply it to stored records
without changing a profile identifier or a redaction version (docs/security/redaction-versions.md).

``mask(name)`` returns the placeholder for one value; the caller's own marker (``<REDACTED>``,
``<REDACTED:credential#N>``).  A quoted single value keeps its quotes (``"<REDACTED>"``).
"""
from __future__ import annotations

import re

from .api import Family
from .secret_classes import _fortinet_rules, credential_name, credential_value_exception

PLATFORMS = ("fortios", "fortiadc", "junos")
SET_LINE = re.compile(r"(?m)^[ \t]*set[ \t]+[^\r\n]*")
_SET = re.compile(r"(?P<indent>[ \t]*)set(?P<gap>[ \t]+)(?P<rest>.*?)(?P<end>[ \t]*)")
_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s"\']+')


def forti_context(text: str) -> bool:
    """Whether ``text`` holds a FortiOS or FortiADC configuration block (an indented ``set`` line is then one of it)."""
    from .registry import layer

    return layer(Family.FORTINET, "disclosure.credential_steps").forti_context(text)


def _words(rest):
    """(start, end, word) of every word of ``rest``; None when a quote is not closed (the value spans lines)."""
    words, position = [], 0
    while position < len(rest):
        if rest[position] in " \t":
            position += 1
            continue
        match = _WORD.match(rest, position)
        if match is None:
            return None
        words.append((match.start(), match.end(), match.group()))
        position = match.end()
    return words


def _plain(word):
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def attribute_masked(name: str, values, *, fortinet=False) -> bool:
    """Whether the values (words without their quotes, an ``ENC`` prefix removed) of the attribute ``name`` are a
    credential that this class masks; ``fortinet`` for a line of the Fortinet ``set`` syntax (FORTINET_NAME_EXCEPTIONS)."""
    return credential_values_masked(name, values, exclude=lambda: _fortinet_rules().name_exception(name, fortinet))


def credential_values_masked(name, values, *, exclude=None):
    """Apply a dialect exclusion, if still needed, between the shared name and value checks."""
    if not values or not credential_name(name) or (exclude and exclude()):
        return False
    return not credential_value_exception(name, values[0], tuple(values[1:]))


def _replace(rest, words, first, mask):
    """``rest`` with the words from ``first`` to the end replaced by one placeholder (quotes of a single value stay)."""
    start, end = words[first][0], words[-1][1]
    single = words[first][2]
    if len(words) - first == 1 and len(single) >= 2 and single[0] == single[-1] and single[0] in "\"'":
        return rest[:start] + single[0] + mask() + single[0] + rest[end:]
    return rest[:start] + mask() + rest[end:]


def mask_set_line(line: str, mask, *, platform=None, forti=None):
    """(line, masked values) of one configuration line. ``platform`` 'fortios'/'fortiadc' reads the Fortinet form,
    'junos' the display set form; None decides by the line: an indented line is a Fortinet one when ``forti`` (the
    text holds a ``config`` block), an unindented one the display set form (for ``set <attribute> <value>`` both
    forms agree)."""
    masked, name = _mask_set_line(line, mask, platform, forti)
    return masked, int(name is not None)


def _mask_set_line(line, mask, platform, forti):
    """Return the edited line and the exact attribute selected for the audit."""
    from .registry import layer

    found = _SET.fullmatch(line)
    if found is None:
        return line, None
    rest = found.group("rest")
    words = _words(rest)
    if not words:
        return line, None
    indent = found.group("indent")
    steps = layer(Family.FORTINET, "disclosure.credential_steps")
    if steps.set_line(platform, indent, forti):
        attribute = steps.set_attribute(words)
    else:
        attribute = layer(Family.JUNIPER, "disclosure.kmask").display_attribute(words, platform, indent)
    if attribute is None:
        return line, None
    words, name, first = attribute
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.+()-]*", name):
        return line, None
    values = [_plain(word) for _, _, word in words[first:]]
    if not credential_values_masked(name, values):
        return line, None
    masked = _replace(rest, words, first, mask)
    return line[:found.start("rest")] + masked + line[found.end("rest"):], name


def mask_credential_attributes(text: str, mask, *, platform=None):
    """(text, masked values): every ``set`` line of ``text`` through ``mask_set_line``. Idempotent."""
    if "set" not in text:
        return text, 0
    forti = forti_context(text) if platform is None else None
    count = [0]

    def replace(match):
        line, found = mask_set_line(match.group(0), mask, platform=platform, forti=forti)
        count[0] += found
        return line

    return SET_LINE.sub(replace, text), count[0]


def hits(text: str, *, platform=None):
    """(line number, attribute name, column of the value) of every value ``mask_credential_attributes`` masks in
    ``text``; never the value (the golden audit docs/security/credential-attribute-hits.json)."""
    forti = forti_context(text) if platform is None else None

    found = []
    for number, line in enumerate(text.split("\n"), 1):
        if "set" not in line:
            continue
        line = line.rstrip("\r")
        masked, name = _mask_set_line(line, lambda: "\x00", platform, forti)
        if name is not None:
            column = masked.index("\x00")
            found.append((number, name, column - int(masked[column - 1] in "\"'")))
    return found
