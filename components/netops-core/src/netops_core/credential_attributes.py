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

from .secret_classes import FORTINET_NAME_EXCEPTIONS, credential_name, credential_value_exception

PLATFORMS = ("fortios", "fortiadc", "junos")
SET_LINE = re.compile(r"(?m)^[ \t]*set[ \t]+[^\r\n]*")
_SET = re.compile(r"(?P<indent>[ \t]*)set(?P<gap>[ \t]+)(?P<rest>.*?)(?P<end>[ \t]*)")
_WORD = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s"\']+')
_FORTI_BLOCK = re.compile(r"(?m)^[ \t]*config[ \t]+[A-Za-z]")
_JUNOS_LEAF = re.compile(r'(?P<head>[ \t]*(?:[-+][ \t]+)?(?:inactive: |protect: )?)(?P<name>[A-Za-z][A-Za-z0-9_.-]*)'
                         r'(?P<gap>[ \t]+)(?P<value>"(?:[^"\\]|\\.)*"|[^\s";{}\[\]#]+)'
                         r'(?P<tail>;[ \t]*(?:## SECRET-DATA)?[ \t]*)')


def forti_context(text: str) -> bool:
    """Whether ``text`` holds a FortiOS or FortiADC configuration block (an indented ``set`` line is then one of it)."""
    return _FORTI_BLOCK.search(text) is not None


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


def _junos_words(words):
    """The words of a display set line without a trailing ``## SECRET-DATA`` comment (the hierarchical form prints it
    after a secret leaf; the display set lines of the captures do not, the rule reads both)."""
    if len(words) >= 2 and words[-2][2] == "##" and words[-1][2] == "SECRET-DATA":
        return words[:-2]
    return words


def _plain(word):
    if len(word) >= 2 and word[0] == word[-1] and word[0] in "\"'":
        return word[1:-1]
    return word


def attribute_masked(name: str, values, *, fortinet=False) -> bool:
    """Whether the values (words without their quotes, an ``ENC`` prefix removed) of the attribute ``name`` are a
    credential that this class masks; ``fortinet`` for a line of the Fortinet ``set`` syntax (FORTINET_NAME_EXCEPTIONS)."""
    if not values or not credential_name(name) or (fortinet and name.lower() in FORTINET_NAME_EXCEPTIONS):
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
    found = _SET.fullmatch(line)
    if found is None:
        return line, 0
    rest = found.group("rest")
    words = _words(rest)
    if not words:
        return line, 0
    if platform in ("fortios", "fortiadc"):
        form = "forti"
    elif platform == "junos":
        form = "junos"
    elif platform is None:
        form = "junos" if not found.group("indent") else "forti" if forti else None
    else:
        return line, 0
    if form is None:
        return line, 0
    if form == "forti":
        name, first = words[0][2], 1
        if first < len(words) and words[first][2] == "ENC":
            first += 1
        if first >= len(words):
            return line, 0
    else:
        words = _junos_words(words)
        if len(words) < 2 or any(word in ("[", "]", "{", "}", ";") for _, _, word in words):
            return line, 0   # a list (`authentication-order [ radius password ]`) or a block is no attribute value
        name, first = words[-2][2], len(words) - 1
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.+()-]*", name) or (form == "forti" and
                                                                 name.lower() in FORTINET_NAME_EXCEPTIONS):
        return line, 0
    values = [_plain(word) for _, _, word in words[first:]]
    if not attribute_masked(name, values):
        return line, 0
    masked = _replace(rest, words, first, mask)
    return line[:found.start("rest")] + masked + line[found.end("rest"):], 1


def mask_junos_leaf(line: str, mask):
    """(line, masked values) of one Junos hierarchical leaf ``<attribute> <value>;`` (also a ``+``/``-`` diff line)."""
    found = _JUNOS_LEAF.fullmatch(line)
    if found is None:
        return line, 0
    value = found.group("value")
    if not attribute_masked(found.group("name"), [_plain(value)]):
        return line, 0
    quote = value[0] if value[0] == '"' and len(value) >= 2 else ""
    return (line[:found.start("value")] + quote + mask() + quote + line[found.end("value"):]), 1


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
        masked, count = mask_set_line(line, lambda: "\x00", platform=platform, forti=forti)
        if count:
            parsed = _SET.fullmatch(line)
            words = _words(parsed.group("rest"))
            form_forti = platform in ("fortios", "fortiadc") or (platform is None and line[:1] in " \t")
            name = words[0][2] if form_forti else _junos_words(words)[-2][2]
            found.append((number, name, masked.index("\x00") - (1 if masked[masked.index("\x00") - 1] in "\"'"
                                                                   else 0)))
    return found
