"""Section completeness of a collected snapshot and the visibility of auxiliary output.

Pure functions without state of their own. The grammar of a device family (the header of a section in
its dump, the way its text is split into statements) is not here: the caller passes the header and
the statements to :func:`missing_by_header`. Every refusal is an :class:`netops_core.api.CollectError`
with the text the Auditor collector used in 1.0.23.
"""
from __future__ import annotations

from .api import CollectError
from .domain_schema import HIDDEN, INCOMPLETE, NOT_SUPPORTED, VISIBLE, SectionVisibility
from .transport_rest import checked_text

COMPLETENESS_SECTION = "snapshot"


def has(tree, *words) -> bool:
    return any(item.mode == "set" for item in tree.matching(*words))


def auxiliary_visibility(reason) -> SectionVisibility:
    if not reason:
        return SectionVisibility(VISIBLE, "auxiliary-output")
    state = {"permission-denied": HIDDEN, "command-unavailable": NOT_SUPPORTED}.get(reason, INCOMPLETE)
    return SectionVisibility(state, reason)


def normalized(value: str) -> str:
    return " ".join(value.split())


def section_name(line, prefix, suffix) -> str:
    if not line.startswith(prefix):
        return ""
    name = line[len(prefix):]
    if suffix and name.endswith(suffix):
        name = name[: -len(suffix)]
    return name.strip()


def missing_by_header(statements, required_sections, platform, prefix, suffix) -> tuple:
    """The required sections no statement opens, in the order given, each name once.

    ``statements`` are the lines of the dump (inside the bodies the family does not scan for sections
    removed); a section opens with ``prefix`` + name + ``suffix``.
    """
    present = set()
    for line in statements:
        text = normalized(line)
        if not text.endswith(suffix):
            continue
        name = section_name(text, prefix, suffix)
        if name:
            present.add(name)
    missing, seen = [], set()
    for section in required_sections:
        key = normalized(checked_text("required section", section))
        written = section_name(key, prefix, suffix)
        if written:
            raise CollectError(
                "required section includes the platform %s header (%s<section>%s);"
                " the check needs the section alone" % (platform, prefix, suffix)
            )
        if key in seen or key in present:
            continue
        seen.add(key)
        missing.append(section)
    return tuple(missing)


def completeness_finding(device, missing, unterminated=None):
    checked_text("device", device)
    names = tuple(missing)
    if not names and unterminated is None:
        return None
    evidence = {"missing_count": len(names), "missing_sections": ", ".join(names)}
    if unterminated is not None:
        evidence["unterminated_line"] = unterminated
    return {
        "object_key": "%s/%s" % (COMPLETENESS_SECTION, device),
        "section": COMPLETENESS_SECTION,
        "line": 0,
        "evidence": evidence,
    }
