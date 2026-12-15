"""Draft exact declarations from verify_state MCP captures with reviewed reasons.

The reasons are not part of this tool: --reasons names a reviewed file, either an earlier declaration (its
item reasons are reused per tool and kind) or a JSON object {"<tool> <kind>": "<reason>"}. A change without a
reviewed reason is an error; --draft writes a TODO(api-review) placeholder instead, which verify_state refuses.
The reviewed sections of a declaration (DECLARATION_SECTIONS of verify_state: the declared `netops connection` lines,
source_registrations, successful_responses, admin_profiles) are not generated. The declaration records the fingerprints
of the two compared API views (`inputs`: definitions and responses without dynamic values). An existing --out keeps its
reviewed sections only when it is for the same pair of versions and its recorded inputs equal the inputs of this run; a
changed input (or sections that were never bound to inputs) needs a new review: remove the sections from the file and
generate again. The generator checks the existing file's JSON, keys and version pair. It regenerates `changes` and
validates the new declaration, including retained sections, before replacing the file atomically.
"""
import argparse
import json
import os
import stat
import tempfile
from pathlib import Path

from verify_state import (CATALOG, COMPARED, DECLARATION_SECTIONS, INPUTS, VALUE_FIELDS, catalog_payload, definitions,
                          fingerprint, json_equal, load_api_changes, pointer_diff, reply_result, short_scalar,
                          tool_payload, value_at)


def expectation(value):
    result = {"sha256": fingerprint(value)}
    if short_scalar(value):
        result["value"] = value
    return result


DRAFT_REASON = "TODO(api-review): describe this change"
PUBLIC_FILE = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH  # mode 0644: declarations are public files


def load_reasons(path):
    document = json.loads(Path(path).read_text())
    if isinstance(document, dict) and isinstance(document.get("changes"), list):
        return {item["tool"] + " " + item["kind"]: item["reason"] for item in document["changes"]}
    if isinstance(document, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in document.items()):
        return dict(document)
    raise ValueError("reasons must be a declaration or an object of '<tool> <kind>' to reason")


def strict_object(pairs):
    names = [key for key, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("repeated key %s" % sorted({key for key in names if names.count(key) > 1}))
    return dict(pairs)


def existing_sections(path, from_version, to_version):
    """(reviewed sections, recorded inputs) of an existing declaration at path ({}, None when there is none). Another
    pair of versions, a file that is not a JSON object with from and to, a repeated or unknown key or an unusable
    section is an error: the reviewed text of one release is never carried into the declaration of another and never
    silently dropped. Whether the inputs still match is decided by generate()."""
    path = Path(path)
    if not path.exists():
        return {}, None
    try:
        document = json.loads(path.read_text(), object_pairs_hook=strict_object)
    except ValueError as error:
        raise ValueError("%s is not usable JSON: %s" % (path.name, error)) from None
    if not isinstance(document, dict) or (document.get("from"), document.get("to")) != (from_version, to_version):
        raise ValueError("%s declares %s -> %s, not %s -> %s; refusing to reuse or overwrite it" % (
            path.name, *(document.get(k) if isinstance(document, dict) else None for k in ("from", "to")),
            from_version, to_version))
    unknown = set(document) - {"from", "to", "changes", INPUTS, *DECLARATION_SECTIONS}
    if unknown:
        raise ValueError("%s has an unknown key: %s" % (path.name, ", ".join(sorted(unknown))))
    return {key: document[key] for key in DECLARATION_SECTIONS if key in document}, document.get(INPUTS)


def write_declaration(path, result):
    """Replace path by the declaration in one step: a temporary file of the same directory, then os.replace."""
    path = Path(path)
    descriptor, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(result, indent=1, ensure_ascii=False) + "\n")
        os.chmod(name, PUBLIC_FILE)  # declarations are public files, not the private mode of mkstemp
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def generate(before, after, from_version, to_version, reasons=None, draft=False, connection=None, sections=None,
             recorded_inputs=None):
    reasons = dict(reasons or {})
    sections = dict(sections or {})
    carried = sorted(sections)  # the reviewed sections of an earlier run, not the connection lines given now
    views = ({"definitions": {}, "responses": {}}, {"definitions": {}, "responses": {}})
    if connection is not None:
        sections["connection"] = connection
    missing = []

    def reason(tool, kind):
        found = reasons.get(tool + " " + kind)
        if found is None:
            missing.append(tool + " " + kind)
            return DRAFT_REASON
        return found

    changes = []
    # The earlier release may lack tools the later one adds; the later one must list every tool of the roles.
    (old, old_problems), (new, new_problems) = definitions(before, ()), definitions(after)
    unusable = old_problems + new_problems
    if unusable:
        raise ValueError("unusable tools/list, prompts/list or capabilities: " + "; ".join(unusable))
    if not old or not new or set(old) - set(new):
        raise ValueError("missing tools/list or removed tools; manual API review required")
    for tool in sorted(set(new) - set(old)):
        changes.append({"tool": tool, "kind": "added", "reason": reason(tool, "added")})

    def record(tool, kind, a, b):
        diff = pointer_diff(a, b)
        if not any(diff.values()):
            return
        item = {"tool": tool, "kind": kind, "reason": reason(tool, kind)}
        for field, pointers in diff.items():
            if pointers:
                item[field] = {p: expectation(value_at(b, p)) for p in pointers} if field in VALUE_FIELDS else pointers
        changes.append(item)

    views[0]["definitions"], views[1]["definitions"] = old, new
    for tool in sorted(set(old) & set(new)):
        record(tool, "definition", old[tool], new[tool])
    for name, tool in COMPARED:
        if tool == CATALOG:
            a, b = catalog_payload(before), catalog_payload(after)
        else:
            if any(reply_result(m, name) is None for m in (before, after)):
                raise ValueError("missing response: " + name)
            a, b = (tool_payload((m["calls"][name])["reply"], version)
                    for m, version in ((before, from_version), (after, to_version)))
        if a is None or b is None or not json_equal(a["isError"], b["isError"]):
            raise ValueError("incomplete or changed result state: " + name)
        views[0]["responses"][name], views[1]["responses"][name] = a, b
        record(tool, "response", a["content"], b["content"])
    if missing and not draft:
        raise ValueError("no reviewed reason for: " + ", ".join(missing))
    inputs = {"before": fingerprint(views[0]), "after": fingerprint(views[1])}
    if carried and recorded_inputs != inputs:
        raise ValueError(
            "the compared inputs differ from those the reviewed sections (%s) were written for%s; a new review is "
            "required: remove these sections from the declaration and generate again" % (
                ", ".join(carried), "" if recorded_inputs else " (the declaration records none)"))
    result = {"from": from_version, "to": to_version, "changes": changes, INPUTS: inputs}
    result.update({key: sections[key] for key in DECLARATION_SECTIONS if key in sections})
    unknown = set(sections) - set(DECLARATION_SECTIONS)
    if unknown:
        raise ValueError("unknown declaration section: " + ", ".join(sorted(unknown)))
    return result


def check_declaration(result, draft):
    """The checks of verify_state on the declaration to be written; a draft carries placeholders on purpose."""
    with tempfile.TemporaryDirectory() as directory:
        probe = Path(directory) / "declaration.json"
        probe.write_text(json.dumps(result), encoding="utf-8")
        _, problems, _ = load_api_changes(str(probe), {"FROM_VERSION": result["from"], "TO_VERSION": result["to"]})
    problems = [p for p in problems if not (draft and "unreviewed placeholder" in p)]
    if problems:
        raise ValueError("the declaration fails the verifier's own checks: " + "; ".join(problems))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--from-version", required=True)
    parser.add_argument("--to-version", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--reasons", help="reviewed reasons: an earlier declaration or a '<tool> <kind>' object")
    parser.add_argument("--draft", action="store_true", help="write TODO(api-review) placeholders for missing reasons")
    args = parser.parse_args()
    try:
        sections, recorded = existing_sections(args.out, args.from_version, args.to_version)
        result = generate(json.loads(Path(args.before).read_text()), json.loads(Path(args.after).read_text()),
                          args.from_version, args.to_version, load_reasons(args.reasons) if args.reasons else None, args.draft,
                          sections=sections, recorded_inputs=recorded)
        check_declaration(result, args.draft)
    except ValueError as error:
        raise SystemExit("generate_api_changes: %s" % error)
    write_declaration(args.out, result)
