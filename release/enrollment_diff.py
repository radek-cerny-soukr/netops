#!/usr/bin/env python3
"""Decide whether an upgrade invalidates the Admin enrollments of the previous release.

An Admin enrollment certificate is valid only while ``binding()`` of netops_admin/enrollment.py returns the same
hash. The release-dependent inputs of that hash are compared statically between two trees (a release tag and the
working tree or another revision), without importing the product:

- the enrollment protocol constant ``PROTOCOL``;
- the code of ``binding()`` and ``require()``;
- the declared fields of the ``Device`` and ``Notify`` dataclasses (``asdict`` puts every field into the binding);
- the SHA-256 of every Admin profile file, keyed by the file name like ``profile_manifest()`` of Admin: the profile
  directory of Admin and those of the Extreme and Fortinet plugins (``profiles.profile_sources()``), so a profile
  moved to another directory keeps its fingerprint.

Any difference means every Admin device needs ``admin enroll`` after the upgrade. With ``--declared FROM TO`` the
changed profile fingerprints must equal the ``fingerprint`` record of the API change declaration of that release pair,
read by the shared reader ``api_changes`` (PASS, else FAIL with the profiles that are extra or missing).
Values that come from the operator configuration, account rights or
detected firmware are outside the comparison.
rc 0 = compared (the verdict is in the output), 1 = the changed fingerprints differ from --declared,
2 = unreadable input.
"""
import argparse
import ast
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import api_changes  # noqa: E402
from git_tree import Tree  # noqa: E402

ADMIN = "components/netops-admin/src/netops_admin"
ENROLLMENT = ADMIN + "/enrollment.py"
CONFIG = ADMIN + "/config.py"
PROFILES = ADMIN + "/profiles"
# Admin profiles.profile_sources(): the role directory, the Extreme plugin plan and the Fortinet plugin plan.
PLUGINS = "components/netops-core/src/netops_core/plugins"
PROFILE_DIRECTORIES = (PROFILES, PLUGINS + "/xt/plan/profiles", PLUGINS + "/ft/plan/profiles")
SNAPSHOT_SCHEMA = "netops-enrollment-binding/1"
RESULT_SCHEMA = "netops-enrollment-diff/1"
BINDING_CODE = ("binding", "require")
DATACLASSES = ("Device", "Notify")
NOT_COMPARED = ("operator configuration values, account rights and detected firmware. "
                "Review these when creating a new enrollment.")

# Python 3.11's ast.dump omitted None for these fields. Freeze those defaults
# to keep the fingerprints in existing snapshots and reports valid.
_LEGACY_NONE_FIELDS = {
    "AnnAssign": ("value",),
    "Assert": ("msg",),
    "Assign": ("type_comment",),
    "AsyncFor": ("type_comment",),
    "AsyncFunctionDef": ("returns", "type_comment"),
    "AsyncWith": ("type_comment",),
    "Constant": ("kind",),
    "ExceptHandler": ("type", "name"),
    "For": ("type_comment",),
    "FormattedValue": ("format_spec",),
    "FunctionDef": ("returns", "type_comment"),
    "ImportFrom": ("module", "level"),
    "MatchAs": ("pattern", "name"),
    "MatchMapping": ("rest",),
    "MatchStar": ("name",),
    "NameConstant": ("kind",),
    "Raise": ("exc", "cause"),
    "Return": ("value",),
    "Slice": ("lower", "upper", "step"),
    "With": ("type_comment",),
    "Yield": ("value",),
    "alias": ("asname",),
    "arg": ("annotation", "type_comment"),
    "arguments": ("vararg", "kwarg"),
    "keyword": ("arg",),
    "match_case": ("guard",),
    "withitem": ("optional_vars",),
}


def _canonical_ast(value):
    """Serialize AST fields without positions, using the historical layout."""
    if isinstance(value, ast.AST):
        name = type(value).__name__
        fields = []
        for field in value._fields:
            item = getattr(value, field)
            if item is None and (field in _LEGACY_NONE_FIELDS.get(name, ()) or field == "default_value"):
                continue
            # 3.12 added type_params, and 3.13 added defaults on type parameters.
            # Ignore their absent forms, but hash actual parameters and defaults.
            if field == "type_params" and item == []:
                continue
            # Python 3.15 added is_lazy. Preserve the flag for explicit lazy imports.
            if field == "is_lazy" and name in ("Import", "ImportFrom") and item == 0:
                continue
            fields.append(f"{field}={_canonical_ast(item)}")
        return f"{name}({', '.join(fields)})"
    if isinstance(value, list):
        return f"[{', '.join(_canonical_ast(item) for item in value)}]"
    return repr(value)


def _without_docstring(node):
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return _canonical_ast(ast.Module(body=body, type_ignores=[]))


def _code_hashes(module):
    return {node.name: hashlib.sha256(_without_docstring(node).encode()).hexdigest()
            for node in module.body if isinstance(node, ast.FunctionDef)}


def snapshot(tree):
    """Release-dependent inputs of the enrollment binding of one tree."""
    source = tree.text(ENROLLMENT)
    config = tree.text(CONFIG)
    if source is None or config is None:
        raise ValueError("%s: %s or %s is missing" % (tree.label, ENROLLMENT, CONFIG))
    module = ast.parse(source)
    protocol = None
    for node in module.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "PROTOCOL" for t in node.targets):
            protocol = ast.literal_eval(node.value)
    functions = _code_hashes(module)
    code = {name: functions[name] for name in BINDING_CODE if name in functions}
    if not isinstance(protocol, str) or set(code) != set(BINDING_CODE):
        raise ValueError("%s: %s has no PROTOCOL string or no binding()/require()" % (tree.label, ENROLLMENT))
    fields = {}
    for node in ast.parse(config).body:
        if isinstance(node, ast.ClassDef) and node.name in DATACLASSES:
            fields[node.name] = [[item.target.id, ast.unparse(item.annotation),
                                  None if item.value is None else ast.unparse(item.value)]
                                 for item in node.body
                                 if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)]
    if set(fields) != set(DATACLASSES):
        raise ValueError("%s: %s lacks the Device or Notify dataclass" % (tree.label, CONFIG))
    profiles = {}
    for directory in PROFILE_DIRECTORIES:
        for name, data in tree.files(directory).items():
            if name.endswith(".json"):
                if name in profiles:
                    raise ValueError("%s: Admin profile %s exists in more than one profile directory" % (tree.label, name))
                profiles[name] = hashlib.sha256(data).hexdigest()
    if not profiles:
        raise ValueError("%s: no Admin profile files in %s" % (tree.label, ", ".join(PROFILE_DIRECTORIES)))
    return {"schema": SNAPSHOT_SCHEMA, "ref": tree.label, "commit": tree.commit, "version": tree.version(),
            "protocol": protocol, "code": code, "fields": fields, "profiles": dict(sorted(profiles.items()))}


def load_snapshot(path):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError("%s is not a %s snapshot" % (path, SNAPSHOT_SCHEMA))
    for key, kind in (("protocol", str), ("code", dict), ("fields", dict), ("profiles", dict)):
        if not isinstance(value.get(key), kind):
            raise ValueError("%s: field %s is missing or malformed" % (path, key))
    return value


def fingerprint(value):
    """SHA-256 of the compared binding inputs of one snapshot (protocol, code, fields, profiles).

    docs_gate recomputes both snapshots and refuses a result whose fingerprints differ from the checked trees."""
    inputs = {key: value[key] for key in ("protocol", "code", "fields", "profiles")}
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def compare(old, new):
    reasons = []
    if old["protocol"] != new["protocol"]:
        reasons.append("enrollment protocol changed: %s -> %s" % (old["protocol"], new["protocol"]))
    changed_code = sorted(name for name in BINDING_CODE if old["code"].get(name) != new["code"].get(name))
    if changed_code:
        reasons.append("enrollment code changed: %s" % ", ".join(name + "()" for name in changed_code))
    for cls in DATACLASSES:
        before = {f[0]: f[1:] for f in old["fields"].get(cls, [])}
        after = {f[0]: f[1:] for f in new["fields"].get(cls, [])}
        added, removed = sorted(set(after) - set(before)), sorted(set(before) - set(after))
        altered = sorted(name for name in set(before) & set(after) if before[name] != after[name])
        for label, names in (("added", added), ("removed", removed), ("changed type or default", altered)):
            if names:
                reasons.append("%s fields %s: %s" % (cls, label, ", ".join(names)))
    a, b = old["profiles"], new["profiles"]
    profiles = {"from": len(a), "to": len(b), "added": sorted(set(b) - set(a)), "removed": sorted(set(a) - set(b)),
                "changed": sorted(name for name in set(a) & set(b) if a[name] != b[name])}
    counts = ["%d %s" % (len(profiles[k]), k) for k in ("added", "removed", "changed") if profiles[k]]
    if counts:
        reasons.append("Admin profile files (SHA-256 bound into every enrollment): " + ", ".join(counts))
    side = lambda s: {"ref": s.get("ref"), "commit": s.get("commit"), "version": s.get("version"),
                      "binding": fingerprint(s)}
    return {"schema": RESULT_SCHEMA, "from": side(old), "to": side(new), "re_enroll": bool(reasons),
            "reasons": reasons, "protocol": {"from": old["protocol"], "to": new["protocol"]},
            "profiles": profiles, "transfer": None, "not_compared": NOT_COMPARED}


def declared(path):
    """{profile file: [SHA-256 before, after]} of the fingerprint record of an API change declaration file, read by
    the shared reader (the declaration is the only source of the expected fingerprint changes)."""
    document = api_changes.read(None, str(Path(path).resolve()))
    records = [item for item in document.get("behavior", [])
               if item.get("operation") == "admin_enroll" and item.get("point") == "fingerprint"]
    if len(records) != 1:
        raise ValueError("%s: expected one admin_enroll fingerprint record, found %d" % (path, len(records)))
    before, after = records[0].get("before"), records[0].get("after")
    if not isinstance(before, dict) or not isinstance(after, dict) or set(before) != set(after):
        raise ValueError("%s: the fingerprint record needs before and after maps of the same profiles" % path)
    return {name: [before[name], after[name]] for name in sorted(before)}


def check_declared(old, new, declaration):
    """PASS when the profiles whose fingerprint changed (added and removed ones too) and their before/after values
    equal the declaration; else FAIL with the extra and missing profiles."""
    a, b = old["profiles"], new["profiles"]
    actual = {name: [a.get(name), b.get(name)] for name in set(a) | set(b) if a.get(name) != b.get(name)}
    extra = sorted(name for name in actual if declaration.get(name) != actual[name])
    missing = sorted(name for name in declaration if name not in actual)
    return {"verdict": "FAIL" if extra or missing else "PASS", "changed": len(actual), "declared": len(declaration),
            "extra": extra, "missing": missing}


def summary(result):
    pair = "%s -> %s" % (result["from"].get("version") or result["from"].get("ref"),
                         result["to"].get("version") or result["to"].get("ref"))
    lines = ["enrollment_diff: upgrade %s re-enroll=%s" % (pair, "yes" if result["re_enroll"] else "no")]
    lines += ["enrollment_diff: reason: " + reason for reason in result["reasons"]]
    if not result["re_enroll"]:
        lines.append("enrollment_diff: the binding inputs are identical")
    profiles = result["profiles"]
    lines.append("enrollment_diff: profiles: from=%d to=%d added=%d removed=%d changed=%d" % (
        profiles["from"], profiles["to"], len(profiles["added"]), len(profiles["removed"]), len(profiles["changed"])))
    check = result.get("declared")
    if check is not None:
        lines.append("enrollment_diff: declared fingerprints %s: changed=%d declared=%d" % (
            check["verdict"], check["changed"], check["declared"]))
        lines += ["enrollment_diff: %s: %s" % (kind, ", ".join(check[kind])) for kind in ("extra", "missing")
                  if check[kind]]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="Git repository")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-ref", help="previous release, for example v1.0.13")
    source.add_argument("--from-snapshot", help="binding snapshot written by --write-snapshot")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--to-ref", help="default: the working tree")
    target.add_argument("--to-snapshot")
    parser.add_argument("--output", help="write the JSON result, for example release/upgrade-1.0.14.json")
    parser.add_argument("--write-snapshot", help="also write the binding snapshot of the target tree")
    parser.add_argument("--declared", nargs=2, metavar=("FROM", "TO"),
                        help="compare the changed profile fingerprints with the API change declaration of this "
                             "release pair (api_changes.declaration_path below --root)")
    args = parser.parse_args(argv)
    try:
        old = load_snapshot(args.from_snapshot) if args.from_snapshot else snapshot(Tree(args.root, args.from_ref))
        new = load_snapshot(args.to_snapshot) if args.to_snapshot else snapshot(Tree(args.root, args.to_ref))
        result = compare(old, new)
        if args.declared is not None:
            path = Path(args.root) / api_changes.declaration_path(*args.declared)
            result["declared"] = check_declared(old, new, declared(path))
        if args.write_snapshot:
            Path(args.write_snapshot).write_text(json.dumps(new, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        if args.output:
            Path(args.output).write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, SyntaxError) as error:
        print("enrollment_diff=ERROR %s: %s" % (type(error).__name__, error))
        return 2
    print(summary(result))
    return 1 if (result.get("declared") or {}).get("verdict") == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
