#!/usr/bin/env python3
"""Decide whether an upgrade invalidates the Admin enrollments of the previous release.

An Admin enrollment certificate is valid only while ``binding()`` of netops_admin/enrollment.py returns the same
hash. The release-dependent inputs of that hash are compared statically between two trees (a release tag and the
working tree or another revision), without importing the product:

- the enrollment protocol constant ``PROTOCOL``;
- the code of ``binding()`` and ``require()``;
- the declared fields of the ``Device`` and ``Notify`` dataclasses (``asdict`` puts every field into the binding);
- the SHA-256 of every Admin profile file (``profiles/*.json``).

Any difference means every Admin device needs ``admin enroll`` after the upgrade, with one exception: a release
that transfers the enrollments of the previous release X.Y.Z declares it in release/enrollment-transfer-X.Y.Z.json.
The transfer is accepted (re-enroll=no) only when all of these hold in the compared trees:

- the protocol and the ``Device``/``Notify`` fields are unchanged;
- the product module named by the declaration (netops_admin/enrollment_X_Y_Z.py) carries ``RELEASE`` = X.Y.Z, a
  frozen manifest ``PROFILES`` equal to the profile files of the previous release and ``PROFILE_CHANGES``, and
  the profile files of the new tree are exactly ``PROFILES`` with ``PROFILE_CHANGES`` applied (no removed and no
  undeclared profile);
- the code of ``binding()`` and ``require()`` of both trees is the reviewed one of the declaration (``from`` and
  ``to``), the declared transfer functions of enrollment.py are unchanged and enrollment.py imports the module.

Any other difference keeps re-enroll=yes. Values that come from the operator configuration, account rights or
detected firmware are not compared here; the upgrade check proves them.
rc 0 = compared (the verdict is in the output), 2 = unreadable input.
"""
import argparse
import ast
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from git_tree import Tree  # noqa: E402

ADMIN = "components/netops-admin/src/netops_admin"
ENROLLMENT = ADMIN + "/enrollment.py"
CONFIG = ADMIN + "/config.py"
PROFILES = ADMIN + "/profiles"
SNAPSHOT_SCHEMA = "netops-enrollment-binding/1"
RESULT_SCHEMA = "netops-enrollment-diff/1"
BINDING_CODE = ("binding", "require")
DATACLASSES = ("Device", "Notify")
TRANSFER_DIR = "release"
TRANSFER_SCHEMA = "netops-enrollment-transfer/1"
TRANSFER_NAME = re.compile(r"^enrollment-transfer-(\d+\.\d+\.\d+)\.json$")
TRANSFER_MODULE = re.compile(r"^enrollment_\d+_\d+_\d+$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
NOT_COMPARED = ("operator configuration values, account rights and detected firmware; "
                "the upgrade check with a real Admin enrollment proves them")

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


def _imported(module):
    names = set()
    for node in module.body:
        if isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.rsplit(".", 1)[-1] for alias in node.names)
    return names


def _manifest(value):
    return isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) and SHA256.match(v)
                                           for k, v in value.items())


def _module_constants(source, label):
    """RELEASE, PROFILES and PROFILE_CHANGES of a transfer module (None for a missing module or constant)."""
    found = {"RELEASE": None, "PROFILES": None, "PROFILE_CHANGES": None}
    if source is None:
        return found
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in found:
                    try:
                        found[target.id] = ast.literal_eval(node.value)
                    except ValueError:
                        raise ValueError("%s: %s is not a literal" % (label, target.id))
    return found


def _transfers(tree, functions, imported):
    """The enrollment transfer declarations of a tree, keyed by the previous release they transfer from."""
    found = {}
    for name, data in sorted(tree.files(TRANSFER_DIR).items()):
        match = TRANSFER_NAME.match(name)
        if not match:
            continue
        path = "%s/%s" % (TRANSFER_DIR, name)
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ValueError("%s: %s is not JSON" % (tree.label, path))
        release = match.group(1)
        code = document.get("code") if isinstance(document, dict) else None
        helpers = document.get("transfer_code") if isinstance(document, dict) else None
        if not isinstance(document, dict) or document.get("schema") != TRANSFER_SCHEMA \
                or document.get("from") != release \
                or document.get("module") != "enrollment_" + release.replace(".", "_") \
                or not TRANSFER_MODULE.match(document["module"]) \
                or not isinstance(document.get("reason"), str) or not document["reason"].strip() \
                or not isinstance(code, dict) or set(code) != set(BINDING_CODE) \
                or any(not isinstance(item, dict) or set(item) != {"from", "to"}
                       or not all(isinstance(v, str) and SHA256.match(v) for v in item.values())
                       for item in code.values()) \
                or not _manifest(helpers) or not helpers or set(helpers) & set(BINDING_CODE):
            raise ValueError("%s: %s is not a valid %s declaration" % (tree.label, path, TRANSFER_SCHEMA))
        module = document["module"]
        constants = _module_constants(tree.text("%s/%s.py" % (ADMIN, module)), "%s %s" % (tree.label, module))
        found[release] = {"declaration": path, "reason": document["reason"], "module": module,
                          "imported": module in imported, "release": constants["RELEASE"],
                          "frozen_profiles": constants["PROFILES"], "profile_changes": constants["PROFILE_CHANGES"],
                          "declared_code": code, "declared_transfer_code": dict(sorted(helpers.items())),
                          "transfer_code": {n: functions.get(n) for n in sorted(helpers)}}
    return found


def snapshot(tree):
    """Release-dependent inputs of the enrollment binding of one tree and its enrollment transfer declarations."""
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
    profiles = {name: hashlib.sha256(data).hexdigest()
                for name, data in tree.files(PROFILES).items() if name.endswith(".json")}
    if not profiles:
        raise ValueError("%s: no Admin profile files in %s" % (tree.label, PROFILES))
    return {"schema": SNAPSHOT_SCHEMA, "ref": tree.label, "commit": tree.commit, "version": tree.version(),
            "protocol": protocol, "code": code, "fields": fields, "profiles": dict(sorted(profiles.items())),
            "transfers": _transfers(tree, functions, _imported(module))}


def load_snapshot(path):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError("%s is not a %s snapshot" % (path, SNAPSHOT_SCHEMA))
    for key, kind in (("protocol", str), ("code", dict), ("fields", dict), ("profiles", dict)):
        if not isinstance(value.get(key), kind):
            raise ValueError("%s: field %s is missing or malformed" % (path, key))
    if not isinstance(value.get("transfers", {}), dict):
        raise ValueError("%s: field transfers is malformed" % path)
    return value


def fingerprint(value):
    """SHA-256 of the compared binding inputs of one snapshot (protocol, code, fields, profiles).

    docs_gate recomputes both snapshots and refuses a result whose fingerprints differ from the checked trees."""
    inputs = {key: value[key] for key in ("protocol", "code", "fields", "profiles")}
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _transfer_problems(old, new, transfer):
    """Why a declared enrollment transfer does not cover the upgrade old -> new; empty when it does."""
    problems = []
    if transfer["release"] != old.get("version"):
        problems.append("%s names RELEASE %s, not %s" % (transfer["module"], transfer["release"], old.get("version")))
    frozen, changes = transfer["frozen_profiles"], transfer["profile_changes"]
    if not _manifest(frozen) or not _manifest(changes):
        problems.append("%s has no PROFILES and PROFILE_CHANGES manifests" % transfer["module"])
    else:
        if frozen != old["profiles"]:
            differ = sorted(n for n in set(frozen) | set(old["profiles"]) if frozen.get(n) != old["profiles"].get(n))
            problems.append("%s.PROFILES is not the profile set of %s (%d files differ, first %s)" % (
                transfer["module"], old.get("ref"), len(differ), differ[0]))
        expected, current = {**frozen, **changes}, new["profiles"]
        undeclared = sorted(n for n in current if current[n] != expected.get(n))
        removed = sorted(set(expected) - set(current))
        if undeclared:
            problems.append("profile files not declared in %s.PROFILE_CHANGES: %s" % (
                transfer["module"], ", ".join(undeclared)))
        if removed:
            problems.append("profile files removed or declared but absent: %s" % ", ".join(removed))
    for name in BINDING_CODE:
        declared = transfer["declared_code"][name]
        if declared["from"] != old["code"].get(name) or declared["to"] != new["code"].get(name):
            problems.append("%s() is not the reviewed transfer code of %s" % (name, transfer["declaration"]))
    changed = sorted(n for n, digest in transfer["declared_transfer_code"].items()
                     if transfer["transfer_code"].get(n) != digest)
    if changed:
        problems.append("transfer functions differ from %s: %s" % (
            transfer["declaration"], ", ".join(n + "()" for n in changed)))
    if not transfer["imported"]:
        problems.append("%s does not import %s" % (ENROLLMENT, transfer["module"]))
    return problems


def compare(old, new):
    reasons, transferable = [], []
    if old["protocol"] != new["protocol"]:
        reasons.append("enrollment protocol changed: %s -> %s" % (old["protocol"], new["protocol"]))
    changed_code = sorted(name for name in BINDING_CODE if old["code"].get(name) != new["code"].get(name))
    if changed_code:
        transferable.append("enrollment code changed: %s" % ", ".join(name + "()" for name in changed_code))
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
        transferable.append("Admin profile files (SHA-256 bound into every enrollment): " + ", ".join(counts))
    declared = (new.get("transfers") or {}).get(old.get("version"))
    transfer = None
    if declared is not None and transferable:
        problems = ["the protocol and the Device/Notify fields must be unchanged"] if reasons else \
            _transfer_problems(old, new, declared)
        transfer = {"from": old.get("version"), "declaration": declared["declaration"], "module": declared["module"],
                    "reason": declared["reason"], "applied": not problems, "problems": problems,
                    "covered": [] if problems else transferable}
        if problems:
            transferable.append("the declared enrollment transfer %s does not apply: %s" % (
                declared["declaration"], "; ".join(problems)))
    if transfer is None or not transfer["applied"]:
        reasons += transferable
    side = lambda s: {"ref": s.get("ref"), "commit": s.get("commit"), "version": s.get("version"),
                      "binding": fingerprint(s)}
    return {"schema": RESULT_SCHEMA, "from": side(old), "to": side(new), "re_enroll": bool(reasons),
            "reasons": reasons, "protocol": {"from": old["protocol"], "to": new["protocol"]},
            "profiles": profiles, "transfer": transfer, "not_compared": NOT_COMPARED}


def summary(result):
    pair = "%s -> %s" % (result["from"].get("version") or result["from"].get("ref"),
                         result["to"].get("version") or result["to"].get("ref"))
    lines = ["enrollment_diff: upgrade %s re-enroll=%s" % (pair, "yes" if result["re_enroll"] else "no")]
    lines += ["enrollment_diff: reason: " + reason for reason in result["reasons"]]
    transfer = result.get("transfer")
    if not result["re_enroll"] and transfer and transfer["applied"]:
        lines += ["enrollment_diff: transferred: " + reason for reason in transfer["covered"]]
        lines.append("enrollment_diff: enrollments of %s stay valid: %s transfers them for the declared profile "
                     "changes (%s)" % (transfer["from"], transfer["module"], transfer["declaration"]))
    elif not result["re_enroll"]:
        lines.append("enrollment_diff: the binding inputs are identical; enrollments of the previous release stay valid")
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
    args = parser.parse_args(argv)
    try:
        old = load_snapshot(args.from_snapshot) if args.from_snapshot else snapshot(Tree(args.root, args.from_ref))
        new = load_snapshot(args.to_snapshot) if args.to_snapshot else snapshot(Tree(args.root, args.to_ref))
        result = compare(old, new)
        if args.write_snapshot:
            Path(args.write_snapshot).write_text(json.dumps(new, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        if args.output:
            Path(args.output).write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, SyntaxError) as error:
        print("enrollment_diff=ERROR %s: %s" % (type(error).__name__, error))
        return 2
    print(summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
