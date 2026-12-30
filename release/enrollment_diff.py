#!/usr/bin/env python3
"""Decide whether an upgrade invalidates the Admin enrollments of the previous release.

Compare release-dependent binding inputs statically between two trees (a release tag and the working tree or
another revision), without importing the product:

- the enrollment protocol constant ``PROTOCOL``;
- the code of ``binding()`` and ``require()``;
- the declared fields of the ``Device`` and ``Notify`` dataclasses;
- the profile selectors and dedicated command options of the Admin enrollments;
- the protocol constants and the code that composes the binding of the Fabric Engine, ZoneFlex and Linux enrollments,
  and the profiles that Fabric Engine and ZoneFlex would miss in the one directory that each of them reads;
- the SHA-256 of every Admin profile file, keyed by the file name like ``profile_manifest()`` of Admin: the profile
  directory of Admin and the plugin plan directories (``profiles.profile_sources()``), so a profile
  moved to another directory keeps its fingerprint in the common enrollment.

The aggregate re_enroll flag records detected changes. profile_impact reports which groups are affected by
profile or selector changes. It is null (unknown) for missing selection data, also when both sides lack the same
tracked input, and for a group that a change of the common enrollment inputs may also affect. re_enroll_state tells
an unknown result ("unknown") from a proven "no", which are both false in re_enroll. Import still requires fresh
enrollment.
With ``--declared FROM TO`` the changed profile fingerprints must equal the ``fingerprint`` record for that release pair,
read by the shared reader ``api_changes`` (PASS, else FAIL with the profiles that are extra or missing). A declaration
without that record declares no change, so any changed, added or removed profile is a FAIL. The record holds the SHA-256
on each side where the profile exists. An addition appears only in after and a removal only in before.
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
PLUGINS = "components/netops-core/src/netops_core/plugins"
# Tree.files checks each root in the requested revision. A plugin directory can be absent on either side.
CISCO_PROFILES = f"{PLUGINS}/cs/plan/profiles"
PROFILE_DIRECTORIES = (PROFILES, *(f"{PLUGINS}/{family}/plan/profiles" for family in ("xt", "ft", "ar", "ju")),
                       CISCO_PROFILES)
# The one directory that the enrollment reads: files(plans) / "profiles" in fabric_engine_evidence and the directory
# that family_ruckus.zoneflex_execution provides.
READ_DIRECTORIES = {"fabric_engine": f"{PLUGINS}/xt/plan/profiles", "ruckus_zoneflex": PROFILES}
LIST_FIELDS = ("prefixes", "unread_profiles")
GROUPS = {"common": "Common", "fabric_engine": "Fabric Engine", "ruckus_zoneflex": "ZoneFlex", "linux": "Linux"}
# The tracked inputs of every group. A snapshot of an older version of this tool can lack some of them.
SELECTION_FIELDS = {
    "common": ("_bound_profiles", "ft.binding", "ft.legacy_binding", "xt.OWN_PROFILE_PREFIX",
               "ru.OWN_PROFILE_PREFIX", "ru.PROFILE_PREFIX"),
    "fabric_engine": ("fabric_engine_evidence", "PROTOCOL", "enroll", "digest", "Identity", "option", "prefixes",
                      "unread_profiles"),
    "ruckus_zoneflex": ("_profiles", "PROFILE_PREFIX", "ENROLLMENT_PROTOCOL", "WRITE_ACCOUNT", "binding",
                        "_certificate", "digest", "option", "prefixes", "unread_profiles"),
    "linux": ("_binding", "PROTOCOL", "option", "prefixes"),
}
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


def _code_hashes(module, names):
    return {node.name: hashlib.sha256(_without_docstring(node).encode()).hexdigest()
            for node in module.body if isinstance(node, ast.FunctionDef) and node.name in names}


def _assignment(module, name):
    for node in module.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value


def _literal(module, name):
    value = _assignment(module, name)
    if value is not None:
        return ast.literal_eval(value)


def _field_names(module, name):
    """The field names of a dataclass that a binding contains as a whole (asdict)."""
    for node in module.body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return ",".join(item.target.id for item in node.body
                            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name))


def _own_enrollments(tree, plugin):
    """Read the layout used by this revision. Never fill gaps in a legacy table from plugins."""
    module = ast.parse(tree.text(ADMIN + "/import_state.py") or "")
    legacy = _assignment(module, "_OWN_ENROLLMENT")
    if legacy is not None:
        own = ast.literal_eval(legacy)
        if not isinstance(own, dict):
            raise ValueError(f"{tree.label}: invalid _OWN_ENROLLMENT")
        return own
    # Only use plugin declarations when the summary actually merges all three.
    # An unrecognized loader cannot prove that the binding stayed the same.
    loaders = [node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == "_own_enrollment"]
    expected = ast.parse("""
if not _enrollments:
    from . import plugin_host
    linux = plugin_host.family_layer("linux", "adapter.readiness_linux")
    wireless = plugin_host.family_layer("ruckus_zoneflex", "adapter.dispatch_ruckus")
    extreme = plugin_host.family_layer("fabric_engine", "adapter.readiness_extreme")
    _enrollments.update({**linux.import_state__OWN_ENROLLMENT, **wireless.import_state__OWN_ENROLLMENT,
                         **extreme.import_state__OWN_ENROLLMENT})
return _enrollments
""")
    if len(loaders) != 1 or _without_docstring(loaders[0]) != _canonical_ast(expected):
        return {}
    own = {}
    for group, path in (("linux", "lx/adapter/readiness_linux"), ("ruckus_zoneflex", "ru/adapter/dispatch_ruckus"),
                        ("fabric_engine", "xt/adapter/readiness_extreme")):
        value = _assignment(plugin(path), "import_state__OWN_ENROLLMENT")
        if value is None:
            continue  # Leave this group's inputs unknown.
        rules = ast.literal_eval(value)
        if not isinstance(rules, dict) or set(rules) != {group}:
            raise ValueError(f"{tree.label}: invalid import_state__OWN_ENROLLMENT in {path}")
        own.update(rules)
    return own


def _selection(tree, functions, locations):
    """Keep the import summary's prefix rules, the code that actually selects each binding's profiles and the other
    release-dependent inputs of the enrollments with their own binding. locations maps a profile to its directory."""
    def plugin(path):
        return ast.parse(tree.text(f"{PLUGINS}/{path}.py") or "")

    def selector(path, name):
        return _code_hashes(plugin(path), (name,)).get(name)

    zoneflex, zoneflex_plan = "ru/adapter/zoneflex_execution", "ru/plan/zoneflex_admin"
    zoneflex_prefix = _literal(plugin(zoneflex_plan), "PROFILE_PREFIX")
    # Common excludes ZoneFlex through an alias. Track both the reference and the value it points to.
    alias = _assignment(plugin("ru/adapter/prepare_ruckus"), "OWN_PROFILE_PREFIX")
    alias_hash = hashlib.sha256(_canonical_ast(alias).encode()).hexdigest() if alias is not None else None
    fabric_engine = "xt/plan/fabric_engine_enrollment"
    extreme = "xt/adapter/readiness_extreme"
    own = _own_enrollments(tree, plugin)
    selection = {
        "common": {"_bound_profiles": functions.get("_bound_profiles"),
                   "ft.binding": selector("ft/plan/readiness", "binding"),
                   "ft.legacy_binding": selector("ft/plan/profile_rules_fortinet", "legacy_binding"),
                   "xt.OWN_PROFILE_PREFIX": _literal(plugin(extreme), "OWN_PROFILE_PREFIX"),
                   "ru.OWN_PROFILE_PREFIX": alias_hash,
                   "ru.PROFILE_PREFIX": zoneflex_prefix},
        "fabric_engine": {"fabric_engine_evidence": selector(extreme, "fabric_engine_evidence"),
                          "PROTOCOL": _literal(plugin(fabric_engine), "PROTOCOL"),
                          "enroll": selector(fabric_engine, "enroll"),
                          "digest": selector("xt/adapter/fabric_engine_save", "digest"),
                          "Identity": _field_names(plugin("xt/identity/fabric_engine"), "Identity")},
        "ruckus_zoneflex": {"_profiles": selector(zoneflex, "_profiles"),
                            "PROFILE_PREFIX": zoneflex_prefix,
                            "ENROLLMENT_PROTOCOL": _literal(plugin(zoneflex_plan), "ENROLLMENT_PROTOCOL"),
                            "WRITE_ACCOUNT": _literal(plugin(zoneflex_plan), "WRITE_ACCOUNT"),
                            "binding": selector(zoneflex, "binding"),
                            "_certificate": selector(zoneflex, "_certificate"),
                            "digest": selector(zoneflex_plan, "digest")},
        "linux": {"_binding": selector("lx/adapter/linux_admin", "_binding"),
                  "PROTOCOL": _literal(plugin("lx/adapter/linux_admin"), "PROTOCOL")},
    }
    readers = {"fabric_engine": "fabric_engine_evidence", "ruckus_zoneflex": "_profiles"}
    for group in GROUPS.keys() - {"common"}:
        entry = own.get(group)
        if group in own and (not isinstance(entry, tuple) or len(entry) != 2 or not isinstance(entry[0], str)
                             or not entry[0] or not isinstance(entry[1], tuple)
                             or not all(isinstance(prefix, str) and prefix for prefix in entry[1])):
            raise ValueError(f"{tree.label}: invalid _OWN_ENROLLMENT entry for {group}")
        selection[group]["option"] = entry[0] if entry is not None else None
        prefixes = selection[group]["prefixes"] = list(entry[1]) if entry is not None else None
        if group in READ_DIRECTORIES:
            # Without the reading code or the prefixes of this revision the directory it reads is unknown.
            selection[group]["unread_profiles"] = None if prefixes is None or selection[group][readers[group]] is None \
                else sorted(name for name, directory in locations.items()
                            if name.startswith(tuple(prefixes)) and directory != READ_DIRECTORIES[group])
    _validate_selection(selection, tree.label)
    return selection


def _validate_selection(selection, label):
    if not isinstance(selection, dict) or set(selection) != set(GROUPS):
        raise ValueError(f"{label}: malformed profile selection")
    for group, rule in selection.items():
        if not isinstance(rule, dict) or not rule or (group != "common" and "prefixes" not in rule):
            raise ValueError(f"{label}: malformed profile selection for {group}")
        for key, value in rule.items():
            if value is None:  # Source unavailable in this revision.
                continue
            if key in LIST_FIELDS:
                if not isinstance(value, list) or not all(isinstance(p, str) and p for p in value):
                    raise ValueError(f"{label}: malformed selection {key} for {group}")
            elif not isinstance(value, str) or not value:
                raise ValueError(f"{label}: malformed selection field {group}.{key}")


def _profile_files(tree):
    """Index each profile once, including trees with temporary Cisco copies in Admin."""
    profiles = {}
    for directory in PROFILE_DIRECTORIES:
        for name, data in tree.files(directory).items():
            if not name.endswith(".json"):
                continue
            if name in profiles:
                # Only a byte-identical copy in these two locations represents the same file.
                if (directory == CISCO_PROFILES and name.startswith(("ios-", "iosxe-", "nxos-"))
                        and profiles[name] == (PROFILES, data)):
                    continue
                raise ValueError("%s: Admin profile %s exists in more than one profile directory" % (tree.label, name))
            profiles[name] = (directory, data)
    return profiles


def snapshot(tree):
    """Release-dependent inputs of the enrollment binding of one tree."""
    source = tree.text(ENROLLMENT)
    config = tree.text(CONFIG)
    if source is None or config is None:
        raise ValueError("%s: %s or %s is missing" % (tree.label, ENROLLMENT, CONFIG))
    module = ast.parse(source)
    protocol = _literal(module, "PROTOCOL")
    functions = _code_hashes(module, (*BINDING_CODE, "_bound_profiles"))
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
    profiles, locations = {}, {}
    for name, (directory, data) in _profile_files(tree).items():
        profiles[name] = hashlib.sha256(data).hexdigest()
        locations[name] = directory
    if not profiles:
        raise ValueError("%s: no Admin profile files in %s" % (tree.label, ", ".join(PROFILE_DIRECTORIES)))
    return {"schema": SNAPSHOT_SCHEMA, "ref": tree.label, "commit": tree.commit, "version": tree.version(),
            "protocol": protocol, "code": code, "fields": fields, "profiles": dict(sorted(profiles.items())),
            "selection": _selection(tree, functions, locations)}


def load_snapshot(path):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema") != SNAPSHOT_SCHEMA:
        raise ValueError("%s is not a %s snapshot" % (path, SNAPSHOT_SCHEMA))
    for key, kind in (("protocol", str), ("code", dict), ("fields", dict), ("profiles", dict)):
        if not isinstance(value.get(key), kind):
            raise ValueError("%s: field %s is missing or malformed" % (path, key))
    if not api_changes.fingerprint_map(value["profiles"]):
        raise ValueError("%s: field profiles needs the SHA-256 of at least one profile and no other value" % path)
    if "selection" in value:
        _validate_selection(value["selection"], path)
    return value


def fingerprint(value):
    """SHA-256 of the compared binding inputs, preserving the hashes of snapshots without selectors.

    docs_gate recomputes both snapshots and refuses a result whose fingerprints differ from the checked trees."""
    inputs = {key: value[key] for key in ("protocol", "code", "fields", "profiles")}
    if "selection" in value:
        inputs["selection"] = value["selection"]
    return hashlib.sha256(json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _profile_impact(old, new, profiles, reasons, *, shared):
    """{group: True, False or None (unknown)}. shared: an input of the common enrollment changed, its protocol, code
    or configuration fields; None when both sides lack one of them."""
    before, after = old.get("selection"), new.get("selection")
    impact = dict.fromkeys(GROUPS)
    if before is None or after is None:
        return impact

    names = profiles["added"] + profiles["removed"] + profiles["changed"]
    # import_state._binds: the common enrollment excludes the prefixes bound separately.
    # Linux has an empty prefix tuple, so it never matches a file.
    own = {group: after[group]["prefixes"] for group in GROUPS if group != "common"}
    for group, label in GROUPS.items():
        previous, current = before[group], after[group]
        changed = sorted(key for key in previous.keys() & current.keys()
                         if previous[key] != current[key] and None not in (previous[key], current[key]))
        if changed:
            reasons.append(f"{label} enrollment inputs changed: {', '.join(changed)}")
            impact[group] = True
        elif previous != current or None in current.values() or not current.keys() >= set(SELECTION_FIELDS[group]):
            pass  # An input that one side or both sides lack may have changed.
        elif group != "common":
            prefixes = tuple(own[group])
            impact[group] = any(name.startswith(prefixes) for name in names)
        elif None not in own.values():
            excluded = tuple(prefix for prefixes in own.values() for prefix in prefixes)
            impact[group] = any(not name.startswith(excluded) for name in names)
        if shared is not False and not impact[group]:
            # The common enrollment binds these inputs. The other groups share some of them (the Device fields).
            impact[group] = True if shared and group == "common" else None
    return impact


def profile_count(tree):
    """The number of Admin profiles in a tree: profile_manifest() of the installed Admin has as many entries."""
    return len(_profile_files(tree))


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
    impact_reasons = []
    recorded = set(BINDING_CODE) <= old["code"].keys() and set(DATACLASSES) <= old["fields"].keys()
    shared = True if reasons else False if recorded else None
    impact = _profile_impact(old, new, profiles, impact_reasons, shared=shared)
    counts = ["%d %s" % (len(profiles[k]), k) for k in ("added", "removed", "changed") if profiles[k]]
    if counts:
        reasons.append("Admin profile files: " + ", ".join(counts))
    reasons += impact_reasons
    side = lambda s: {"ref": s.get("ref"), "commit": s.get("commit"), "version": s.get("version"),
                      "binding": fingerprint(s)}
    return {"schema": RESULT_SCHEMA, "from": side(old), "to": side(new), "re_enroll": bool(reasons),
            "re_enroll_state": "yes" if reasons else "unknown" if None in impact.values() else "no",
            "reasons": reasons, "protocol": {"from": old["protocol"], "to": new["protocol"]},
            "profiles": profiles, "profile_impact": impact, "transfer": None, "not_compared": NOT_COMPARED}


def declared(path, *, pair=None):
    """{profile file: [SHA-256 before, after]} with None internally for a missing side, read by
    the shared reader (the declaration is the only source of the expected fingerprint changes). Without the record the
    release declares no change: the map is empty and the measured difference must be empty too."""
    document = api_changes.read(None, str(Path(path).resolve()))
    if pair is not None and (document["from"], document["to"]) != pair:
        raise ValueError("fingerprint declaration release pair mismatch")
    records = [item for item in document.get("behavior", [])
               if item.get("operation") == "admin_enroll" and item.get("point") == "fingerprint"]
    if not records:
        return {}
    if len(records) != 1:
        raise ValueError("%s: expected at most one admin_enroll fingerprint record, found %d" % (path, len(records)))
    before, after = records[0]["before"], records[0]["after"]
    return {name: [before.get(name), after.get(name)] for name in sorted(before.keys() | after.keys())}


def check_declared(old, new, declaration):
    """PASS when the profiles whose fingerprint changed (added and removed ones too) and their before/after values
    equal the declaration; else FAIL with the extra and missing profiles."""
    a, b = old["profiles"], new["profiles"]
    actual = {name: [a.get(name), b.get(name)] for name in set(a) | set(b)
              if name not in a or name not in b or a[name] != b[name]}
    extra = sorted(name for name in actual if declaration.get(name) != actual[name])
    missing = sorted(name for name in declaration if name not in actual)
    return {"verdict": "FAIL" if extra or missing else "PASS", "changed": len(actual), "declared": len(declaration),
            "extra": extra, "missing": missing}


def summary(result):
    pair = "%s -> %s" % (result["from"].get("version") or result["from"].get("ref"),
                         result["to"].get("version") or result["to"].get("ref"))
    impact = result["profile_impact"]
    verdict = result["re_enroll_state"]
    lines = ["enrollment_diff: upgrade %s re-enroll=%s" % (pair, verdict)]
    lines += ["enrollment_diff: reason: " + reason for reason in result["reasons"]]
    if not result["re_enroll"]:
        lines.append("enrollment_diff: the binding inputs are identical" +
                     (" where recorded" if verdict == "unknown" else ""))
    states = {True: "yes", False: "no", None: "unknown"}
    lines.append("enrollment_diff: profile impact: " + ", ".join(
        f"{label}={states[impact[group]]}" for group, label in GROUPS.items()))
    if None in impact.values():
        lines.append("enrollment_diff: profile impact unknown for groups with missing selection data or a changed "
                     "common input")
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
