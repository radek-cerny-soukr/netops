"""Read the reviewed API and behaviour changes for one release pair."""
import json
from pathlib import Path
import re

if __package__:
    from .acceptance import verify_state as verify
else:
    from acceptance import verify_state as verify

ASPECTS = {"command", "parser", "state", "completeness", "rejection", "masking", "audit", "firmware_support"}
# Public inventory OS identifiers for this release, excluding role aliases.
OS_IDS = {"fortios", "fortiadc", "fortiswitch", "exos", "fabric_engine", "linux",
          "cisco_ios", "cisco_xe", "cisco_nxos", "arista_eos", "juniper_junos",
          "juniper_junos_els", "ruckus_unleashed", "ruckus_zoneflex"}
ROLES = {"gateway", "worker", "prompts", "proxy", "helper", "auditor", "admin"}
METADATA = {"families", "operation", "aspect", "point"}
SECTIONS = {"from", "to", "changes", "source_registrations", "connection", "inputs",
            "successful_responses", "admin_profiles", "behavior"}


def declaration_path(old, new):
    return f"release/acceptance/api-changes-{old}-{new}.json"


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _text(value):
    return isinstance(value, str) and value.strip() == value and value not in ("", "*")


def _metadata(item):
    if "families" in item:
        ids = item["families"]
        if not isinstance(ids, list) or not ids or not all(_text(v) and v in OS_IDS for v in ids) \
                or len(set(ids)) != len(ids):
            raise ValueError("invalid or duplicate public OS ID")
    if "aspect" in item and (not _text(item["aspect"]) or item["aspect"] not in ASPECTS):
        raise ValueError("invalid aspect")
    for key in ("operation", "point"):
        if key in item and (not _text(item[key]) or not re.fullmatch(r"[a-z][a-z0-9_.:-]*", item[key])):
            raise ValueError("invalid " + key)


def fingerprint_map(value):
    """True for a nonempty {profile file: SHA-256} map. A profile that a side lacks has no key there, never null."""
    return isinstance(value, dict) and bool(value) and all(
        _text(name) and isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for name, v in value.items())


def _behavior(items):
    required = {"operation", "aspect", "before", "after", "reason"}
    seen = set()
    for item in items:
        if not isinstance(item, dict) or not required <= item.keys() <= required | METADATA:
            raise ValueError("invalid behavior fields")
        _metadata(item)
        if not _text(item["reason"]) or any(isinstance(item[k], str) and not _text(item[k])
                                             for k in ("before", "after")):
            raise ValueError("expected a reason and concrete values")
        if (item["operation"], item.get("point")) == ("admin_enroll", "fingerprint") and not (
                fingerprint_map(item["before"]) and fingerprint_map(item["after"])
                and item["before"].keys() == item["after"].keys()):
            raise ValueError("the fingerprint record needs before and after SHA-256 maps of the same profiles")
        before, after = (json.dumps(item[k], sort_keys=True, allow_nan=False) for k in ("before", "after"))
        if before == after:
            raise ValueError("unchanged behavior")
        for family in item.get("families", [None]):
            key = family, item["operation"], item["aspect"], before, after
            if key in seen:
                raise ValueError("duplicate behavior change")
            seen.add(key)


def _api(items, *, fragment):
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("expected an API object")
        name, kind = item.get("tool"), item.get("kind")
        allowed = {"tool", "kind", "reason", "breaking"} | METADATA
        if kind in ("definition", "response"):
            allowed.update(verify.KEY_FIELDS)
        error = f"invalid item {name} {kind}"
        if not _text(name) or kind not in (*verify.API_KINDS, "removed") or item.keys() - allowed \
                or not isinstance(item.get("breaking", False), bool) \
                or (not fragment or "reason" in item) and not _text(item.get("reason")):
            raise ValueError(error)
        _metadata(item)
        pointers = []
        for field in verify.KEY_FIELDS:
            if field not in item:
                continue
            values = item[field]
            if field == "removed_keys":
                if not isinstance(values, list):
                    raise ValueError(error)
            elif not isinstance(values, dict) or not all(
                    verify.valid_expectation(v) or (name == "mcp:capabilities" and v == {})
                    for v in values.values()):
                raise ValueError(error)
            if not all(isinstance(p, str) and p.startswith("/") for p in values):
                raise ValueError(error)
            pointers.extend(values)
        if kind in ("definition", "response") and not pointers:
            raise ValueError(error + ": expected at least one pointer")
        for pointer in pointers or [None]:
            key = name, kind, pointer
            if key in seen:
                raise ValueError(f"duplicate API change for {name} {kind} {pointer}")
            seen.add(key)


def parse(text, *, fragment=False):
    """Validate the entire document. Only standalone legacy comparisons accept unversioned fragments."""
    doc = json.loads(text, object_pairs_hook=_unique)
    if not isinstance(doc, dict) or doc.keys() - SECTIONS or not isinstance(doc.get("changes"), list) \
            or not isinstance(doc.get("behavior", []), list):
        raise ValueError("invalid API change declaration")
    fragment = fragment and set(doc) == {"changes"}
    if not fragment and not all(_text(doc.get(k)) and re.fullmatch(r"\d+\.\d+\.\d+", doc[k])
                                for k in ("from", "to")):
        raise ValueError("missing release pair")
    regs = doc.get("source_registrations", {})
    if not isinstance(regs, dict) or regs.keys() - ROLES or not all(map(_text, regs.values())):
        raise ValueError("invalid source_registrations")
    if verify.connection_declaration_problems(doc.get("connection", [])):
        raise ValueError("invalid connection")
    if "successful_responses" in doc and not verify.valid_successful_responses(doc["successful_responses"]):
        raise ValueError("invalid successful_responses")
    if "inputs" in doc:
        inputs = doc["inputs"]
        if not isinstance(inputs, dict) or set(inputs) != {"before", "after"} or not all(
                isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in inputs.values()):
            raise ValueError("invalid inputs")
    profiles = doc.get("admin_profiles", {})
    if not isinstance(profiles, dict) or not all(re.fullmatch("[a-z0-9-]+/[a-z0-9-]+", k)
                                                 and isinstance(v, dict) and v for k, v in profiles.items()):
        raise ValueError("invalid admin_profiles")
    _api(doc["changes"], fragment=fragment)
    _behavior(doc.get("behavior", []))
    return doc


def read(tree, path, *, fragment=False):
    """Read from a Git tree or an absolute file. A missing tree entry returns None."""
    text = Path(path).read_text(encoding="utf-8") if Path(path).is_absolute() else tree.text(path)
    if text is None:
        return None
    try:
        return parse(text, fragment=fragment)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc
