"""Compare two complete JSON measurements from the repository root.

Each document contains a full commit SHA in "revision", "complete": true and
"records", e.g. [{"job":"unit-1","environment":"linux-amd64","role":"helper",
"id":"module.Class.test_method","path":"tests/test_exos.py","status":"passed"}].
Use a stable fully qualified ID including parameters, a repository-relative
path, and a logical environment (architecture, runtime and relevant options).
Record passed, failed or skipped cases and only observed fixture replays
(status replayed, ID = fixture path). Select the final complete attempt.
Job names record provenance. Identical observations count once across jobs.

Losses are Markdown table rows | role::environment::id | point | reason |
replacement |, optionally with backticks around the ID. Exit 0 for parity,
1 for regressions and 2 for invalid input.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

FAMILIES = {
    "ft": r"forti\w*|fg\d*|fortinet",
    "xt": r"exos|fabric_engine|fabric-engine|voss|edp|extreme",
    "cs": r"cisco|ios|iosxe|nxos|xe|c9800|cdp|fhrp|vpc",
    "ar": r"eos|arista",
    "ju": r"junos|juniper",
    "ru": r"ruckus|zoneflex|unleashed",
    "lx": r"linux",
}
TOKEN = {k: re.compile(r"(^|[_/.\-])(%s)($|[_/.\-])" % v, re.I) for k, v in FAMILIES.items()}
PLUGIN_FAMILY = {"ft": "ft-plugin", "xt": "xt"}
PLUGIN_DIR = re.compile(r"/netops_core/plugins/([^/]+)/")


def family_of(path):
    # Plugin Fortinet lives under plugins/ft: count as native plugin, not as a candidate.
    # Extreme plugin (plugins/xt) counts as family xt.
    m = PLUGIN_DIR.search(path)
    if m and m.group(1) in PLUGIN_FAMILY:
        return PLUGIN_FAMILY[m.group(1)]
    # strip package prefix; match tokens in the path below components/netops-X/
    tail = "/".join(path.split("/")[2:]) if path.startswith("components/") else path
    hits = [k for k, rx in TOKEN.items() if rx.search(tail)]
    if not hits:
        return None
    # 'ft' tokens win only if no other family matched (e.g. fortinet + linux fixtures)
    others = [h for h in hits if h != "ft"]
    if len(others) == 1:
        return others[0]
    if len(others) > 1:
        return "ambig:" + "+".join(others)
    return "ft"


def measure(data):
    if (not isinstance(data, dict) or data.get("complete") is not True
            or not re.fullmatch("[0-9a-f]{40}", str(data.get("revision")))):
        raise ValueError("expected a complete measurement with a commit SHA")
    records = data.get("records")
    if not isinstance(records, list):
        raise ValueError("missing records array")
    cases, fixtures = {}, {}
    jobs = set()
    for row in records:
        fields = ("job", "environment", "role", "id", "path", "status")
        if not isinstance(row, dict) or any(
            not isinstance(row.get(k), str) or not row[k].strip() for k in fields
        ):
            raise ValueError("incomplete record")
        status = row["status"]
        if status not in ("passed", "failed", "skipped", "replayed"):
            raise ValueError("unknown status")
        if any(":" in row[k] for k in ("role", "environment")):
            raise ValueError("colon in role or environment")
        if status == "replayed" and row["id"] != row["path"]:
            raise ValueError("fixture ID must match its path")
        jobs.add(row["job"])
        key = "::".join(row[k] for k in ("role", "environment", "id"))
        index = fixtures if status == "replayed" else cases
        observation = (status, family_of(row["path"]) or "-")
        if index.setdefault(key, observation) != observation:
            raise ValueError(f"conflicting observations for {key}")
    if not cases:
        raise ValueError("no test cases")
    groups = {name: set() for name in ("executed", "passed", "failed", "skipped", "replayed")}
    coverage = Counter()
    for index in (cases, fixtures):
        for key, (status, family) in index.items():
            groups[status].add(key)
            if status != "skipped":
                coverage[family] += 1
                if status != "replayed":
                    groups["executed"].add(key)
    return groups, {"revision": data["revision"], "jobs": sorted(jobs),
                    "counts": {k: len(v) for k, v in groups.items()}, "coverage": coverage}


def allowed_losses(path):
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    allowed = set()
    for line in lines:
        cells = [part.strip() for part in line.strip().strip("|").split("|")]
        if len(cells) == 4 and all(cells):
            key = cells[0]
            if key.startswith("`") and key.endswith("`"):
                key = key[1:-1]
            if re.fullmatch(r"[^:\s`]+::[^:\s`]+::[^:\s`][^`]*", key):
                allowed.add(key)
    return allowed


def compare(baseline, candidate, losses):
    old, before = measure(baseline)
    new, after = measure(candidate)
    errors = []
    for label, ids in (
        ("new skip", new["skipped"] - old["skipped"]),
        ("missing pass", old["passed"] - new["passed"] - losses),
        ("failed", new["failed"]),
    ):
        errors.extend(f"{label}: {key}" for key in sorted(ids))
    for family, count in sorted(before["coverage"].items()):
        current = after["coverage"][family]
        if current < count:
            errors.append(f"coverage {family}: {count} -> {current}")
    return {"baseline": before, "candidate": after, "errors": errors,
            "result": "FAIL" if errors else "PASS"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--losses", type=Path, default=Path("evidence-1.0.25/ubytek-testu.md"))
    args = parser.parse_args()
    try:
        report = compare(json.loads(args.baseline.read_text(encoding="utf-8")),
                         json.loads(args.candidate.read_text(encoding="utf-8")),
                         allowed_losses(args.losses))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
