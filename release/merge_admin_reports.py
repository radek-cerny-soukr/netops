"""Assemble the signed Admin engine report from the reports of the six Admin shards.

The Admin engine regression runs as six shards (``engine_regression.py --role admin-N``) on the exact candidate image.
This tool reads the directory of their reports, ``admin-1.json`` to ``admin-6.json`` and nothing else, and writes the
acceptance report ``acceptance-engine-<architecture>-admin.json`` of the signed row ``engine-<architecture>-admin``
into the output directory. It refuses, without writing anything:

- a report file with a duplicate JSON key;
- a missing, unexpected or duplicate shard (two reports of one shard number): the shard ID of every report must be an
  integer 1 to 6 (not a boolean) and each ID must occur exactly once, in the file of its number;
- a shard that did not pass every selected test (no passed test, or any failed, error, skipped, deselected or
  expected-failure (xfailed) test);
- a shard of another candidate commit, image index or architecture than the one given, or of an architecture
  that has no signed engine row;
- a shard whose report is not exactly the report of that shard: same role, checks and modules as the partition of
  ``components/netops-admin`` in this checkout assigns to it, with no conditional skip.

The merged report carries the candidate commit, the image index digest and the architecture of the shards, so the
report gate and the signing tool accept it only for that candidate. Its field admin_shards is the proof of coverage
that the report gate and the signing tool require for the row engine-amd64-admin (NetOps 1.0.18 on), so that the
report of a direct run of the whole role (engine_regression.py --role admin) cannot take the place of the merged one:
one entry per shard, in shard order 1 to 6, with the identity and the result of that shard:

    {"shard": 1, "candidate_commit": "...", "candidate_image": "sha256:...", "architecture": "amd64",
     "module_count": 12, "modules_sha256": "<sha256 of the JSON list of the shard's test modules>",
     "counts": {"passed": 1000}, "status": "PASS"}

The modules are named by their count and hash, not by path: a module path such as tests/test_x.py reads as a host
name to the privacy check of the report gate.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from engine_regression import ADMIN_SHARDS, BLOCKING_COUNTS, admin_partitions, engine_report  # noqa: E402
from unit_shards import ShardError  # noqa: E402

# Architectures with a signed engine row (engine-amd64-core, -helper, -auditor and -admin from NetOps 1.0.18).
SIGNED_ARCHITECTURES = ("amd64",)
RELEASE_ARCHITECTURES = ("amd64", "arm64")


def report_name(architecture):
    return f"acceptance-engine-{architecture}-admin.json"


def unique_keys(pairs):
    """object_pairs_hook: a JSON object with a key given twice is refused, not read as its last value."""
    document = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"duplicate JSON key {key!r}")
        document[key] = value
    return document


def modules_sha256(modules):
    return hashlib.sha256(json.dumps(sorted(modules)).encode("utf-8")).hexdigest()


def shard_entry(data, number):
    """The admin_shards entry of one verified shard report: its identity and its result."""
    return {"shard": number, "candidate_commit": data["candidate_commit"], "candidate_image": data["candidate_image"],
            "architecture": data["architecture"], "module_count": len(data["modules"]),
            "modules_sha256": modules_sha256(data["modules"]), "counts": dict(data["counts"]),
            "status": data["checks"][0]["status"]}


def merge(shard_dir, candidate_commit, candidate_image, architecture=None, distribution=None):
    """The merged Admin report of the shard reports in shard_dir; raises ValueError naming the first problem.

    Every shard must have run on architecture; None takes the architecture of shard 1 (the former Actions job of
    engine_regression.py --merge-admin, which merged the shards of each architecture)."""
    distribution = HERE.parent / "components/netops-admin" if distribution is None else Path(distribution)
    partitions = admin_partitions(distribution)
    if len(partitions) != ADMIN_SHARDS:
        raise ValueError(f"the Admin partition has {len(partitions)} shards, not {ADMIN_SHARDS}")
    shard_dir = Path(shard_dir)
    files = {path.name: path for path in shard_dir.iterdir()}
    expected = {f"admin-{number}.json" for number in range(1, ADMIN_SHARDS + 1)}
    if files.keys() != expected:
        raise ValueError(f"Admin report set differs: missing {sorted(expected - files.keys())}, "
                         f"unexpected {sorted(files.keys() - expected)}")
    reports = {}
    for number in range(1, ADMIN_SHARDS + 1):
        path = files[f"admin-{number}.json"]
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"admin-{number}.json is not a regular file")
        try:
            data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        except ValueError as error:
            raise ValueError(f"admin-{number}.json: {error}") from None
        if not isinstance(data, dict):
            raise ValueError(f"admin-{number}.json is not a JSON object")
        shard = data.get("shard")
        # type() and not isinstance(): true is an int in Python and equals shard 1.
        if type(shard) is not int or not 1 <= shard <= ADMIN_SHARDS:
            raise ValueError(f"admin-{number}.json: shard ID {shard!r} is not an integer 1 to {ADMIN_SHARDS}")
        reports[number] = data
    # A copy of one shard under the name of another is a duplicate, not a missing shard: name it as such.
    claimed = Counter(data["shard"] for data in reports.values())
    duplicates = sorted(number for number, count in claimed.items() if count > 1)
    if duplicates:
        raise ValueError(f"Admin shard {duplicates[0]} is reported more than once")
    # Six files with IDs 1 to 6 and none twice: every shard is there; each must be in the file of its own number.
    for number, data in reports.items():
        if data["shard"] != number:
            raise ValueError(f"admin-{number}.json holds the report of Admin shard {data['shard']}")
    if architecture is None:
        architecture = reports[1].get("architecture")
        if architecture not in RELEASE_ARCHITECTURES:
            raise ValueError("Admin shard 1 names no release architecture")
    args = argparse.Namespace(candidate_commit=candidate_commit, candidate_image=candidate_image)
    total = 0
    shards = []
    for number, modules in enumerate(partitions, 1):
        data = reports[number]
        # Identity first: a shard of another candidate is refused as such, whatever its result.
        if data.get("candidate_commit") != candidate_commit or data.get("candidate_image") != candidate_image:
            raise ValueError(f"Admin shard {number} is not a report of the given candidate commit and image index")
        if data.get("architecture") != architecture:
            raise ValueError(f"Admin shard {number} did not run on {architecture}")
        counts = data.get("counts")
        passed = counts.get("passed") if isinstance(counts, dict) else None
        if (type(passed) is not int or passed <= 0 or any(type(value) is not int for value in counts.values())
                or counts.keys() - {"passed", *BLOCKING_COUNTS}
                or any(counts.get(key, 0) != 0 for key in BLOCKING_COUNTS)):
            raise ValueError(f"Admin shard {number} must pass every selected test")
        expected_report = engine_report(args, "admin", counts, [], True, architecture)
        if data != {**expected_report, "shard": number, "modules": modules}:
            raise ValueError(f"Admin shard {number} report does not match the expected run and modules")
        shards.append(shard_entry(data, number))
        total += passed
    report = engine_report(args, "admin", {"passed": total}, [], True, architecture)
    report["admin_shards"] = shards
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify the coverage of the six Admin shard reports and write the "
                                                 "signed Admin engine report acceptance-engine-<architecture>-admin.json")
    parser.add_argument("shards", type=Path, help="directory that holds exactly admin-1.json to admin-%d.json" % ADMIN_SHARDS)
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--candidate-image", required=True, help="image index digest sha256:... of the candidate")
    parser.add_argument("--architecture", default="amd64", help="architecture that ran the shards (default amd64)")
    parser.add_argument("--output-dir", type=Path, required=True, help="directory for the acceptance report")
    args = parser.parse_args(argv)
    try:
        if args.architecture not in SIGNED_ARCHITECTURES:
            raise ValueError(f"no signed engine row for architecture {args.architecture!r}; "
                             f"signed: {', '.join(SIGNED_ARCHITECTURES)}")
        report = merge(args.shards, args.candidate_commit, args.candidate_image, args.architecture)
        output = args.output_dir / report_name(args.architecture)
        # Never replace an existing report: a second merge is a new collection, not an update of a signed file.
        with open(output, "x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ShardError) as error:
        print(f"Admin engine reports: {error}", file=sys.stderr)
        print("merge_admin_reports=FAIL")
        return 1
    print(f"{output.name}: {report['counts']['passed']} passed in {ADMIN_SHARDS} shards")
    print("merge_admin_reports=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
