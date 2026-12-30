#!/usr/bin/env python3
"""Exercise the published bridge and a revision-labelled candidate offline."""
import argparse
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE.parent), str(ROOT / "src"), str(ROOT / "components/netops-core/src")]
import report_gate as gate
from netops.redaction import redact

# Each docker run or docker exec call has a 90-second timeout.
DOCKER_TIMEOUT = 90


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def receipt(commit, image, run, targets, completed, *, rehearsal=True, pair=None):
    if tuple(name for name, body in completed) != gate.TRANSFER_STEPS:
        raise ValueError("incomplete or unordered transfer")

    def record(kind, name, body):
        if not body.strip():
            raise ValueError("empty transcript")
        log = f"{kind} {name} {run} {targets}\n{body}"
        return dict(check=name, status="PASS", rc=0, log=log, log_sha256=digest(log))

    checks = [record("step", name, body) for name, body in completed]
    pair = pair or gate.transfer_pair()
    gate.validate_transfer_measurements(completed, pair, run)
    details = gate.transfer_details(checks)
    protocols = [record("protocol", name, details[name]) for name in gate.TRANSFER_PROTOCOLS]
    version, revision, source = pair.source
    fields = [version, revision, source, pair.target, commit, image, run, targets]
    protocol = digest("\n".join(fields + [c["log_sha256"] for c in checks + protocols]))
    return dict(schema="netops-acceptance-transfer/1", version=pair.target, rehearsal=rehearsal,
                from_version=version, from_commit=revision, from_image=source, candidate_commit=commit,
                candidate_image=image, run_id=run, targets_sha256=targets, protocol_sha256=protocol,
                overall="PASS", checks=checks, protocols=protocols)


def docker(*args):
    timeout = DOCKER_TIMEOUT if args[0] in ("run", "exec") else 15
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        if re.fullmatch(r"FAILED [A-Za-z]+(?: [0-9]+)*", result.stdout.strip()):
            print(result.stdout.strip(), file=sys.stderr)
        raise subprocess.CalledProcessError(result.returncode, "docker")
    return result.stdout.strip()


def images(candidate, commit, acceptance, pair):
    info, = json.loads(docker("image", "inspect", "--", candidate))
    labels = info["Config"]["Labels"] or {}
    if (info["Architecture"] != "amd64" or info["Os"] != "linux" or
            labels.get("org.opencontainers.image.revision") != commit or
            labels.get("org.opencontainers.image.version") != pair.target):
        raise ValueError("candidate identity mismatch")
    # Execute by immutable local ID. Only a pinned registry reference can identify a P7 image.
    identity = info["Id"]
    if acceptance:
        repository, _, identity = candidate.partition("@")
        if (repository != pair.source[2].split("@")[0] or not gate.DIGEST.fullmatch(identity)
                or candidate not in (info.get("RepoDigests") or [])):
            raise ValueError("unverified candidate digest")
    return pair.amd64, info["Id"], identity


def fixture_log(raw, version):
    metrics, _ = redact(json.loads(raw))
    # Only measured values, version and redaction markers may enter the public transcript.
    if (not isinstance(metrics, dict) or metrics.get("version") != version
            or type(metrics.get("elapsed_ms")) is not int or metrics["elapsed_ms"] < 0):
        raise ValueError("missing fixture measurements")
    for name, value in metrics.items():
        if (not re.fullmatch("[a-z_]+", name) or
                (name != "version" and type(value) not in (bool, int) and value != "[REDACTED]")):
            raise ValueError("unexpected fixture measurement")
    return json.dumps(metrics, sort_keys=True)


def run_fixture(args):
    run = secrets.token_hex(16)
    volume = f"{args.prefix}-{run}"
    pair = gate.transfer_pair()
    source, candidate, identity = images(args.image, args.commit, args.acceptance, pair)
    completed = []
    targets = None
    active = None

    def finish(step, body, started):
        completed.append((step, body))
        print(f"PASS {step} rc=0 elapsed_ms={round((time.monotonic() - started) * 1000)}", flush=True)

    try:
        docker("volume", "create", volume)
        for step in gate.TRANSFER_STEPS[:-1]:
            old = step in ("source", "export")
            side = "source" if old else "target"
            print(f"Running {step}", flush=True)
            started = time.monotonic()
            active = volume + "-" + step
            result = docker(
                "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network=none",
                "--name", active, "--read-only", "--security-opt=no-new-privileges",
                "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER",
                "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=SETPCAP", "--user=0:0",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
                "--tmpfs", "/pytmp:rw,nosuid,nodev,size=2g,mode=1777", "-e", "TMPDIR=/pytmp", "-e", "HOME=/tmp",
                "-v", volume + ":/scratch", "-v", f"{ROOT}/tests:/tests:ro",
                "-v", f"{ROOT}/components/netops-admin/tests:/admin-tests:ro",
                "-v", f"{HERE}/transfer_fixture.py:/fixture.py:ro", "-e", "PYTHONPATH=/tests:/admin-tests",
                "-e", f"NETOPS_SOURCE_VERSION={pair.source[0]}", "-e", f"NETOPS_TARGET_VERSION={pair.target}",
                "-e", f"NETOPS_STATE_DIR=/scratch/{side}", "-e", f"NETOPS_STATE_KEY_DIR=/scratch/{side}-keys",
                "-e", "NETOPS_RUNTIME_DIR=/pytmp/runtime", "-e", "NETOPS_SERVER_NAME=test.example.invalid",
                "-e", "NETOPS_BIND_IP=127.0.0.1", "-e", "NETOPS_PORT=8443",
                "--entrypoint", "python", source if old else candidate, "-B", "/fixture.py", step, run)
            active = None
            match = re.fullmatch(f"{step} {run} ([0-9a-f]{{64}}) (.+)", result)
            if not match or (targets is not None and match[1] != targets):
                raise ValueError("fixture identity mismatch")
            targets = match[1]
            version = pair.source[0] if old else pair.target
            finish(step, fixture_log(match[2], version), started)
    finally:
        if active:
            # Killing the client does not stop the container. --rm may already have removed it.
            with suppress(subprocess.SubprocessError, OSError):
                docker("rm", "-f", active)
        started = time.monotonic()
        removed = docker("volume", "rm", volume)
    if removed != volume:
        raise ValueError("unexpected volume removal")
    # Keep the run-specific part of Docker's reply without publishing the operator's prefix.
    finish("cleanup", json.dumps({"removed_volume": removed.removeprefix(args.prefix + "-")}), started)
    return receipt(args.commit, identity, run, targets, completed, rehearsal=not args.acceptance, pair=pair)


# --xt-source: a non-empty 1.0.24 state with Extreme targets (plan 6.3), exported by the 1.0.24 image with the tests
# of its own tree (a git worktree of the release commit), imported by the candidate into an empty volume and
# checked. A rehearsal only: it closes no acceptance report.
XT_STEPS = ("xt-source", "xt-export", "xt-import", "xt-start", "xt-admin")
XT_UNKNOWN_STEPS = ("xt-source", "xt-export-unknown", "xt-import-unknown")
XT_CISCO = {"cisco": "cisco_ios", "cisco-xe": "cisco_xe", "cisco-nxos": "cisco_nxos"}
# The Admin devices of the fixture, of which xt-source enrolls two, and the VLAN that xt-admin creates.
XT_PENDING = [["cisco", "ios"], ["cisco-nxos", "nxos"], ["cisco-xe", "iosxe"],
              ["edge", "fortios"], ["exos-pending", "fabric_engine"], ["switch-engine", "exos"]]
XT_ENROLLED = 2
XT_VLAN = "3999"
XT_SUMMARY_LINE = "Imported NetOps export: "


def xt_image(image, revision, version):
    info, = json.loads(docker("image", "inspect", "--", image))
    labels = info["Config"]["Labels"] or {}
    if (info["Architecture"] != "amd64" or info["Os"] != "linux"
            or labels.get("org.opencontainers.image.revision") != revision
            or labels.get("org.opencontainers.image.version") != version):
        raise ValueError("image identity mismatch")
    return info["Id"]


def xt_values(raw, version):
    """Measured values of one step: names, numbers, flags, platform IDs and the masked import summary."""
    values, _ = redact(json.loads(raw))
    if not isinstance(values, dict) or not all(re.fullmatch("[a-z_]+", name) for name in values):
        raise ValueError("unexpected xt measurement")
    if values.get("version") != version:
        raise ValueError("fixture version mismatch")
    return values


def xt_public(values):
    """Keep the original name lists in the transcript and report after measuring pairs."""
    public = {key: value for key, value in values.items() if key != "summary"}
    for field in ("added_profiles", "removed_profiles", "pending_enrollments"):
        rows = public.get(field)
        if isinstance(rows, list):
            if not all(isinstance(row, list) and len(row) == 2 and all(isinstance(v, str) for v in row)
                       for row in rows):
                raise ValueError("unexpected xt measurement")
            public[field] = [name if field == "pending_enrollments" else name.removesuffix(".json")
                             for name, _ in rows]
    return public


def declared_profiles(source, target):
    """Expected fingerprints for the pair of trees used in this rehearsal."""
    import api_changes
    import enrollment_diff

    return enrollment_diff.declared(ROOT / api_changes.declaration_path(source, target), pair=(source, target))


def tree_profiles(tree):
    import enrollment_diff

    return enrollment_diff.profile_count(enrollment_diff.Tree(tree))


def tree_version(tree):
    match = re.search(r'(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', (tree / "pyproject.toml").read_text(encoding="utf-8"))
    if not match:
        raise ValueError("no release version in the tree")
    return match[1]


def xt_verdict(results, unknown, declared, profiles):
    """The checks of plan 6.3 on the measured values; an empty list is PASS. profiles: the number of Admin profiles
    in the source and the target tree."""
    found = []
    source, export = results["xt-source"], results["xt-export-unknown" if unknown else "xt-export"]
    if source.get("admin_devices") != len(XT_PENDING) or source.get("enrolled") != XT_ENROLLED:
        found.append("source state not measured")
    if type(export.get("export_bytes")) is not int or export["export_bytes"] <= 0:
        found.append("export not measured")
    if unknown:
        step = results["xt-import-unknown"]
        if step["import_rc"] != 2 or step["written_files"] != 0:
            found.append("unknown platform ID not refused")
        return found
    imported, admin = results["xt-import"], results["xt-admin"]
    # Without a matching import summary the list is empty, which must not pass for an empty declaration.
    headings = sum(line.startswith(XT_SUMMARY_LINE) for line in imported.get("summary", []))
    if not headings:
        found.append("import summary not found")
    elif headings > 1:
        found.append("duplicate import summary")
    changed = [name for name, pair in declared.items() if None not in pair]
    if imported["changed_profiles"] != changed or imported.get("summary_matches", True) is not True:
        found.append("changed fingerprints differ from the declaration")
    added, removed = imported.get("added_profiles"), imported.get("removed_profiles")
    if not isinstance(added, list) or not isinstance(removed, list):
        found.append("added and removed profiles not measured")
    elif (added != [[name, new] for name, (old, new) in declared.items() if old is None]
          or removed != [[name, old] for name, (old, new) in declared.items() if new is None]):
        found.append("added or removed fingerprints differ from the declaration")
    if not all(profiles) or (imported.get("source_profiles"), imported.get("target_profiles")) != tuple(profiles):
        found.append("number of measured profiles differs from the trees")
    if imported["import_rc"] != 0 or sorted(imported["pending_enrollments"]) != XT_PENDING:
        names = ", ".join(name for name, _ in XT_PENDING)
        found.append(f"pending enrollments after one import are not exactly {names}")
    helper, auditor = imported["helper_platforms"], imported["auditor_platforms"]
    for role, inventory in (("Helper", helper), ("Auditor", auditor)):
        for name, platform in XT_CISCO.items():
            if inventory.get(name) != platform:
                found.append(f"{role} device {name} missing or wrong platform after import")
    if (helper.get("switch-engine") != "exos" or auditor.get("fabric-engine") != "fabric_engine"
            or imported["auditor_catalog"] != "fabric_engine"):
        found.append("platform aliases not mapped to canonical IDs")
    if (admin["write_refused"] != ["enrollment_required"] or admin["writes_before_enrollment"] != 0
            or admin["enrollment_check"] != ["missing"] or admin["enrollment"] != "valid"
            or admin["write_after_enrollment"] != "confirmed"):
        found.append("Admin write not refused until the manual enrollment")
    if str(admin["vlan"]) != XT_VLAN:
        found.append(f"VLAN {XT_VLAN} not written after the enrollment")
    if (admin["identity_platform"] != "exos" or admin["identity_firmware"] is not True
            or admin["support_platforms"] != ["Switch Engine"]):
        found.append("identity or support status")
    if results["xt-start"]["instance_starts"] != 1 or results["xt-start"]["helper_events"] < 2:
        found.append("start or Helper read")
    return found


def run_xt(args):
    tree = Path(args.xt_tree).resolve()
    revision = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True, timeout=15).stdout.strip()
    old_version, new_version = tree_version(tree), tree_version(ROOT)
    source = xt_image(args.xt_source, revision, old_version)
    candidate = xt_image(args.image, args.commit, new_version)
    declared = declared_profiles(old_version, new_version)
    profiles = tree_profiles(tree), tree_profiles(ROOT)
    steps = XT_UNKNOWN_STEPS if args.xt_unknown else XT_STEPS
    run = secrets.token_hex(16)
    volume = f"{args.prefix}-{run}"
    results = {}
    active = None
    try:
        docker("volume", "create", volume)
        for step in steps:
            old = step == "xt-source" or step.startswith("xt-export")
            root, side = (tree, "source") if old else (ROOT, "target")
            started = time.monotonic()
            active = volume + "-" + step
            result = docker(
                "run", "--rm", "--pull=never", "--platform=linux/amd64", "--network=none",
                "--name", active, "--read-only", "--security-opt=no-new-privileges",
                "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER",
                "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=SETPCAP", "--user=0:0",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
                "--tmpfs", "/pytmp:rw,nosuid,nodev,size=2g,mode=1777", "-e", "TMPDIR=/pytmp", "-e", "HOME=/tmp",
                "-v", volume + ":/scratch", "-v", f"{root}/tests:/tests:ro",
                "-v", f"{root}/components/netops-admin/tests:/admin-tests:ro",
                "-v", f"{HERE}/transfer_fixture.py:/fixture.py:ro", "-e", "PYTHONPATH=/tests:/admin-tests",
                "-e", f"NETOPS_STATE_DIR=/scratch/{side}", "-e", f"NETOPS_STATE_KEY_DIR=/scratch/{side}-keys",
                "-e", "NETOPS_RUNTIME_DIR=/pytmp/runtime", "-e", "NETOPS_SERVER_NAME=test.example.invalid",
                "-e", "NETOPS_BIND_IP=127.0.0.1", "-e", "NETOPS_PORT=8443",
                "--entrypoint", "python", source if old else candidate, "-B", "/fixture.py", step, run)
            active = None
            match = re.fullmatch(f"{step} {run} (.+)", result)
            if not match:
                raise ValueError("fixture identity mismatch")
            results[step] = xt_values(match[1], old_version if old else new_version)
            print(f"PASS {step} rc=0 elapsed_ms={round((time.monotonic() - started) * 1000)} "
                  + json.dumps(xt_public(results[step]), sort_keys=True), flush=True)
    finally:
        if active:
            with suppress(subprocess.SubprocessError, OSError):
                docker("rm", "-f", active)
        removed = docker("volume", "rm", volume)
    if removed != volume:
        raise ValueError("unexpected volume removal")
    found = xt_verdict(results, args.xt_unknown, declared, profiles)
    for step, key, label in (("xt-import", "summary", "import summary"), ("xt-import-unknown", "refusal", "refusal")):
        for line in results.get(step, {}).pop(key, []):
            print(f"{label}: {line}")
    # The closed report keeps measured values only; file names lose their suffix (the public text rules of the
    # report gate read a dotted word as a host name). The masked summary is in the transcript above.
    if "xt-import" in results:
        imported = results["xt-import"] = xt_public(results["xt-import"])
        imported["changed_profiles"] = [name.removesuffix(".json") for name in imported["changed_profiles"]]
    return dict(schema="netops-xt-transfer-rehearsal/1", rehearsal=True, unknown_platform_id=args.xt_unknown,
                from_commit=revision, from_image=source, candidate_commit=args.commit, candidate_image=candidate,
                run_id=run, declared_fingerprints=len(declared), steps=results,
                overall="FAIL" if found else "PASS", findings=found)


def main_xt(args):
    if args.acceptance:
        sys.exit("--xt-source is a rehearsal; it cannot close an acceptance report")
    try:
        args.output.mkdir(mode=0o700)
    except FileExistsError:
        sys.exit("use a new output directory for each run")
    name = "xt-unknown-transfer-rehearsal.json" if args.xt_unknown else "xt-transfer-rehearsal.json"
    temporary = args.output / "pending.json"
    try:
        report = run_xt(args)
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        private = gate.check_file(str(temporary), gate.privacy_rules(), set())
        if private:
            raise ValueError("private data: " + ", ".join(sorted(private)))
        temporary.rename(args.output / name)
    except ValueError as error:
        # Only the fixed texts of this script and the report gate categories; never a value of the instance.
        sys.exit(f"XT transfer rehearsal failed (ValueError: {error}).")
    except (OSError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"XT transfer rehearsal failed ({type(error).__name__}).")
    finally:
        temporary.unlink(missing_ok=True)
    print(f"{report['overall']} xt rehearsal unknown_platform_id={str(args.xt_unknown).lower()} run={report['run_id']} "
          f"declared_fingerprints={report['declared_fingerprints']}"
          + "".join("; " + item for item in report["findings"]))
    if report["overall"] != "PASS":
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prefix", default="netops-transfer")
    parser.add_argument("--acceptance", action="store_true", help="require --image pinned by candidate index digest")
    parser.add_argument("--xt-source", metavar="IMAGE",
                        help="rehearse the Extreme state: the image of the preceding release (its revision label is "
                             "the commit checked out in --xt-tree) exports, --image imports")
    parser.add_argument("--xt-tree", type=Path, metavar="DIR",
                        help="git worktree of the preceding release; its tests run in the --xt-source image")
    parser.add_argument("--xt-unknown", action="store_true",
                        help="with --xt-source: one platform ID outside the table; the import must refuse it")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.commit) or not re.fullmatch("[a-z0-9][a-z0-9-]*", args.prefix):
        parser.error("invalid revision or prefix")
    if (args.xt_source is None) != (args.xt_tree is None) or (args.xt_unknown and args.xt_source is None):
        parser.error("--xt-source and --xt-tree go together; --xt-unknown needs them")
    if args.xt_source is not None:
        return main_xt(args)
    try:
        args.output.mkdir(mode=0o700)
    except FileExistsError:
        parser.error("use a new output directory for each run")
    temporary = args.output / "pending.json"
    try:
        report = run_fixture(args)
        temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if gate.check_file(str(temporary), gate.privacy_rules(), set()):
            raise ValueError("private data")
        temporary.rename(args.output / "acceptance-transfer-amd64.json")
    except gate.TransferMeasurementError as error:
        sys.exit(f"Transfer failed (ValueError): {error}. No closed report.")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Docker diagnostics and the private instance data never enter a transcript.
        sys.exit(f"Transfer failed ({type(error).__name__}). No closed report.")
    finally:
        temporary.unlink(missing_ok=True)
    print("PASS rehearsal=" + str(report["rehearsal"]).lower(), report["run_id"], report["protocol_sha256"])


if __name__ == "__main__":
    main()
