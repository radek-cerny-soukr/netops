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


def receipt(commit, image, run, targets, completed, *, rehearsal=True):
    if tuple(name for name, body in completed) != gate.TRANSFER_STEPS:
        raise ValueError("incomplete or unordered transfer")

    def record(kind, name, body):
        if not body.strip():
            raise ValueError("empty transcript")
        log = f"{kind} {name} {run} {targets}\n{body}"
        return dict(check=name, status="PASS", rc=0, log=log, log_sha256=digest(log))

    checks = [record("step", name, body) for name, body in completed]
    logs = {item["check"]: item["log"] for item in checks}
    details = {
        "source-instance": "\n".join(logs[k] for k in ("source", "export")),
        "target-instance": "\n".join(logs[k] for k in ("import", "enroll", "roles", "restore", "artifacts")),
        "start1": logs["start1"], "start2": logs["start2"],
        "steps": "\n".join(f"{c['check']} rc={c['rc']} {c['status']}" for c in checks),
        "results": "\n".join(c["log_sha256"] for c in checks),
    }
    protocols = [record("protocol", name, details[name]) for name in gate.TRANSFER_PROTOCOLS]
    version, revision, source = gate.TRANSFER_SOURCE
    fields = [version, revision, source, gate.TRANSFER_VERSION, commit, image, run, targets]
    protocol = digest("\n".join(fields + [c["log_sha256"] for c in checks + protocols]))
    return dict(schema="netops-acceptance-transfer/1", version=gate.TRANSFER_VERSION, rehearsal=rehearsal,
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


def images(candidate, commit, acceptance):
    archive = HERE.parent / "tests/fixtures/release-1.0.22/netops-1.0.22-manifest.json"
    manifest = json.loads(archive.read_text())
    image = manifest["image"]
    if (manifest["version"], manifest["source"]["commit"],
            image["name"] + "@" + image["index_digest"]) != gate.TRANSFER_SOURCE:
        raise ValueError("unverified bridge")
    source = image["name"] + "@" + image["platforms"]["amd64"]["digest"]
    info, = json.loads(docker("image", "inspect", "--", candidate))
    labels = info["Config"]["Labels"] or {}
    if (info["Architecture"] != "amd64" or info["Os"] != "linux" or
            labels.get("org.opencontainers.image.revision") != commit or
            labels.get("org.opencontainers.image.version") != gate.TRANSFER_VERSION):
        raise ValueError("candidate identity mismatch")
    # Execute by immutable local ID. Only a pinned registry reference can identify a P7 image.
    identity = info["Id"]
    if acceptance:
        repository, _, identity = candidate.partition("@")
        if (repository != image["name"] or not gate.DIGEST.fullmatch(identity)
                or candidate not in (info.get("RepoDigests") or [])):
            raise ValueError("unverified candidate digest")
    return source, info["Id"], identity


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
    source, candidate, identity = images(args.image, args.commit, args.acceptance)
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
                "-e", f"NETOPS_STATE_DIR=/scratch/{side}", "-e", f"NETOPS_STATE_KEY_DIR=/scratch/{side}-keys",
                "-e", "NETOPS_RUNTIME_DIR=/pytmp/runtime", "-e", "NETOPS_SERVER_NAME=test.example.invalid",
                "-e", "NETOPS_BIND_IP=127.0.0.1", "-e", "NETOPS_PORT=8443",
                "--entrypoint", "python", source if old else candidate, "-B", "/fixture.py", step, run)
            active = None
            match = re.fullmatch(f"{step} {run} ([0-9a-f]{{64}}) (.+)", result)
            if not match or (targets is not None and match[1] != targets):
                raise ValueError("fixture identity mismatch")
            targets = match[1]
            version = gate.TRANSFER_SOURCE[0] if old else gate.TRANSFER_VERSION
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
    return receipt(args.commit, identity, run, targets, completed, rehearsal=not args.acceptance)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prefix", default="netops-transfer")
    parser.add_argument("--acceptance", action="store_true", help="require --image pinned by candidate index digest")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.commit) or not re.fullmatch("[a-z0-9][a-z0-9-]*", args.prefix):
        parser.error("invalid revision or prefix")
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
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Docker diagnostics and the private instance data never enter a transcript.
        sys.exit(f"Transfer failed ({type(error).__name__}). No closed report.")
    finally:
        temporary.unlink(missing_ok=True)
    print("PASS rehearsal=" + str(report["rehearsal"]).lower(), report["run_id"], report["protocol_sha256"])


if __name__ == "__main__":
    main()
