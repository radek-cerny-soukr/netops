"""Record installed unittest cases in the image and reconcile a CI shard on the host.

The workflow feeds this file to python on stdin. Keep the image side standalone.
Only the host reads the shard plan, selects replacements and starts containers.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import sysconfig
import unittest


SOURCE = {
    "test_pseudonym_root_backup.PseudonymRootBackup.test_quickstart_blocks_are_the_ones_exercised":
        "the guide is not part of the installed tests",
    "test_redaction_secret_class_values.SecretClassValues.test_the_record_copy_is_current":
        "the product image holds tests/v1 without components/",
}
PROBE = "test_container_probe.ContainerProbe.test_probe_definitions"
BOOTSTRAP = "requires the container bootstrap capabilities"
BOUNDARY = "test_configure_exception_boundary.DemotedStateCommands."
ISOLATED = {
    "test_admin_running_enrollment.AdminRunningEnrollment.test_running_enroll_uses_the_real_target_and_gateway_audit_locks":
        "requires the isolated root test container started as PID 1 with a serve argument",
    "test_capture_operator.CaptureOperator.test_existing_gateway_lock_is_reused_after_privilege_drop": BOOTSTRAP,
    "test_configure_exception_boundary.ConfigureExceptionBoundary.test_delegation_validator_refusal_keeps_the_operator_preflight":
        BOOTSTRAP,
    BOUNDARY + "test_default_ca_export_runs_as_gateway": BOOTSTRAP,
    BOUNDARY + "test_private_operator_files_give_actionable_access_errors": BOOTSTRAP,
    BOUNDARY + "test_gateway_reads_and_rotates_sealed_token_after_demotion": BOOTSTRAP,
    BOUNDARY + "test_gateway_refuses_cached_key_after_master_is_removed": BOOTSTRAP,
    BOUNDARY + "test_delegation_opens_immutable_sealed_profile_after_demotion": BOOTSTRAP,
}
REASONS = {**SOURCE, PROBE: "Packaging files are not included in the installed tests", **ISOLATED}
PREFIX = "NETOPS-UNIT "


def module_name(unit):
    match = re.fullmatch(r"(test\w*)(?:@(0|[1-9][0-9]*)of([1-9][0-9]*))?", unit, re.ASCII)
    if not match:
        raise ValueError("invalid test unit")
    module, part, parts = match.groups()
    if (part, parts) != (os.getenv("NETOPS_TEST_PART"), os.getenv("NETOPS_TEST_PARTS")) or (
            part is not None and int(part) >= int(parts)):
        raise ValueError(f"{unit}: test part differs from the environment or is out of range")
    return module


def architecture():
    return {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]


def identity():
    # The unprivileged stdin runner does not receive a Docker image ID. Compare
    # its installed tests and wheel RECORD with a fresh read from the pinned ID.
    digest = hashlib.sha256()
    tests = Path("/opt/netops/tests")
    library = Path(sysconfig.get_path("purelib"))
    for path in [*sorted(tests.rglob("*")), *sorted(library.glob("netops-*.dist-info/RECORD"))]:
        if path.is_file():
            digest.update(str(path).encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return [architecture(), digest.hexdigest()]


def cases(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from cases(test)
        else:
            yield test.id()


def emit(event):
    # Keep each record in one write on the verbose runner's stream. Docker
    # multiplexes stdout and stderr independently, even with shell redirection.
    sys.stderr.write("\n" + PREFIX + json.dumps(event) + "\n")
    sys.stderr.flush()


class Events(unittest.TextTestResult):
    def startTest(self, test):
        emit(["start", test.id()])
        super().startTest(test)

    def addSuccess(self, test):
        emit(["success", test.id()])
        super().addSuccess(test)

    def addSkip(self, test, reason):
        emit(["skip", test.id(), reason])
        super().addSkip(test, reason)

    def addFailure(self, test, err):
        emit(["failure", test.id()])
        super().addFailure(test, err)

    def addError(self, test, err):
        emit(["error", test.id()])
        super().addError(test, err)

    def addExpectedFailure(self, test, err):
        emit(["expected failure", test.id()])
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        emit(["unexpected success", test.id()])
        super().addUnexpectedSuccess(test)

    def stopTest(self, test):
        super().stopTest(test)
        emit(["stop", test.id()])


def run(unit, names, image=None):
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    plan = list(cases(suite))
    emit(["plan", unit, identity(), image, plan])
    result = unittest.TextTestRunner(verbosity=2, resultclass=Events).run(suite)
    ok = (plan and len(set(plan)) == len(plan) and result.wasSuccessful() and not result.expectedFailures
          and all(image is None and REASONS.get(test.id()) == reason for test, reason in result.skipped))
    code = 0 if ok else 1
    emit(["end", unit, "passed" if ok else "failed", code])
    return code


def check_log(path, unit, installed, image=None, expected=None):
    """Match the ordered lifecycle of each planned case, including exactly one outcome."""
    # A stdout fragment can precede a record on the same line, or arrive
    # after the final record. Reserve the marker anywhere on the line and
    # require the complete record written by emit(), including its newline.
    events = []
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        start = line.find(PREFIX.rstrip())
        if start >= 0:
            if not line.startswith(PREFIX, start) or not line.endswith("\n"):
                raise ValueError(f"{unit}: malformed event")
            payload = line[start + len(PREFIX):]
            events.append(json.loads(payload))
    if not events or not isinstance(events[0], list) or len(events[0]) != 5:
        raise ValueError(f"{unit}: missing or malformed plan")
    plan = events[0][-1]
    if (events[0][:4] != ["plan", unit, installed, image] or not isinstance(plan, list) or not plan
            or not all(isinstance(name, str) and name for name in plan) or len(set(plan)) != len(plan)
            or len(events) != 3 * len(plan) + 2):
        raise ValueError(f"{unit}: wrong image, empty, duplicate or incomplete plan")
    if expected is not None:
        if plan != expected:
            raise ValueError(f"{unit}: replacement IDs differ")
    elif any(not name.startswith(unit.partition("@")[0] + ".") for name in plan):
        raise ValueError(f"{unit}: foreign test ID")
    skipped = set()
    for index, name in enumerate(plan):
        pos = 1 + 3 * index
        start, outcome, stop = events[pos:pos + 3]
        if start != ["start", name] or stop != ["stop", name]:
            raise ValueError(f"{unit}: invalid start or stop for {name}")
        if outcome == ["success", name]:
            continue
        if expected is not None or name not in REASONS or outcome != ["skip", name, REASONS[name]]:
            raise ValueError(f"{unit}: missing or unacceptable result for {name}")
        skipped.add(name)
    end = ["end", unit, "passed", 0]
    if events[-1] != end or payload != json.dumps(end) + "\n":
        raise ValueError(f"{unit}: missing or unsuccessful final status")
    return len(plan), skipped


def image_command():
    return ["docker", "run", "-i", "--rm", "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m", "--memory", "2g", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", "51000:51000", "--entrypoint", "python"]


def inspect_image(image, program):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("expected an immutable Docker image ID")
    # Both workflows export ref for the shell workers that launch the original units.
    if os.getenv("ref", image) != image:
        raise ValueError("replacement image differs from the unit workers' image")
    info = subprocess.check_output(["docker", "image", "inspect", "-f", "{{.Id}} {{.Architecture}}", image], text=True)
    if info.split() != [image, architecture()]:
        raise ValueError("image ID or architecture mismatch")
    command = image_command() + [image, "-B", "-", "identity"]
    installed = json.loads(subprocess.check_output(command, input=program))
    if (not isinstance(installed, list) or len(installed) != 2 or installed[0] != architecture()
            or not re.fullmatch("[0-9a-f]{64}", installed[1])):
        raise ValueError("invalid installed image identity")
    return installed


def replace(args, installed, program, skipped):
    # Always select from the fixed lists. No command, argument or path comes from a log.
    source = ["test_installed_test_sources.InstalledSkipsRunInTheSource." + name.rsplit(".", 1)[1]
              for name in SOURCE if name in skipped]
    if PROBE in skipped:
        source.append(PROBE)
    isolated = [name for name in ISOLATED if name in skipped]
    for mode, names in (("source", source), ("serve", isolated)):
        if not names:
            continue
        if mode == "source":
            command = image_command() + [
                "--volume", f"{args.source.resolve()}:/repo:ro", "--workdir", "/repo/tests",
                args.image, "-B", "-", mode, args.image, *names]
        else:
            command = ["bash", str(args.isolated), args.image, "--exact", *names]
        log = args.logs / f"replacement-{mode}.log"
        with log.open("wb") as stream:
            result = subprocess.run(command, input=program if mode == "source" else b"",
                                    stdout=stream, stderr=subprocess.STDOUT)
        if result.returncode:
            raise ValueError(f"{mode}: replacement failed, see {log}")
        check_log(log, mode, installed, args.image, names)
    return len(source), len(isolated)


def reconcile(args):
    units = args.units.read_text(encoding="utf-8").splitlines()
    if not units or len(set(units)) != len(units) or not 1 <= args.shard <= args.shards:
        raise ValueError("empty, duplicate or invalid shard")
    tools = Path(__file__).resolve().parent
    planned = subprocess.check_output(
        [sys.executable, "-B", str(tools / "unit_shards.py"), "--tests", str(args.source / "tests/v1"),
         "--shard", str(args.shard), "--shards", str(args.shards)], text=True).splitlines()
    if sorted(units) != sorted(planned):
        raise ValueError("unit list differs from the selected shard")
    program = Path(__file__).read_bytes()
    installed = inspect_image(args.image, program)
    count = 0
    skipped = set()
    for unit in units:
        total, missing = check_log(args.logs / f"{unit}.log", unit, installed)
        if skipped & missing:
            raise ValueError("a replacement cannot cover multiple units")
        count += total
        skipped.update(missing)
    source, isolated = replace(args, installed, program, skipped)
    if len(skipped) != source + isolated:
        raise ValueError("incomplete replacements")
    print(f"shard {args.shard}/{args.shards}: {len(units)} units, {count} planned, {count} started, "
          f"{count - len(skipped)} passed, {len(skipped)} skipped, {source} source and {isolated} isolated "
          f"replacements, {count} completed ({args.image}, {installed[0]})")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("run").add_argument("unit")
    modes.add_parser("identity")
    for mode in ("source", "serve"):
        replacement = modes.add_parser(mode)
        replacement.add_argument("image")
        replacement.add_argument("names", nargs="+")
    host = modes.add_parser("reconcile")
    for option in ("units", "logs", "source", "isolated"):
        host.add_argument("--" + option, type=Path, required=True)
    host.add_argument("--image", required=True)
    for option in ("shard", "shards"):
        host.add_argument("--" + option, type=int, required=True)
    args = parser.parse_args()
    if args.mode == "run":
        return run(args.unit, [module_name(args.unit)])
    if args.mode == "identity":
        print(json.dumps(identity()))
        return 0
    if args.mode == "source":
        sys.path.append("v1")
    if args.mode == "serve" and (os.getpid() != 1 or os.geteuid() != 0 or not set(args.names) <= ISOLATED.keys()):
        raise ValueError("expected allowed isolated tests as root and PID 1")
    if args.mode in ("source", "serve"):
        return run(args.mode, args.names, args.image)
    return reconcile(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"unit completion failed: {error}")
