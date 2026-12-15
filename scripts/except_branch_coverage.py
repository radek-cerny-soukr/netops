#!/usr/bin/env python3
"""Gate on the coverage of the except branches of the modules that keep security state.

Runs the test suite of one component under coverage.py with branch measurement and reports,
per module, every `except` handler and every `else:` of a `try` statement: how many there
are, how many the suite entered and the lines of those it never entered. A handler counts
as entered when the first statement of its body ran. The run fails when the coverage of a
module or of the component falls below the floor recorded in except_branch_coverage.json,
so a change can never lower it; --min overrides the component floor, --report-only prints
without judging and --write-baseline records the measured floors. --jobs N (or
NETOPS_EXCEPT_COVERAGE_JOBS) runs the test modules of a component in N pytest processes under
the same coverage configuration, each with its own TMPDIR and HOME, and combines their data;
the default of one process runs the suite in a single pytest session. When the suite fails,
the failed tests of all processes are printed. Recording floors requires a zero exit
status from every pytest process. Saved data alone cannot prove those statuses.

For a release, retain the .coverage.* files from successful full runs in
DIR/<component>/ (for example DIR/netops-core/), with source paths as measured.
Run python3 -B scripts/except_branch_coverage.py --check-coverage-dir DIR --json branches.json
to check all recorded module and component floors without running pytest or updating
the baseline. A component name limits the check to that component. The tables go to
stdout. Exit 0 means all checks passed, 1 means missing data or failed checks, and
2 indicates invalid arguments or missing coverage.py.
"""

from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
# The engine runner and its sibling imports live outside the scripts directory.
sys.path.insert(0, str(ROOT / "release"))
try:
    from engine_regression import engine_test_modules as _test_modules
finally:
    sys.path.pop(0)

BASELINE = Path(__file__).with_suffix(".json")
MODULES = {
    "netops-auditor": ("netops_auditor/collect.py", "netops_auditor/store.py", "netops_auditor/cli.py"),
    "netops-admin": ("netops_admin/execute.py", "netops_admin/notify.py", "netops_admin/state.py", "netops_admin/audit.py"),
    "netops-helper": ("netops_helper/proxy.py", "netops_helper/engine.py"),
    "netops-core": ("netops_core/audit.py", "netops_core/ssh.py", "netops_core/session.py"),
}
PYTEST = ("-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider")
SUMMARY_LINES = 60
JOBS_ENVIRONMENT = "NETOPS_EXCEPT_COVERAGE_JOBS"
# Test modules that start subprocesses under a fixed timeout which a parallel measurement can
# exceed: they run after the other modules of their component, one at a time.
ALONE = {
    "netops-helper": ("tests/test_cli_closed_output.py", "tests/test_proxy_contracts.py"),
    "netops-admin": ("tests/test_malformed_inputs.py",),
}


@dataclass
class Branch:
    kind: str
    line: int
    body: tuple[int, ...]


@dataclass
class ModuleResult:
    module: str
    branches: list[Branch]
    covered: list[Branch] = field(default_factory=list)
    missed: list[Branch] = field(default_factory=list)
    excluded: list[Branch] = field(default_factory=list)

    @property
    def counted(self) -> int:
        return len(self.covered) + len(self.missed)

    @property
    def percent(self) -> float:
        return 100.0 * len(self.covered) / self.counted if self.counted else 100.0


def _body_lines(statements: list[ast.stmt]) -> tuple[int, ...]:
    return tuple(statement.lineno for statement in statements)


def branches_of(source: str) -> list[Branch]:
    found: list[Branch] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.Try, ast.TryStar)):
            for handler in node.handlers:
                found.append(Branch("except", handler.lineno, _body_lines(handler.body)))
            if node.orelse:
                found.append(Branch("else", node.orelse[0].lineno, _body_lines(node.orelse)))
    return sorted(found, key=lambda branch: (branch.line, branch.kind))


def _coverage_config(directory: Path, source: Path) -> Path:
    import coverage

    lines = ["[run]", "branch = True", "parallel = True", "source =", "    %s" % source]
    if tuple(int(part) for part in coverage.__version__.split(".")[:2]) >= (7, 10):
        lines.append("patch = subprocess")
    rc = directory / "coveragerc"
    rc.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rc


def read_parallel_data(component: str, directories: list[Path], data: Path) -> list[ModuleResult]:
    import coverage

    component_root = ROOT / "components" / component
    measured = coverage.Coverage(config_file=False, data_file=str(data))
    measured.combine(data_paths=[str(path) for path in directories], keep=True, strict=True)
    measured_files = measured.get_data().measured_files()
    results = []
    for relative in MODULES[component]:
        path = component_root / "src" / relative
        if str(path) not in measured_files:
            raise coverage.exceptions.NoDataError("no measurements for %s" % relative)
        result = ModuleResult(relative, branches_of(path.read_text(encoding="utf-8")))
        _, statements, _, missing, _ = measured.analysis2(str(path))
        executed = set(statements) - set(missing)
        for branch in result.branches:
            lines = [line for line in branch.body if line in statements]
            if not lines:
                result.excluded.append(branch)
            elif lines[0] in executed:
                result.covered.append(branch)
            else:
                result.missed.append(branch)
        results.append(result)
    return results


def failed_tests(output: str) -> list[str]:
    """The FAILED and ERROR lines of the short test summary of pytest."""
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if "short test summary info" in line:
            return [entry for entry in lines[index + 1:] if entry.startswith(("FAILED ", "ERROR "))]
    return []


def _combined_status(statuses: list[int]) -> int:
    failed = [status for status in statuses if status not in (0, 5)]
    if failed:
        return 1 if 1 in failed else failed[0]
    return 0 if statuses and all(status == 0 for status in statuses) else 5


def _run_module(module: str, command: list[str], component_root: Path, environment: dict,
                logs: Path, temporary: Path) -> tuple[str, int]:
    # A short private directory: sockets below TMPDIR must fit the AF_UNIX path limit, and
    # HOME must not lie inside TMPDIR.
    private = Path(tempfile.mkdtemp(prefix="x", dir=temporary))
    try:
        for name in ("t", "h"):
            (private / name).mkdir()
        log = (logs / module).with_suffix(".log")
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("w", encoding="utf-8") as output:
            completed = subprocess.run(
                [*command, "--basetemp", str(private / "p"), module], cwd=component_root,
                env=dict(environment, TMPDIR=str(private / "t"), HOME=str(private / "h")),
                stdout=output, stderr=subprocess.STDOUT, check=False,
            )
        return module, completed.returncode
    finally:
        shutil.rmtree(private, ignore_errors=True)


def _run_parallel(component: str, command: list[str], component_root: Path, environment: dict,
                  workspace: Path, jobs: int, log) -> tuple[int, list[str]]:
    """Each test module in its own pytest process, `jobs` at a time; returns the status and the failures."""
    logs = workspace / "logs"
    logs.mkdir()
    temporary = Path(tempfile.gettempdir())
    modules = _test_modules(component_root)
    alone = [module for module in ALONE.get(component, ()) if module in modules]
    pooled = sorted((module for module in modules if module not in alone),
                    key=lambda module: (-(component_root / module).stat().st_size, module))
    statuses: dict[str, int] = {}
    started = time.monotonic()

    def done(module: str, status: int) -> None:
        statuses[module] = status
        print("except_branch_coverage: %s: [%d/%d] %s pytest exit %d (%d s)" % (
            component, len(statuses), len(modules), module, status, time.monotonic() - started),
            file=sys.stderr, flush=True)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(_run_module, module, command, component_root, environment, logs, temporary)
                   for module in pooled]
        for future in as_completed(futures):
            done(*future.result())
    for module in alone:
        done(*_run_module(module, command, component_root, environment, logs, temporary))
    failures = []
    for module in modules:
        text = (logs / module).with_suffix(".log").read_text(encoding="utf-8", errors="replace")
        if log is not None:
            log.write("==> %s (pytest exit %d)\n%s\n" % (module, statuses[module], text))
        if statuses[module] != 0:
            failures.extend(failed_tests(text) or ["%s: pytest exit %d" % (module, statuses[module])])
    return _combined_status(list(statuses.values())), failures


def measure(component: str, pytest_args: list[str], log_path: Path | None, jobs: int = 1
            ) -> tuple[list[ModuleResult], int, list[str]]:
    import coverage

    component_root = ROOT / "components" / component
    package = component_root / "src" / MODULES[component][0].split("/", 1)[0]
    with tempfile.TemporaryDirectory(prefix="except-coverage-") as directory:
        workspace = Path(directory).resolve()
        data = workspace / ".coverage"
        rc = _coverage_config(workspace, package)
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", COVERAGE_RCFILE=str(rc), COVERAGE_FILE=str(data))
        command = [sys.executable, "-B", "-m", "coverage", "run", "--rcfile", str(rc), *PYTEST, *pytest_args]
        if jobs > 1:
            with open(log_path or os.devnull, "w", encoding="utf-8") as log:
                status, failures = _run_parallel(component, command, component_root, environment, workspace, jobs, log)
        else:
            output = log_path or workspace / "pytest.log"
            with open(output, "w", encoding="utf-8") as log:
                status = subprocess.run(command, cwd=component_root, env=environment, stdout=log,
                                        stderr=subprocess.STDOUT, check=False).returncode
            failures = []
            if status != 0:
                text = output.read_text(encoding="utf-8", errors="replace")
                failures = failed_tests(text) or text.splitlines()[-SUMMARY_LINES:]
        try:
            results = read_parallel_data(component, [workspace], data)
        except coverage.exceptions.NoDataError as error:
            raise coverage.exceptions.NoDataError("pytest exit %d: %s" % (status, error)) from error
        return results, status, failures


def _floor(value: float) -> int:
    return int(math.floor(value + 1e-9))


def _total(results: list[ModuleResult]) -> tuple[int, int]:
    return sum(len(result.covered) for result in results), sum(result.counted for result in results)


def render(component: str, results: list[ModuleResult]) -> str:
    rows = ["| component | module | except/else branches | covered | not covered | % | not covered (line:kind) |",
            "|---|---|---|---|---|---|---|"]
    for result in results:
        missed = ", ".join("%d:%s" % (branch.line, branch.kind) for branch in result.missed) or "-"
        rows.append("| %s | %s | %d | %d | %d | %.1f | %s |" % (
            component, result.module, result.counted, len(result.covered), len(result.missed), result.percent, missed))
    covered, counted = _total(results)
    rows.append("| %s | **total** | %d | %d | %d | %.1f | |" % (
        component, counted, covered, counted - covered, 100.0 * covered / counted if counted else 100.0))
    return "\n".join(rows)


def judge(component: str, results: list[ModuleResult], baseline: dict, minimum: float | None) -> list[str]:
    recorded = baseline.get("components", {}).get(component)
    if recorded is None:
        return ["no baseline recorded for %s; run with --write-baseline" % component]
    errors = []
    for result in results:
        floor = recorded["modules"].get(result.module, {}).get("min_percent")
        if floor is None:
            errors.append("no baseline recorded for %s" % result.module)
        elif result.percent + 1e-9 < floor:
            errors.append("%s: except-branch coverage %.1f%% fell below the recorded floor %d%%" % (
                result.module, result.percent, floor))
    covered, counted = _total(results)
    percent = 100.0 * covered / counted if counted else 100.0
    floor = recorded["min_percent"] if minimum is None else minimum
    if percent + 1e-9 < floor:
        errors.append("%s: except-branch coverage %.1f%% fell below the floor %s%%" % (component, percent, floor))
    return errors


def record(baseline: dict, component: str, results: list[ModuleResult]) -> None:
    covered, counted = _total(results)
    baseline.setdefault("components", {})[component] = {
        "branches": counted,
        "covered": covered,
        "min_percent": _floor(100.0 * covered / counted if counted else 100.0),
        "modules": {
            result.module: {
                "branches": result.counted,
                "branches_in_source": len(result.branches),
                "covered": len(result.covered),
                "min_percent": _floor(result.percent),
            }
            for result in results
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("components", nargs="*", default=sorted(MODULES), help="components to measure (default: all)")
    parser.add_argument("--min", type=float, default=None, help="component floor in percent (default: the recorded baseline)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--report-only", action="store_true", help="print the table, never fail on coverage")
    mode.add_argument("--write-baseline", action="store_true", help="record the measured floors in the baseline file")
    mode.add_argument("--check-coverage-dir", type=Path, metavar="DIR",
                      help="check recorded floors using DIR/<component>/.coverage.* without running pytest")
    parser.add_argument("--baseline", type=Path, default=BASELINE, help="baseline file (default: %(default)s)")
    parser.add_argument("--json", type=Path, help="also write the measured branches to this file")
    parser.add_argument("--log-dir", type=Path, help="keep the pytest output of each component here")
    parser.add_argument("--pytest-arg", action="append", default=[], help="extra argument for pytest (repeatable)")
    parser.add_argument("--coverage-data-dir", action="append", type=Path, default=[],
                        help="read .coverage.* from completed pytest shards for one component (repeatable)")
    parser.add_argument("--jobs", type=int, default=None,
                        help="pytest processes per component, one test module each (default: $%s or 1)"
                        % JOBS_ENVIRONMENT)
    arguments = parser.parse_args(argv)
    if arguments.jobs is None:
        try:
            arguments.jobs = int(os.environ.get(JOBS_ENVIRONMENT) or 1)
        except ValueError:
            parser.error("%s must be a whole number" % JOBS_ENVIRONMENT)
    if arguments.jobs < 1:
        parser.error("--jobs must be at least 1")
    try:
        import coverage
    except ImportError:
        print("except_branch_coverage=unavailable: coverage is not installed", file=sys.stderr)
        return 2
    unknown = sorted(set(arguments.components) - set(MODULES))
    if unknown:
        parser.error("unknown component: " + ", ".join(unknown))
    if arguments.coverage_data_dir and (len(arguments.components) != 1 or arguments.pytest_arg or arguments.log_dir):
        parser.error("--coverage-data-dir requires one component and cannot be combined with pytest arguments or logs")
    if arguments.coverage_data_dir and arguments.write_baseline:
        parser.error("--write-baseline requires a successful pytest run")
    if arguments.check_coverage_dir and (arguments.coverage_data_dir or arguments.pytest_arg or arguments.log_dir
                                         or arguments.min is not None or arguments.baseline != BASELINE):
        parser.error("--check-coverage-dir requires the recorded floors and data from its component directories")
    if arguments.json:
        for path in (BASELINE, arguments.baseline):
            if arguments.json.resolve() == path.resolve() or (
                path.exists() and arguments.json.exists() and arguments.json.samefile(path)
            ):
                parser.error("--json must not overwrite a baseline")
    baseline = json.loads(arguments.baseline.read_text(encoding="utf-8")) if arguments.baseline.exists() else {}
    errors: list[str] = []
    measured: dict[str, list[dict]] = {}
    for component in arguments.components:
        log_path = None
        if arguments.log_dir:
            arguments.log_dir.mkdir(parents=True, exist_ok=True)
            log_path = arguments.log_dir / ("except-coverage-%s.log" % component)
        failures: list[str] = []
        directories = arguments.coverage_data_dir
        if arguments.check_coverage_dir:
            directories = [arguments.check_coverage_dir / component]
        try:
            if directories:
                with tempfile.TemporaryDirectory(prefix="except-coverage-") as directory:
                    results = read_parallel_data(component, directories, Path(directory) / ".coverage")
                status = 0
            else:
                results, status, failures = measure(component, arguments.pytest_arg, log_path, arguments.jobs)
        except coverage.exceptions.CoverageException as error:
            paths = " in " + ", ".join(map(str, directories)) if directories else ""
            errors.append("%s: %s%s" % (component, error, paths))
            continue
        print(render(component, results))
        print()
        if status != 0:
            shown = failures[:SUMMARY_LINES]
            if len(failures) > len(shown):
                shown.append("... %d more" % (len(failures) - len(shown)))
            print("except_branch_coverage: %s: pytest exit %d, failed tests:\n%s" % (
                component, status, "\n".join("  " + line for line in shown) or "  (none reported)"), file=sys.stderr)
            if not arguments.report_only:
                errors.append("%s: the test suite failed under coverage (pytest exit %d)" % (component, status))
        measured[component] = [
            {"module": result.module,
             "covered": [[branch.line, branch.kind] for branch in result.covered],
             "missed": [[branch.line, branch.kind] for branch in result.missed],
             "excluded": [[branch.line, branch.kind] for branch in result.excluded]}
            for result in results
        ]
        if arguments.write_baseline:
            if status == 0:
                record(baseline, component, results)
        elif not arguments.report_only:
            errors.extend(judge(component, results, baseline, arguments.min))
    if arguments.write_baseline and not errors:
        baseline["description"] = (
            "Floors of scripts/except_branch_coverage.py: per component and module the number of except/else "
            "branches of a try statement (branches_in_source counts handlers without a measurable statement too), how many "
            "the test suite entered and the measured percentage rounded down; the gate fails below these floors."
        )
        arguments.baseline.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if arguments.json:
        arguments.json.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")
    for error in errors:
        print("except_branch_coverage: " + error, file=sys.stderr)
    print("except_branch_coverage=%s" % ("failed" if errors else "passed"))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
