#!/usr/bin/env python3
"""Gate on the coverage of the except branches of the modules that keep security state.

Runs the test suite of one component under coverage.py with branch measurement and reports,
per module, every `except` handler and every `else:` of a `try` statement: how many there
are, how many the suite entered and the lines of those it never entered. A handler counts
as entered when the first statement of its body ran. The run fails when the coverage of a
module or of the component falls below the floor recorded in except_branch_coverage.json,
keeping the Core security-state floor separate from the additional disclosure and plugin
modules so neither group can dilute the other. Core also runs Helper and Admin, measuring
only plugins from Core during those suites. The Auditor suite also measures the SSH collection
that lives in Core (netops_core/ssh_collection.py) and the Auditor parts of the plugins. A joint
run reuses the Helper and Admin measurements.
--min overrides the component floor, --report-only prints
without judging and --write-baseline records the measured floors. --jobs N (or
NETOPS_EXCEPT_COVERAGE_JOBS) runs the test modules of a component in N pytest processes under
the same coverage configuration, each with its own TMPDIR and HOME, and combines their data;
the default of one process runs the suite in a single pytest session. When the suite fails,
the failed tests of all processes are printed. Recording floors requires a zero exit
status from every pytest process. Saved data alone cannot prove those statuses.

For a release, retain the .coverage.* files from successful full runs in
RAW/<component>/ (for example RAW/netops-core/), with source paths as measured.
Run python3 -B scripts/assemble_except_coverage.py RAW DIR to prepare a new DIR.
Saved runs read only the supplied directories. For --check-coverage-dir, retain
both Core shards and the Helper and Admin shards measured with Core source limited to
netops_core/plugins/ in DIR/netops-core/ under distinct file names. Keep the
Helper and Admin shards in DIR/netops-helper/ and DIR/netops-admin/ as well for their own
checks. With separate shard directories use netops-core --coverage-data-dir CORE
--coverage-data-dir HELPER --coverage-data-dir ADMIN. Omitting the Helper or Admin
contribution can undercount plugin coverage. Never include Helper or Admin measurements
of Core security-state or disclosure modules; the Fortinet dialog is a plugin file, so they count it too.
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
import difflib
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
# The modules that keep security state, with every file that took a part of them. A part without an except branch is
# listed as well, so that a later branch is measured. The Auditor lists the parts of its collector and commands that are
# in the plugins; the dialog of the Fortinet plugin came from netops_core/session.py and keeps the floor of that module.
SECURITY_MODULES = {
    "netops-auditor": (
        "netops_auditor/collect.py", "netops_auditor/collect_exec.py", "netops_core/plugins/cs/audit/family_cisco.py",
        "netops_core/plugins/ar/audit/family_eos.py", "netops_core/plugins/ju/audit/family_junos.py",
        "netops_auditor/store.py", "netops_auditor/cli.py", "netops_core/ssh_collection.py",
        "netops_core/plugins/xt/audit/exos_collect.py",
        "netops_core/plugins/ft/audit/cli_role.py", "netops_core/plugins/ft/audit/collect_role.py",
        "netops_core/plugins/ru/audit/cli_role.py", "netops_core/plugins/ru/audit/collect_role.py",
    ),
    "netops-admin": (
        "netops_admin/execute.py", "netops_admin/execute_adapters.py", "netops_admin/execute_apply.py",
        "netops_admin/execute_change.py", "netops_admin/execute_clear.py",
        "netops_admin/execute_compensating.py", "netops_admin/execute_fabric_engine.py",
        "netops_admin/execute_fabric_engine_ops.py", "netops_admin/execute_journal.py",
        "netops_admin/execute_prepare.py", "netops_admin/execute_preview.py", "netops_admin/execute_recover.py",
        "netops_core/plugins/ru/adapter/recover_ruckus.py",
        "netops_admin/execute_return.py", "netops_admin/execute_unblock.py", "netops_admin/execute_undo.py",
        "netops_admin/execute_values.py", "netops_admin/execute_wait.py", "netops_admin/engine_build.py",
        "netops_admin/engine_state.py", "netops_admin/engine_verify.py",
        "netops_core/plugins/ft/plan/operations_fortinet.py", "netops_core/plugins/xt/plan/state_extreme.py",
        "netops_core/plugins/xt/identity/exos_config.py", "netops_core/plugins/xt/identity/fabric_engine_config.py",
        "netops_core/plugins/xt/adapter/apply_extreme.py", "netops_core/plugins/xt/adapter/return_extreme.py",
        "netops_core/plugins/xt/adapter/exos_restore.py",
        "netops_core/plugins/cs/adapter/family_cisco_apply.py",
        "netops_core/plugins/cs/adapter/family_cisco_change.py", "netops_core/plugins/cs/adapter/family_cisco_clear.py",
        "netops_core/plugins/cs/adapter/family_cisco_dispatch.py", "netops_core/plugins/cs/adapter/family_cisco_prepare.py",
        "netops_core/plugins/cs/adapter/family_cisco_recover.py", "netops_core/plugins/cs/adapter/family_cisco_return.py",
        "netops_core/plugins/cs/adapter/family_cisco_undo.py",
        "netops_core/plugins/ar/adapter/family_eos_apply.py",
        "netops_core/plugins/ar/adapter/family_eos_change.py", "netops_core/plugins/ar/adapter/family_eos_clear.py",
        "netops_core/plugins/ar/adapter/family_eos_dispatch.py", "netops_core/plugins/ar/adapter/family_eos_prepare.py",
        "netops_core/plugins/ar/adapter/family_eos_recover.py", "netops_core/plugins/ar/adapter/family_eos_undo.py",
        "netops_core/plugins/ju/adapter/family_junos_apply.py", "netops_core/plugins/ju/adapter/family_junos_change.py",
        "netops_core/plugins/ju/adapter/family_junos_clear.py", "netops_core/plugins/ju/adapter/family_junos_dispatch.py",
        "netops_core/plugins/ju/adapter/family_junos_prepare.py", "netops_core/plugins/ju/adapter/family_junos_recover.py",
        "netops_core/plugins/ju/adapter/family_junos_return.py", "netops_core/plugins/ju/adapter/family_junos_undo.py",
        "netops_admin/notify.py", "netops_admin/state.py", "netops_admin/audit.py",
    ),
    "netops-helper": (
        "netops_helper/proxy.py", "netops_helper/engine.py", "netops_helper/engine_config.py",
        "netops_core/plugins/ar/read/hproxy.py", "netops_core/plugins/cs/read/proxy.py",
        "netops_core/plugins/ft/read/proxy_plan.py", "netops_core/plugins/ft/read/slots.py",
        "netops_core/plugins/ru/read/proxy_ruckus.py", "netops_core/plugins/xt/read/proxy_extreme.py",
        "netops_helper/engine_locate.py", "netops_helper/engine_overview.py", "netops_helper/engine_page.py",
        "netops_helper/engine_probes.py", "netops_helper/engine_tables.py", "netops_helper/engine_triage.py",
        "netops_core/plugins/cs/read/family_cisco_config.py", "netops_core/plugins/cs/read/family_cisco_engine.py",
        "netops_core/plugins/cs/read/family_cisco_locate.py", "netops_core/plugins/cs/read/family_cisco_page.py",
        "netops_core/plugins/cs/read/family_cisco_proxy.py", "netops_core/plugins/cs/read/family_cisco_tables.py",
        "netops_core/plugins/cs/read/family_cisco_transport.py", "netops_core/plugins/cs/read/family_cisco_triage.py",
        "netops_core/plugins/ar/read/family_eos_engine.py", "netops_core/plugins/ar/read/family_eos_page.py",
        "netops_core/plugins/ar/read/family_eos_proxy.py", "netops_core/plugins/ar/read/family_eos_tables.py",
        "netops_core/plugins/ar/read/family_eos_triage.py",
        "netops_core/plugins/xt/read/session_steps.py", "netops_core/plugins/xt/read/page_exos.py",
        "netops_core/plugins/xt/read/page_fabric_engine.py", "netops_core/plugins/ft/read/config_read.py",
        "netops_core/plugins/ft/read/session_steps.py", "netops_core/plugins/ft/read/engine_steps.py",
        "netops_core/plugins/ft/read/locate.py", "netops_core/plugins/ft/read/page_fortinet.py",
        "netops_core/plugins/ft/read/tables_fortinet.py", "netops_core/plugins/ft/read/planned.py",
        "netops_core/plugins/ft/read/transport_probe.py", "netops_core/plugins/ft/read/triage_steps.py",
        "netops_core/plugins/ju/read/family_junos_config.py", "netops_core/plugins/ju/read/family_junos_engine.py",
        "netops_core/plugins/ju/read/family_junos_page.py", "netops_core/plugins/ju/read/family_junos_proxy.py",
        "netops_core/plugins/ju/read/family_junos_tables.py", "netops_core/plugins/ju/read/family_junos_transport.py",
        "netops_core/plugins/ju/read/family_junos_triage.py", "netops_core/plugins/lx/read/page_linux.py",
        "netops_core/plugins/ru/read/ssh_ruckus.py", "netops_core/plugins/ru/read/page_ruckus.py",
    ),
    "netops-core": (
        "netops_core/audit.py", "netops_core/ssh.py", "netops_core/session.py",
        "netops_core/transport_session.py", "netops_core/plugins/ft/identity/dialog.py",
    ),
}
PYTEST = ("-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider")
SUMMARY_LINES = 60
JOBS_ENVIRONMENT = "NETOPS_EXCEPT_COVERAGE_JOBS"
# Test modules that start subprocesses under a fixed timeout which a parallel measurement can
# exceed: they run after the other modules of their component, one at a time.
ALONE = {
    "netops-helper": ("tests/test_cli_closed_output.py", "tests/test_proxy_contracts.py"),
    "netops-admin": ("tests/test_malformed_inputs.py", "tests/test_storage_and_notification.py",
                     "tests/test_resource_limits.py"),
    "netops-auditor": ("tests/test_resource_limits.py", "tests/test_fortiadc_collect.py"),
}
# Suites of other components that also exercise the Core plugins (the Admin layers moved into plugins/xt among
# them): Core runs them with its source limited to netops_core/plugins/, so they count for the plugins only.
PLUGIN_SUITES = ("netops-helper", "netops-admin")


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


def discovered_modules(package: Path) -> tuple[str, ...]:
    """Track every handler in shared disclosure code and in any plugin, including nested packages."""
    modules = []
    for directory in ("disclosure", "disclosure_strict", "plugins"):
        for path in (package / directory).rglob("*.py"):
            source = path.read_text(encoding="utf-8")
            if "except" in source and branches_of(source):
                modules.append(path.relative_to(package.parent).as_posix())
    return tuple(sorted(modules))


def module_path(component: str, module: str) -> Path:
    """The source file of a measured module; a component may also measure modules of the shared Core package."""
    owner = "netops-core" if module.startswith("netops_core/") else component
    return ROOT / "components" / owner / "src" / module


MODULES = dict(SECURITY_MODULES)
# A plugin module that a component lists above is measured there, not a second time with the other plugins.
MODULES["netops-core"] += tuple(
    module for module in discovered_modules(ROOT / "components/netops-core/src/netops_core")
    if not any(module in listed for listed in SECURITY_MODULES.values()))


def _source_path() -> str:
    """PYTHONPATH of the measured suites: a Python process started by a test must import the measured sources,
    not the product installed in the engine image, or its handlers are not counted."""
    paths = [ROOT / "src", *sorted((ROOT / "components").glob("*/src"))]
    inherited = os.environ.get("PYTHONPATH")
    return os.pathsep.join([*map(str, paths), *([inherited] if inherited else [])])


def _coverage_config(directory: Path, *sources: Path) -> Path:
    import coverage

    lines = ["[run]", "branch = True", "parallel = True", "source =", *("    %s" % source for source in sources)]
    if tuple(int(part) for part in coverage.__version__.split(".")[:2]) >= (7, 10):
        lines.append("patch = subprocess")
    rc = directory / "coveragerc"
    rc.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rc


def read_parallel_data(component: str, directories: list[Path], data: Path) -> list[ModuleResult]:
    import coverage

    measured = coverage.Coverage(config_file=False, data_file=str(data))
    measured.combine(data_paths=[str(path) for path in directories], keep=True, strict=True)
    measured_files = measured.get_data().measured_files()
    results = []
    for relative in MODULES[component]:
        path = module_path(component, relative)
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


def _run_suite(component: str, pytest_args: list[str], log_path: Path | None, jobs: int,
               workspace: Path, *extra_sources: Path) -> tuple[int, list[str]]:
    workspace.mkdir()
    component_root = ROOT / "components" / component
    package = component_root / "src" / MODULES[component][0].split("/", 1)[0]
    data = workspace / ".coverage"
    rc = _coverage_config(workspace, package, *extra_sources)
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=_source_path(),
                       COVERAGE_RCFILE=str(rc), COVERAGE_FILE=str(data))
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
    return status, failures


def measure(component: str, pytest_args: list[str], log_path: Path | None, jobs: int = 1,
            *, suite_results: dict | None = None, reused: tuple[str, ...] = ()
            ) -> tuple[list[ModuleResult], int, list[str]]:
    import coverage

    with tempfile.TemporaryDirectory(prefix="except-coverage-") as directory:
        workspace = Path(directory).resolve()
        directories = [workspace / component]
        shared = []
        if component != "netops-core" and any(path.startswith("netops_core/") for path in MODULES[component]):
            core = ROOT / "components/netops-core/src/netops_core"
            shared.append(core / "plugins" if component in PLUGIN_SUITES else core)
        status, failures = _run_suite(component, pytest_args, log_path, jobs, directories[0], *shared)
        if component == "netops-core" and any(path.startswith("netops_core/plugins/") for path in MODULES[component]):
            plugins = ROOT / "components/netops-core/src/netops_core/plugins"
            for suite in (name for name in PLUGIN_SUITES if name in MODULES):
                suite_directory = workspace / suite
                suite_log = log_path.with_name("except-coverage-%s.log" % suite) if log_path else None
                suite_status, suite_failures = _run_suite(suite, pytest_args, suite_log, jobs, suite_directory, plugins)
                if suite_results is not None and suite in reused:
                    measured = read_parallel_data(suite, [suite_directory], workspace / ".coverage")
                    suite_results[suite] = measured, suite_status, suite_failures
                directories.append(suite_directory)
                status = _combined_status([status, suite_status])
                failures.extend("%s: %s" % (suite, failure) for failure in suite_failures)
        try:
            results = read_parallel_data(component, directories, workspace / ".coverage")
        except coverage.exceptions.NoDataError as error:
            raise coverage.exceptions.NoDataError("pytest exit %d: %s" % (status, error)) from error
        return results, status, failures


def _floor(value: float) -> int:
    return int(math.floor(value + 1e-9))


def _total(results: list[ModuleResult]) -> tuple[int, int]:
    return sum(len(result.covered) for result in results), sum(result.counted for result in results)


def _groups(component: str, results: list[ModuleResult]):
    """The original component floor continues to cover exactly the security-state modules."""
    if component != "netops-core":
        yield "", results
        return
    security = SECURITY_MODULES[component]
    yield "", [result for result in results if result.module in security]
    yield "disclosure", [result for result in results if result.module not in security
                         and not result.module.startswith("netops_core/plugins/")]
    yield "plugins", [result for result in results if result.module not in security
                      and result.module.startswith("netops_core/plugins/")]


def render(component: str, results: list[ModuleResult]) -> str:
    rows = ["| component | module | except/else branches | covered | not covered | % | not covered (line:kind) |",
            "|---|---|---|---|---|---|---|"]
    for result in results:
        missed = ", ".join("%d:%s" % (branch.line, branch.kind) for branch in result.missed) or "-"
        rows.append("| %s | %s | %d | %d | %d | %.1f | %s |" % (
            component, result.module, result.counted, len(result.covered), len(result.missed), result.percent, missed))
    for group, members in _groups(component, results):
        covered, counted = _total(members)
        label = group or ("security state" if component == "netops-core" else "total")
        rows.append("| %s | **%s** | %d | %d | %d | %.1f | |" % (
            component, label, counted, covered, counted - covered, 100.0 * covered / counted if counted else 100.0))
    return "\n".join(rows)


def judge(component: str, results: list[ModuleResult], baseline: dict, minimum: float | None) -> list[str]:
    recorded = baseline.get("components", {}).get(component)
    if recorded is None:
        return ["no baseline recorded for %s; run with --write-baseline" % component]
    missing = recorded["modules"].keys() - {result.module for result in results}
    errors = ["missing measurements for %s" % module for module in sorted(missing)]
    for result in results:
        entry = recorded["modules"].get(result.module, {})
        if "branches_in_source" in entry and len(result.branches) != entry["branches_in_source"]:
            errors.append("%s: number of branches in source differs from baseline" % result.module)
        if result.counted < entry.get("branches", 0):
            errors.append("%s: fewer measured branches than recorded" % result.module)
        floor = entry.get("min_percent")
        if floor is None:
            errors.append("no baseline recorded for %s" % result.module)
        elif result.percent + 1e-9 < floor:
            errors.append("%s: except-branch coverage %.1f%% fell below the recorded floor %d%%" % (
                result.module, result.percent, floor))
    for group, members in _groups(component, results):
        covered, counted = _total(members)
        percent = 100.0 * covered / counted if counted else 100.0
        floor = recorded.get(group, {}).get("min_percent") if group else recorded["min_percent"]
        if not group and minimum is not None:
            floor = minimum
        if floor is None:
            errors.append("no baseline recorded for %s" % group)
        elif percent + 1e-9 < floor:
            errors.append("%s: except-branch coverage %.1f%% fell below the floor %s%%" % (
                group or component, percent, floor))
    return errors


def record(baseline: dict, component: str, results: list[ModuleResult]) -> None:
    entry = baseline.setdefault("components", {})[component] = {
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
    for group, members in _groups(component, results):
        covered, counted = _total(members)
        target = entry.setdefault(group, {}) if group else entry
        target.update(branches=counted, covered=covered,
                      min_percent=_floor(100.0 * covered / counted if counted else 100.0))


def update_modules(baseline: dict, changes: list[str]) -> None:
    """Refresh only named paths. A split can repeat its source, a merge can repeat its target."""
    groups = baseline["components"]
    recorded = {name: (component, entry) for component, group in groups.items()
                for name, entry in group["modules"].items()}
    owners = {}
    for component, names in MODULES.items():
        for name in names:
            if name in owners:
                raise ValueError(f"{name} is measured more than once")
            owners[name] = component

    sources = {}
    for change in changes:
        old, sep, new = change.partition("=")
        if not sep:
            new = old
        if old not in recorded:
            raise ValueError(f"no recorded floor for {old}")
        if new not in owners:
            raise ValueError(f"{new} is not measured, check SECURITY_MODULES")
        sources.setdefault(new, set()).add(old)
        sources.setdefault(old, set()).add(old)

    for name, parents in sources.items():
        if name in recorded:
            del groups[recorded[name][0]]["modules"][name]
            parents.add(name)
        if name not in owners:
            # An automatically discovered plugin may remain after its last handler moved.
            path = module_path(recorded[name][0], name)
            if path.exists() and branches_of(path.read_text(encoding="utf-8")):
                raise ValueError(f"{name} still has branches but is no longer measured")
            continue
        owner = owners[name]
        count = len(branches_of(module_path(owner, name).read_text(encoding="utf-8")))
        floor = max(recorded[parent][1]["min_percent"] for parent in parents)
        result = {"branches_in_source": count, "branches": count, "min_percent": floor}
        # Retain exact measurements on a rename. Do not invent a covered count for a changed split.
        if len(parents) == 1:
            previous = recorded[next(iter(parents))][1]
            if previous["branches_in_source"] == count:
                result = previous.copy()
        groups[owner]["modules"][name] = result


def module_diff(changes: list[str]) -> str:
    """Print a reviewable patch without writing the shared baseline or running any suite."""
    before = BASELINE.read_text(encoding="utf-8")
    baseline = json.loads(before)
    update_modules(baseline, changes)
    after = json.dumps(baseline, indent=2, sort_keys=True) + "\n"
    path = BASELINE.relative_to(ROOT).as_posix()
    return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                        "a/" + path, "b/" + path))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("components", nargs="*", default=sorted(MODULES), help="components to measure (default: all)")
    parser.add_argument("--min", type=float, default=None, help="component floor in percent (default: the recorded baseline)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--module-diff", nargs="+", metavar="[FROM=]TO",
                      help="print a baseline patch for named modules without running pytest")
    mode.add_argument("--report-only", action="store_true", help="print the table, never fail on coverage")
    mode.add_argument("--write-baseline", action="store_true", help="record the measured floors in the baseline file")
    mode.add_argument("--check-coverage-dir", type=Path, metavar="DIR",
                      help="check recorded floors using DIR/<component>/.coverage.* without running pytest")
    parser.add_argument("--baseline", type=Path, default=BASELINE, help="baseline file (default: %(default)s)")
    parser.add_argument("--json", type=Path, help="also write the measured branches to this file")
    parser.add_argument("--log-dir", type=Path, help="keep the pytest output of each component here")
    parser.add_argument("--pytest-arg", action="append", default=[], help="extra argument for pytest (repeatable)")
    parser.add_argument("--coverage-data-dir", action="append", type=Path, default=[],
                        help="read .coverage.* from completed shards (repeat for Core and plugin-limited Helper and Admin data)")
    parser.add_argument("--jobs", type=int, default=None,
                        help="pytest processes per component, one test module each (default: $%s or 1)"
                        % JOBS_ENVIRONMENT)
    arguments = parser.parse_args(argv)
    if arguments.module_diff:
        if (arguments.components != sorted(MODULES) or arguments.min is not None or arguments.baseline != BASELINE
                or arguments.json or arguments.log_dir or arguments.pytest_arg or arguments.coverage_data_dir
                or arguments.jobs is not None):
            parser.error("--module-diff accepts only module paths or moves")
        try:
            sys.stdout.write(module_diff(arguments.module_diff))
        except (ValueError, OSError) as error:
            parser.error(str(error))
        return 0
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
    cached = {}
    # Run Core before Helper and Admin so each suite runs once even with them requested together.
    components = sorted(arguments.components, key=lambda name: name != "netops-core")
    for component in components:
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
            elif component in cached:
                results, status, failures = cached[component]
            else:
                results, status, failures = measure(component, arguments.pytest_arg, log_path, arguments.jobs,
                                                    suite_results=cached, reused=tuple(components))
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
            "the test suite entered and the measured percentage rounded down; the gate fails below these floors. "
            "Core totals separate security state, disclosure and plugins. Only plugins include Helper and Admin tests."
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
