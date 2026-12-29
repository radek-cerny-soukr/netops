from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
from unittest.mock import patch

if not __debug__:
    raise RuntimeError("Assertions must be enabled")

ROOT = Path(__file__).resolve().parents[1]


def _load_except_coverage():
    path = ROOT / "scripts/except_branch_coverage.py"
    specification = importlib.util.spec_from_file_location("_netops_except_coverage", path)
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module



def _except_coverage_tools() -> str | None:
    for name in ("coverage", "pytest"):
        if importlib.util.find_spec(name) is None:
            return name
    return None



def test_except_branch_coverage_baseline_follows_the_source() -> None:
    gate = _load_except_coverage()
    baseline = json.loads(gate.BASELINE.read_text(encoding="utf-8"))
    assert sorted(baseline["components"]) == sorted(gate.MODULES)
    core = baseline["components"]["netops-core"]
    assert core["min_percent"] >= 98
    assert core["disclosure"]["min_percent"] >= 73
    assert core["plugins"]["min_percent"] >= 31
    assert core["plugins"]["covered"] >= 96
    measured = [module for modules in gate.MODULES.values() for module in modules]
    assert len(measured) == len(set(measured)), "a module is measured more than once"
    assert "netops_core/plugins/cs/audit/family_cisco.py" in gate.SECURITY_MODULES["netops-auditor"]
    package = ROOT / "components/netops-core/src/netops_core"
    for path in (package / "plugins/cs").rglob("*.py"):
        if gate.branches_of(path.read_text(encoding="utf-8")):
            assert path.relative_to(package.parent).as_posix() in measured, path
    for module in ("netops_core/session.py", "netops_core/transport_session.py",
                   "netops_core/plugins/ft/identity/dialog.py"):
        assert core["modules"][module]["min_percent"] == 100
    for component, modules in gate.MODULES.items():
        recorded = baseline["components"][component]
        assert sorted(recorded["modules"]) == sorted(modules), component
        for module in modules:
            source = gate.module_path(component, module).read_text(encoding="utf-8")
            found = len(gate.branches_of(source))
            assert recorded["modules"][module]["branches_in_source"] == found, (
                "%s/%s has %d except/else branches; measure them and record the floor with "
                "scripts/except_branch_coverage.py --write-baseline" % (component, module, found)
            )



def test_except_branch_coverage_discovers_nested_plugins() -> None:
    gate = _load_except_coverage()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        component = root / "components/netops-core"
        package = component / "src/netops_core"
        module = "plugins/example/disclosure/deep/parser.py"
        parser = package / module
        parser.parent.mkdir(parents=True)
        parser.write_text("try:\n    int('bad')\nexcept ValueError:\n    handled = True\n", encoding="utf-8")
        (package / "__init__.py").touch()
        (component / "tests").mkdir()
        (component / "pytest.ini").write_text("[pytest]\npythonpath = src\n", encoding="utf-8")
        (component / "tests/test_parser.py").write_text(
            "from netops_core.plugins.example.disclosure.deep.parser import handled\n"
            "def test_parser(): assert handled\n", encoding="utf-8")
        gate.ROOT = root
        modules = gate.discovered_modules(package)
        assert modules == ("netops_core/" + module,)
        gate.MODULES = {"netops-core": modules}
        results, status, failures = gate.measure("netops-core", [], None)
        assert status == 0, failures
        assert len(results[0].covered) == 1
        baseline = {}
        gate.record(baseline, "netops-core", results)
        core = baseline["components"]["netops-core"]
        assert core["branches"] == 0
        assert core["plugins"] == {"branches": 1, "covered": 1, "min_percent": 100}
        assert not gate.judge("netops-core", results, baseline, None)
        assert gate.judge("netops-core", [], baseline, None)
        core["modules"][modules[0]]["branches_in_source"] += 1
        assert any("branches in source" in error for error in gate.judge("netops-core", results, baseline, None))
        core["modules"].clear()
        assert any("no baseline" in error for error in gate.judge("netops-core", results, baseline, None))

        # Only Helper enters the second plugin handler. Its call into shared Core
        # must not raise the floor of a non-plugin module.
        parser.write_text(parser.read_text(encoding="utf-8") +
                          "def parse():\n    try: int('bad')\n    except ValueError: return 42\n",
                          encoding="utf-8")
        (package / "audit.py").write_text(parser.read_text(encoding="utf-8"), encoding="utf-8")
        helper = root / "components/netops-helper"
        (helper / "src/netops_helper").mkdir(parents=True)
        (helper / "src/netops_helper/__init__.py").touch()
        (helper / "tests").mkdir()
        (helper / "pytest.ini").write_text("[pytest]\npythonpath = src ../netops-core/src\n", encoding="utf-8")
        test = helper / "tests/test_helper.py"
        test.write_text("import netops_helper\n"
                        "from netops_core import audit\n"
                        "from netops_core.plugins.example.disclosure.deep import parser\n"
                        "def test_helper(): assert audit.parse() == parser.parse() == 42\n", encoding="utf-8")
        gate.MODULES["netops-core"] += ("netops_core/audit.py",)
        gate.MODULES["netops-helper"] = ("netops_helper/__init__.py",)
        results, status, failures = gate.measure("netops-core", [], None)
        assert status == 0, failures
        assert [len(result.covered) for result in results] == [2, 0]
        path = root / "baseline.json"
        assert gate.main(["netops-helper", "netops-core", "--jobs", "2",
                          "--write-baseline", "--baseline", str(path)]) == 0
        recorded = json.loads(path.read_bytes())["components"]
        assert set(recorded) == set(gate.MODULES)
        assert recorded["netops-core"]["modules"][modules[0]]["covered"] == 2
        path.unlink()
        test.write_text("def test_failure(): assert False\n", encoding="utf-8")
        assert gate.main(["netops-core", "--write-baseline", "--baseline", str(path)]) == 1
        assert not path.exists()


def test_except_branch_coverage_guards_the_ssh_collection_of_the_auditor() -> None:
    gate = _load_except_coverage()
    # The reduced tree holds the collector, the store and the commands; the other listed parts are measured the same way.
    reduced = ("netops_auditor/collect.py", "netops_auditor/store.py", "netops_auditor/cli.py",
               "netops_core/ssh_collection.py")
    assert set(reduced) < set(gate.MODULES["netops-auditor"])
    gate.MODULES["netops-auditor"] = reduced
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        core = root / "components/netops-core/src/netops_core"
        auditor = root / "components/netops-auditor"
        tests = auditor / "tests"
        for folder in (core, auditor / "src/netops_auditor", tests):
            folder.mkdir(parents=True)
        for name in ("__init__", "collect", "store", "cli"):
            (auditor / "src/netops_auditor" / (name + ".py")).write_text("LOADED = True\n", encoding="utf-8")
        (core / "__init__.py").touch()
        collection = core / "ssh_collection.py"
        collection.write_text(
            "def number(text):\n    try: return int(text)\n    except ValueError: return None\n", encoding="utf-8")
        (auditor / "pytest.ini").write_text("[pytest]\npythonpath = src ../netops-core/src\n", encoding="utf-8")
        test = tests / "test_collection.py"
        kept = ("from netops_auditor import cli, collect, store\nfrom netops_core.ssh_collection import number\n"
                "def test_valid(): assert number('1') == 1\n")
        test.write_text(kept + "def test_invalid(): assert number('x') is None\n", encoding="utf-8")
        gate.ROOT = root
        baseline = root / "baseline.json"
        check = ["netops-auditor", "--baseline", str(baseline)]
        assert gate.main([*check, "--write-baseline"]) == 0
        assert gate.main(check) == 0

        # The test of the handler is gone.
        complete = test.read_text(encoding="utf-8")
        test.write_text(kept, encoding="utf-8")
        assert gate.main(check) == 1, "a removed test of the SSH collection went unnoticed"
        # A new handler has no test.
        test.write_text(complete, encoding="utf-8")
        collection.write_text(collection.read_text(encoding="utf-8") + "    except TypeError: return -1\n",
                              encoding="utf-8")
        assert gate.main(check) == 1, "a new untested handler of the SSH collection went unnoticed"


def test_except_branch_coverage_assembles_saved_plugin_shards():
    gate = _load_except_coverage()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        gate.ROOT = root
        module = "netops_core/plugins/example.py"
        source = root / "components/netops-core/src" / module
        source.parent.mkdir(parents=True)
        source.write_text(
            "import sys\n"
            "try: raise (ValueError, KeyError, TypeError, RuntimeError)[int(sys.argv[1])]()\n"
            "except ValueError: pass\n"
            "except KeyError: pass\n"
            "except TypeError: pass\n"
            "except RuntimeError: pass\n", encoding="utf-8")
        # Each suite enters a different handler, using the same shard name.
        raw = root / "raw"
        for index, suite in enumerate(("netops-core", "netops-helper", "netops-admin", "netops-auditor")):
            folder = raw / suite
            folder.mkdir(parents=True)
            subprocess.run(
                [sys.executable, "-B", "-m", "coverage", "run", "--rcfile", os.devnull, "--branch",
                 str(source), str(index)], cwd=folder, check=True,
                env=dict(os.environ, COVERAGE_FILE=str(folder / ".coverage.part")))
        gate.MODULES = {"netops-core": (module,)}
        gate.BASELINE = root / "baseline.json"
        gate.BASELINE.write_text(json.dumps({"components": {"netops-core": {
            "min_percent": 100, "disclosure": {"min_percent": 100}, "plugins": {"min_percent": 75},
            "modules": {module: {"branches": 4, "min_percent": 75}},
        }}}), encoding="utf-8")
        saved = root / "saved"
        command = [sys.executable, "-B", str(ROOT / "scripts/assemble_except_coverage.py"), str(raw), str(saved)]
        subprocess.run(command, check=True)
        report = root / "branches.json"
        assert gate.main(["--check-coverage-dir", str(saved), "--json", str(report)]) == 0
        [result] = json.loads(report.read_bytes())["netops-core"]
        assert result["covered"] == [[3, "except"], [4, "except"], [5, "except"]]
        assert result["missed"] == [[6, "except"]]
        for suite in ("netops-helper", "netops-admin", "netops-auditor"):
            assert (saved / suite / ".coverage.part").read_bytes() == (raw / suite / ".coverage.part").read_bytes()
        assert subprocess.run(command, capture_output=True).returncode != 0
        (raw / "netops-admin/.coverage.part").unlink()
        assert subprocess.run([*command[:-1], str(root / "incomplete")], capture_output=True).returncode != 0


def _demo_gate(root):
    gate = _load_except_coverage()
    gate.ROOT = root
    gate.MODULES = {"demo": ("demo_pkg/state.py",)}
    component = root / "components/demo"
    package = component / "src/demo_pkg"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    (package / "state.py").write_text(
        "try:\n    int('bad')\nexcept ValueError:\n    handled = True\n", encoding="utf-8")
    (component / "pytest.ini").write_text("[pytest]\npythonpath = src\n", encoding="utf-8")
    tests = component / "tests"
    tests.mkdir()
    return gate, tests


def test_except_branch_coverage_measures_the_sources_in_subprocesses() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        gate, tests = _demo_gate(root)
        # Another copy of the package, like the product installed in the engine image.
        installed = root / "installed/demo_pkg"
        installed.mkdir(parents=True)
        (installed / "__init__.py").touch()
        (installed / "state.py").write_text("handled = True\n", encoding="utf-8")
        (tests / "test_child.py").write_text(
            "import subprocess, sys\nimport demo_pkg\n"
            "def test_child():\n"
            "    subprocess.run([sys.executable, '-B', '-c', 'import demo_pkg.state'], check=True)\n", encoding="utf-8")
        with patch.dict(os.environ, {"PYTHONPATH": str(installed.parent)}):
            [result], status, failures = gate.measure("demo", [], None)
        assert status == 0, failures
        assert [branch.line for branch in result.covered] == [3], "the subprocess ran another copy of the package"


def _check_empty_selection(jobs, include_passing):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        gate, tests = _demo_gate(root)
        # Collection alone enters the handler, even when pytest exits with 5.
        (tests / "test_empty.py").write_text("import demo_pkg.state\n", encoding="utf-8")
        if include_passing:
            (tests / "test_ok.py").write_text("def test_ok(): pass\n", encoding="utf-8")
        baseline = root / "baseline.json"
        baseline.write_bytes(b"{}\n")
        report = root / "branches.json"
        status = gate.main(["demo", "--jobs", jobs, "--write-baseline", "--baseline", str(baseline),
                            "--json", str(report)])
        assert json.loads(report.read_bytes())["demo"][0]["covered"] == [[3, "except"]]
        assert (status, baseline.read_bytes()) == (1, b"{}\n")


def test_except_branch_coverage_rejects_empty_selection():
    _check_empty_selection("1", False)


def test_except_branch_coverage_rejects_one_empty_worker():
    _check_empty_selection("2", True)


def test_except_branch_coverage_rejects_missing_data():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        gate, _ = _demo_gate(root)
        baseline = root / "baseline.json"
        args = ["demo", "--jobs", "2", "--write-baseline", "--baseline", str(baseline)]
        _assert_usage_error(gate, [*args, "--json", str(baseline)])
        assert not baseline.exists()
        baseline.write_bytes(b"{}\n")
        # An empty parallel plan produces no .coverage.* files.
        assert gate.main(args) == 1
        assert baseline.read_bytes() == b"{}\n"


def test_except_branch_coverage_matches_engine_selection():
    gate = _load_except_coverage()
    with patch.object(sys, "path", [str(ROOT / "release"), *sys.path]):
        import engine_regression

    def check_modules(component):
        # The weights name Admin modules only. Modules of other components use the default weight.
        weights = engine_regression.ADMIN_WEIGHTS if component.name == "netops-admin" else {}
        with patch.object(engine_regression, "ADMIN_WEIGHTS", weights):
            modules = sorted(path for part in engine_regression.admin_partitions(component) for path in part)
        assert gate._test_modules(component) == modules
        return len(modules)

    count = sum(check_modules(ROOT / "components" / name) for name in gate.MODULES)
    print("Matching engine and coverage test paths:", count)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        gate, tests = _demo_gate(root)
        (tests / "sub").mkdir()
        (tests / "sub/__init__.py").touch()
        files = ["test_example.py", "sub/test_example.py", "example_test.py", "test_both_test.py",
                 "test_a.py", "test_b.py", "test_c.py"]
        for name in files:
            (tests / name).write_text(
                "from demo_pkg.state import handled\ndef test_case(): assert handled\n", encoding="utf-8")
        (tests / "support.py").touch()
        (tests / "test_directory.py").mkdir()
        expected = sorted("tests/" + name for name in files)
        check_modules(tests.parent)
        assert gate._test_modules(tests.parent) == expected

        for jobs in (1, 2):
            log = root / f"pytest-{jobs}.log"
            _, status, failures = gate.measure("demo", ["-vv"], log, jobs)
            assert status == 0, failures
            ids = sorted(line.split()[0] for line in log.read_text(encoding="utf-8").splitlines()
                         if line.startswith("tests/") and " PASSED" in line)
            assert ids == [path + "::test_case" for path in expected], ids


def _engine_run(root, source):
    # The engine runner in its own interpreter: a real pytest session with the plugin of engine_regression.py.
    tests = root / "tests"
    tests.mkdir(exist_ok=True)
    (tests / "test_sub.py").write_text(source, encoding="utf-8")
    script = ("import json, sys\nsys.path.insert(0, sys.argv[1])\nimport engine_regression as engine\n"
              "results, passed = engine.run_pytest(['tests/test_sub.py'], sys.argv[2])\n"
              "print('ENGINE ' + json.dumps([dict(results.counts), passed]))\n")
    completed = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT / "release"), str(root / "pytest")],
                               cwd=root, capture_output=True, text=True, check=False)
    lines = [line for line in completed.stdout.splitlines() if line.startswith("ENGINE ")]
    assert len(lines) == 1, completed.stdout + completed.stderr
    return json.loads(lines[0].removeprefix("ENGINE ")), completed.stderr


def test_engine_plan_counts_a_test_with_subtests_once():
    test = ("import unittest\n\nclass Sub(unittest.TestCase):\n    def test_three(self):\n"
            "        for number in range(3):\n            with self.subTest(number=number):\n"
            "                self.assertLess(number, LIMIT)\n")
    with tempfile.TemporaryDirectory() as directory:
        (counts, passed), stderr = _engine_run(Path(directory), "LIMIT = 3\n" + test)
        assert (counts, passed) == ({"passed": 1}, True), stderr
    with tempfile.TemporaryDirectory() as directory:
        (counts, passed), _ = _engine_run(Path(directory), "LIMIT = 2\n" + test)
        assert passed is False and counts.get("failed", 0) >= 1, counts


def _assert_usage_error(gate, args):
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            gate.main(args)
        except SystemExit as error:
            assert error.code == 2
        else:
            raise AssertionError(f"accepted incompatible arguments: {args}")


def test_except_branch_coverage_gate_refuses_a_lower_coverage() -> None:
    missing = _except_coverage_tools()
    if missing is not None:
        raise RuntimeError("except_branch_coverage=unavailable: %s is not installed" % missing)
    gate = _load_except_coverage()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        component = root / "components/demo"
        (component / "src/demo_pkg").mkdir(parents=True)
        (component / "tests").mkdir()
        (component / "src/demo_pkg/__init__.py").write_text("", encoding="utf-8")
        (component / "src/demo_pkg/state.py").write_text(
            "def load(text):\n"
            "    try:\n"
            "        value = int(text)\n"
            "    except ValueError:\n"
            "        return None\n"
            "    except TypeError:\n"
            "        return -1\n"
            "    else:\n"
            "        return value\n",
            encoding="utf-8",
        )
        (component / "tests/test_state.py").write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))\n"
            "from demo_pkg.state import load\n"
            "def test_load_valid():\n"
            "    assert load('1') == 1\n"
            "def test_load_invalid():\n"
            "    assert load('x') is None\n",
            encoding="utf-8",
        )
        baseline = root / "baseline.json"
        gate.ROOT = root
        gate.MODULES = {"demo": ("demo_pkg/state.py",)}
        unrelated_data = root / "unrelated"
        with patch.dict(os.environ, {"COVERAGE_FILE": str(unrelated_data)}):
            assert gate.main(["demo", "--baseline", str(baseline), "--write-baseline"]) == 0
        assert not list(root.glob("unrelated*"))
        recorded = json.loads(baseline.read_text(encoding="utf-8"))["components"]["demo"]
        assert (recorded["branches"], recorded["covered"], recorded["min_percent"]) == (3, 2, 66)

        data_dir = root / "shards/demo"
        data_dir.mkdir(parents=True)
        shard_args = ["demo", "--baseline", str(baseline), "--coverage-data-dir", str(data_dir)]
        original = baseline.read_bytes()
        assert gate.main(shard_args) == 1
        assert baseline.read_bytes() == original
        for shard in ("valid", "invalid"):
            subprocess.run(
                [sys.executable, "-B", "-m", "coverage", "run", "--rcfile", os.devnull, "--branch",
                 "--parallel-mode", "--source", "src/demo_pkg", "-m", "pytest", "-q",
                 "-p", "no:cacheprovider", "tests/test_state.py::test_load_" + shard],
                cwd=component, env=dict(os.environ, COVERAGE_FILE=str(data_dir / ".coverage")),
                check=True,
            )
        assert gate.main(shard_args) == 0
        _assert_usage_error(gate, [*shard_args, "--write-baseline"])
        _assert_usage_error(gate, [*shard_args, "--json", str(baseline)])
        gate.BASELINE = baseline
        freeze = ["--check-coverage-dir", str(data_dir.parent)]
        for option in (["--write-baseline"], ["--report-only"], ["--min", "0"], ["--json", str(baseline)]):
            _assert_usage_error(gate, [*freeze, *option])
        assert gate.main(freeze) == 0
        assert baseline.read_bytes() == original
        assert len(list(data_dir.glob(".coverage.*"))) == 2
        assert gate.main(["--check-coverage-dir", str(root / "absent")]) == 1
        assert gate.main(["demo", "--baseline", str(baseline)]) == 0
        assert gate.main(["demo", "--baseline", str(baseline), "--min", "67"]) == 1
        recorded["min_percent"] = 67
        baseline.write_text(json.dumps({"components": {"demo": recorded}}), encoding="utf-8")
        assert gate.main(freeze) == 1
        recorded["min_percent"] = 66
        recorded["modules"]["demo_pkg/state.py"]["min_percent"] = 67
        baseline.write_text(json.dumps({"components": {"demo": recorded}}), encoding="utf-8")
        before = baseline.read_bytes()
        assert gate.main(freeze) == 1
        assert baseline.read_bytes() == before
        assert gate.main(["demo", "--baseline", str(baseline)]) == 1
        assert gate.main(["demo", "--baseline", str(baseline), "--report-only"]) == 0

        serial_json, parallel_json = root / "serial.json", root / "parallel.json"
        (component / "tests/test_other.py").write_text(
            (component / "tests/test_state.py").read_text(encoding="utf-8").split("def test_")[0]
            + "def test_load_again():\n    assert load('2') == 2\n",
            encoding="utf-8",
        )
        assert gate.main(["demo", "--baseline", str(baseline), "--report-only", "--jobs", "1", "--json", str(serial_json)]) == 0
        with patch.dict(os.environ, {"NETOPS_EXCEPT_COVERAGE_JOBS": "2"}):
            assert gate.main(["demo", "--baseline", str(baseline), "--report-only", "--json", str(parallel_json)]) == 0
        assert serial_json.read_bytes() == parallel_json.read_bytes()

        (component / "tests/test_broken.py").write_text(
            "def test_broken_on_purpose():\n    assert False\n", encoding="utf-8")
        for jobs in ("1", "2"):
            report = io.StringIO()
            with contextlib.redirect_stderr(report):
                assert gate.main(["demo", "--baseline", str(baseline), "--report-only", "--jobs", jobs]) == 0
                assert gate.main(["demo", "--baseline", str(baseline), "--jobs", jobs]) == 1
            assert report.getvalue().count("FAILED tests/test_broken.py::test_broken_on_purpose") == 2, report.getvalue()
            assert "the test suite failed under coverage (pytest exit 1)" in report.getvalue()



def test_except_branch_coverage_of_the_components_keeps_its_floor() -> None:
    if os.environ.get("NETOPS_EXCEPT_COVERAGE") != "1":
        import pytest

        pytest.skip("Set NETOPS_EXCEPT_COVERAGE=1 to measure the four test suites")
    missing = _except_coverage_tools()
    if missing is not None:
        raise RuntimeError("except_branch_coverage=unavailable: %s is not installed" % missing)
    assert _load_except_coverage().main([]) == 0



def _failure_of(check) -> str | None:
    """Run one check in a worker process: the text of its failure, or None.

    An exception does not cross the process border: its class can come from a module that only the worker can import
    (`unit_shards`), and the pool then reports nothing but BrokenProcessPool.
    """
    try:
        check()
    except BaseException:
        return traceback.format_exc()
    return None


def _run_in_workers(checks) -> bool:
    with ProcessPoolExecutor(max_workers=2) as pool:
        futures = [(check.__name__, pool.submit(_failure_of, check)) for check in checks]
        failures = [(name, failure) for name, future in futures if (failure := future.result()) is not None]
    for name, failure in failures:
        print("%s failed in its worker process:\n%s" % (name, failure), file=sys.stderr)
    return not failures


def test_quick_gate_reports_the_cause_of_a_worker_failure() -> None:
    script = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "import test_release_gate as gate\n"
        "def check_good(): pass\n"
        "def check_broken():\n"
        "    sys.path.insert(0, sys.argv[2])\n"
        "    import worker_only\n"
        "    raise worker_only.WorkerOnlyError('the injected cause')\n"
        "if __name__ == '__main__':\n"
        "    print('BROKEN', gate._run_in_workers((check_broken, check_good)))\n"
        "    print('GOOD', gate._run_in_workers((check_good,)))\n")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "hidden").mkdir()
        (root / "hidden/worker_only.py").write_text("class WorkerOnlyError(Exception): pass\n", encoding="utf-8")
        (root / "gate.py").write_text(script, encoding="utf-8")
        completed = subprocess.run(
            [sys.executable, "-B", str(root / "gate.py"), str(ROOT / "tests"), str(root / "hidden")],
            capture_output=True, text=True, check=False)
    assert completed.stdout.split() == ["BROKEN", "False", "GOOD", "True"], completed.stdout + completed.stderr
    assert "check_broken failed in its worker process" in completed.stderr, completed.stderr
    assert "worker_only.WorkerOnlyError: the injected cause" in completed.stderr, completed.stderr
    assert "BrokenProcessPool" not in completed.stderr, completed.stderr



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the repository except branch coverage contract")
    parser.add_argument("--quick", action="store_true", help="skip measuring the component coverage floors")
    parser.add_argument("--jobs", type=int, help="pytest processes per component for the measurement "
                        "(sets NETOPS_EXCEPT_COVERAGE_JOBS; default: that variable or 1)")
    args = parser.parse_args(argv)
    if args.jobs is not None:
        if args.jobs < 1:
            parser.error("--jobs must be at least 1")
        os.environ["NETOPS_EXCEPT_COVERAGE_JOBS"] = str(args.jobs)
    checks = (
        test_except_branch_coverage_baseline_follows_the_source,
        test_except_branch_coverage_discovers_nested_plugins,
        test_except_branch_coverage_guards_the_ssh_collection_of_the_auditor,
        test_except_branch_coverage_assembles_saved_plugin_shards,
        test_except_branch_coverage_measures_the_sources_in_subprocesses,
        test_except_branch_coverage_rejects_empty_selection,
        test_except_branch_coverage_rejects_one_empty_worker,
        test_except_branch_coverage_rejects_missing_data,
        test_except_branch_coverage_matches_engine_selection,
        test_except_branch_coverage_gate_refuses_a_lower_coverage,
        test_engine_plan_counts_a_test_with_subtests_once,
        test_quick_gate_reports_the_cause_of_a_worker_failure,
    )
    if args.quick:
        # Two independent fixtures can each start two pytest workers. Separate
        # processes keep their module, environment and stderr changes local.
        # Start the lower-coverage and selection checks early.
        if not _run_in_workers(tuple(reversed(checks))):
            return 1
    else:
        for check in checks:
            check()
        test_except_branch_coverage_of_the_components_keeps_its_floor()
    print("repository_gate_tests=passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
