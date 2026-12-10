from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
    for component, modules in gate.MODULES.items():
        recorded = baseline["components"][component]
        assert sorted(recorded["modules"]) == sorted(modules), component
        for module in modules:
            source = (ROOT / "components" / component / "src" / module).read_text(encoding="utf-8")
            found = len(gate.branches_of(source))
            assert recorded["modules"][module]["branches_in_source"] == found, (
                "%s/%s has %d except/else branches; measure them and record the floor with "
                "scripts/except_branch_coverage.py --write-baseline" % (component, module, found)
            )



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

        data_dir = root / "shards"
        data_dir.mkdir()
        shard_args = ["demo", "--baseline", str(baseline), "--coverage-data-dir", str(data_dir)]
        original = baseline.read_bytes()
        assert gate.main([*shard_args, "--write-baseline"]) == 1
        assert baseline.read_bytes() == original
        for shard in ("valid", "invalid"):
            subprocess.run(
                [sys.executable, "-B", "-m", "coverage", "run", "--rcfile", os.devnull, "--branch",
                 "--parallel-mode", "--source", "src/demo_pkg", "-m", "pytest", "-q",
                 "-p", "no:cacheprovider", "tests/test_state.py::test_load_" + shard],
                cwd=component, env=dict(os.environ, COVERAGE_FILE=str(data_dir / ".coverage")),
                check=True,
            )
        assert gate.main([*shard_args, "--write-baseline"]) == 0
        assert baseline.read_bytes() == original
        assert len(list(data_dir.glob(".coverage.*"))) == 2
        assert gate.main(["demo", "--baseline", str(baseline)]) == 0
        assert gate.main(["demo", "--baseline", str(baseline), "--min", "67"]) == 1
        recorded["modules"]["demo_pkg/state.py"]["min_percent"] = 67
        baseline.write_text(json.dumps({"components": {"demo": recorded}}), encoding="utf-8")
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
    missing = _except_coverage_tools()
    if missing is not None:
        raise RuntimeError("except_branch_coverage=unavailable: %s is not installed" % missing)
    if os.environ.get("NETOPS_EXCEPT_COVERAGE") != "1":
        raise RuntimeError("except_branch_coverage=unavailable: set NETOPS_EXCEPT_COVERAGE=1 to measure the four test suites")
    assert _load_except_coverage().main([]) == 0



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
    test_except_branch_coverage_baseline_follows_the_source()
    test_except_branch_coverage_gate_refuses_a_lower_coverage()
    if not args.quick:
        test_except_branch_coverage_of_the_components_keeps_its_floor()
    print("repository_gate_tests=passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
