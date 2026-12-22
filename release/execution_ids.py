"""Check verbose unittest logs from tooling and the installed product container."""
import argparse
import ast
from collections import Counter
import json
from pathlib import Path
import re
import sys

from engine_regression import ids_complete

HERE = Path(__file__).resolve().parent
MODULES = {"test_export", "test_import", "test_export_import_e2e", "test_transfer_import"}
ENGINE = "test_engine_completion"
REQUIRED = {
    "RealPytest.test_serial_run_blocks_a_module_level_importorskip",
    "RealPytest.test_parallel_run_blocks_a_module_level_importorskip",
    "RealPytest.test_clean_modules_pass_serial_and_parallel",
}


def methods(path):
    # The transfer modules skip at import time outside the installed product.
    for cls in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(cls, ast.ClassDef):
            for method in cls.body:
                if isinstance(method, ast.FunctionDef) and method.name.startswith("test_"):
                    yield f"{cls.name}.{method.name}"


def compare(expected, actual, scope):
    if not ids_complete(expected, [("observed", Counter(actual))], scope):
        raise ValueError(f"{scope}: incomplete execution")


def transfer_plan(plan):
    compare(MODULES, plan.keys(), "modules")
    expected = []
    for module, entry in plan.items():
        if entry.get("environment") != "installed-product-root":
            raise ValueError(f"{module}: expected installed-product-root environment")
        if entry.get("reason") != "requires the product engine":
            raise ValueError(f"{module}: invalid skip reason")
        source = list(methods(HERE.parent / "tests" / f"{module}.py"))
        # The five predecessor checks were added after the original 51 cases.
        versions = [name for name in source if name.startswith("TransferVersionTests.")]
        compare(versions, entry.get("version_checks", []), module)
        compare(source, entry["methods"] + versions, module)
        expected.extend(f"{module}.{name}" for name in source)
    return expected


def results(path):
    text = path.read_text(encoding="utf-8")
    counts = re.findall(r"^Ran (\d+) tests? in .+$", text, re.M)
    if len(counts) != 1 or int(counts[0]) == 0:
        raise ValueError(f"{path}: expected one positive test count")
    # Verbose unittest may put a docstring and subprocess diagnostics between
    # the ID and the final status. Never treat a following test as its result.
    starts = list(re.finditer(r"^(\w+) \(([\w.]+)\)(?= \.\.\. |$)", text, re.M))
    if len(starts) != int(counts[0]):
        raise ValueError(f"{path}: ID count differs from summary")
    passed, skipped = [], []
    for index, match in enumerate(starts):
        name, ident = match.groups()
        end = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        block = text[match.end():end]
        if ident.split(".")[-1] != name:
            raise ValueError(f"{ident}: inconsistent ID")
        statuses = re.findall(r"(?:^| \.\.\. )(ok|skipped .+|FAIL|ERROR)$", block, re.M)
        if statuses == ["ok"]:
            passed.append(ident)
        elif len(statuses) == 1 and statuses[0].startswith("skipped "):
            skipped.append((ident, statuses[0][8:]))
        else:
            raise ValueError(f"{ident}: missing or unsuccessful result")
    summary = f"OK (skipped={len(skipped)})" if skipped else "OK"
    if re.findall(r"^OK.*$", text, re.M) != [summary]:
        raise ValueError(f"{path}: inconsistent unittest summary")
    return passed, skipped


def check(args):
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    expected = transfer_plan(plan)
    _, skips = results(args.root)
    compare([(f"unittest.loader.ModuleSkipped.{name}", repr(entry["reason"])) for name, entry in plan.items()],
            skips, "root skips")
    passed, skips = results(args.engine)
    if skips:
        raise ValueError(f"engine skipped {skips}")
    real = [re.sub(r"^(?:__main__|(?:release\.tests\.)?test_engine_completion)\.", "", name)
            for name in passed if ".RealPytest." in name]
    required = REQUIRED | {name for name in methods(HERE / "tests" / f"{ENGINE}.py")
                           if name.startswith("RealPytest.")}
    compare(required, real, ENGINE)
    passed, skips = results(args.installed_product_root)
    if skips:
        raise ValueError(f"installed product skipped {skips}")
    compare(expected, passed, "installed-product-root")
    print(f"Verified {len(real)} RealPytest and {len(passed)} installed product test IDs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, default=HERE / "transfer-tests.json")
    for option in ("root", "engine", "installed-product-root"):
        parser.add_argument("--" + option, type=Path, required=True)
    try:
        check(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
