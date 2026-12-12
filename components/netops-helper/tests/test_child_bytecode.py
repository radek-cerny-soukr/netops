"""The bytecode hand-over of support/child_bytecode.py: a child interpreter imports the parent's bytecode.

Without it, a child started with ``-B`` compiles ``engine`` and its imports from source inside its deadline
(test_cli_closed_output, test_proxy_contracts, test_helper_cold_start, test_secret_canaries).
"""

import os
from pathlib import Path
import subprocess
import sys

from netops_helper import engine
from support import child_bytecode


def _assert_engine_bytecode(flags, source):
    # A fresh interpreter does not inherit pytest's source paths. Keep the alias path intact.
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(
        (str(source.parent.parent), *[p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]))}
    child = subprocess.run(
        [sys.executable, "-B", "-v", *flags, "-c", "import netops_helper.engine as e; print(e.__file__)"],
        capture_output=True, text=True, timeout=120, env=environment)
    assert child.returncode == 0, child.stderr[-2000:]
    assert child.stdout.strip() == str(source)
    cached = source.with_suffix("." + sys.implementation.cache_tag + ".pyc")
    lines = [line for line in child.stderr.splitlines() if line.startswith("# code object from ") and "engine." in line]
    assert any(str(cached) in line for line in lines), lines


def test_a_child_imports_the_engine_from_the_parent_bytecode(tmp_path):
    flags = child_bytecode.flags(tmp_path, modules=("netops_helper.engine",))
    assert flags[0] == "-X" and flags[1].startswith("pycache_prefix=" + str(tmp_path.resolve()))
    _assert_engine_bytecode(flags, Path(engine.__file__))


def test_the_tree_is_built_once_per_directory(tmp_path):
    first = child_bytecode.prefix(tmp_path)
    marker = Path(first) / "marker"
    marker.write_text("kept")
    assert child_bytecode.prefix(tmp_path) == first and marker.read_text() == "kept"


def test_an_alias_directory_reuses_the_bytecode_of_its_target(tmp_path):
    flags = child_bytecode.flags(tmp_path, modules=("netops_helper.engine",))
    packages = tmp_path / "packages"
    packages.mkdir()
    (packages / "netops_helper").symlink_to(Path(engine.__file__).parent, target_is_directory=True)
    child_bytecode.alias(flags, packages / "netops_helper", Path(engine.__file__).parent)
    child_bytecode.alias(flags, packages / "netops_helper", Path(engine.__file__).parent)  # idempotent
    _assert_engine_bytecode(flags, packages / "netops_helper" / "engine.py")
