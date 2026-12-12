"""Bytecode for a child interpreter that a test starts under a fixed deadline.

The test image has no valid cached bytecode for the first-party sources (read-only checkout, ``-B``) and
part of the standard library, so every child interpreter compiled ``engine``/``proxy`` and their imports
from source again: seconds of CPU inside the child's timeout, which ran out when all cores were busy.

``prefix(directory)`` writes the bytecode of the modules this process has already loaded from source into
a ``sys.pycache_prefix`` tree once (outside any child deadline): a valid cached file is copied, any other
source is compiled. The child gets ``-X pycache_prefix=<tree>`` (honoured with ``-I`` and ``-B``; ``-B``
only stops writing), so it still imports and runs the same sources in its own interpreter, it just does
not compile them. A module the child imports beyond that set is compiled by the child as before.
"""

from __future__ import annotations

import importlib
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import py_compile
import shutil
import sys

_PREFIXES: dict[str, str] = {}


def _target(prefix: Path, source: str) -> Path:
    # The layout of importlib's cache_from_source when sys.pycache_prefix is set (no optimization level).
    head, tail = os.path.split(os.path.abspath(source))
    return prefix / head.lstrip(os.sep) / (tail.rpartition(".")[0] + "." + sys.implementation.cache_tag + ".pyc")


def _valid_cache(source: str) -> str | None:
    try:
        cached = importlib.util.cache_from_source(source)
        with open(cached, "rb") as handle:
            header = handle.read(16)
        stat = os.stat(source)
    except (OSError, ValueError, NotImplementedError):
        return None
    if (len(header) == 16 and header[:4] == importlib.util.MAGIC_NUMBER
            and int.from_bytes(header[4:8], "little") == 0
            and int.from_bytes(header[8:12], "little") == int(stat.st_mtime) & 0xFFFFFFFF
            and int.from_bytes(header[12:16], "little") == stat.st_size & 0xFFFFFFFF):
        return cached
    return None


def _loaded_sources():
    for module in list(sys.modules.values()):
        spec = getattr(module, "__spec__", None)
        # Only plain source modules: pytest-rewritten test modules and extension modules are not for the child.
        if isinstance(getattr(spec, "loader", None), importlib.machinery.SourceFileLoader):
            yield spec.origin


def prefix(directory: Path, *sources: Path, modules: tuple[str, ...] = ()) -> str:
    """Path of the bytecode tree under ``directory`` (built once per process and directory).

    ``modules`` are imported first (what the child imports, if this process has not loaded it yet);
    ``sources`` adds files the child imports that this process loaded outside ``sys.modules``.
    """
    key = str(Path(directory).resolve())
    if key in _PREFIXES:
        return _PREFIXES[key]
    for name in modules:
        importlib.import_module(name)
    tree = Path(key) / "child-bytecode"
    for source in {*_loaded_sources(), *map(str, sources)}:
        if not source or not source.endswith(".py") or not os.path.isfile(source):
            continue
        target = _target(tree, source)
        target.parent.mkdir(parents=True, exist_ok=True)
        cached = _valid_cache(source)
        if cached is not None:
            shutil.copyfile(cached, target)
        else:
            py_compile.compile(source, cfile=str(target), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
    _PREFIXES[key] = str(tree)
    return str(tree)


def flags(directory: Path, *sources: Path, modules: tuple[str, ...] = ()) -> list[str]:
    """Interpreter options that hand the child the bytecode tree."""
    return ["-X", "pycache_prefix=" + prefix(directory, *sources, modules=modules)]


def alias(flags: list[str], alias_directory: Path, real_directory: Path) -> None:
    """Let a child that imports ``real_directory`` through the symlink ``alias_directory`` use the same bytecode.

    The cache is checked against the source's mtime and size, which a symlinked file shares.
    """
    tree = Path(flags[-1].partition("=")[2])
    link = tree / os.path.abspath(alias_directory).lstrip(os.sep)
    if link.is_symlink():
        return
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(tree / os.path.abspath(real_directory).lstrip(os.sep), target_is_directory=True)
