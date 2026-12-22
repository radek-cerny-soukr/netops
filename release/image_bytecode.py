"""Precompile the product bytecode in the image and keep RECORD in line with the final image.

Run inside the image build (runtime stage) and as an image check:

    PYTHONHASHSEED=0 python -s -B image_bytecode.py install   # compile the product, add the caches to RECORD,
                                                              # align every RECORD (-s: -I would ignore PYTHONHASHSEED)
    python -I -B image_bytecode.py check     # verify the bytecode and every RECORD, then import the entry points

The bytecode is hash based (checked-hash): it holds no timestamp, and its code objects carry the installed path,
so the same tree compiles to the same bytes on every build machine.
"""

import base64
import csv
import hashlib
import importlib
import importlib.machinery
import importlib.util
import io
import marshal
import py_compile
import sys
import sysconfig
from pathlib import Path

PRODUCT = "netops"
# Modules that the product starts with: the launcher, the role command lines and the Helper proxy.
ENTRY_MODULES = ("netops.launcher", "netops.cli", "netops_helper.proxy", "netops_auditor.cli", "netops_admin.cli")
# pyc flags word (PEP 552): bit 0 = hash based, bit 1 = check the source hash.
CHECKED_HASH_FLAGS = 0b11


def _digest(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _records(purelib):
    return sorted(Path(purelib).glob("*.dist-info/RECORD"))


def _distribution_record(purelib, name):
    found = [path for path in _records(purelib)
             if path.parent.name.partition("-")[0].lower() == name.lower()]
    if len(found) != 1:
        raise RuntimeError("expected one installed distribution %s, found %d" % (name, len(found)))
    return found[0]


def _read_rows(record):
    with record.open(newline="", encoding="utf-8") as handle:
        return [row for row in csv.reader(handle) if row]


def _write_rows(record, rows):
    # pip's layout: sorted rows, "\n" line ends, RECORD itself without hash and size.
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerows(sorted(rows))
    record.write_text(buffer.getvalue(), encoding="utf-8")


def _resolve(purelib, relative):
    return Path(purelib, relative).resolve()


def _inside(path, purelib):
    return path.is_relative_to(Path(purelib).resolve())


def product_sources(purelib):
    """The product's Python sources as RECORD lists them (paths relative to purelib)."""
    rows = _read_rows(_distribution_record(purelib, PRODUCT))
    return sorted(row[0] for row in rows if row[0].endswith(".py") and _inside(_resolve(purelib, row[0]), purelib))


def compile_product(purelib):
    """Compile every product source to checked-hash bytecode at its installed path; return the cache paths."""
    caches = []
    for relative in product_sources(purelib):
        source = Path(purelib, relative)
        cache = Path(importlib.util.cache_from_source(str(source)))
        py_compile.compile(str(source), cfile=str(cache), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        caches.append(cache.relative_to(purelib).as_posix())
    return caches


def align_records(purelib, added=()):
    """Rewrite each RECORD to the final files: current hash and size, the added product caches, and no rows for
    files that the image build removed outside the package directory (command line scripts)."""
    purelib = Path(purelib)
    product = _distribution_record(purelib, PRODUCT)
    for record in _records(purelib):
        own = record.relative_to(purelib).as_posix()
        names = {row[0] for row in _read_rows(record)}
        if record == product:
            names.update(added)
        rows = []
        for name in names:
            path = _resolve(purelib, name)
            if name == own:
                rows.append([name, "", ""])
            elif path.is_file():
                data = path.read_bytes()
                rows.append([name, _digest(data), str(len(data))])
            elif _inside(path, purelib):
                raise RuntimeError("%s lists a missing installed file %s" % (own, name))
        _write_rows(record, rows)


def install(purelib):
    align_records(purelib, compile_product(purelib))


def bytecode_errors(purelib):
    """Every product source has checked-hash bytecode of exactly that source, compiled at its installed path,
    and no product bytecode lacks its source."""
    purelib = Path(purelib)
    errors = []
    sources = product_sources(purelib)
    caches = set()
    for relative in sources:
        source = purelib / relative
        cache = Path(importlib.util.cache_from_source(str(source)))
        caches.add(cache)
        if not cache.is_file():
            errors.append("no bytecode for " + relative)
            continue
        data = cache.read_bytes()
        flags = int.from_bytes(data[4:8], "little")
        if data[:4] != importlib.util.MAGIC_NUMBER or flags != CHECKED_HASH_FLAGS:
            errors.append("bytecode of %s is not checked-hash (flags %d)" % (relative, flags))
            continue
        if data[8:16] != importlib.util.source_hash(source.read_bytes()):
            errors.append("bytecode of %s does not match its source" % relative)
            continue
        if marshal.loads(data[16:]).co_filename != str(source):
            errors.append("bytecode of %s names another path" % relative)
    for top in sorted({Path(relative).parts[0] for relative in sources}):
        for stray in sorted((purelib / top).rglob("*.pyc")):
            if stray not in caches:
                errors.append("bytecode without product source " + stray.relative_to(purelib).as_posix())
    return errors


def record_errors(purelib):
    """Every RECORD row names an existing file with its hash and size; every file of the product packages,
    bytecode included, is in the product RECORD."""
    purelib = Path(purelib)
    errors = []
    for record in _records(purelib):
        own = record.relative_to(purelib).as_posix()
        for row in _read_rows(record):
            name = row[0]
            path = _resolve(purelib, name)
            if name == own:
                continue
            if not path.is_file():
                errors.append("%s: missing %s" % (own, name))
                continue
            data = path.read_bytes()
            if row[1:3] != [_digest(data), str(len(data))]:
                errors.append("%s: hash or size of %s" % (own, name))
    product = _distribution_record(purelib, PRODUCT)
    listed = {row[0] for row in _read_rows(product)}
    for top in sorted({Path(name).parts[0] for name in product_sources(purelib)}):
        for path in sorted((purelib / top).rglob("*")):
            name = path.relative_to(purelib).as_posix()
            if path.is_file() and name not in listed:
                errors.append("%s: unlisted %s" % (product.relative_to(purelib).as_posix(), name))
    return errors


def source_compiles(purelib, modules=ENTRY_MODULES):
    """Import the modules and return the product sources that were compiled instead of loaded from bytecode."""
    compiled = []
    original = importlib.machinery.SourceFileLoader.source_to_code
    root = Path(purelib).resolve()

    def watch(loader, data, path, *args, **kwargs):
        # The loader compiles a source only when no valid bytecode exists.
        source = Path(path).resolve()
        if source.is_relative_to(root):
            compiled.append(source.relative_to(root).as_posix())
        return original(loader, data, path, *args, **kwargs)

    importlib.machinery.SourceFileLoader.source_to_code = watch
    try:
        for module in modules:
            importlib.import_module(module)
    finally:
        importlib.machinery.SourceFileLoader.source_to_code = original
    return sorted(compiled)


def check(purelib):
    errors = bytecode_errors(purelib) + record_errors(purelib)
    if not errors:
        errors = ["compiled at runtime: " + name for name in source_compiles(purelib)]
    return errors


def main(argv):
    purelib = sysconfig.get_path("purelib")
    command = argv[1] if len(argv) > 1 else "check"
    if command == "install":
        install(purelib)
        return 0
    if command == "check":
        errors = check(purelib)
        for error in errors:
            print(error, file=sys.stderr)
        print("image bytecode and RECORD: %s (%d product sources)" % ("FAIL" if errors else "OK",
                                                                       len(product_sources(purelib))))
        return 1 if errors else 0
    print("usage: image_bytecode.py install|check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
