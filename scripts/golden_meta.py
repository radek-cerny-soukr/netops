#!/usr/bin/env python3
"""Check or update the byte lengths and SHA-256 digests of Admin fixtures.

The initial EXOS import already paired anonymized captures with stale metadata
(17 digests and 15 lengths). The captures stayed byte-for-byte unchanged through
the metadata correction. Review any fixture changes before using --write, and
compute the metadata from the final anonymized bytes.
"""

import argparse
import ast
from hashlib import sha256
from itertools import accumulate
from pathlib import Path
from stat import S_IMODE
import sys
from tempfile import NamedTemporaryFile


def dict_entries(node):
    return {ast.literal_eval(key): value for key, value in zip(node.keys, node.values)}


def check_listed(tests, table, paths, listed):
    unlisted = sorted(set(paths) - listed.keys())
    if unlisted:
        names = ", ".join(str(path.relative_to(tests)) for path in unlisted)
        raise ValueError(f"missing entries in {table}: {names}")


def fixture_fields(source, tests):
    tables = {
        statement.targets[0].id: dict_entries(statement.value)
        for statement in ast.parse(source).body
        if isinstance(statement, ast.Assign) and isinstance(statement.targets[0], ast.Name)
        and statement.targets[0].id in {"GOLDEN_META", "FABRIC_ENGINE_GOLDEN_META"}
    }
    golden = {tests / "golden" / (key + ".conf"): node for key, node in tables["GOLDEN_META"].items()}
    check_listed(tests, "GOLDEN_META", (tests / "golden/exos").rglob("*.conf"), golden)
    directory = tests / "fixtures/fabric_engine_exec"
    fabric = {directory / name: node for name, node in tables["FABRIC_ENGINE_GOLDEN_META"].items()}
    captures = (path for path in directory.rglob("*") if path.is_file() and path != directory / "PROVENANCE.md")
    check_listed(tests, "FABRIC_ENGINE_GOLDEN_META", captures, fabric)
    for path, node in golden.items():
        fields = dict_entries(node)
        yield path, fields["length_bytes"], fields["sha256"]
    for path, node in fabric.items():
        _, length, digest = node.elts
        yield path, length, digest


def update_metadata(tests, write):
    metadata = tests / "golden_meta.py"
    source = metadata.read_bytes()
    # AST columns count UTF-8 bytes. Edit only the generated literals to preserve capture details and formatting.
    offsets = list(accumulate((len(line) for line in source.splitlines(keepends=True)), initial=0))
    edits = []
    for path, length, digest in fixture_fields(source, tests):
        contents = path.read_bytes()
        stale = []
        for field, node, value in (("length_bytes", length, len(contents)),
                                   ("sha256", digest, sha256(contents).hexdigest())):
            if ast.literal_eval(node) == value:
                continue
            start = offsets[node.lineno - 1] + node.col_offset
            end = offsets[node.end_lineno - 1] + node.end_col_offset
            old = source[start:end]
            replacement = f'"{value}"' if field == "sha256" and old.startswith(b'"') else repr(value)
            edits.append((start, end, replacement.encode("ascii")))
            stale.append(field)
        if stale and not write:
            verb = "differs" if len(stale) == 1 else "differ"
            print(f"{path.relative_to(tests)}: {', '.join(stale)} {verb}", file=sys.stderr)

    if not edits:
        return 0
    if not write:
        print("Run python3 -B scripts/golden_meta.py --write to refresh the metadata.", file=sys.stderr)
        return 1
    for start, end, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[end:]

    mode = S_IMODE(metadata.stat().st_mode)
    with NamedTemporaryFile(dir=metadata.parent, delete=False) as temporary:
        output = Path(temporary.name)
        try:
            temporary.write(source)
            temporary.close()
            output.chmod(mode)
            output.replace(metadata)
        finally:
            output.unlink(missing_ok=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report stale metadata without writing")
    mode.add_argument("--write", action="store_true", help="refresh lengths and digests")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="repository root (defaults to the tree containing this script)")
    args = parser.parse_args()
    try:
        return update_metadata(args.root / "components/netops-admin/tests", args.write)
    except (OSError, KeyError, SyntaxError, ValueError) as error:
        print(f"Cannot process golden metadata: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
