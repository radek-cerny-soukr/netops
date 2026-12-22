"""Rebuild the support documents and query catalog twice from the checkout."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
HELPER = Path("components/netops-helper")
CATALOG = HELPER / "docs/query-catalog.md"
RENDERER = HELPER / "tests/support/render_query_catalog_docs.py"
# The recorded Fortinet query catalogues (independent of the registered plugin) that the renderer reads.
CATALOGUES = "tests/fixtures/real/*/catalogue.json"
OUTPUTS = ("release/support-evidence.json", "release/support-details.md", "README.md",
           "docs/verified-support.md", CATALOG)


def generate(directory):
    # The matrix uses the checkout's hand-written Markdown sections as templates
    # and only the evidence just produced in this directory.
    release = directory / "release"
    release.mkdir(parents=True)
    python = [sys.executable, "-B"]
    subprocess.run([*python, "-m", "release.support_records", "--output", release], cwd=ROOT, check=True)
    subprocess.run([*python, "release/support_matrix.py", "--generate", "docs",
                    "--evidence", release / "support-evidence.json", "--output", directory],
                   cwd=ROOT, check=True)

    # The catalog renderer writes relative to its own file. Give it only its
    # inputs and an empty output path, without copying the role test fixtures
    # other than the recorded query catalogues it compares the plugin against.
    (directory / RENDERER).parent.mkdir(parents=True)
    shutil.copyfile(ROOT / RENDERER, directory / RENDERER)
    for catalogue in sorted((ROOT / HELPER).glob(CATALOGUES)):
        target = directory / catalogue.relative_to(ROOT)
        target.parent.mkdir(parents=True)
        shutil.copyfile(catalogue, target)
    shutil.copytree(ROOT / HELPER / "docs", directory / HELPER / "docs",
                    ignore=shutil.ignore_patterns(CATALOG.name))
    for src in ("src", "components/netops-core/src", HELPER / "src"):
        link = directory / src
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(ROOT / src, target_is_directory=True)
    subprocess.run([*python, "-I", "-S", directory / RENDERER], cwd=directory, check=True)


def compare(first, second):
    for name in OUTPUTS:
        content = (first / name).read_bytes()
        if content != (second / name).read_bytes():
            raise ValueError(f"generated runs differ for {name}")
        if content != (ROOT / name).read_bytes():
            raise ValueError(f"checkout differs for {name}")


def untracked_files():
    output = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=ROOT)
    return set(output.split(b"\0")) - {b""}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    before = untracked_files()
    with TemporaryDirectory() as work:
        first, second = Path(work) / "first", Path(work) / "second"
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(generate, (first, second)))
        compare(first, second)
        for name in OUTPUTS:
            print(sha256((first / name).read_bytes()).hexdigest(), name)
    subprocess.run([sys.executable, "-B", "release/support_matrix.py", "--check", "--enforce"],
                   cwd=ROOT, check=True)
    if untracked_files() - before:
        raise SystemExit("Generator left untracked files in the checkout")


if __name__ == "__main__":
    main()
