#!/usr/bin/env python3
"""Truth-check record of an attempt that changes public text (DK7).

An attempt that changes public text (README, CHANGELOG, docs, release notes, component docs, env.example) must
record in its RESULT.md, for every changed text file, at least one line

    PRAVDIVOST: <changed file> <what was checked> -> <reference>[, <reference> ...]

The changed file is the first word after the marker, exactly its path; a reference is ``path:line`` or
``path:first-last`` of code, a test or evidence that supports the changed statements: an existing file of the
checked tree or of the attempt directory (next to RESULT.md), within its line count. The checked RESULT.md, any
RESULT.md or TASK.md and the public texts themselves (README, CHANGELOG, docs, notes, component docs, env.example)
are not a source of truth. The changed files come from ``git diff`` (--base, --head; without --head also the
uncommitted and the untracked files of the working tree) or from --changed. release-check.sh --attempt calls this
check; until the freeze it reports (rc 0), with --enforce a missing or unsupported record gives rc 1; rc 2 =
unreadable input.
"""
import argparse
import posixpath
import re
import sys
from pathlib import Path, PurePosixPath
from unicodedata import normalize

sys.path.insert(0, str(Path(__file__).resolve().parent))
from git_tree import Tree, git  # noqa: E402

MARKER = "PRAVDIVOST:"
TEXT_FILES = (re.compile(r"^[^/]+\.md$"), re.compile(r"^env\.example$"), re.compile(r"^docs/.+\.md$"),
              re.compile(r"^release/[^/]+\.md$"), re.compile(r"^components/[^/]+/[^/]+\.md$"),
              re.compile(r"^components/[^/]+/docs/.+\.md$"))
NOT_TEXT = re.compile(r"(?:^|/)tests?/|^(?:TASK|RESULT)\.md$")
NOT_EVIDENCE = re.compile(r"(?:^|/)(?:TASK|RESULT)\.md$")
REFERENCE = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+):(\d+)(?:[-–](\d+))?(?![\w])")


def is_text(path):
    return not NOT_TEXT.search(path) and any(p.match(path) for p in TEXT_FILES)


def changed_files(root, base, head):
    names = git(root, "diff", "--name-only", "--no-renames", "-z", "%s...%s" % (base, head or "HEAD")).split("\0")
    if head is None:  # uncommitted and untracked files of the working tree belong to the attempt too
        names += git(root, "diff", "--name-only", "--no-renames", "-z", "HEAD").split("\0")
        names += git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0")
    return sorted(set(names) - {""})


def path_key(path):
    return normalize("NFC", posixpath.normpath(path))


def line_count(tree, attempt, path):
    data = tree.read(path)
    if data is None and attempt is not None:
        candidate = (attempt / path).resolve()
        if attempt.resolve() in candidate.parents and candidate.is_file():
            data = candidate.read_bytes()
    return None if data is None else len(data.decode("utf-8", "replace").splitlines())


def not_evidence(ref, texts, attempt, result):
    """Why a reference cannot support a public text, or None."""
    if path_key(ref) in texts:
        return "a changed text file"
    if NOT_EVIDENCE.search(ref):
        return "a RESULT.md or TASK.md"
    if is_text(ref):
        return "a public text"
    if attempt is not None and result is not None and (attempt / ref).resolve() == result.resolve():
        return "the checked RESULT.md"
    return None


def check(result_text, changed, tree, attempt=None, result=None):
    texts = [path for path in changed if is_text(path_key(path))]
    if not texts:
        return [("PASS", "no public text changed")]
    records = {}
    for line in result_text.splitlines():
        line = line.strip()
        if line.startswith(MARKER):
            fields = line[len(MARKER):].split(None, 1)
            if fields:
                records.setdefault(path_key(fields[0]), []).append(line)
    text_keys = {path_key(path) for path in texts}
    rows = []
    for path in texts:
        named = records.get(path_key(path), [])
        if not named:
            rows.append(("FAIL", "%s changed, but RESULT.md has no '%s %s ... -> <code/test/evidence path:line>' line"
                         % (path, MARKER, path)))
            continue
        good, bad = [], []
        for line in named:
            if "->" not in line:
                bad.append("no '->' before the references")
                continue
            for match in REFERENCE.finditer(line.split("->", 1)[1]):
                ref, first, last = posixpath.normpath(match.group(1)), int(match.group(2)), int(match.group(3) or match.group(2))
                total = line_count(tree, attempt, ref) if not ref.startswith("../") and ref != ".." else None
                reason = not_evidence(ref, text_keys, attempt, result)
                if reason:
                    bad.append("%s is %s, not a source of truth" % (match.group(0), reason))
                elif total is None:
                    bad.append("%s does not exist in the tree or the attempt directory" % match.group(0))
                elif not 1 <= first <= last <= total:
                    bad.append("%s is outside the %d lines of %s" % (match.group(0), total, ref))
                else:
                    good.append(match.group(0))
        if good:
            rows.append(("PASS", "%s: checked against %s" % (path, ", ".join(good))))
        else:
            rows.append(("FAIL", "%s: no usable reference after '->' (%s)" % (path, "; ".join(bad) or "none given")))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--result", required=True, help="RESULT.md of the attempt")
    parser.add_argument("--root", default=".", help="Git repository of the attempt")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--base", help="base revision; the attempt's changes are base...head")
    source.add_argument("--changed", nargs="+", help="changed files, relative to the repository")
    parser.add_argument("--head", help="head revision (default: HEAD plus uncommitted changes)")
    parser.add_argument("--enforce", action="store_true", help="blocking mode: rc 1 on FAIL")
    args = parser.parse_args(argv)
    try:
        result = Path(args.result)
        text = result.read_text(encoding="utf-8")
        changed = args.changed if args.changed else changed_files(args.root, args.base, args.head)
        rows = check(text, changed, Tree(args.root, args.head), result.resolve().parent, result)
    except (OSError, ValueError, UnicodeError) as error:
        print("attempt_docs_check=ERROR %s: %s" % (type(error).__name__, error))
        return 2
    for status, detail in rows:
        print("attempt_docs_check: %s %s" % (status, detail))
    failed = any(status == "FAIL" for status, _ in rows)
    print("attempt_docs_check=%s mode=%s" % ("FAIL" if failed else "PASS", "enforce" if args.enforce else "report"))
    return 1 if failed and args.enforce else 0


if __name__ == "__main__":
    sys.exit(main())
