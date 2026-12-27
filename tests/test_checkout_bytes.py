"""Git checkout must preserve the bytes used by enrollment, audit and replay."""

from collections import Counter
import hashlib
import io
from itertools import batched
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
JUNOS = "components/netops-core/src/netops_core/plugins/ju/disclosure/disclosure_strict/tables/junos.py"
RECORDS = "release/tests/fixtures/parita-1.0.23/zaznamy/zaznamy.json"


def git(repo, *args, data=b""):
    return subprocess.run(
        ["git", "-C", repo, "-c", "core.autocrlf=false", "-c", "user.name=Test",
         "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", *args],
        input=data, stdout=subprocess.PIPE, check=True,
    ).stdout


def inputs(repo):
    # Inventory the data directories independently of their depth and file formats.
    if (ROOT / ".git").exists():
        files = git(ROOT, "ls-files", "-z")
    else:
        # The root suite also runs from a source archive without Git metadata.
        files = git(repo, f"--work-tree={ROOT}", "ls-files", "-z", "--others", "--exclude-standard")
    for name in files.decode().split("\0")[:-1]:
        path = Path(name)
        if ({"fixtures", "golden", "evidence", "profiles", "catalog"}.intersection(path.parts[:-1])
                or path.suffix in {".py", ".json", ".tsv", ".out", ".txt", ".conf"}):
            yield name


def snapshot(repo):
    git(repo, "init", "-q")
    names = [".gitattributes", *inputs(repo)]
    git(repo, f"--work-tree={ROOT}", "update-index", "--add", "-z", "--stdin",
        data=b"".join(name.encode() + b"\0" for name in names))
    git(repo, "commit", "-qm", "Checkout inputs")


def blobs(repo):
    paths = git(repo, "ls-files", "-z").decode().split("\0")[:-1]
    paths.remove(".gitattributes")
    requests = b"".join(f"HEAD:{path}\n".encode() for path in paths)
    stream = io.BytesIO(git(repo, "cat-file", "--batch", data=requests))
    for path in paths:
        _, kind, size = stream.readline().split()
        if kind != b"blob":
            raise ValueError(f"Expected a blob for {path}")
        yield path, stream.read(int(size))
        stream.read(1)  # Git's separator, outside the blob.


def matches_capture(data, source):
    return len(data) == source["bytes"] and hashlib.sha256(data).hexdigest() == source["sha256"]


class CheckoutBytesTest(unittest.TestCase):
    def test_attributes_cover_new_paths_and_preserve_recordings(self):
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw)
            git(repo, "init", "-q")
            (repo / ".gitattributes").write_bytes((ROOT / ".gitattributes").read_bytes())
            for path, text, eol in (
                (JUNOS, "set", "lf"),
                ("plugin/plan/profiles/example.json", "set", "lf"),
                ("data.tsv", "set", "lf"),
                ("capture.out", "unset", "unspecified"),
                ("capture.txt", "unset", "unspecified"),
                ("component/tests/golden/example.conf", "unset", "unspecified"),
                ("tests/v1/fixtures/example.conf", "unset", "unspecified"),
                ("tests/v1/fixtures/example.json", "set", "lf"),
                ("tests/v1/fixtures/example.py", "set", "lf"),
                ("tests/fixtures/raw", "unset", "unspecified"),
                ("component/tests/fixtures/nested/input.tsv", "unset", "unspecified"),
                ("release/evidence/example/report.json", "unset", "unspecified"),
            ):
                with self.subTest(path=path):
                    attrs = git(repo, "check-attr", "text", "eol", "--", path).decode().splitlines()
                    self.assertEqual(attrs, [f"{path}: text: {text}", f"{path}: eol: {eol}"])

    def test_both_checkouts_match_the_same_blobs(self):
        with tempfile.TemporaryDirectory() as raw:
            repo = Path(raw) / "source"
            repo.mkdir()
            snapshot(repo)
            lf, auto = Path(raw) / "false", Path(raw) / "true"
            for work in (lf, auto):
                git(repo, "-c", f"core.autocrlf={work.name}", "worktree", "add", "-q", "--detach", work, "HEAD")

            counts = Counter()
            changed = Counter()
            for path, blob in blobs(repo):
                if "/profiles/" in path and path.endswith(".json"):
                    group = "profiles"
                elif "/catalog/" in path and path.endswith(".json"):
                    group = "catalogs"
                elif path.startswith("release/evidence/"):
                    group = "evidence"
                elif path.endswith((".out", ".txt", ".conf")):
                    group = Path(path).suffix
                    if b"\n" in blob:
                        group += " CRLF" if b"\r\n" in blob else " LF"
                else:
                    group = "other"
                counts[group] += 1
                original = (ROOT / path).read_bytes()
                left, right = (lf / path).read_bytes(), (auto / path).read_bytes()
                if not original == blob == left == right:
                    changed[group] += 1

            self.assertEqual(counts["profiles"], 461)
            self.assertGreater(counts["catalogs"], 0)
            self.assertGreater(counts["evidence"], 0)
            self.assertGreater(counts[".conf LF"], 0)
            for ext in (".out", ".txt"):
                self.assertGreater(counts[ext + " CRLF"], 0)
                self.assertGreater(counts[ext + " LF"], 0)
            self.assertFalse(changed, f"Changed checkout bytes: {dict(changed)}")

            # Binary or empty captures can survive autocrlf even without protection.
            attrs = git(repo, "check-attr", "--cached", "-z", "--stdin", "text", "eol",
                        data=git(repo, "ls-files", "-z")).decode().split("\0")
            for path, _, text, _, _, eol in batched(attrs[:-1], 6, strict=True):
                if path != ".gitattributes":
                    self.assertTrue(text == "unset" or eol == "lf", path)

            records = json.loads((auto / RECORDS).read_bytes())["zaznamy"]
            sources = [case["input"] for case in records]
            self.assertTrue(sources)
            for source in sources:
                for work in (lf, auto):
                    data = (work / source["path"]).read_bytes()
                    self.assertTrue(matches_capture(data, source), source["path"])
            source = next(item for item in sources if item["bytes"])
            data = (auto / source["path"]).read_bytes()
            self.assertFalse(matches_capture(bytes([data[0] ^ 1]) + data[1:], source))
