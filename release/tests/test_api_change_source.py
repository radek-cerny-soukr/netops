"""Keep release comparisons on the shared declaration reader."""
from pathlib import Path
import re
import subprocess
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
CURRENT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
SERIES, PATCH = CURRENT.rsplit(".", 1)
PREVIOUS = f"{SERIES}.{int(PATCH) - 1}"
PAIR = f"{PREVIOUS}-{CURRENT}"
CANONICAL = f"release/acceptance/api-changes-{PAIR}.json"
EXEMPT = {
    "release/tests/test_api_change_source.py": "Negative examples of forbidden readers and lists",
    "release/tests/test_api_changes.py": "Synthetic valid and invalid records for the reader",
    "release/tests/test_api_compare.py": "Historical declarations and temporary CLI inputs",
    "release/acceptance/tests/test_generate_api_changes.py": "Round-trip fixtures for the generator",
    "release/acceptance/tests/test_live_scenario_1025.py": "Synthetic declaration entry in a temporary copy of the "
                                                          "declaration for the port-role test",
    "components/netops-admin/tests/api_declarations.py": "Historical tool description digest checks",
    CANONICAL: "The reviewed declaration itself",
    "release/api_changes.py": "The reader that owns the declaration path",
}
READ = re.compile(r"\b(open|read_text|read_bytes|load_api_changes|text|cat|jq|readFileSync|readFile|readFileAsync|read|load|loads|sed|awk)\b")
LIST = re.compile(r"(expected|allowed|approved|known|intentional)[\w.-]*(diff|change|delta)|"
                  r"(diff|change|delta)[\w.-]*(allowlist|expected)", re.I)
DATA = {".json", ".jsonl", ".yaml", ".yml", ".toml", ".csv", ".txt"}


def version_pattern(version):
    return r"[._-]?".join(map(re.escape, version.split(".")))


TARGET_VERSION = version_pattern(CURRENT)
TARGET = re.compile(rf"(?<![0-9a-f]){TARGET_VERSION}(?![0-9a-f])")
SOURCE = re.compile(rf"(?<![0-9a-f]){version_pattern(PREVIOUS)}(?![0-9a-f])")
DYNAMIC = re.compile(r"api-changes-([%{*$]|" + re.escape(PAIR) + r")")


def violation(path, text):
    # Known limitation (kept on purpose, the heuristic is not changed): the version patterns match any text, so
    # a comment that names a release or a number matching a version without separators in a
    # file that also reads text or names api-changes counts as a pair and can make a harmless file a violation.
    # Rephrase such a comment instead of adding an exemption; a real second reader or list must still fail.
    if path in EXEMPT:
        return False
    context = path + "\n" + text
    target = TARGET.search(context)
    pair = target and SOURCE.search(context)
    dynamic = DYNAMIC.search(text)
    if (dynamic or (pair and "api-changes-" in text)) and READ.search(text):
        return True
    if re.search(r"declaration_path\(", text) and re.search(
            r"\b(open|read_text|read_bytes|load_api_changes)\s*\([^)]*declaration_path|"
            r"declaration_path\([^)]*\)\.(read_text|read_bytes)\(", text):
        return True
    if target and LIST.search(path):
        return True
    if target and re.search(rf"(expected|allowed|approved|known)[\w.-]*(diff|change|delta)[\w.-]*{TARGET_VERSION}", text, re.I):
        return True
    if not pair:
        return False
    if LIST.search(context) or re.search(r"(diffs?|deltas?|changes?)[._-]", path, re.I):
        return True
    return bool(re.search(r"""['"]?(changes|behavior)['"]?\s*[:=]\s*\[""", text) or
                all(key in text for key in ("operation", "aspect", "before", "after")))


class SingleSource(unittest.TestCase):
    def test_tracked_sources(self):
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
        problems = []
        for name in filter(None, tracked):
            path = Path(name)
            if set(path.parts) & {"ref", "task-evidence", "evidence", "fixtures", "testdata"}:
                continue
            if "tests" in path.parts and path.suffix in DATA:
                continue
            if path.suffix not in DATA | {".py", ".sh", ".bash", ".js", ".ts", ".ps1", ""}:
                continue
            if violation(name, (ROOT / path).read_text(errors="replace")):
                problems.append(name)
        self.assertEqual(problems, [])

    def test_other_readers_and_lists(self):
        old, new = PREVIOUS.replace(".", ""), CURRENT.replace(".", "")
        for name, body in [
            ("src/read.py", f"open('{CANONICAL}')"),
            ("release/check.py", "path = f'api-changes-{old}-{new}.json'\njson.loads(path.read_text())"),
            ("release/acceptance/read.py", "open(api_changes.declaration_path(old, new))"),
            ("release/acceptance/check.sh", f"jq .changes {CANONICAL}"),
            (f"release/expected-diffs-{PAIR}.yaml", "[]"),
            ("components/example.py", f"EXPECTED_CHANGES_{old}_{new} = []"),
            ("release/replay.py", f"ALLOWED_DIFFS_{new} = []"),
            (f"release/other-{PAIR}.json", '[{"operation":"query","aspect":"state","before":1,"after":2}]'),
            ("release/copy.json", f'{{"from":"{PREVIOUS}","to":"{CURRENT}","changes":[]}}'),
        ]:
            with self.subTest(name=name):
                self.assertTrue(violation(name, body))
        self.assertFalse(violation("src/parser.py", "expected_diff = []"))
        older = f"{SERIES}.{int(PATCH) - 2}"
        self.assertFalse(violation("release/old.py", f"open('api-changes-{older}-{PREVIOUS}.json')"))


if __name__ == "__main__":
    unittest.main()
