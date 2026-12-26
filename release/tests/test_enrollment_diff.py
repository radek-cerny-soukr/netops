import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "release"))
import api_changes  # noqa: E402
import enrollment_diff  # noqa: E402
from git_tree import Tree  # noqa: E402

FIXTURES = HERE / "fixtures" / "docs-gate"
TOOL = ROOT / "release" / "enrollment_diff.py"
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

AST_SOURCE = """\
from dataclasses import dataclass

@dataclass
class Required:
    x: int

@dataclass
class Defaulted:
    x: int = 0

def describe(*args, required, optional=None, **kwargs):
    global result
    from . import x
    from math import sqrt as root
    with x() as resource, x():
        result = f"{required=}, {optional!r:>10}, {resource}"
    for arg in args:
        assert arg
    try:
        assert required, "required"
        match required:
            case None:
                return
            case [head, *tail] as whole if tail:
                return whole[head::2]
            case {"x": x}:
                return x[:]
            case {"y": value, **rest}:
                return value[1:2], rest
            case [*_]:
                raise ValueError("unexpected list") from TypeError()
            case _:
                raise ValueError("unexpected value")
    except:
        raise
    return root(4), (lambda value: value)(0), {**kwargs}, x(**kwargs)

def collections(values):
    yield
    yield [x for x in values], {x: x for x in values}, {x for x in values}

async def gather(manager, values) -> list:
    async with manager() as resource:
        async for value in values:
            await resource(value)
    return [value async for value in values]
"""


# Python 3.11 reference of the canonical AST serialization. The binding hash must not depend on the
# Python version, so the tests compare _canonical_ast of the running Python with this fixed data.
# Generated on Python 3.11 (image python:3.11-slim) from the repository root by:
#   python3 -B -c 'import json, sys; sys.path.insert(0, "release/tests"); import test_enrollment_diff as t; \
#     print(json.dumps(t.python_311_reference(), indent=1, sort_keys=True))' \
#     > release/tests/fixtures/ast-python-3.11.json
PYTHON_311_FIXTURE = HERE / "fixtures" / "ast-python-3.11.json"


def python_311_reference():
    """Reference data from the running Python; run only on Python 3.11 to regenerate the fixture."""
    if sys.version_info[:2] != (3, 11):
        raise RuntimeError("the AST reference must be generated on Python 3.11")
    dumps = {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(AST_SOURCE).body
             if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))}
    # Fields that default to None in Python 3.11; ast.dump omits them when they are None.
    fields = {}
    for name, cls in vars(ast).items():
        if isinstance(cls, type) and issubclass(cls, ast.AST):
            omitted = [field for field in cls._fields if getattr(cls, field, ...) is None]
            if omitted:
                fields[name] = omitted
    return {"python": "%d.%d.%d" % sys.version_info[:3], "ast_dump": dumps, "none_default_fields": fields}


def python_311_fixture():
    return json.loads(PYTHON_311_FIXTURE.read_text(encoding="utf-8"))


def snapshot(version):
    return enrollment_diff.load_snapshot(FIXTURES / ("enrollment-%s.json" % version))


def git(directory, *args):
    subprocess.run(["git", "-C", str(directory), *args], check=True, capture_output=True, env=GIT_ENV)


class CanonicalBinding(unittest.TestCase):
    def test_ast_dump_matches_python_311(self):
        reference = python_311_fixture()["ast_dump"]
        nodes = {node.name: node for node in ast.parse(AST_SOURCE).body
                 if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))}
        self.assertEqual(sorted(nodes), sorted(reference))
        for name, node in nodes.items():
            with self.subTest(node=name):
                self.assertEqual(enrollment_diff._canonical_ast(node), reference[name])

    def test_sample_ast_hash_matches_python_311(self):
        serialized = enrollment_diff._canonical_ast(ast.parse(AST_SOURCE))
        self.assertEqual(hashlib.sha256(serialized.encode()).hexdigest(),
                         "ef45e93cf2e0e996850aab26237f02aa2990d021e21ebdd19ac5ca770a94caa9")

    def test_eager_imports_match_python_311(self):
        self.assert_eager_imports_match_python_311()

    def assert_eager_imports_match_python_311(self):
        examples = (
            ("import math as m", "Import(names=[alias(name='math', asname='m')])"),
            ("from math import sqrt", "ImportFrom(module='math', names=[alias(name='sqrt')], level=0)"),
        )
        for source, expected in examples:
            with self.subTest(source=source):
                node = ast.parse(source).body[0]
                self.assertEqual(enrollment_diff._canonical_ast(node), expected)

    def test_explicit_lazy_imports_keep_the_lazy_flag(self):
        if sys.version_info[:2] >= (3, 15):
            for source in ("lazy import math", "lazy from math import sqrt"):
                with self.subTest(source=source):
                    node = ast.parse(source).body[0]
                    self.assertIn(", is_lazy=1)", enrollment_diff._canonical_ast(node))
        else:
            self.assertNotIn("is_lazy", ast.Import._fields)
            self.assertNotIn("is_lazy", ast.ImportFrom._fields)
            self.assert_eager_imports_match_python_311()

    def test_omitted_fields_match_python_311_defaults(self):
        expected = {name: tuple(fields) for name, fields in python_311_fixture()["none_default_fields"].items()}
        self.assertEqual(enrollment_diff._LEGACY_NONE_FIELDS, expected)

    def test_ast_hash_matches_python_311(self):
        source = """def binding():
    '''ignored'''
    def inner(value):
        return
    return {'value': inner(None), **{}}
"""
        node = ast.parse(source).body[0]
        serialized = enrollment_diff._without_docstring(node)
        self.assertEqual(hashlib.sha256(serialized.encode()).hexdigest(),
                         "5eb39ffba39d5ddbb04d21a5538682765bf385296640d581d57b934a16d316f7")


class ReleasedBindings(unittest.TestCase):
    """Snapshots of the release tags (fixtures/docs-gate/PROVENANCE.md)."""

    def test_1012_to_1013_requires_re_enrollment_for_the_profile_hashes(self):
        result = enrollment_diff.compare(snapshot("1.0.12"), snapshot("1.0.13"))
        self.assertTrue(result["re_enroll"])
        self.assertEqual((result["profiles"]["from"], result["profiles"]["to"]), (178, 188))
        self.assertEqual((len(result["profiles"]["added"]), len(result["profiles"]["changed"])), (10, 178))
        self.assertEqual(result["profiles"]["removed"], [])
        self.assertEqual(len(result["reasons"]), 1, result["reasons"])
        self.assertIn("10 added, 178 changed", result["reasons"][0])
        self.assertEqual((result["from"]["version"], result["to"]["version"]), ("1.0.12", "1.0.13"))

    def test_1011_to_1012_matches_the_released_notes(self):
        result = enrollment_diff.compare(snapshot("1.0.11"), snapshot("1.0.12"))
        self.assertTrue(result["re_enroll"])
        self.assertEqual((len(result["profiles"]["added"]), len(result["profiles"]["changed"])), (158, 19))
        # The released notes state the same numbers.
        notes = (FIXTURES / "1.0.12-notes-1.0.12.md").read_text(encoding="utf-8")
        self.assertIn("1.0.12 adds 158 profile files and changes 19", notes)
        joined = "\n".join(result["reasons"])
        self.assertIn("enrollment code changed: binding()", joined)
        self.assertIn("Device fields added: fortiadc_https_port, fortiadc_https_sha256, host_key, wlans", joined)

    def test_1010_to_1011_keeps_enrollments_as_the_notes_say(self):
        result = enrollment_diff.compare(snapshot("1.0.10"), snapshot("1.0.11"))
        self.assertFalse(result["re_enroll"], result["reasons"])
        notes = (FIXTURES / "1.0.11-notes-1.0.11.md").read_text(encoding="utf-8")
        self.assertIn("Enrollments made with 1.0.10 stay valid after the upgrade", notes)
        summary = enrollment_diff.summary(result)
        self.assertIn("the binding inputs are identical", summary)
        self.assertNotIn("stay valid", summary)
        self.assertNotIn("requires a new enrollment", summary)
        self.assertNotIn("self-test", result["not_compared"])

    def test_same_release_needs_nothing(self):
        result = enrollment_diff.compare(snapshot("1.0.13"), snapshot("1.0.13"))
        self.assertFalse(result["re_enroll"])
        self.assertEqual(result["reasons"], [])

    def test_protocol_change_requires_re_enrollment(self):
        changed = dict(snapshot("1.0.13"), protocol="netops-enrollment/2")
        result = enrollment_diff.compare(snapshot("1.0.13"), changed)
        self.assertTrue(result["re_enroll"])
        self.assertIn("netops-enrollment/1 -> netops-enrollment/2", result["reasons"][0])

    def test_malformed_snapshot_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "s.json")
            for value in ({}, {"schema": "other"}, dict(snapshot("1.0.13"), profiles=[])):
                path.write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    enrollment_diff.load_snapshot(path)


class SourceTrees(unittest.TestCase):
    """Snapshots read from Git revisions and the working tree of a repository with the real Admin sources."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        admin = self.repo / enrollment_diff.ADMIN
        (admin / "profiles").mkdir(parents=True)
        for path in (enrollment_diff.ENROLLMENT, enrollment_diff.CONFIG):
            shutil.copyfile(ROOT / path, self.repo / path)
        profiles = sorted((ROOT / enrollment_diff.PROFILES).glob("*.json"))[:3]
        self.assertEqual(len(profiles), 3)
        for profile in profiles:
            shutil.copyfile(profile, admin / "profiles" / profile.name)
        self.profiles = [p.name for p in profiles]
        (admin / "profiles" / "README.txt").write_text("not a profile\n")
        (admin / "profiles" / "nested").mkdir()
        shutil.copyfile(profiles[0], admin / "profiles" / "nested" / "ignored.json")
        (self.repo / "pyproject.toml").write_text('[project]\nname = "netops"\nversion = "1.0.13"\n')
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "release")
        git(self.repo, "tag", "v1.0.13")

    def edit(self, path, old, new):
        file = self.repo / path
        text = file.read_text(encoding="utf-8")
        self.assertIn(old, text)
        file.write_text(text.replace(old, new, 1), encoding="utf-8")

    def test_git_revision_and_working_tree_give_the_same_snapshot(self):
        tagged, current = enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")), enrollment_diff.snapshot(Tree(self.repo))
        self.assertEqual(sorted(tagged["profiles"]), self.profiles)
        self.assertEqual(tagged["protocol"], "netops-enrollment/1")
        self.assertEqual(tagged["version"], "1.0.13")
        for key in ("protocol", "code", "fields", "profiles"):
            self.assertEqual(tagged[key], current[key], key)
        self.assertFalse(enrollment_diff.compare(tagged, current)["re_enroll"])

    def test_changed_profile_byte_requires_re_enrollment(self):
        profile = self.repo / enrollment_diff.PROFILES / self.profiles[1]
        profile.write_bytes(profile.read_bytes() + b"\n")
        result = enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                         enrollment_diff.snapshot(Tree(self.repo)))
        self.assertTrue(result["re_enroll"])
        self.assertEqual(result["profiles"]["changed"], [self.profiles[1]])

    def test_new_device_field_requires_re_enrollment(self):
        self.edit(enrollment_diff.CONFIG, "    fortiadc_https_sha256: str | None = None\n",
                  "    fortiadc_https_sha256: str | None = None\n    site: str | None = None\n")
        result = enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                         enrollment_diff.snapshot(Tree(self.repo)))
        self.assertEqual(result["reasons"], ["Device fields added: site"])

    def test_comment_or_docstring_in_binding_changes_nothing(self):
        source = (self.repo / enrollment_diff.ENROLLMENT).read_text()
        signature = next(line for line in source.splitlines(keepends=True) if line.startswith("def binding("))
        self.edit(enrollment_diff.ENROLLMENT, signature,
                  signature + "    \"\"\"Hash of the enrollment inputs.\"\"\"\n"
                  "    # explained\n")
        result = enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                         enrollment_diff.snapshot(Tree(self.repo)))
        self.assertFalse(result["re_enroll"], result["reasons"])

    def test_binding_code_change_requires_re_enrollment(self):
        self.edit(enrollment_diff.ENROLLMENT, '"export_status_file": config.export_status_file}',
                  '"export_status_file": config.export_status_file, "limits": config.limits}')
        result = enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                         enrollment_diff.snapshot(Tree(self.repo)))
        self.assertEqual(result["reasons"], ["enrollment code changed: binding()"])

    def test_cli_writes_result_and_snapshot(self):
        (self.repo / enrollment_diff.PROFILES / self.profiles[0]).unlink()
        output, written = self.repo / "upgrade.json", self.repo / "snapshot.json"
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "v1.0.13",
                               "--output", str(output), "--write-snapshot", str(written)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("re-enroll=yes", proc.stdout)
        result = json.loads(output.read_text())
        self.assertEqual(result["profiles"]["removed"], [self.profiles[0]])
        self.assertEqual(enrollment_diff.load_snapshot(written)["ref"], "working-tree")
        # Fingerprints of both sides let docs_gate refuse a result computed from other inputs (DK3).
        self.assertEqual(result["to"]["binding"], enrollment_diff.fingerprint(enrollment_diff.load_snapshot(written)))
        self.assertEqual(result["from"]["binding"],
                         enrollment_diff.fingerprint(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13"))))
        self.assertNotEqual(result["from"]["binding"], result["to"]["binding"])

    def test_cli_unknown_ref_or_missing_sources_is_rc_2(self):
        for args in (["--from-ref", "v9.9.9"], ["--from-snapshot", str(self.repo / "missing.json")]):
            proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), *args],
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2, proc.stdout)
            self.assertIn("enrollment_diff=ERROR", proc.stdout)
        (self.repo / enrollment_diff.ENROLLMENT).unlink()
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "v1.0.13"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2, proc.stdout)

    def test_repository_tree_is_readable(self):
        current = enrollment_diff.snapshot(Tree(ROOT))
        self.assertEqual(current["protocol"], "netops-enrollment/1")
        self.assertGreater(len(current["profiles"]), 100)


    def move(self, name, directory):
        target = self.repo / directory
        target.mkdir(parents=True, exist_ok=True)
        (self.repo / enrollment_diff.PROFILES / name).rename(target / name)

    def test_a_profile_moved_to_a_plugin_keeps_its_fingerprint(self):
        # Admin keys the fingerprint by the file name over all profile directories (profiles.profile_sources()).
        self.move(self.profiles[0], enrollment_diff.PROFILE_DIRECTORIES[1])
        self.move(self.profiles[1], enrollment_diff.PROFILE_DIRECTORIES[2])
        result = enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                         enrollment_diff.snapshot(Tree(self.repo)))
        self.assertFalse(result["re_enroll"], result["reasons"])
        self.assertEqual(result["profiles"], {"from": 3, "to": 3, "added": [], "removed": [], "changed": []})

    def test_a_profile_in_two_directories_is_refused(self):
        directory = self.repo / enrollment_diff.PROFILE_DIRECTORIES[1]
        directory.mkdir(parents=True)
        shutil.copyfile(self.repo / enrollment_diff.PROFILES / self.profiles[0], directory / self.profiles[0])
        with self.assertRaisesRegex(ValueError, "more than one profile directory"):
            enrollment_diff.snapshot(Tree(self.repo))

    def write_declaration(self, records):
        path = self.repo / api_changes.declaration_path("1.0.13", "1.0.14")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"from": "1.0.13", "to": "1.0.14", "changes": [], "behavior": records}))
        return path

    def declaration(self, profiles):
        before = {name: "0" * 64 for name in profiles}
        tagged = enrollment_diff.snapshot(Tree(self.repo, "v1.0.13"))
        before.update({name: tagged["profiles"][name] for name in profiles if name in tagged["profiles"]})
        after = {name: enrollment_diff.snapshot(Tree(self.repo))["profiles"].get(name, "1" * 64) for name in profiles}
        return self.write_declaration([
            {"operation": "admin_enroll", "aspect": "state", "point": "fingerprint", "before": before, "after": after,
             "reason": "test"},
            {"operation": "admin_apply", "aspect": "rejection", "point": "enrollment", "before": {"enrolled": "accepted"},
             "after": {"enrolled": "enrollment_required"}, "reason": "test"}])

    def declared_check(self, profiles, *, edit=(1,)):
        for index in edit:
            profile = self.repo / enrollment_diff.PROFILES / self.profiles[index]
            profile.write_bytes(profile.read_bytes() + b"\n")
        path = self.declaration(profiles)
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "v1.0.13",
                               "--declared", "1.0.13", "1.0.14"], capture_output=True, text=True, timeout=60)
        return proc, enrollment_diff.check_declared(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")),
                                                    enrollment_diff.snapshot(Tree(self.repo)),
                                                    enrollment_diff.declared(path))

    def test_declared_fingerprints_match(self):
        proc, check = self.declared_check([self.profiles[1]])
        self.assertEqual(check, {"verdict": "PASS", "changed": 1, "declared": 1, "extra": [], "missing": []})
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("enrollment_diff: declared fingerprints PASS: changed=1 declared=1", proc.stdout)

    def test_an_undeclared_changed_profile_fails(self):
        proc, check = self.declared_check([self.profiles[1]], edit=(1, 2))
        self.assertEqual((check["verdict"], check["extra"], check["missing"]), ("FAIL", [self.profiles[2]], []))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("enrollment_diff: extra: " + self.profiles[2], proc.stdout)

    def test_a_declared_profile_that_did_not_change_fails(self):
        proc, check = self.declared_check([self.profiles[1], self.profiles[0]])
        self.assertEqual((check["verdict"], check["extra"], check["missing"]), ("FAIL", [], [self.profiles[0]]))
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("enrollment_diff: missing: " + self.profiles[0], proc.stdout)

    def test_a_path_dependent_fingerprint_fails(self):
        # The moved profile keeps its fingerprint (PASS); profiles read by path would vanish and fail as extra.
        self.move(self.profiles[0], enrollment_diff.PROFILE_DIRECTORIES[1])
        proc, check = self.declared_check([self.profiles[1]])
        self.assertEqual(check["verdict"], "PASS", check)
        removed = dict(enrollment_diff.snapshot(Tree(self.repo)), profiles={})
        failed = enrollment_diff.check_declared(enrollment_diff.snapshot(Tree(self.repo, "v1.0.13")), removed,
                                                enrollment_diff.declared(self.declaration([self.profiles[1]])))
        self.assertEqual((failed["verdict"], failed["extra"]), ("FAIL", sorted(self.profiles)))

    def test_declaration_without_one_fingerprint_record_is_unreadable(self):
        for records in ([], [{"operation": "admin_enroll", "point": "fingerprint", "before": {"a": "0"}, "after": {}}]):
            path = self.write_declaration(records)
            with self.assertRaises(ValueError):
                enrollment_diff.declared(path)


def successor_declaration(version):
    """The API change declaration from a release to the next one (the checked candidate)."""
    major, minor, patch = version.split(".")
    return api_changes.declaration_path(version, f"{major}.{minor}.{int(patch) + 1}")


# {profile: [SHA-256 before, after]} of the profiles of 1.0.24 that a release after 1.0.27 changes, read from its
# declaration. Only the text rollback_evidence differs, in profiles of Linux, of the Fabric Engine pair and
# of Ruckus ZoneFlex.
LATER_CHANGES = enrollment_diff.declared(ROOT / successor_declaration("1.0.27"))


class DeclaredRelease(unittest.TestCase):
    """Check the declared fingerprint changes against the profiles shipped in 1.0.24."""

    @staticmethod
    def released(snapshot, profiles, declaration):
        """The snapshot without the profiles that neither 1.0.24 (the stored fingerprints) nor 1.0.25 (its
        declaration) shipped: a profile of a later release is no change between those two."""
        names = set(profiles) | set(declaration)
        return dict(snapshot, profiles={name: value for name, value in snapshot["profiles"].items() if name in names})

    @staticmethod
    def before_later_changes(snapshot):
        """The snapshot with the earlier fingerprint of a profile that has exactly its declared later one."""
        found = dict(snapshot["profiles"])
        for name, (old, new) in LATER_CHANGES.items():
            if found.get(name) == new:
                found[name] = old
        return dict(snapshot, profiles=found)

    def test_only_a_declared_later_change_is_taken_back(self):
        for name, (old, new) in LATER_CHANGES.items():
            for value, expected in ((new, old), (old, old), ("0", "0")):
                self.assertEqual(self.before_later_changes({"profiles": {name: value}})["profiles"], {name: expected})

    def test_only_a_profile_of_a_later_release_is_left_out(self):
        profiles = {"a.json": "1", "b.json": "2", "c.json": "3"}
        declaration = {"b.json": ["2", "4"], "d.json": [None, "5"]}
        current = {"a.json": "1", "b.json": "4", "c.json": "3", "d.json": "5", "later.json": "6"}

        def verdict(**changed):
            new = {name: value for name, value in {**current, **changed}.items() if value is not None}
            check = enrollment_diff.check_declared(
                {"profiles": profiles}, self.released({"profiles": new}, profiles, declaration), declaration)
            return check["verdict"], check["extra"], check["missing"]

        self.assertEqual(verdict(), ("PASS", [], []))
        for name in ("a.json", "b.json", "d.json"):
            self.assertEqual(verdict(**{name: "0"}), ("FAIL", [name], []))
        self.assertEqual(verdict(**{"c.json": None}), ("FAIL", ["c.json"], []))

    def test_changed_fingerprints_since_1_0_24_equal_the_declaration(self):
        # SHA-256 by basename of all Admin and Fortinet plan profile JSON files in
        # v1.0.24 (2da7c92fb), including unchanged files to catch undeclared edits.
        fixture = HERE / "fixtures" / "profile-fingerprints-1.0.24.json"
        profiles = json.loads(fixture.read_text(encoding="utf-8"))
        declaration = enrollment_diff.declared(ROOT / successor_declaration("1.0.24"))
        new = self.released(self.before_later_changes(enrollment_diff.snapshot(Tree(ROOT))), profiles, declaration)
        self.assertEqual((len(profiles), len(new["profiles"])), (459, 459))
        self.assertEqual(enrollment_diff.check_declared({"profiles": profiles}, new, declaration),
                         {"verdict": "PASS", "changed": 29, "declared": 29, "extra": [], "missing": []})

        if shutil.which("git"):
            for ref in ("v1.0.24", "2da7c92fb"):
                if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "-q", ref + "^{commit}"],
                                  capture_output=True).returncode == 0:
                    old = enrollment_diff.snapshot(Tree(ROOT, ref))
                    self.assertEqual(old["profiles"], profiles)
                    self.assertEqual(enrollment_diff.compare(old, new)["profiles"]["changed"], sorted(declaration))
                    break

    def test_admin_import_table_equals_the_declaration(self):
        # The import summary of Admin lists these profiles; its table repeats the declared 1.0.24 values.
        source = (ROOT / enrollment_diff.ADMIN / "import_state.py").read_text(encoding="utf-8")
        table = next(ast.literal_eval(node.value) for node in ast.parse(source).body if isinstance(node, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == "PREDECESSOR_PROFILES" for t in node.targets))
        version = next(iter(table))
        declaration = enrollment_diff.declared(ROOT / successor_declaration(version))
        self.assertEqual(table, {version: {name: values[0] for name, values in declaration.items()}})


class FreshEnrollment(unittest.TestCase):
    def test_current_tree_declares_no_transfer(self):
        current = enrollment_diff.snapshot(Tree(ROOT))
        self.assertFalse(current.get("transfers"))
        self.assertFalse((ROOT / "release/enrollment-transfer-1.0.20.json").exists())

    def test_code_changes_require_enrollment_even_with_transfer_metadata(self):
        current = enrollment_diff.snapshot(Tree(ROOT))
        current["transfers"] = {"1.0.20": {}}
        for name in ("binding", "require"):
            with self.subTest(name=name):
                previous = dict(current, version="1.0.20", code={**current["code"], name: "0" * 64})
                result = enrollment_diff.compare(previous, current)
                self.assertTrue(result["re_enroll"])
                self.assertIsNone(result["transfer"])
                self.assertEqual(result["reasons"], [f"enrollment code changed: {name}()"])
                self.assertIn("re-enroll=yes", enrollment_diff.summary(result))

    def test_changed_profiles_require_enrollment_even_with_transfer_metadata(self):
        current = enrollment_diff.snapshot(Tree(ROOT))
        previous = dict(current, version="1.0.20", profiles={})
        current["transfers"] = {"1.0.20": {}}
        result = enrollment_diff.compare(previous, current)
        self.assertTrue(result["re_enroll"])
        self.assertIn("re-enroll=yes", enrollment_diff.summary(result))


if __name__ == "__main__":
    unittest.main()
