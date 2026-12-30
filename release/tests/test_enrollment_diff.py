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

    def test_a_snapshot_holds_only_sha256_of_profiles(self):
        good = snapshot("1.0.13")
        with tempfile.TemporaryDirectory() as directory:
            path, bad_path = Path(directory, "good.json"), Path(directory, "bad.json")
            path.write_text(json.dumps(good))
            bad_maps = [dict(good["profiles"], **{"extra.json": bad})
                        for bad in (None, {}, [], "", "0", "A" * 64, "0" * 65, 0)]
            for profiles in (*bad_maps, {}):
                bad_path.write_text(json.dumps(dict(good, profiles=profiles)))
                for old, new in ((path, bad_path), (bad_path, path), (bad_path, bad_path)):
                    with self.subTest(profile=profiles.get("extra.json"), old=old.name, new=new.name):
                        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--from-snapshot", str(old),
                                               "--to-snapshot", str(new), "--declared", "1.0.13", "1.0.14"],
                                              capture_output=True, text=True, timeout=60)
                        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                        self.assertIn("field profiles needs the SHA-256", proc.stdout)

    def test_an_added_or_removed_profile_is_never_lost(self):
        good = snapshot("1.0.13")
        for value in ("1" * 64, None):
            other = dict(good, profiles=dict(good["profiles"], **{"extra.json": value}))
            for old, new in ((good, other), (other, good)):
                with self.subTest(value=value, added=new is other):
                    self.assertEqual(enrollment_diff.check_declared(old, new, {}), {
                        "verdict": "FAIL", "changed": 1, "declared": 0, "extra": ["extra.json"], "missing": []})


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

    def test_declared_added_and_removed_profiles_match_by_side_name_and_digest(self):
        directory = self.repo / enrollment_diff.PROFILES
        removed = directory / self.profiles[0]
        added = directory / "added.json"
        data = removed.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        version = Tree(self.repo).version()
        for side, profile in (("after", added), ("before", removed)):
            with self.subTest(side=side):
                record = dict(operation="admin_enroll", aspect="state", point="fingerprint", reason="test",
                              before={}, after={})
                record[side] = {profile.name: digest}
                path = self.write_declaration([record])
                pair = api_changes.read(None, path)
                command = [sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "v" + version,
                           "--declared", pair["from"], pair["to"]]

                def check(rc, message):
                    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
                    self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
                    self.assertIn(message, result.stdout)

                check(1, "missing: " + profile.name)
                if profile == added:
                    added.write_bytes(data)
                else:
                    removed.unlink()
                check(0, "PASS: changed=1 declared=1")
                record[side][profile.name] = "0" * 64
                self.write_declaration([record])
                check(1, "extra: " + profile.name)
                self.write_declaration([])
                check(1, "extra: " + profile.name)
                if profile == added:
                    added.unlink()
                else:
                    removed.write_bytes(data)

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

    def test_declaration_without_a_fingerprint_record_requires_no_change(self):
        path = self.write_declaration([])
        self.assertEqual(enrollment_diff.declared(path), {})
        command = [sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", "v1.0.13",
                   "--declared", "1.0.13", "1.0.14"]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("enrollment_diff: declared fingerprints PASS: changed=0 declared=0", proc.stdout)
        profile = self.repo / enrollment_diff.PROFILES / self.profiles[1]
        profile.write_bytes(profile.read_bytes() + b"\n")
        proc = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertIn("enrollment_diff: extra: " + self.profiles[1], proc.stdout)

    def test_a_malformed_or_repeated_fingerprint_record_is_unreadable(self):
        old, new, other = "0" * 64, "1" * 64, "2" * 64
        record = {"operation": "admin_enroll", "aspect": "state", "point": "fingerprint", "before": {"a": old},
                  "after": {"a": new}, "reason": "test"}
        self.assertEqual(enrollment_diff.declared(self.write_declaration([record])), {"a": [old, new]})
        for records, message in (([record, dict(record, after={"a": other})], "at most one"),
                                 ([dict(record, after=None)], "SHA-256 maps"),
                                 ([dict(record, before={"a": {}})], "SHA-256 maps"),
                                 ([dict(record, before={"a": None})], "SHA-256 maps"),
                                 ([dict(record, before=old, after=new)], "SHA-256 maps")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                enrollment_diff.declared(self.write_declaration(records))


class ProfileImpact(unittest.TestCase):
    GROUPS = ("common", "fabric_engine", "ruckus_zoneflex", "linux")
    XT = enrollment_diff.PLUGINS + "/xt/adapter/readiness_extreme.py"
    RU = enrollment_diff.PLUGINS + "/ru/adapter/zoneflex_execution.py"
    RU_PREPARE = enrollment_diff.PLUGINS + "/ru/adapter/prepare_ruckus.py"
    PREFIX = enrollment_diff.PLUGINS + "/ru/plan/zoneflex_admin.py"
    FT = enrollment_diff.PLUGINS + "/ft/plan/readiness.py"
    FT_RULES = enrollment_diff.PLUGINS + "/ft/plan/profile_rules_fortinet.py"
    LX = enrollment_diff.PLUGINS + "/lx/adapter/linux_admin.py"
    LX_IMPORT = enrollment_diff.PLUGINS + "/lx/adapter/readiness_linux.py"
    RU_IMPORT = enrollment_diff.PLUGINS + "/ru/adapter/dispatch_ruckus.py"
    XT_ENROLL = enrollment_diff.PLUGINS + "/xt/plan/fabric_engine_enrollment.py"
    XT_SAVE = enrollment_diff.PLUGINS + "/xt/adapter/fabric_engine_save.py"
    XT_IDENTITY = enrollment_diff.PLUGINS + "/xt/identity/fabric_engine.py"
    IMPORT = enrollment_diff.ADMIN + "/import_state.py"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        for path in (enrollment_diff.ENROLLMENT, enrollment_diff.CONFIG, self.IMPORT,
                     self.XT, self.RU, self.RU_PREPARE, self.PREFIX, self.FT, self.FT_RULES, self.LX,
                     self.XT_ENROLL, self.XT_SAVE, self.XT_IDENTITY, self.LX_IMPORT, self.RU_IMPORT):
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.repo / path)
        self.admin = self.repo / enrollment_diff.PROFILES
        shutil.copytree(ROOT / enrollment_diff.PROFILES, self.admin)
        self.plugins = self.repo / enrollment_diff.PLUGINS
        for family in ("xt", "ft", "ar", "ju", "cs"):
            directory = Path(enrollment_diff.PLUGINS, family, "plan", "profiles")
            shutil.copytree(ROOT / directory, self.repo / directory)
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "Current layout")
        self.before = enrollment_diff.snapshot(Tree(self.repo, "HEAD"))

    def compare(self):
        return enrollment_diff.compare(self.before, enrollment_diff.snapshot(Tree(self.repo)))

    def assert_impact(self, result, *affected):
        self.assertEqual(result["profile_impact"], {group: group in affected for group in self.GROUPS})
        self.assertEqual(result["re_enroll"], bool(affected))
        self.assertNotIn("every enrollment", enrollment_diff.summary(result))

    def test_move_all_eos_and_junos_profiles_preserves_the_manifest(self):
        for family, count in (("ar", 48), ("ju", 53)):
            directory = self.plugins / family / "plan/profiles"
            files = list(directory.glob("*.json"))
            self.assertEqual(len(files), count)
            for path in files:
                path.rename(self.admin / path.name)
            directory.rmdir()
        old = enrollment_diff.snapshot(Tree(self.repo))
        self.assertEqual((len(old["profiles"]), len(self.before["profiles"])), (461, 461))
        self.assertEqual(old["profiles"], self.before["profiles"])
        self.assertEqual(enrollment_diff.check_declared(old, self.before, {})["verdict"], "PASS")
        result = enrollment_diff.compare(old, self.before)
        self.assertEqual(result["from"]["binding"], result["to"]["binding"])
        self.assert_impact(result)

    def test_cisco_profiles_count_once_before_during_and_after_the_move(self):
        directory = self.plugins / "cs/plan/profiles"
        files = list(directory.glob("*.json"))
        self.assertEqual(len(files), 209)
        for path in files:
            path.replace(self.admin / path.name)
        directory.rmdir()
        original = enrollment_diff.snapshot(Tree(self.repo))
        self.assertEqual(len(original["profiles"]), 461)
        directory.mkdir()
        for path in files:
            shutil.copyfile(self.admin / path.name, path)
        for layout in ("both", "plugin"):
            with self.subTest(layout=layout):
                if layout == "plugin":
                    for path in files:
                        (self.admin / path.name).unlink()
                tree = Tree(self.repo)
                self.assertEqual(enrollment_diff.profile_count(tree), 461)
                self.assertEqual(enrollment_diff.snapshot(tree), original)
                self.assert_impact(self.compare())
        files[0].write_bytes(files[0].read_bytes() + b"\n")
        result = self.compare()
        self.assertEqual(result["profiles"]["changed"], [files[0].name])
        self.assert_impact(result, "common")

    def test_conflicting_cisco_copies_are_refused(self):
        source = next((self.plugins / "cs/plan/profiles").glob("ios-*.json"))
        (self.admin / source.name).write_bytes(source.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "more than one profile directory"):
            enrollment_diff.snapshot(Tree(self.repo))

    def test_non_cisco_duplicate_in_cisco_directory_is_refused(self):
        source = next(self.admin.glob("ruckus-*.json"))
        shutil.copyfile(source, self.plugins / "cs/plan/profiles" / source.name)
        with self.assertRaisesRegex(ValueError, "more than one profile directory"):
            enrollment_diff.snapshot(Tree(self.repo))

    def test_duplicate_across_ar_and_ju_is_refused(self):
        source = next((self.plugins / "ar/plan/profiles").glob("*.json"))
        shutil.copyfile(source, self.plugins / "ju/plan/profiles" / source.name)
        with self.assertRaisesRegex(ValueError, "more than one profile directory"):
            enrollment_diff.snapshot(Tree(self.repo))

    def test_zoneflex_addition_only_affects_zoneflex(self):
        path = self.admin / "ruckus-zoneflex-new.json"
        path.write_bytes(b"{}")
        result = self.compare()
        self.assertEqual(result["profiles"]["added"], [path.name])
        self.assert_impact(result, "ruckus_zoneflex")
        self.assertIn("ZoneFlex=yes", enrollment_diff.summary(result))

    def test_changed_plugin_bytes_and_removed_fabric_profile(self):
        path = next((self.plugins / "ju/plan/profiles").glob("*.json"))
        path.write_bytes(path.read_bytes() + b"\n")
        result = self.compare()
        self.assertEqual(result["profiles"]["changed"], [path.name])
        self.assert_impact(result, "common")
        fabric = next((self.plugins / "xt/plan/profiles").glob("fabric-engine-*.json"))
        fabric.unlink()
        result = self.compare()
        self.assertEqual(result["profiles"]["removed"], [fabric.name])
        self.assert_impact(result, "common", "fabric_engine")

    def test_selection_changes_without_any_profile_edits(self):
        self.assert_source_edits((
            (enrollment_diff.ENROLLMENT, "(_extreme, _wireless)", "(_extreme,)", "common"),
            (self.FT, "fortios-admin-trusthost.json", "other.json", "common"),
            (self.FT_RULES, 'return legacy_fortios or platform != "fortios"', "return legacy_fortios", "common"),
            (self.XT, 'OWN_PROFILE_PREFIX = "fabric-engine-"', 'OWN_PROFILE_PREFIX = "other-"', "common"),
            (self.XT, 'startswith("fabric-engine-")', 'startswith("other-")', "fabric_engine"),
            (self.RU, "startswith(profile.PROFILE_PREFIX)", 'startswith("other-")', "ruckus_zoneflex"),
            (self.RU_PREPARE, "OWN_PROFILE_PREFIX = zoneflex_admin.PROFILE_PREFIX",
             "OWN_PROFILE_PREFIX = zoneflex_admin.WRITE_ACCOUNT", "common"),
            (self.PREFIX, 'PROFILE_PREFIX = "ruckus-zoneflex-"', 'PROFILE_PREFIX = "other-"',
             "common", "ruckus_zoneflex"),
            (self.LX_IMPORT, '("--linux", ())', '("--linux", ("linux-",))', "linux"),
            (self.RU_IMPORT, '("--zoneflex", ("ruckus-zoneflex-",))', '("--zoneflex", ("other-",))',
             "ruckus_zoneflex"),
            (self.XT, '("--fabric-engine", ("fabric-engine-",))', '("--fabric-engine", ("other-",))',
             "fabric_engine"),
            (self.LX_IMPORT, '"--linux"', '"--other"', "linux"),
            (self.RU_IMPORT, '"--zoneflex"', '"--other"', "ruckus_zoneflex"),
            (self.XT, '"--fabric-engine"', '"--other"', "fabric_engine"),
        ))

    def test_move_from_admin_to_plugins_preserves_selection(self):
        legacy = {"linux": ("--linux", ()), "ruckus_zoneflex": ("--zoneflex", ("ruckus-zoneflex-",)),
                  "fabric_engine": ("--fabric-engine", ("fabric-engine-",))}
        (self.repo / self.IMPORT).write_text(f"_OWN_ENROLLMENT = {legacy!r}\n", encoding="utf-8")
        for path in (self.LX_IMPORT, self.RU_IMPORT, self.XT):
            module = self.repo / path
            lines = module.read_text(encoding="utf-8").splitlines(keepends=True)
            module.write_text("".join(line for line in lines if not line.startswith("import_state__OWN_ENROLLMENT")),
                              encoding="utf-8")
        old = enrollment_diff.snapshot(Tree(self.repo))
        result = enrollment_diff.compare(old, self.before)
        self.assertEqual(result["re_enroll_state"], "no")
        self.assertEqual(result["from"]["binding"], result["to"]["binding"])
        self.assert_impact(result)

    def test_omitted_family_in_import_summary_is_unknown(self):
        path = self.repo / self.IMPORT
        source = path.read_text(encoding="utf-8")
        for alias, group in (("linux", "linux"), ("wireless", "ruckus_zoneflex"), ("extreme", "fabric_engine")):
            with self.subTest(group=group):
                unpack = f"**{alias}.import_state__OWN_ENROLLMENT"
                self.assertEqual(source.count(unpack), 1)
                path.write_text(source.replace(unpack, "**{}"), encoding="utf-8")
                missing = enrollment_diff.snapshot(Tree(self.repo))
                for old, new in ((missing, missing), (missing, self.before), (self.before, missing)):
                    result = enrollment_diff.compare(old, new)
                    self.assertEqual(result["re_enroll_state"], "unknown")
                    self.assertIsNone(result["profile_impact"][group])

    def test_missing_import_rules_cannot_prove_no_change(self):
        for path, group in ((self.LX_IMPORT, "linux"), (self.RU_IMPORT, "ruckus_zoneflex"),
                            (self.XT, "fabric_engine"), (self.IMPORT, "linux")):
            with self.subTest(path=path):
                (self.repo / path).unlink()
                missing = enrollment_diff.snapshot(Tree(self.repo))
                shutil.copyfile(ROOT / path, self.repo / path)
                for old, new in ((missing, missing), (missing, self.before), (self.before, missing)):
                    result = enrollment_diff.compare(old, new)
                    self.assertEqual(result["re_enroll_state"], "unknown")
                    self.assertIsNone(result["profile_impact"][group])
                    if path != self.IMPORT:
                        other = "linux" if group != "linux" else "ruckus_zoneflex"
                        self.assertIs(result["profile_impact"][other], False)

    def test_unreadable_plugin_rules_are_rejected(self):
        for value in ("make_rules()", "[]", '{"linux": (42, ())}', '{"linux": ("--linux", (42,))}'):
            with self.subTest(value=value):
                (self.repo / self.LX_IMPORT).write_text(f"import_state__OWN_ENROLLMENT = {value}\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    enrollment_diff.snapshot(Tree(self.repo))

    def test_tree_without_common_plugin_inputs_has_unknown_impact(self):
        # Isolate missing selectors from changes to binding() itself.
        for path in (self.FT_RULES, self.RU_PREPARE):
            (self.repo / path).unlink()
        xt = self.repo / self.XT
        xt.write_text(xt.read_text(encoding="utf-8").replace('OWN_PROFILE_PREFIX = "fabric-engine-"', ""),
                      encoding="utf-8")
        older = enrollment_diff.snapshot(Tree(self.repo))
        for old, new in ((older, older), (older, self.before), (self.before, older)):
            result = enrollment_diff.compare(old, new)
            self.assertEqual(result["re_enroll_state"], "unknown")
            self.assertIsNone(result["profile_impact"]["common"])

    def test_protocol_changes_affect_only_their_enrollment(self):
        self.assert_source_edits((
            (self.PREFIX, "netops-zoneflex-enrollment/1", "netops-zoneflex-enrollment/2", "ruckus_zoneflex"),
            (self.XT_ENROLL, "netops-fabric-engine-enrollment/1", "netops-fabric-engine-enrollment/2", "fabric_engine"),
            (self.LX, "netops-linux-enrollment/1", "netops-linux-enrollment/2", "linux"),
        ))

    def test_changed_composition_of_a_binding_affects_only_its_enrollment(self):
        self.assert_source_edits((
            (self.PREFIX, 'WRITE_ACCOUNT = "super"', 'WRITE_ACCOUNT = "other"', "ruckus_zoneflex"),
            (self.PREFIX, "sort_keys=True, separators", "sort_keys=False, separators", "ruckus_zoneflex"),
            (self.RU, '"check_address", "safeguard_seconds"', '"safeguard_seconds"', "ruckus_zoneflex"),
            (self.RU, '"model": identity.model, "serial"', '"serial"', "ruckus_zoneflex"),
            (self.XT_ENROLL, '"writer": writer.login, "check"', '"check"', "fabric_engine"),
            (self.XT_SAVE, "ensure_ascii=False, sort_keys=True", "sort_keys=True", "fabric_engine"),
            (self.XT_IDENTITY, "    build: str | None\n\n    def firmware_support",
             "    build: str | None\n    serial: str\n\n    def firmware_support", "fabric_engine"),
            (self.LX, '"accounts": [writer_login, checker_login], "protocol"', '"protocol"', "linux"),
        ))

    def test_a_profile_moved_out_of_the_directory_that_its_enrollment_reads(self):
        # The names and SHA-256 stay equal, but Fabric Engine and ZoneFlex each read only one directory.
        plugin = self.plugins / "xt/plan/profiles"
        for source, target, prefix, group in ((plugin, self.admin, "fabric-engine-", "fabric_engine"),
                                              (self.admin, plugin, "ruckus-zoneflex-", "ruckus_zoneflex")):
            with self.subTest(group=group):
                profile = sorted(source.glob(prefix + "*.json"))[0]
                profile.rename(target / profile.name)
                result = self.compare()
                (target / profile.name).rename(profile)
                self.assertEqual(result["profiles"], {"from": 461, "to": 461, "added": [], "removed": [], "changed": []})
                self.assert_impact(result, group)
                self.assertEqual(result["reasons"],
                                 [f"{enrollment_diff.GROUPS[group]} enrollment inputs changed: unread_profiles"])
        self.assert_impact(self.compare())

    def test_a_shared_input_change_never_reports_a_group_as_not_affected(self):
        for path, old, new in (
            (enrollment_diff.CONFIG, "    fortiadc_https_sha256: str | None = None\n",
             "    fortiadc_https_sha256: str | None = None\n    site: str | None = None\n"),
            (enrollment_diff.ENROLLMENT, 'PROTOCOL = "netops-enrollment/1"', 'PROTOCOL = "netops-enrollment/2"'),
        ):
            with self.subTest(path=path):
                source = (ROOT / path).read_text(encoding="utf-8")
                self.assertIn(old, source)
                (self.repo / path).write_text(source.replace(old, new, 1), encoding="utf-8")
                result = self.compare()
                zoneflex = self.admin / "ruckus-zoneflex-new.json"
                zoneflex.write_bytes(b"{}")
                both = self.compare()
                zoneflex.unlink()
                shutil.copyfile(ROOT / path, self.repo / path)
                self.assertEqual((result["re_enroll"], result["re_enroll_state"]), (True, "yes"))
                self.assertEqual(result["profile_impact"],
                                 {"common": True, "fabric_engine": None, "ruckus_zoneflex": None, "linux": None})
                self.assertIn("profile impact: Common=yes, Fabric Engine=unknown, ZoneFlex=unknown, Linux=unknown",
                              enrollment_diff.summary(result))
                self.assertEqual(both["profile_impact"],
                                 {"common": True, "fabric_engine": None, "ruckus_zoneflex": True, "linux": None})

    def test_unknown_impact_is_distinct_from_no_in_json(self):
        legacy = snapshot("1.0.13")
        without_protocol = json.loads(json.dumps(self.before))
        del without_protocol["selection"]["linux"]["PROTOCOL"]
        for old, new, state in ((legacy, legacy, "unknown"), (without_protocol, self.before, "unknown"),
                                (self.before, self.before, "no")):
            result = json.loads(json.dumps(enrollment_diff.compare(old, new)))
            # docs_gate reads re_enroll as a bool; the state tells unknown from no.
            self.assertIs(result["re_enroll"], False)
            self.assertEqual(result["re_enroll_state"], state)
            self.assertIn("re-enroll=" + state, enrollment_diff.summary(result))
        self.assertIsNone(enrollment_diff.compare(without_protocol, self.before)["profile_impact"]["linux"])

    def without(self, group, *fields):
        """The current snapshot as an older version of the tool wrote it, without some inputs of one group."""
        value = json.loads(json.dumps(self.before))
        for field in fields:
            del value["selection"][group][field]
        return value

    def test_every_recorded_input_is_a_tracked_one(self):
        self.assertEqual({group: set(rule) for group, rule in self.before["selection"].items()},
                         {group: set(fields) for group, fields in enrollment_diff.SELECTION_FIELDS.items()})

    def test_an_input_missing_in_both_snapshots_is_unknown(self):
        for group, fields in enrollment_diff.SELECTION_FIELDS.items():
            for field in fields:
                if field == "prefixes":  # load_snapshot refuses a snapshot without them
                    continue
                with self.subTest(group=group, field=field):
                    old = self.without(group, field)
                    result = enrollment_diff.compare(old, old)
                    self.assertEqual(result["profile_impact"],
                                     {name: None if name == group else False for name in self.GROUPS})
                    self.assertEqual((result["re_enroll"], result["re_enroll_state"]), (False, "unknown"))

    def test_a_proven_change_outweighs_an_input_missing_in_both_snapshots(self):
        old, new = self.without("linux", "PROTOCOL"), self.without("linux", "PROTOCOL")
        new["selection"]["linux"]["_binding"] = "0" * 64
        result = enrollment_diff.compare(old, new)
        self.assertIs(result["profile_impact"]["linux"], True)
        self.assertEqual(result["re_enroll_state"], "yes")

    def test_a_common_input_missing_in_both_snapshots_leaves_no_group_proven(self):
        for section, name in (("code", "require"), ("fields", "Notify")):
            with self.subTest(section=section):
                old = json.loads(json.dumps(self.before))
                del old[section][name]
                result = enrollment_diff.compare(old, old)
                self.assertEqual(result["profile_impact"], dict.fromkeys(self.GROUPS))
                self.assertEqual(result["re_enroll_state"], "unknown")

    def test_two_old_snapshot_files_do_not_report_no(self):
        path, output = self.repo / "old.json", self.repo / "result.json"
        path.write_text(json.dumps(self.without("linux", "PROTOCOL")), encoding="utf-8")
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "release/enrollment_diff.py"), "--from-snapshot",
                               str(path), "--to-snapshot", str(path), "--output", str(output)],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("re-enroll=unknown", proc.stdout)
        self.assertIn("Linux=unknown", proc.stdout)
        self.assertEqual(json.loads(output.read_text())["re_enroll_state"], "unknown")

    def assert_source_edits(self, edits):
        """Each edit alone changes the binding of exactly the listed groups."""
        for path, old, new, *groups in edits:
            with self.subTest(path=path, new=new):
                source = (ROOT / path).read_text(encoding="utf-8")
                self.assertIn(old, source)
                (self.repo / path).write_text(source.replace(old, new, 1), encoding="utf-8")
                result = self.compare()
                shutil.copyfile(ROOT / path, self.repo / path)
                self.assertEqual(result["profiles"], {"from": 461, "to": 461, "added": [], "removed": [], "changed": []})
                self.assertTrue(result["re_enroll"], result["reasons"])
                self.assertNotEqual(result["from"]["binding"], result["to"]["binding"])
                self.assert_impact(result, *groups)

    def test_snapshot_without_selection_has_unknown_impact_in_either_direction(self):
        legacy = snapshot("1.0.13")
        for old, new in ((legacy, self.before), (self.before, legacy), (legacy, legacy)):
            result = enrollment_diff.compare(old, new)
            self.assertIn("profile impact unknown", enrollment_diff.summary(result))
            self.assertEqual(result["profile_impact"], dict.fromkeys(self.GROUPS))

    def test_selection_survives_snapshot_round_trip_and_rejects_bad_prefixes(self):
        path = self.repo / "snapshot.json"
        path.write_text(json.dumps(self.before), encoding="utf-8")
        restored = enrollment_diff.load_snapshot(path)
        self.assert_impact(enrollment_diff.compare(restored, enrollment_diff.snapshot(Tree(self.repo))))
        restored["selection"]["linux"]["prefixes"] = [42]
        path.write_text(json.dumps(restored), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "selection"):
            enrollment_diff.load_snapshot(path)
        restored["selection"]["linux"]["prefixes"] = []
        restored["selection"]["fabric_engine"]["unread_profiles"] = "fabric-engine-vlan.json"
        path.write_text(json.dumps(restored), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unread_profiles"):
            enrollment_diff.load_snapshot(path)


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
