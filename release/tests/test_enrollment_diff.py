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
        self.assertIn("stay valid", enrollment_diff.summary(result))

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


PREVIOUS_TAG = "v1.0.20"
TRANSFER = "release/enrollment-transfer-1.0.20.json"
TRANSFER_MODULE = enrollment_diff.ADMIN + "/enrollment_1_0_20.py"


def has_tag(tag):
    return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", "refs/tags/%s^{commit}" % tag],
                          capture_output=True, env=GIT_ENV).returncode == 0


def extract(ref, paths, target):
    """git archive of the paths of one revision of this repository into target."""
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", ref, "--", *paths], check=True,
                             capture_output=True, env=GIT_ENV).stdout
    subprocess.run(["tar", "-xf", "-", "-C", str(target)], input=archive, check=True, capture_output=True)


@unittest.skipUnless(has_tag(PREVIOUS_TAG), "needs the release tag %s (git fetch --tags)" % PREVIOUS_TAG)
class Transfer1020(unittest.TestCase):
    """The enrollment transfer of 1.0.21 (G7) on the real trees: the release tag v1.0.20 against HEAD."""

    def test_the_real_upgrade_from_1020_is_transferred_without_re_enrollment(self):
        old = enrollment_diff.snapshot(Tree(ROOT, PREVIOUS_TAG))
        new = enrollment_diff.snapshot(Tree(ROOT, "HEAD"))
        result = enrollment_diff.compare(old, new)
        self.assertFalse(result["re_enroll"], result["reasons"])
        self.assertEqual(result["reasons"], [])
        transfer = result["transfer"]
        self.assertTrue(transfer["applied"], transfer["problems"])
        self.assertEqual((transfer["from"], transfer["declaration"], transfer["module"]),
                         ("1.0.20", TRANSFER, "enrollment_1_0_20"))
        self.assertEqual(transfer["covered"], [
            "enrollment code changed: binding(), require()",
            "Admin profile files (SHA-256 bound into every enrollment): 1 added, 1 changed"])
        self.assertEqual(result["profiles"]["added"], ["exos-stpd-vlan-port.json"])
        self.assertEqual(result["profiles"]["changed"], ["fortios-ipsec-phase2-interface.json"])
        self.assertEqual(result["profiles"]["removed"], [])
        # The product's declaration is what the tool accepted.
        changes = new["transfers"]["1.0.20"]["profile_changes"]
        self.assertEqual(sorted(changes), ["exos-stpd-vlan-port.json", "fortios-ipsec-phase2-interface.json"])
        self.assertEqual({name: new["profiles"][name] for name in changes}, changes)
        self.assertIn("enrollments of 1.0.20 stay valid", enrollment_diff.summary(result))

    def test_docs_gate_needs_no_admin_enroll_instruction_for_the_transfer(self):
        import docs_gate
        diff = enrollment_diff.compare(enrollment_diff.snapshot(Tree(ROOT, PREVIOUS_TAG)),
                                       enrollment_diff.snapshot(Tree(ROOT, "HEAD")))
        rows = docs_gate.check_upgrade(Tree(ROOT, "HEAD"), "1.0.21", "1.0.20", diff)
        failed = [row for row in rows if row[0] == "FAIL" and docs_gate.NOTES % "1.0.21" not in row[2]]
        self.assertEqual(failed, [])
        self.assertFalse(any("requires `admin enroll`" in row[2] for row in rows), rows)


@unittest.skipUnless(has_tag(PREVIOUS_TAG), "needs the release tag %s (git fetch --tags)" % PREVIOUS_TAG)
class Transfer1020Mutations(unittest.TestCase):
    """A repository with the binding sources of v1.0.20 (tag) and of HEAD (working tree); every difference from the
    declared transfer keeps re-enroll=yes."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        sources = [enrollment_diff.ENROLLMENT, enrollment_diff.CONFIG, enrollment_diff.PROFILES, "pyproject.toml"]
        extract(PREVIOUS_TAG, sources, self.repo)
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "1.0.20")
        git(self.repo, "tag", PREVIOUS_TAG)
        shutil.rmtree(self.repo / enrollment_diff.PROFILES)
        extract("HEAD", sources + [TRANSFER_MODULE, TRANSFER], self.repo)

    def result(self):
        return enrollment_diff.compare(enrollment_diff.snapshot(Tree(self.repo, PREVIOUS_TAG)),
                                       enrollment_diff.snapshot(Tree(self.repo)))

    def edit(self, path, old, new):
        file = self.repo / path
        text = file.read_text(encoding="utf-8")
        self.assertIn(old, text)
        file.write_text(text.replace(old, new, 1), encoding="utf-8")

    def assert_refused(self, problem):
        result = self.result()
        self.assertTrue(result["re_enroll"])
        self.assertFalse(result["transfer"]["applied"])
        self.assertTrue(any(problem in item for item in result["transfer"]["problems"]), result["transfer"])
        self.assertIn("enrollment code changed: binding(), require()", result["reasons"])
        self.assertTrue(any(reason.startswith("the declared enrollment transfer %s does not apply" % TRANSFER)
                            for reason in result["reasons"]), result["reasons"])
        return result

    def test_the_head_sources_are_transferred(self):
        result = self.result()
        self.assertFalse(result["re_enroll"], result["reasons"])
        self.assertTrue(result["transfer"]["applied"])

    def test_without_the_declaration_the_upgrade_requires_re_enrollment(self):
        (self.repo / TRANSFER).unlink()
        result = self.result()
        self.assertTrue(result["re_enroll"])
        self.assertIsNone(result["transfer"])
        self.assertEqual(len(result["reasons"]), 2, result["reasons"])

    def test_an_undeclared_profile_change_requires_re_enrollment(self):
        profile = self.repo / enrollment_diff.PROFILES / "fortios-firewall-address.json"
        profile.write_bytes(profile.read_bytes() + b"\n")
        self.assert_refused("profile files not declared in enrollment_1_0_20.PROFILE_CHANGES: "
                            "fortios-firewall-address.json")

    def test_a_changed_declared_profile_requires_re_enrollment(self):
        profile = self.repo / enrollment_diff.PROFILES / "exos-stpd-vlan-port.json"
        profile.write_bytes(profile.read_bytes() + b"\n")
        self.assert_refused("exos-stpd-vlan-port.json")

    def test_a_removed_profile_requires_re_enrollment(self):
        (self.repo / enrollment_diff.PROFILES / "fortios-firewall-address.json").unlink()
        self.assert_refused("profile files removed or declared but absent: fortios-firewall-address.json")

    def test_a_frozen_manifest_other_than_the_release_requires_re_enrollment(self):
        source = (self.repo / TRANSFER_MODULE).read_text(encoding="utf-8")
        line = next(l for l in source.splitlines(keepends=True) if '"fortios-firewall-address.json":' in l)
        self.edit(TRANSFER_MODULE, line, "")
        self.assert_refused("enrollment_1_0_20.PROFILES is not the profile set of v1.0.20")

    def test_require_code_other_than_the_declared_one_requires_re_enrollment(self):
        self.edit(enrollment_diff.ENROLLMENT, "    certificate = runtime.store.enrollment(device.name)\n",
                  "    certificate = runtime.store.enrollment(device.name) or {}\n")
        self.assert_refused("require() is not the reviewed transfer code of %s" % TRANSFER)

    def test_binding_code_other_than_the_declared_one_requires_re_enrollment(self):
        self.edit(enrollment_diff.ENROLLMENT, '"export_status_file": config.export_status_file}',
                  '"export_status_file": config.export_status_file, "limits": config.limits}')
        self.assert_refused("binding() is not the reviewed transfer code of %s" % TRANSFER)

    def test_a_changed_transfer_function_requires_re_enrollment(self):
        self.edit(enrollment_diff.ENROLLMENT, "    if current == frozen or current != ",
                  "    if current != ")
        self.assert_refused("transfer functions differ from %s: transferable_profiles()" % TRANSFER)

    def test_a_device_field_change_is_never_transferred(self):
        self.edit(enrollment_diff.CONFIG, "    fortiadc_https_sha256: str | None = None\n",
                  "    fortiadc_https_sha256: str | None = None\n    site: str | None = None\n")
        result = self.result()
        self.assertTrue(result["re_enroll"])
        self.assertIn("Device fields added: site", result["reasons"])
        self.assertFalse(result["transfer"]["applied"])

    def test_a_malformed_declaration_is_refused(self):
        declaration = self.repo / TRANSFER
        document = json.loads(declaration.read_text(encoding="utf-8"))
        for broken in (dict(document, module="enrollment_1_0_19"), dict(document, code={}),
                       dict(document, transfer_code={}), dict(document, reason=" ")):
            declaration.write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(ValueError):
                enrollment_diff.snapshot(Tree(self.repo))

    def test_cli_reports_the_transfer(self):
        output = self.repo / "upgrade.json"
        proc = subprocess.run([sys.executable, "-B", str(TOOL), "--root", str(self.repo), "--from-ref", PREVIOUS_TAG,
                               "--output", str(output)], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("re-enroll=no", proc.stdout)
        self.assertIn("enrollment_diff: transferred: enrollment code changed: binding(), require()", proc.stdout)
        self.assertTrue(json.loads(output.read_text())["transfer"]["applied"])


if __name__ == "__main__":
    unittest.main()
