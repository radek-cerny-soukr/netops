"""The comparison of the source of a role with its installation in the engine image (engine_regression.py)."""
import importlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

RELEASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RELEASE))
import engine_regression as ENGINE  # noqa: E402

PACKAGE = "netops_engine_probe"


class InstalledMismatches(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "components" / "netops-probe" / "src"
        self.installed = self.root / "site-packages"
        for base in (self.source, self.installed):
            (base / PACKAGE / "sub").mkdir(parents=True)
            (base / PACKAGE / "__init__.py").write_text("VALUE = 1\n")
            (base / PACKAGE / "sub" / "data.py").write_text("DATA = (1, 2)\n")
        self.addCleanup(sys.modules.pop, PACKAGE, None)
        self.addCleanup(importlib.invalidate_caches)

    def compare(self, search=None):
        sys.modules.pop(PACKAGE, None)
        importlib.invalidate_caches()
        first = str(self.installed) if search is None else str(search)
        with mock.patch.object(sys, "path", [first, *sys.path]):
            return ENGINE.installed_mismatches(self.source, self.installed, self.root)

    def test_identical_installation_has_no_mismatch(self):
        self.assertEqual(self.compare(), [])

    def test_installed_core_checks_plugin_startup_even_when_all_files_match(self):
        source = self.root / "components/netops-core/src"
        for base in (source, self.installed):
            package = base / "netops_core"
            (package / "plugins").mkdir(parents=True)
            (package / "__init__.py").write_text("")
            (package / "plugins/__init__.py").write_text("")
            (package / "plugins/example.py").write_text("import builtins\ngetattr(builtins, '__import__')('netops_admin')")
        (self.installed / "netops_admin").mkdir()
        (self.installed / "netops_admin/__init__.py").write_text("")
        with mock.patch.object(sys, "path", [str(self.installed), *sys.path]):
            found = ENGINE.installed_mismatches(source, self.installed, self.root)
            self.assertTrue(any("netops_admin" in error for error in found), found)
            for base in (source, self.installed):
                (base / "netops_core/plugins/example.py").write_text("import json")
            self.assertEqual(ENGINE.installed_mismatches(source, self.installed, self.root), [])

    def test_nested_plugin_requires_exact_installed_files(self):
        source = self.root / "components/netops-core/src"
        plugin = Path("netops_core/plugins/example/sub")
        data = plugin / "data/table.json"
        for base in (source, self.installed):
            (base / data.parent).mkdir(parents=True)
            for package in (plugin, *plugin.parents[:-1]):
                (base / package / "__init__.py").write_text("")
            (base / data).write_text("{}")
        with mock.patch.object(sys, "path", [str(self.installed), *sys.path]):
            self.assertEqual(ENGINE.installed_mismatches(source, self.installed, self.root), [])
            (self.installed / data).unlink()
            stale = plugin / "stale.py"
            (self.installed / stale).write_text("")
            self.assertEqual(ENGINE.installed_mismatches(source, self.installed, self.root), [
                str(source.relative_to(self.root) / data),
                "extra installed file " + str(stale),
            ])

    def test_changed_and_missing_installed_files_are_reported(self):
        (self.installed / PACKAGE / "sub" / "data.py").write_text("DATA = (1, 3)\n")
        (self.installed / PACKAGE / "__init__.py").unlink()
        found = self.compare()
        self.assertIn("components/netops-probe/src/%s/sub/data.py" % PACKAGE, found)
        self.assertIn("components/netops-probe/src/%s/__init__.py" % PACKAGE, found)

    def test_an_extra_installed_module_is_reported(self):
        (self.installed / PACKAGE / "stale.py").write_text("OLD = True\n")
        (self.installed / PACKAGE / "sub" / "old_data.py").write_text("OLD = True\n")
        self.assertEqual(self.compare(), ["extra installed file %s/stale.py" % PACKAGE,
                                          "extra installed file %s/sub/old_data.py" % PACKAGE])

    def test_generated_metadata_and_caches_are_not_differences(self):
        (self.installed / PACKAGE / "__pycache__").mkdir()
        (self.installed / PACKAGE / "__pycache__" / "x.cpython-315.pyc").write_bytes(b"\0")
        (self.installed / PACKAGE / "x.pyc").write_bytes(b"\0")
        (self.installed / PACKAGE / "sub" / ("%s-1.0.dist-info" % PACKAGE)).mkdir()
        (self.installed / PACKAGE / "sub" / ("%s-1.0.dist-info" % PACKAGE) / "RECORD").write_text("x\n")
        (self.installed / ("%s-1.0.dist-info" % PACKAGE)).mkdir()
        (self.installed / ("%s-1.0.dist-info" % PACKAGE) / "METADATA").write_text("x\n")
        (self.source / PACKAGE / "__pycache__").mkdir()
        (self.source / PACKAGE / "__pycache__" / "y.cpython-315.pyc").write_bytes(b"\1")
        self.assertEqual(self.compare(), [])

    def test_a_file_generated_by_the_image_build_is_not_extra(self):
        (self.installed / PACKAGE / "_image.py").write_text('SSH_BINARY = "/usr/bin/ssh"\n')
        self.assertEqual(self.compare(), ["extra installed file %s/_image.py" % PACKAGE])
        with mock.patch.object(ENGINE, "GENERATED_INSTALLED_FILES", frozenset({Path(PACKAGE) / "_image.py"})):
            self.assertEqual(self.compare(), [])

    def test_the_generated_file_is_the_one_the_dockerfile_writes(self):
        self.assertEqual(ENGINE.GENERATED_INSTALLED_FILES, {Path("netops_core/_image.py")})
        dockerfile = (RELEASE.parent / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("> /build/components/netops-core/src/netops_core/_image.py", dockerfile)

    def test_an_empty_source_is_an_error_not_a_match(self):
        for path in sorted(self.source.rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        with self.assertRaisesRegex(RuntimeError, "No source files"):
            self.compare()

    def test_a_package_imported_from_another_place_is_reported(self):
        elsewhere = self.root / "repo-path"
        (elsewhere / PACKAGE).mkdir(parents=True)
        (elsewhere / PACKAGE / "__init__.py").write_text("VALUE = 1\n")
        found = self.compare(search=elsewhere)
        self.assertEqual(len(found), 1)
        self.assertIn("import of %s from %s" % (PACKAGE, elsewhere.resolve() / PACKAGE / "__init__.py"), found[0])
        self.assertIn("not from the installation", found[0])

    def test_a_package_that_cannot_be_imported_is_reported(self):
        found = self.compare(search=self.root)
        self.assertEqual(found, ["import of %s from None, not from the installation" % PACKAGE])


if __name__ == "__main__":
    unittest.main()
