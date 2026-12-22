"""Product bytecode and RECORD of the runtime image (release/image_bytecode.py, Dockerfile runtime stage)."""
import base64
import csv
import hashlib
import importlib
import importlib.util
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import unittest

RELEASE = Path(__file__).resolve().parents[1]
ROOT = RELEASE.parent
sys.path.insert(0, str(RELEASE))
import image_bytecode as BYTECODE  # noqa: E402

PACKAGE = "netops"
# A set literal in a membership test compiles to a frozenset constant: its marshal order must not follow the hash seed.
MODULE = 'NAMES = ("alpha", "beta")\n\ndef known(name):\n    return name in {"alpha", "beta", "gamma", "delta", "eps"}\n'


def digest(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


class ImageTree(unittest.TestCase):
    """A pip-like installation: purelib with the product and a library, command line scripts in ../../bin."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.purelib = self.root / "lib" / "site"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        files = {
            PACKAGE + "/__init__.py": "",
            PACKAGE + "/names.py": MODULE,
            PACKAGE + "/plugins/__init__.py": "",
            PACKAGE + "/plugins/data.json": "{}\n",
        }
        for name, text in files.items():
            (self.purelib / name).parent.mkdir(parents=True, exist_ok=True)
            (self.purelib / name).write_text(text)
        (self.bin / "netops").write_text("#!/usr/bin/python\nfrom netops import main\n")
        self.write_record("netops-1.0", [*files, "../../bin/netops"])
        (self.purelib / "library.py").write_text("X = 1\n")
        (self.bin / "library").write_text("#!/usr/bin/python\nimport library\n")
        self.write_record("library-2.0", ["library.py", "../../bin/library"])

    def write_record(self, dist, names):
        info = self.purelib / (dist + ".dist-info")
        info.mkdir()
        rows = []
        for name in names:
            data = (self.purelib / name).read_bytes()
            rows.append([name, digest(data), str(len(data))])
        rows.append([dist + ".dist-info/RECORD", "", ""])
        with (info / "RECORD").open("w", newline="") as handle:
            csv.writer(handle, lineterminator="\n").writerows(sorted(rows))

    def finish_image(self):
        # What the Dockerfile does after pip: replace the product script, remove a library script.
        (self.bin / "netops").write_text("#!/usr/local/bin/python -IBu\nraise SystemExit(0)\n")
        (self.bin / "library").unlink()

    def record(self, dist):
        return (self.purelib / (dist + ".dist-info") / "RECORD").read_text()

    def caches(self):
        return {path.relative_to(self.purelib).as_posix(): path.read_bytes()
                for path in sorted(self.purelib.rglob("*.pyc"))}

    def compile_all(self, mode):
        for source in sorted((self.purelib / PACKAGE).rglob("*.py")):
            py_compile.compile(str(source), cfile=importlib.util.cache_from_source(str(source)), doraise=True,
                               invalidation_mode=mode)


class Install(ImageTree):
    def test_installed_image_has_checked_hash_bytecode_and_aligned_records(self):
        self.finish_image()
        BYTECODE.install(self.purelib)
        self.assertEqual(BYTECODE.bytecode_errors(self.purelib), [])
        self.assertEqual(BYTECODE.record_errors(self.purelib), [])
        caches = self.caches()
        self.assertEqual(len(caches), 3)
        for name, data in caches.items():
            with self.subTest(name=name):
                self.assertEqual(int.from_bytes(data[4:8], "little"), 0b11)
                self.assertIn(name + "," + digest(data) + "," + str(len(data)) + "\n", self.record("netops-1.0"))
        script = (self.bin / "netops").read_bytes()
        self.assertIn("../../bin/netops," + digest(script) + "," + str(len(script)) + "\n", self.record("netops-1.0"))
        self.assertNotIn("../../bin/library", self.record("library-2.0"))
        self.assertIn("library.py,", self.record("library-2.0"))
        self.assertTrue(self.record("netops-1.0").endswith("netops/plugins/data.json,%s,3\n" % digest(b"{}\n")))

    def test_bytecode_holds_no_timestamp_and_only_the_installed_path(self):
        BYTECODE.install(self.purelib)
        source = self.purelib / PACKAGE / "names.py"
        data = Path(importlib.util.cache_from_source(str(source))).read_bytes()
        self.assertEqual(data[8:16], importlib.util.source_hash(source.read_bytes()))
        os.utime(source, (0, 0))
        self.assertEqual(BYTECODE.bytecode_errors(self.purelib), [])
        self.assertEqual(importlib.util.MAGIC_NUMBER, data[:4])
        import marshal
        self.assertEqual(marshal.loads(data[16:]).co_filename, str(source))

    def test_two_installs_with_other_hash_seeds_give_the_same_bytes(self):
        self.finish_image()
        outputs = []
        for seed in ("1", "2"):
            for cache in self.purelib.rglob("__pycache__"):
                for path in cache.iterdir():
                    path.unlink()
            subprocess.run([sys.executable, "-s", "-B", "-c",
                            "import sys; sys.path.insert(0, sys.argv[1]); import image_bytecode; "
                            "image_bytecode.align_records(sys.argv[2], image_bytecode.compile_product(sys.argv[2]))",
                            str(RELEASE), str(self.purelib)],
                           check=True, env=dict(os.environ, PYTHONHASHSEED=seed))
            outputs.append((self.caches(), self.record("netops-1.0"), self.record("library-2.0")))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(len(outputs[0][0]), 3)

    def test_a_missing_file_inside_the_installation_stops_the_build(self):
        (self.purelib / "library.py").unlink()
        with self.assertRaisesRegex(RuntimeError, "library-2.0.dist-info/RECORD lists a missing installed file"):
            BYTECODE.install(self.purelib)


class Check(ImageTree):
    def test_image_without_bytecode_is_reported(self):
        # The 1.0.24 runtime stage: pip install --no-compile.
        self.assertEqual(BYTECODE.bytecode_errors(self.purelib),
                         ["no bytecode for netops/__init__.py", "no bytecode for netops/names.py",
                          "no bytecode for netops/plugins/__init__.py"])

    def test_timestamp_bytecode_is_reported(self):
        # pip's own compilation without SOURCE_DATE_EPOCH.
        self.compile_all(py_compile.PycInvalidationMode.TIMESTAMP)
        errors = BYTECODE.bytecode_errors(self.purelib)
        self.assertEqual(len(errors), 3)
        self.assertTrue(all("is not checked-hash (flags 0)" in error for error in errors), errors)

    def test_unchecked_hash_bytecode_is_reported(self):
        self.compile_all(py_compile.PycInvalidationMode.UNCHECKED_HASH)
        self.assertIn("bytecode of netops/names.py is not checked-hash (flags 1)", BYTECODE.bytecode_errors(self.purelib))

    def test_bytecode_of_an_older_source_and_stray_bytecode_are_reported(self):
        BYTECODE.install(self.purelib)
        (self.purelib / PACKAGE / "names.py").write_text(MODULE + "X = 2\n")
        stray = self.purelib / PACKAGE / "__pycache__" / "gone.cpython-315.pyc"
        stray.write_bytes(b"")
        self.assertEqual(BYTECODE.bytecode_errors(self.purelib),
                         ["bytecode of netops/names.py does not match its source",
                          "bytecode without product source netops/__pycache__/gone.cpython-315.pyc"])

    def test_record_that_pip_left_behind_is_reported(self):
        # The 1.0.24 image (K1): replaced netops script, removed library commands; here also unlisted bytecode.
        self.finish_image()
        self.compile_all(py_compile.PycInvalidationMode.CHECKED_HASH)
        errors = BYTECODE.record_errors(self.purelib)
        self.assertIn("library-2.0.dist-info/RECORD: missing ../../bin/library", errors)
        self.assertIn("netops-1.0.dist-info/RECORD: hash or size of ../../bin/netops", errors)
        self.assertIn("netops-1.0.dist-info/RECORD: unlisted netops/__pycache__/names.%s.pyc"
                      % sys.implementation.cache_tag, errors)
        self.assertEqual(len(errors), 5)

    def test_runtime_imports_use_the_bytecode(self):
        name = "netops_image_probe_%d" % os.getpid()
        package = self.purelib / name
        package.mkdir()
        (package / "__init__.py").write_text(MODULE)
        self.addCleanup(sys.modules.pop, name, None)
        sys.path.insert(0, str(self.purelib))
        self.addCleanup(sys.path.remove, str(self.purelib))
        importlib.invalidate_caches()
        self.assertEqual(BYTECODE.source_compiles(self.purelib, (name,)), [name + "/__init__.py"])
        sys.modules.pop(name)
        source = package / "__init__.py"
        py_compile.compile(str(source), cfile=importlib.util.cache_from_source(str(source)), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        self.assertEqual(BYTECODE.source_compiles(self.purelib, (name,)), [])
        self.assertTrue(sys.modules[name].known("gamma"))


class Dockerfile(unittest.TestCase):
    def test_runtime_stage_compiles_after_the_last_change_and_checks_the_result(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        runtime = text.split("FROM base AS runtime", 1)[1].split("\nFROM ", 1)[0]
        steps = runtime.split("\nRUN ")
        self.assertEqual(len(steps), 2, "one RUN step in the runtime stage")
        lines = steps[1].splitlines()
        # The RUN instruction ends at its first line without a continuation backslash.
        end = next(index for index, line in enumerate(lines) if not line.rstrip().endswith("\\"))
        step = "\n".join(lines[:end + 1])
        self.assertIn("--mount=type=bind,source=release/image_bytecode.py,target=/tmp/netops-build/image_bytecode.py",
                      step)
        install = "PYTHONHASHSEED=0 python -s -B /tmp/netops-build/image_bytecode.py install"
        check = "python -I -B /tmp/netops-build/image_bytecode.py check"
        self.assertIn("--no-compile /dist/netops-", step)
        # Bytecode and RECORD come after every other change to the installed files.
        for earlier in ("pip install", "> /usr/local/bin/netops", "pip uninstall", "rm -f cffi-gen-src"):
            with self.subTest(earlier=earlier):
                self.assertLess(step.index(earlier), step.index(install))
        self.assertLess(step.index(install), step.index(check))
        self.assertTrue(step.rstrip().endswith(check))
        self.assertIn("!release/image_bytecode.py", (ROOT / ".dockerignore").read_text().splitlines())

    def test_libraries_get_hash_based_bytecode_from_source_date_epoch(self):
        text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        base = text.split(" AS base", 1)[1].split("\nFROM ", 1)[0]
        arg = base.index("\nARG SOURCE_DATE_EPOCH\n")
        self.assertLess(arg, base.index("-r /app/requirements.lock"))
        self.assertIn("PYTHONHASHSEED=0 python -m pip install", base[arg:])


if __name__ == "__main__":
    unittest.main()
