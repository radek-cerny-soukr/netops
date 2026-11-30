"""Read a source tree from the working directory or from a Git revision, without importing the product.

Shared by the release documentation gates (enrollment_diff, docs_gate, api_compare, commit_authors).
"""
import io
import re
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def git(root, *args, binary=False, check=True):
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise ValueError("git %s failed: %s" % (" ".join(args), proc.stderr.decode(errors="replace").strip()))
    return proc.stdout if binary else proc.stdout.decode()


def version_key(version):
    match = VERSION.match(version)
    if not match:
        raise ValueError("not a release version X.Y.Z: %r" % version)
    return tuple(int(part) for part in match.groups())


def release_tags(root):
    """Release tags vX.Y.Z of the repository as {version: tag}."""
    found = {}
    for name in git(root, "tag", "--list", "v*").split():
        if VERSION.match(name[1:]):
            found[name[1:]] = name
    return found


def previous_version(root, version):
    older = [v for v in release_tags(root) if version_key(v) < version_key(version)]
    return max(older, key=version_key) if older else None


class Tree:
    """Files of the working tree (ref None) or of a Git revision."""

    def __init__(self, root, ref=None):
        self.root, self.ref = Path(root), ref
        self._archives = {}
        if ref is not None:
            self.commit = git(root, "rev-parse", "--verify", "--quiet", ref + "^{commit}").strip()
        else:
            self.commit = None

    @property
    def label(self):
        return self.ref if self.ref is not None else "working-tree"

    def read(self, path):
        """Bytes of one file, or None when it does not exist."""
        if self.ref is None:
            file = self.root / path
            return file.read_bytes() if file.is_file() else None
        proc = subprocess.run(["git", "-C", str(self.root), "cat-file", "blob", "%s:%s" % (self.commit, path)],
                              capture_output=True, check=False)
        return proc.stdout if proc.returncode == 0 else None

    def text(self, path):
        data = self.read(path)
        return None if data is None else data.decode("utf-8")

    def files(self, directory):
        """{name: bytes} of the regular files directly in one directory (not recursive)."""
        directory = str(PurePosixPath(directory))
        if self.ref is None:
            base = self.root / directory
            if not base.is_dir():
                return {}
            return {p.name: p.read_bytes() for p in sorted(base.iterdir()) if p.is_file()}
        if directory not in self._archives:
            listing = git(self.root, "ls-tree", "-z", self.commit + ":" + directory, check=False)
            if not listing:
                self._archives[directory] = {}
            else:
                archive = git(self.root, "archive", self.commit, "--", directory, binary=True)
                with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                    self._archives[directory] = {
                        PurePosixPath(m.name).name: tar.extractfile(m).read() for m in tar.getmembers()
                        if m.isfile() and str(PurePosixPath(m.name).parent) == directory}
        return dict(self._archives[directory])

    def walk(self, directory, suffix=""):
        """{path: bytes} of the regular files below one directory, recursively, whose name ends with suffix."""
        directory = str(PurePosixPath(directory))
        if self.ref is None:
            base = self.root / directory
            if not base.is_dir():
                return {}
            return {str(p.relative_to(self.root).as_posix()): p.read_bytes() for p in sorted(base.rglob("*" + suffix))
                    if p.is_file() and ".git" not in p.relative_to(self.root).parts}
        if not git(self.root, "ls-tree", "-z", self.commit + ":" + directory, check=False):
            return {}
        archive = git(self.root, "archive", self.commit, "--", directory, binary=True)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            return {m.name: tar.extractfile(m).read() for m in sorted(tar.getmembers(), key=lambda m: m.name)
                    if m.isfile() and m.name.endswith(suffix)}

    def version(self):
        """Product version declared in pyproject.toml of this tree."""
        text = self.text("pyproject.toml") or ""
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        return match.group(1) if match else None
