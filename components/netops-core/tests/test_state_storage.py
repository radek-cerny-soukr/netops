"""Private state compatibility with the host's on-disk format."""
import json
import os
import stat

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netops import certificates
from netops_core import __version__, files, state, state_seal, vault


def test_private_file(tmp_path):
    path = tmp_path / "private"
    files.write_private(path, b"old")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        files.write_private(path, b"new")
    assert files.read_private(path, maximum=3, owner=os.geteuid()) == b"old"
    with pytest.raises(ValueError) as error:
        files.read_private(path, maximum=2)
    assert error.value.operation_diagnostic == "file-size"
    path.chmod(0o644)
    with pytest.raises(ValueError) as error:
        files.write_private(path, b"new", replace=True)
    assert error.value.operation_diagnostic == "file-mode"
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b"old"


def test_directory_relative_files(tmp_path, monkeypatch):
    # The test sandbox resolves relative link targets against the working directory.
    monkeypatch.chdir(tmp_path)
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        files.write_private("config", b"old", dir_fd=fd)
        files.write_private("config", b"new", replace=True, dir_fd=fd)
        assert files.read_private("config", dir_fd=fd) == b"new"
        (tmp_path / "link").symlink_to("config")
        with pytest.raises(OSError):
            files.read_private("link", dir_fd=fd)
        os.link(tmp_path / "config", tmp_path / "other")
        with pytest.raises(ValueError) as error:
            files.read_private("config", dir_fd=fd)
        assert error.value.operation_diagnostic == "file-regular"
    finally:
        os.close(fd)


def test_key_record(tmp_path):
    owner = os.geteuid()
    (tmp_path / "gateway").mkdir()
    assert state.read_key_record(tmp_path, owner=owner) is None
    state.write_key_record(tmp_path, "id", owner=owner)
    path = tmp_path / "gateway/state-key.json"
    assert path.read_bytes() == b'{"format": "netops-state-key/1", "identifier": "id"}'
    assert state.read_key_record(tmp_path, owner=owner) == "id"
    files.write_private(path, b'{"format":"netops-state-key/1","identifier":1}', replace=True)
    with pytest.raises(state.StateKeyError):
        state.read_key_record(tmp_path, owner=owner)


def test_settings(tmp_path):
    with pytest.raises(state.StateCompatibilityError, match="not initialized"):
        state.require_initialized(tmp_path)
    (tmp_path / "gateway").mkdir()
    path = tmp_path / "gateway/config.json"
    settings = dict(version=1, product_version=__version__, audit=dict(mode="syslog", host="logs.example"))
    files.write_private(path, json.dumps(settings).encode())
    state.require_initialized(tmp_path)
    assert state.read_state_settings(tmp_path, owner=os.geteuid(), names=certificates.names) == settings
    settings["audit"]["host"] = "bad host"
    files.write_private(path, json.dumps(settings).encode(), replace=True)
    with pytest.raises(state.StateCompatibilityError, match="Invalid audit.host"):
        state.read_state_settings(tmp_path, owner=os.geteuid(), names=certificates.names)


@pytest.mark.parametrize("raw", [b'{"version":1,"version":1}', b'{"version":NaN}'])
def test_invalid_json_settings(tmp_path, raw):
    (tmp_path / "gateway").mkdir()
    files.write_private(tmp_path / "gateway/config.json", raw)
    with pytest.raises(state.StateCompatibilityError, match="cannot be read safely"):
        state.read_state_settings(tmp_path, owner=os.geteuid(), names=certificates.names)


@pytest.mark.parametrize("version", ["1.0.22", "1.0.23"])
def test_transfer_guidance_for_1024(monkeypatch, version):
    monkeypatch.setattr(state, "__version__", "1.0.24")
    monkeypatch.setattr(state, "TRANSFER_VERSION", "1.0.23")
    with pytest.raises(state.StateCompatibilityError) as caught:
        state.check_state_version(dict(version=1, product_version=version))
    message = str(caught.value)
    assert "image 1.0.23" in message and "netops export --check" in message
    assert "empty NetOps 1.0.24" in message and "1.0.22" not in message


@pytest.mark.parametrize("version", ["1.0.23", "1.0.24"])
def test_transfer_guidance_tracks_release(monkeypatch, version):
    monkeypatch.setattr(state, "__version__", "1.0.25")
    monkeypatch.setattr(state, "TRANSFER_VERSION", "1.0.24")
    with pytest.raises(state.StateCompatibilityError) as caught:
        state.check_state_version(dict(version=1, product_version=version))
    message = str(caught.value)
    assert "Using NetOps image 1.0.24" in message
    assert "empty NetOps 1.0.25" in message
    assert ("Follow the NetOps 1.0.24 transfer instructions first" in message) == (version == "1.0.23")


def test_transfer_source_matches_installed_release():
    line, _, patch = __version__.rpartition(".")
    assert state.TRANSFER_VERSION == f"{line}.{int(patch) - 1}"


@pytest.mark.parametrize("version, source", [
    ("1.0.25", "1.0.24"), ("1.0.25rc1", "1.0.24"), ("1.0.25.dev0", "1.0.24"), ("1.0.25+local", "1.0.24"),
    ("1.0.0", None), ("1.0.0rc1", None), ("1.1", None), ("dev", None), ("", None)])
def test_transfer_source_of_a_non_numeric_patch(tmp_path, version, source):
    # The installed version comes from the application package; a pre-release or local build must not stop the
    # import of Core, and its predecessor is that of the numeric release.
    import subprocess
    import sys
    from pathlib import Path

    (tmp_path / "netops").mkdir()
    (tmp_path / "netops" / "__init__.py").write_text(f"__version__ = {version!r}\n")
    core = Path(state.__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-B", "-c", "from netops_core import state; print(repr(state.TRANSFER_VERSION))"],
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(tmp_path), str(core)])},
        capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stdout.strip(), result.stderr) == (0, repr(source), "")


def test_malformed_long_version_is_refused_without_transfer_advice():
    version = __version__.rpartition(".")[0] + "." + "9" * 5000
    with pytest.raises(state.StateCompatibilityError, match="Use the matching release"):
        state.check_state_version(dict(version=1, product_version=version))


def test_version_errors():
    with pytest.raises(state.StateCompatibilityError, match="Unsupported state schema"):
        state.check_state_version(dict(version=True, product_version=__version__))
    with pytest.raises(state.StateCompatibilityError, match="must be transferred by export"):
        state.check_state_version(dict(version=1, product_version="1.0.22"))


def test_sealed_format_interoperates_with_host(monkeypatch):
    # Fixed nonce for this 1.0.23 on-disk format vector only.
    magic = b"NETOPS-SEALED\x00\x01"
    key, nonce, data = bytes(32), bytes(range(12)), b"data"
    expected = magic + nonce + AESGCM(key).encrypt(nonce, data, magic + b"vault")
    with monkeypatch.context() as fixed:
        fixed.setattr(os, "urandom", lambda n: bytes(range(n)))
        original = state_seal.seal(data, key, "vault", aesgcm=AESGCM)
    assert original == expected
    assert original.startswith(vault.SEALED_MAGIC)
    assert len(original) == vault.SEALED_OVERHEAD + len(data)
    assert state_seal.unseal(expected, key, "vault", aesgcm=AESGCM, invalid_tag=InvalidTag) == data
    for raw, purpose in [(original, "token"), (original[:-1], "vault"), (b"", "vault")]:
        with pytest.raises(state_seal.SealError, match="cannot authenticate"):
            state_seal.unseal(raw, key, purpose, aesgcm=AESGCM, invalid_tag=InvalidTag)
