import hashlib
import hmac
import os
import pickle
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from netops_core import pseudonym

SOURCE = Path(__file__).resolve().parents[1] / "src"
ROOT = bytes(range(32))
NAME = "SYNTHETIC-FAILED-LOGIN-NAME"


def child_pseudonym(path, name=NAME):
    """The pseudonym computed by a fresh interpreter: a restart of the process."""
    program = "import sys; from netops_core import pseudonym; print(pseudonym.user_pseudonym(sys.argv[1], sys.argv[2]))"
    result = subprocess.run([sys.executable, "-B", "-c", program, name, str(path)], capture_output=True, text=True,
                            timeout=60, env={**os.environ, "PYTHONPATH": os.pathsep.join([str(SOURCE), *filter(None, sys.path)])},
                            check=True)
    return result.stdout.strip()


def write_root(path, data=ROOT, mode=0o600):
    path.write_bytes(data)
    path.chmod(mode)
    return path


def test_hkdf_matches_rfc5869_test_case_1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                "34007208d5b887185865")
    assert pseudonym.hkdf_sha256(ikm, salt, info, 42).hex() == expected


def test_format_and_formula_use_the_hkdf_label():
    key = pseudonym.PseudonymKey(ROOT, pseudonym.ROOT_FILE_SOURCE)
    derived = pseudonym.hkdf_sha256(ROOT, b"netops", b"netops-pseudonym-v1")
    expected = "user#" + hmac.new(derived, b"user\x00" + NAME.encode(), hashlib.sha256).hexdigest()[:8]
    value = key.user(NAME)
    assert value == expected
    assert re.fullmatch(r"user#[0-9a-f]{8}", value)
    assert pseudonym.is_pseudonym(value)
    # The root is never the HMAC key itself, and another label gives other pseudonyms.
    direct = "user#" + hmac.new(ROOT, b"user\x00" + NAME.encode(), hashlib.sha256).hexdigest()[:8]
    other = pseudonym.hkdf_sha256(ROOT, b"netops", b"netops-other-v1")
    relabeled = "user#" + hmac.new(other, b"user\x00" + NAME.encode(), hashlib.sha256).hexdigest()[:8]
    assert value not in (direct, relabeled)
    assert key.user(NAME) == value
    assert key.user(NAME + "x") != value
    with pytest.raises(ValueError):
        key.pseudonym("imsi", NAME)


def test_key_is_never_shown_or_serialized():
    key = pseudonym.PseudonymKey(ROOT, pseudonym.ROOT_FILE_SOURCE)
    derived = pseudonym.hkdf_sha256(ROOT, b"netops", b"netops-pseudonym-v1")
    for shown in (repr(key), str(key), "%s %r" % (key, key)):
        assert derived.hex() not in shown and ROOT.hex() not in shown
        assert shown.count(pseudonym.HIDDEN) >= 1
    with pytest.raises(TypeError):
        pickle.dumps(key)


def test_same_root_gives_the_same_pseudonym_across_processes(tmp_path):
    (tmp_path / "a").mkdir()
    first = write_root(tmp_path / "a" / pseudonym.ROOT_FILE)
    second = write_root(tmp_path / pseudonym.ROOT_FILE)
    expected = pseudonym.PseudonymKey(ROOT, pseudonym.ROOT_FILE_SOURCE).user(NAME)
    assert pseudonym.load_key(first).user(NAME) == expected
    assert pseudonym.load_key(second).source == pseudonym.ROOT_FILE_SOURCE
    assert child_pseudonym(first) == expected
    assert child_pseudonym(second) == expected


def test_first_use_creates_a_private_root_that_survives_restart(tmp_path, capsys):
    path = tmp_path / pseudonym.ROOT_FILE
    key = pseudonym.load_key(path)
    assert capsys.readouterr().err == ""
    assert key.source == pseudonym.ROOT_FILE_SOURCE
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 32
    assert [item.name for item in tmp_path.iterdir()] == [pseudonym.ROOT_FILE]
    created = path.read_bytes()
    assert pseudonym.load_key(path).user(NAME) == key.user(NAME)
    assert child_pseudonym(path) == key.user(NAME)
    assert path.read_bytes() == created


def test_existing_root_is_never_replaced(tmp_path):
    path = write_root(tmp_path / pseudonym.ROOT_FILE)
    pseudonym.create_root(path)
    assert path.read_bytes() == ROOT
    assert [item.name for item in tmp_path.iterdir()] == [pseudonym.ROOT_FILE]


def test_a_temporary_name_left_by_an_interrupted_creation_is_removed(tmp_path, capsys):
    # create_root stopped between os.link and os.unlink: the root has a second name.
    path = write_root(tmp_path / pseudonym.ROOT_FILE)
    orphan = tmp_path / (pseudonym.TEMPORARY_PREFIX + "0" * 32)
    os.link(path, orphan)
    other = write_root(tmp_path / (pseudonym.TEMPORARY_PREFIX + "1" * 32))
    assert path.lstat().st_nlink == 2
    key = pseudonym.load_key(path)
    assert key.source == pseudonym.ROOT_FILE_SOURCE
    assert key.user(NAME) == pseudonym.PseudonymKey(ROOT, pseudonym.ROOT_FILE_SOURCE).user(NAME)
    assert not orphan.exists() and other.exists()
    assert path.lstat().st_nlink == 1 and path.read_bytes() == ROOT
    assert child_pseudonym(path) == key.user(NAME)
    assert capsys.readouterr().err == ""


def test_a_second_name_that_is_not_a_temporary_name_is_still_refused(tmp_path, capsys):
    path = write_root(tmp_path / pseudonym.ROOT_FILE)
    os.link(path, tmp_path / "copy")
    assert pseudonym.load_key(path).source == pseudonym.PROCESS_SOURCE
    assert path.lstat().st_nlink == 2
    assert capsys.readouterr().err == pseudonym.FALLBACK_NOTICE


@pytest.mark.parametrize("case", ["missing-directory", "group-readable", "short", "symlink"])
def test_unusable_root_falls_back_to_a_process_key_without_failing(tmp_path, case, capsys):
    if case == "missing-directory":
        path = tmp_path / "missing" / pseudonym.ROOT_FILE
    elif case == "group-readable":
        path = write_root(tmp_path / pseudonym.ROOT_FILE, mode=0o640)
    elif case == "short":
        path = write_root(tmp_path / pseudonym.ROOT_FILE, data=ROOT[:16])
    else:
        target = write_root(tmp_path / "target")
        path = tmp_path / pseudonym.ROOT_FILE
        path.symlink_to(target)
    before = sorted(item.name for item in tmp_path.rglob("*"))
    key = pseudonym.load_key(path)
    assert key.source == pseudonym.PROCESS_SOURCE
    # One fixed line, no value of the key or of the root.
    assert capsys.readouterr().err == pseudonym.FALLBACK_NOTICE
    assert pseudonym.FALLBACK_NOTICE.count("\n") == 1 and "#" not in pseudonym.FALLBACK_NOTICE
    assert re.fullmatch(r"user#[0-9a-f]{8}", key.user(NAME))
    assert key.user(NAME) != pseudonym.PseudonymKey(ROOT, pseudonym.ROOT_FILE_SOURCE).user(NAME)
    assert sorted(item.name for item in tmp_path.rglob("*")) == before
    # The process key is kept for the whole process, so pseudonyms stay stable until restart.
    assert pseudonym.key_for(path) is pseudonym.key_for(path)
    assert pseudonym.user_pseudonym(NAME, path) == pseudonym.key_for(path).user(NAME)


def test_without_creation_a_missing_root_uses_a_process_key(tmp_path, capsys):
    path = tmp_path / pseudonym.ROOT_FILE
    assert pseudonym.load_key(path, create=False).source == pseudonym.PROCESS_SOURCE
    assert capsys.readouterr().err == pseudonym.FALLBACK_NOTICE
    assert not path.exists()


def test_pseudonym_classes():
    assert pseudonym.PSEUDONYM_CLASSES == ("failed-login-user",)
    assert not pseudonym.is_pseudonym("user#3F9A12BC")
    assert not pseudonym.is_pseudonym("user#3f9a12b")
    assert not pseudonym.is_pseudonym(None)
