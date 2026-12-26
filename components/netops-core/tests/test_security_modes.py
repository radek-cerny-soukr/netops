import json
import os
import stat
from pathlib import Path

import pytest

from netops_core import platforms, security_modes as modes

UID = os.geteuid()
DEFAULT_DISCLOSURE = {"disclosure": "strict", "disclosure_source": "default"}


def write(directory, document, mode=0o600):
    path = Path(directory) / modes.CONFIG_NAME
    raw = document if isinstance(document, bytes) else (json.dumps(document) + "\n").encode()
    temporary = path.with_name(".edit")
    temporary.write_bytes(raw)
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    return path


def audit(directory):
    path = Path(directory) / modes.AUDIT_NAME
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def doc(**values):
    return {"schema": modes.SCHEMA, **values}


DEVICES = {"lab-fw-1": {"admin_gate": "warn", "reason": "lab firewall"},
           "core-sw-1": {"admin_gate": "enforce", "reason": "production core"}}


@pytest.mark.parametrize(("document", "target", "header", "expected"), [
    (None, None, None, ("enforce", "default")),
    (None, "lab-fw-1", None, ("enforce", "default")),
    (doc(), None, None, ("enforce", "default")),
    (doc(admin_gate="warn"), None, None, ("warn", "config")),
    (doc(admin_gate="enforce"), None, None, ("enforce", "config")),
    (doc(admin_gate="warn"), "unknown-device", None, ("warn", "config")),
    (doc(devices=DEVICES), "lab-fw-1", None, ("warn", "device")),
    (doc(devices=DEVICES), "core-sw-1", None, ("enforce", "device")),
    (doc(devices=DEVICES), "other", None, ("enforce", "default")),
    (doc(admin_gate="warn", devices=DEVICES), "core-sw-1", None, ("enforce", "device")),
    (doc(admin_gate="warn", devices=DEVICES), None, None, ("warn", "config")),
    # the client header can only make it stricter
    (doc(admin_gate="warn"), None, {"admin_gate": "enforce"}, ("enforce", "header")),
    (doc(devices=DEVICES), "lab-fw-1", {"admin_gate": "enforce"}, ("enforce", "header")),
    (doc(devices=DEVICES), "core-sw-1", {"admin_gate": "enforce"}, ("enforce", "device")),
    (None, None, {"admin_gate": "enforce"}, ("enforce", "default")),
    (doc(admin_gate="enforce"), None, {"admin_gate": "warn"}, ("enforce", "config")),
])
def test_resolve_matrix(tmp_path, document, target, header, expected):
    if document is not None:
        write(tmp_path, document)
    config = modes.load(tmp_path, UID)
    assert config.error is None
    result = modes.resolve(config, target, header)
    assert result == {"admin_gate": expected[0], "admin_gate_source": expected[1],
                      "disclosure": "strict", "disclosure_source": "default"}
    assert modes.Store(tmp_path, UID).resolve(target, header) == result


@pytest.mark.parametrize(("global_value", "device_value", "header_value", "expected"), [
    (None, None, None, ("strict", "default")),
    ("standard", None, None, ("standard", "config")),
    ("strict", "standard", None, ("standard", "device")),
    ("standard", "strict", None, ("strict", "device")),
    (None, "standard", None, ("standard", "device")),
    ("standard", None, "strict", ("strict", "header")),
    ("strict", "standard", "strict", ("strict", "header")),
    ("standard", "strict", "strict", ("strict", "device")),
    (None, None, "strict", ("strict", "default")),
])
def test_disclosure_resolution(tmp_path, global_value, device_value, header_value, expected):
    document = doc(admin_gate="warn")
    if global_value is not None:
        document["disclosure"] = global_value
    if device_value is not None:
        document["devices"] = {"fw": {"disclosure": device_value, "reason": "lab firewall"}}
    path = write(tmp_path, document)
    original = path.read_bytes()
    headers = [(b"x-netops-disclosure", header_value.encode())] if header_value is not None else []
    store = modes.Store(tmp_path, UID)
    result = store.resolve("fw", modes.requested(headers))
    assert result == {"admin_gate": "warn", "admin_gate_source": "config",
                      "disclosure": expected[0], "disclosure_source": expected[1]}
    assert path.read_bytes() == original
    assert store.current().document == document


@pytest.mark.parametrize(("raw", "problem"), [
    (b"{not json", "not valid JSON"),
    (b"\xff\xfe", "not UTF-8"),
    (json.dumps(["list"]).encode(), "JSON object"),
    (json.dumps({"admin_gate": "warn"}).encode(), "schema"),
    (json.dumps(doc(admin_gate="off")).encode(), "enforce, warn"),
    (json.dumps(doc(admin_gate="strict")).encode(), "enforce, warn"),
    (json.dumps(doc(admin_gate="warn", disclosure="standard", extra=True)).encode(), "unknown keys: extra"),
    (json.dumps(doc(admin_gate="warn", disclosure="off")).encode(), "disclosure must be one of strict, standard"),
    (json.dumps(doc(disclosure="standard", devices={"fw": {"disclosure": None, "reason": "x"}})).encode(),
     "devices entry.disclosure must be one of strict, standard"),
    (json.dumps(doc(disclosure="standard", devices={"fw": {"disclosure": "standard", "extra": True,
                                                           "reason": "x"}})).encode(), "has unknown keys: extra"),
    (json.dumps(doc(devices={"fw": {"admin_gate": "warn"}})).encode(), "needs a reason"),
    (json.dumps(doc(devices={"fw": {"reason": "x"}})).encode(), "must set admin_gate"),
    (json.dumps(doc(devices={"fw": {"admin_gate": "warn", "reason": " "}})).encode(), "reason"),
    (b'{"schema": "netops-security-modes-1", "admin_gate": "warn", "admin_gate": "warn"}', "repeated key"),
    (json.dumps(doc(admin_gate_accept=[{"platform": "fortios", "firmware": "7.6.9 build3800", "reason": "x",
                                         "accepted": "2026-12-08"}])).encode(), "exactly one of devices"),
    (json.dumps(doc(admin_gate_accept=[{"platform": "fortios", "firmware": "7.6.9 build3800", "reason": "x",
                                         "accepted": "2026-12-08", "all_devices": False}])).encode(), "all_devices must be true"),
    (json.dumps(doc(admin_gate_accept=[{"platform": "fortios", "firmware": "7.6.9 build3800", "reason": "x",
                                         "accepted": "2026-12-08", "devices": []}])).encode(), "non-empty list"),
    (json.dumps(doc(admin_gate_accept=[{"platform": "FortiOS", "firmware": "7.6.9", "reason": "x",
                                         "accepted": "2026-12-08", "all_devices": True}])).encode(), "platform"),
])
def test_invalid_file_means_strict_defaults_with_config_error(tmp_path, raw, problem):
    write(tmp_path, raw)
    config = modes.load(tmp_path, UID)
    assert config.document is None and config.present
    assert problem in config.error
    result = modes.resolve(config, "fw")
    assert result == {"admin_gate": "enforce", "admin_gate_source": "default",
                      "disclosure": "strict", "disclosure_source": "default", "config_error": config.error}
    assert modes.accepted(config, "fortios", "7.6.9 build3800", "fw") is None


@pytest.mark.parametrize("unsafe", ["mode", "symlink", "hardlink"])
def test_unsafe_file_is_not_read(tmp_path, unsafe):
    if unsafe == "mode":
        write(tmp_path, doc(admin_gate="warn"), mode=0o644)
    else:
        other = tmp_path / "other.json"
        other.write_text(json.dumps(doc(admin_gate="warn")))
        os.chmod(other, 0o600)
        if unsafe == "symlink":
            (tmp_path / modes.CONFIG_NAME).symlink_to(other)
        else:
            os.link(other, tmp_path / modes.CONFIG_NAME)
    result = modes.Store(tmp_path, UID).resolve()
    assert result["admin_gate"] == "enforce" and "config_error" in result


def test_wrong_owner_is_not_read(tmp_path):
    write(tmp_path, doc(admin_gate="warn"))
    config = modes.load(tmp_path, UID + 1)
    assert config.error == modes.CONFIG_NAME + " is not owned by the gateway user"
    assert modes.resolve(config)["admin_gate"] == "enforce"


def test_header_accepts_only_enforce():
    assert modes.requested([]) == {}
    assert modes.requested([(b"x-netops-admin-gate", b"enforce")]) == {"admin_gate": "enforce"}
    assert modes.requested([(b"X-NetOps-Admin-Gate", b" enforce ")]) == {"admin_gate": "enforce"}
    for values in ([b"warn"], [b"enforce", b"warn"], [b"ENFORCE"], [b""], [b"strict"]):
        with pytest.raises(modes.ConfigError) as caught:
            modes.requested([(b"x-netops-admin-gate", value) for value in values])
        assert "accepts only enforce" in str(caught.value)
        assert "operator-only" in str(caught.value) and "netops mode set" in str(caught.value)


def test_disclosure_header_accepts_only_strict():
    assert modes.requested([(b"X-NetOps-Disclosure", b" strict "), (b"x-netops-admin-gate", b"enforce")]) == {
        "admin_gate": "enforce", "disclosure": "strict"}
    for values in ([b"standard"], [b"strict", b"standard"], [b"STRICT"], [b""]):
        with pytest.raises(modes.RequestError, match="accepts only strict") as caught:
            modes.requested([(b"x-netops-disclosure", value) for value in values])
        assert caught.value.field == "X-NetOps-Disclosure" and "netops mode set" in str(caught.value)


def test_accepted_matches_the_exact_build_and_scope(tmp_path):
    entries = [{"platform": "fortios", "firmware": "7.6.9 build3800", "devices": ["fw-a", "fw-b"],
                "reason": "change 1", "accepted": "2026-12-08"},
               {"platform": "eos", "firmware": "4.36.1F", "all_devices": True, "reason": "change 2",
                "accepted": "2026-12-08T10:00:00Z"}]
    write(tmp_path, doc(admin_gate_accept=entries))
    config = modes.load(tmp_path, UID)
    assert modes.accepted(config, "fortios", "7.6.9 build3800", "fw-a") == entries[0]
    assert modes.accepted(config, "fortios", "7.6.9 build3800", "fw-b") == entries[0]
    assert modes.accepted(config, "fortios", "7.6.9 build3800", "fw-c") is None
    # a firmware change ends the acceptance by itself: only the exact build matches
    for firmware in ("7.6.9 build3801", "7.6.9", "7.6.9 build3800 ", "7.6.10 build3800"):
        assert modes.accepted(config, "fortios", firmware, "fw-a") is None
    assert modes.accepted(config, "eos", "4.36.1F", "any-switch") == entries[1]
    assert modes.accepted(config, "eos", "4.36.2F", "any-switch") is None
    assert modes.accepted(config, "fortios", "4.36.1F", "fw-a") is None
    assert modes.accepted(modes.MISSING, "eos", "4.36.1F", "any-switch") is None
    assert modes.Store(tmp_path, UID).accepted("eos", "4.36.1F", "x") == entries[1]


def test_manual_edit_is_recorded_once_with_its_difference(tmp_path):
    store = modes.Store(tmp_path, UID)
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "enforce", "admin_gate_source": "default"}
    assert audit(tmp_path) == []
    write(tmp_path, doc(admin_gate="warn", devices={"fw": {"admin_gate": "enforce", "reason": "keep"}}))
    first = modes.load(tmp_path, UID)
    # the next request sees the change without a restart
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "warn", "admin_gate_source": "config"}
    assert store.resolve("fw") == {**DEFAULT_DISCLOSURE, "admin_gate": "enforce", "admin_gate_source": "device"}
    records = audit(tmp_path)
    assert len(records) == 1
    record = records[0]
    assert (record["event"], record["source"]) == ("security_mode_changed", "file")
    assert record["config_sha256_before"] is None and record["config_sha256_after"] == first.sha256
    assert record["changes"] == [
        {"scope": "global", "axis": "admin_gate", "from": None, "to": "warn"},
        {"scope": "device:fw", "axis": "admin_gate", "from": None, "to": "enforce"},
        {"scope": "device:fw", "field": "reason", "from": None, "to": "keep"}]
    assert stat.S_IMODE((tmp_path / modes.AUDIT_NAME).stat().st_mode) == 0o600
    # same content with a new mtime is not a change; a second reader finds the record
    write(tmp_path, doc(admin_gate="warn", devices={"fw": {"admin_gate": "enforce", "reason": "keep"}}))
    assert store.resolve()["admin_gate"] == "warn"
    assert modes.Store(tmp_path, UID).resolve()["admin_gate"] == "warn"
    assert len(audit(tmp_path)) == 1
    # an invalid edit is recorded too and applies the default
    write(tmp_path, b'{"schema": "netops-security-modes-1", "admin_gate": "of"}')
    assert store.resolve()["admin_gate"] == "enforce"
    invalid = audit(tmp_path)[-1]
    assert invalid["source"] == "file" and invalid["config_after"] is None and "config_error" in invalid
    assert invalid["config_sha256_before"] == first.sha256
    os.unlink(tmp_path / modes.CONFIG_NAME)
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "enforce", "admin_gate_source": "default"}
    removed = audit(tmp_path)[-1]
    assert removed["config_sha256_after"] is None and removed["config_after"] is None


def test_edit_while_stopped_is_recorded_by_the_next_reader(tmp_path):
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "enforce"}, command="set", reason="start",
                 actor="uid=0")
    write(tmp_path, doc(admin_gate="warn"))
    assert modes.Store(tmp_path, UID).resolve()["admin_gate"] == "warn"
    records = audit(tmp_path)
    assert [record["source"] for record in records] == ["cli", "file"]
    assert records[1]["changes"] == [{"scope": "global", "axis": "admin_gate", "from": "enforce", "to": "warn"}]


def test_return_to_earlier_content_without_request_between_is_recorded(tmp_path):
    store = modes.Store(tmp_path, UID)
    original = write(tmp_path, doc(admin_gate="warn")).read_bytes()
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "warn", "admin_gate_source": "config"}
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "enforce"}, command="set", reason="tighten",
                 actor="uid=0")
    # no request between the CLI change and the manual return to the original bytes
    write(tmp_path, original)
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "warn", "admin_gate_source": "config"}
    records = audit(tmp_path)
    assert [record["source"] for record in records] == ["file", "cli", "file"]
    assert records[2]["changes"] == [{"scope": "global", "axis": "admin_gate", "from": "enforce", "to": "warn"}]
    assert records[2]["config_sha256_before"] == records[1]["config_sha256_after"]
    assert records[2]["config_sha256_after"] == records[0]["config_sha256_after"]
    # unchanged metadata keeps the fast path: no new record, no new read
    assert store.resolve()["admin_gate"] == "warn"
    assert len(audit(tmp_path)) == 3


def test_relaxation_does_not_apply_without_its_record(tmp_path):
    store = modes.Store(tmp_path, UID)
    (tmp_path / modes.AUDIT_NAME).mkdir()  # the audit cannot be written
    write(tmp_path, doc(admin_gate="warn", disclosure="standard"))
    result = store.resolve()
    assert result["admin_gate"] == "enforce" and result["admin_gate_source"] == "default"
    assert (result["disclosure"], result["disclosure_source"]) == ("strict", "default")
    assert modes.AUDIT_NAME in result["config_error"]
    (tmp_path / modes.AUDIT_NAME).rmdir()
    assert store.resolve() == {"admin_gate": "warn", "admin_gate_source": "config",
                               "disclosure": "standard", "disclosure_source": "config"}
    assert len(audit(tmp_path)) == 1


def test_cli_change_is_recorded_as_cli_only(tmp_path):
    store = modes.Store(tmp_path, UID)
    assert store.resolve()["admin_gate"] == "enforce"
    record = modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "warn"}, command="set",
                          reason="keep 1.0.18 behaviour", actor="uid=0", time="2026-12-08T10:00:00Z")
    assert record == {
        "event": "security_mode_changed", "source": "cli", "time": "2026-12-08T10:00:00Z", "command": "set",
        "reason": "keep 1.0.18 behaviour", "actor": "uid=0",
        "changes": [{"scope": "global", "axis": "admin_gate", "from": None, "to": "warn"}],
        "config_sha256_before": None, "config_sha256_after": modes.load(tmp_path, UID).sha256,
        "config_after": {"schema": modes.SCHEMA, "admin_gate": "warn"}}
    assert store.resolve() == {**DEFAULT_DISCLOSURE, "admin_gate": "warn", "admin_gate_source": "config"}
    assert audit(tmp_path) == [record]
    assert modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "warn"}, command="set", reason="again",
                        actor="uid=0") is None
    assert len(audit(tmp_path)) == 1
    path = tmp_path / modes.CONFIG_NAME
    info = path.stat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == UID and info.st_nlink == 1
    assert sorted(item.name for item in tmp_path.iterdir()) == [modes.AUDIT_NAME, modes.CONFIG_NAME]


def test_cli_change_refuses_an_invalid_file_and_records_a_pending_edit_first(tmp_path):
    write(tmp_path, b"{")
    with pytest.raises(modes.ConfigError, match="correct or remove the file"):
        modes.change(tmp_path, UID, lambda d: d, command="set", reason="x", actor="uid=0")
    assert audit(tmp_path) == []
    write(tmp_path, doc(admin_gate="warn"))
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "enforce"}, command="set", reason="tighten",
                 actor="uid=0")
    assert [record["source"] for record in audit(tmp_path)] == ["file", "cli"]


def acceptance(platform, **values):
    return {"platform": platform, "firmware": "200.15.6.212 build 27", "reason": "x", "accepted": "2026-12-08",
            "all_devices": True, **values}


def accept(directory, entry):
    return modes.change(directory, UID, lambda d: {**d, "admin_gate_accept": [*d.get("admin_gate_accept", ()), entry]},
                        command="accept-firmware", reason="x", actor="uid=0")


@pytest.mark.parametrize("name", ("ruckus_unleashed", "ruckus-unleashed", "FortiOS"))
def test_a_new_acceptance_names_a_platform_of_admin(tmp_path, name):
    with pytest.raises(modes.ConfigError) as caught:
        accept(tmp_path, acceptance(name))
    # the gate compares the Admin names; the list is the one of the platform registry
    assert str(caught.value) == "--platform must be one of " + ", ".join(sorted(platforms.ADMIN_PROFILES))
    assert "ruckus, ruckus_zoneflex" in str(caught.value)
    assert list(tmp_path.iterdir()) == []
    for platform in platforms.ADMIN_PROFILES:
        assert accept(tmp_path, acceptance(platform)) is not None
        assert modes.accepted(modes.load(tmp_path, UID), platform, "200.15.6.212 build 27", "any")


def test_a_stored_acceptance_of_an_unknown_platform_stays_and_can_be_revoked(tmp_path):
    old = acceptance("ruckus_unleashed")
    write(tmp_path, doc(admin_gate_accept=[old]))
    assert modes.load(tmp_path, UID).error is None
    accept(tmp_path, acceptance("ruckus"))
    assert modes.load(tmp_path, UID).document["admin_gate_accept"] == [old, acceptance("ruckus")]
    # the stored one is no reason to add another
    with pytest.raises(modes.ConfigError, match="must be one of"):
        accept(tmp_path, acceptance("ruckus_unleashed", accepted="2026-12-09"))
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate_accept": d["admin_gate_accept"][1:]},
                 command="accept-firmware --revoke", reason="x", actor="uid=0")
    assert modes.load(tmp_path, UID).document["admin_gate_accept"] == [acceptance("ruckus")]


def test_atomic_write_keeps_the_previous_file_on_failure(tmp_path, monkeypatch):
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "enforce"}, command="set", reason="a", actor="uid=0")
    before = (tmp_path / modes.CONFIG_NAME).read_bytes()

    def failing(*args, **kwargs):
        raise OSError("synthetic rename failure")
    monkeypatch.setattr(modes.os, "replace", failing)
    with pytest.raises(OSError, match="synthetic rename failure"):
        modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "warn"}, command="set", reason="b", actor="uid=0")
    assert (tmp_path / modes.CONFIG_NAME).read_bytes() == before
    assert sorted(item.name for item in tmp_path.iterdir()) == [modes.AUDIT_NAME, modes.CONFIG_NAME]
    assert len(audit(tmp_path)) == 1


def test_record_after_an_incomplete_audit_line_starts_on_a_new_line(tmp_path):
    path = tmp_path / modes.AUDIT_NAME
    path.write_bytes(b'{"event": "security_mode_changed", "trunc')
    os.chmod(path, 0o600)
    modes.change(tmp_path, UID, lambda d: {**d, "admin_gate": "warn"}, command="set", reason="a", actor="uid=0")
    lines = path.read_bytes().split(b"\n")
    assert lines[0] == b'{"event": "security_mode_changed", "trunc' and lines[-1] == b""
    assert json.loads(lines[1])["source"] == "cli"
    assert modes.last_record(tmp_path, UID)["source"] == "cli"


def test_difference_lists_acceptances():
    entry = {"platform": "fortios", "firmware": "8.0.0 build0167", "all_devices": True, "reason": "x",
             "accepted": "2026-12-08"}
    assert modes.difference(None, doc(admin_gate_accept=[entry])) == [
        {"scope": "admin_gate_accept", "from": None, "to": entry}]
    assert modes.difference(doc(admin_gate_accept=[entry]), doc()) == [
        {"scope": "admin_gate_accept", "from": entry, "to": None}]
    assert modes.names(modes.Config(doc(devices=DEVICES, admin_gate_accept=[
        {**entry, "all_devices": None, "devices": ["fw-x"]}]), None, None, True)) == {"lab-fw-1", "core-sw-1", "fw-x"}
