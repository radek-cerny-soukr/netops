"""One isolated step of transfer_rehearsal. All device transports use the import test fixtures."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import traceback

import test_import as harness
from test_export_format import example
from test_export_import_e2e import EnvelopeTests
from netops import __version__, export, export_format, files, state_key, state_seal
from netops.redaction import redact
from netops_admin import backup
from netops_admin.config import load_config
from netops_admin.state import Store as Journal
from netops_auditor.findings import Finding
from netops_auditor.store import Store

WORK = Path("/scratch")
SOURCE = WORK / "source"
KEY = WORK / "source-keys/state.key"
DATA = WORK / "transfer"
STATE = files.STATE
RULES = {"example": {"status": "evaluated", "reason": "", "required": True},
         "optional": {"status": "not-evaluated", "reason": "visibility:networking", "required": False}}
# Derived from the FortiOS archive in the Admin backup format tests.
BACKUP = b"""#config-version=FGT60F-7.6.8-FW-build3744-250101:opmode=0:vdom=0:user=example
config system global
    set hostname example
end
config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config system admin
    edit "example"
    next
end
config firewall address
end
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def targets(payload):
    roles = {role: payload[role]["inventory"]["devices"] for role in ("helper", "auditor")}
    roles["admin"] = payload["admin"]["config"]["devices"]
    assert list(roles["admin"]) == ["edge"]
    for role in ("helper", "auditor"):
        assert [row["name"] for row in roles[role]] == ["edge"]
    return sha(json.dumps(roles, sort_keys=True).encode())


def control(root, run, create=False):
    finding = Finding("example", 1, "default", "edge", "item", "high", "fakt", "system global", 1)
    snapshot = sha((run + root.name).encode())
    with Store(root / "auditor/store.sqlite") as store:
        if create:
            assert not store.runs_for_device("default", "edge")
            number = store.record_run("default", "edge", snapshot, "edge.conf", "fortios", [finding], rule_status=RULES)
            if root == SOURCE:
                store.accept_baseline("default", "edge", number, "operator", "reviewed")
        row, = store.runs_for_device("default", "edge")
        assert row["snapshot_sha256"] == snapshot
        assert store.rule_status_for_run("default", row["id"]) == RULES
        item, = store.findings_for_run("default", row["id"])
        assert (item["device"], item["rule_id"], item["object_key"]) == ("edge", "example", "item")
        assert store.baseline_fingerprints("default", "edge") == {finding.fingerprint()}


def refused(*args, expected, data=b""):
    result = subprocess.run([sys.executable, "-B", "-m", "netops", *args], input=data, capture_output=True)
    assert result.returncode == 2 and not result.stdout and expected in result.stderr
    return result.returncode


def prepare(case, run):
    STATE.mkdir()
    state_key.KEY_DIRECTORY.mkdir()
    harness.command({}, "init", "--audit", "local", "--accept-local-audit")
    harness.command({}, "token", "rotate", "--scope", "read")
    for role, document in copy.deepcopy(harness.CONFIGURE).items():
        document["vault"] = {"version": 2, "credentials": {
            name: {"kind": "password", "login": login, "value": secrets.token_urlsafe(24)}
            for name, login in (("ro", "netops-check"), ("rw", "netops-rw"))}}
        if role == "admin":
            document["notification_topic"] = secrets.token_urlsafe(16)
        harness.command({}, "configure", role, data=json.dumps(document).encode())
    waiver = dict(example()["auditor"]["suppressions"][0], device="edge", rule_id="example", object_key="item",
                  fingerprint=harness.ACCEPTANCE["fingerprint"], expires="2099-01-01T00:00:00Z")
    files.write_private(Path(os.environ["NETOPS_AUDITOR_SUPPRESSIONS"]),
                        json.dumps(dict(version=2, tenant="default", suppressions=[waiver])).encode(),
                        files.UIDS["auditor"])
    case.as_role("auditor", control, STATE, run, True)
    case.as_role("admin", case.enroll, load_config(STATE / "admin/config.json"))
    directory = WORK / "archive"
    directory.mkdir(mode=0o700)
    key = secrets.token_bytes(32)
    files.write_private(WORK / "backup-key", key)
    backup.seal_new(directory, "old", BACKUP, key, dict(backup.header_identity(BACKUP), serial="FGTEXAMPLE0000001"))
    files.write_private(WORK / "run", run.encode())


def block(active):
    journal = Journal(STATE / "admin/changes")
    if active:
        journal.block("edge", None, "foreign change")
    else:
        assert journal.unblock("edge", journal.blocked("edge"))


def send(case):
    case.as_role("admin", block, True)
    blocked_rc = refused("export", expected=b"device edge is blocked")
    case.as_role("admin", block, False)
    harness.command({}, "export", "--check")
    files.write_private(DATA, harness.command({}, "export"))
    return blocked_rc


def receive(case):
    STATE.mkdir()
    state_key.KEY_DIRECTORY.mkdir()
    missing = WORK / "missing"
    wrong = WORK / "wrong"
    files.write_private(wrong, base64.b64encode(secrets.token_bytes(32)))
    data = DATA.read_bytes()
    results = {}
    for path, error in ((missing, b"not a state key"), (wrong, b"not the state key of the instance")):
        results[path.name + "_key_rc"] = refused("import", "--source-key", str(path), expected=error, data=data)
        assert not list(STATE.iterdir()) and not list(state_key.KEY_DIRECTORY.iterdir())
    args = ("import", "--source-key", str(KEY))
    output = harness.command({}, *args, data=data)
    results["pending_enrollments"] = output.count(b"netops admin enroll --device edge --probe")
    assert results["pending_enrollments"] == 1
    assert sha(data).encode() in output and state_key.master() != case.original
    results["repeat_import_rc"] = refused(*args, data=data, expected=b"state volume is not empty")
    for name in ("admin/changes", "admin/operations.jsonl", "gateway/audit", "helper/baselines", "helper/config-history"):
        assert not (STATE / name).exists()
    return results


def starts(count):
    entries = [item["payload"] for file in (STATE / "gateway/audit").glob("*.jsonl")
               for line in file.read_bytes().splitlines() if (item := json.loads(line))["direction"] == "instance_start"]
    assert entries == [{"version": __version__, "roles": ["helper", "auditor", "admin"]}] * count
    return len(entries)


def restore():
    os.environ["NETOPS_BACKUP_KEY"] = (WORK / "backup-key").read_bytes().hex()
    directory = WORK / "restored"
    directory.mkdir(mode=0o700)
    output = directory / "restored"
    assert backup.unseal(WORK / "archive/old", output)["result"] == "confirmed"
    assert output.read_bytes() == BACKUP and output.stat().st_mode & 0o777 == 0o600
    return output.stat().st_size


def exercise(step, run):
    started = time.monotonic()
    log = {"version": __version__}
    assert __debug__ and STATE == WORK / ("source" if step in ("source", "export") else "target")
    source_version = os.environ["NETOPS_SOURCE_VERSION"]
    target_version = os.environ["NETOPS_TARGET_VERSION"]
    assert __version__ == (source_version if STATE == SOURCE else target_version)
    files.RUNTIME.mkdir(mode=0o711)
    case = EnvelopeTests()
    case.state = STATE
    if STATE == SOURCE:
        os.environ["NETOPS_AUDITOR_SUPPRESSIONS"] = str(STATE / "auditor/source-waivers.json")
    if step == "source":
        prepare(case, run)
    assert (WORK / "run").read_text() == run
    if step == "export":
        log["blocked_export_rc"] = send(case)
    if step != "source":
        case.original = base64.b64decode(KEY.read_bytes())
        header, case.payload = export_format.open_export(DATA.read_bytes(), case.original)
        assert header["product_version"] == source_version
        log.update(export_bytes=DATA.stat().st_size, export_schema=header["schema"])
        if step == "import":
            log.update(receive(case))
        elif step in ("start1", "start2"):
            case.as_role("auditor", control, STATE, run, step == "start1")
            case.check_server()
            log["instance_starts"] = starts(1 if step == "start1" else 2)
        elif step == "enroll":
            case.as_role("admin", case.admin_cycle, load_config(STATE / "admin/config.json"))
            log["enrolled"] = bool(Journal(STATE / "admin/changes").enrollment("edge"))
        elif step == "roles":
            case.as_role("helper", case.helper_read)
            case.as_role("auditor", control, STATE, run)
            log["enrolled"] = bool(Journal(STATE / "admin/changes").enrollment("edge"))
            assert log["enrolled"]
            log["helper_events"] = len((STATE / "helper/operations.jsonl").read_bytes().splitlines())
        elif step == "restore":
            log["restored_bytes"] = restore()
        elif step == "artifacts":
            log["instance_starts"] = starts(2)
            log["sealed_instances"] = 0
            for root in (SOURCE, STATE):
                case.as_role("auditor", control, root, run)
                assert state_seal.is_sealed((root / "gateway/ca.key").read_bytes())
                log["sealed_instances"] += 1
            assert (WORK / "restored/restored").read_bytes() == BACKUP
        elif step != "export":
            raise ValueError("unexpected step")
    payload = export.build_payload()
    if step != "source":
        assert targets(payload) == targets(case.payload)
        for key in ("settings", "ca", "tokens"):
            assert payload["gateway"][key] == case.payload["gateway"][key]
        for key in ("baseline", "suppressions"):
            assert payload["auditor"][key] == case.payload["auditor"][key]
    log.update(roles=len(payload["roles"]), devices=len(payload["admin"]["config"]["devices"]),
               elapsed_ms=round((time.monotonic() - started) * 1000))
    # Mask known secrets inside the volume boundary, even in otherwise public fields.
    cleaned, _ = redact(log, (KEY.read_text().strip(), (WORK / "backup-key").read_bytes().hex()))
    return targets(payload), json.dumps(cleaned, sort_keys=True)


if __name__ == "__main__":
    step, run = sys.argv[1:]
    try:
        print(step, run, *exercise(step, run))
    except Exception as error:
        # Only frame numbers and exception type can leave the private container.
        lines = [str(f.lineno) for f in traceback.extract_tb(error.__traceback__) if f.filename == __file__]
        print("FAILED", type(error).__name__, *lines)
        sys.exit(1)
