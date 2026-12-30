"""One isolated step of transfer_rehearsal. All device transports use the import test fixtures."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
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
from netops_auditor.platforms import catalog_key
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
    source = WORK / "archive/old"
    directory = WORK / "restored"
    directory.mkdir(mode=0o700)
    output = directory / "restored"
    # The operator command starts the Admin host and drops privileges before opening the archive.
    for path in (source, source.parent, directory):
        os.chown(path, files.UIDS["admin"], -1)
    env = {"NETOPS_BACKUP_KEY": (WORK / "backup-key").read_bytes().hex()}
    result = harness.command(env, "admin", "backup-unseal", "--input", str(source), "--output", str(output))
    assert json.loads(result)["result"] == "confirmed"
    assert output.read_bytes() == BACKUP and output.stat().st_mode & 0o777 == 0o600
    assert output.stat().st_uid == files.UIDS["admin"]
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


# --- Extreme state (transfer_rehearsal --xt-source): 1.0.24 export with Extreme targets -> import -> checks -------
# Synthetic, without a secret or a secret-like value: credentials are random per run and never leave the container.
XT_SERIAL = "S000SSSS00000009"
XT_SUMMARY = re.compile(r"[0-9a-f]{64}")


def public_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from netops_core.hostkey import fingerprint_of

    key = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return key, fingerprint_of(key.split()[1])


def helper_target(name, platform, address):
    template = harness.HELPER
    return dict(copy.deepcopy(template), name=name, platform=platform, address=address,
                helper=dict(template["helper"], ssh_platform=None, enabled_queries=[],
                            egress=dict(template["helper"]["egress"], addresses=[address])))


def xt_documents():
    """FortiGate (it reports its FortiExtender, FEX, which has no inventory platform), FortiADC, FortiSwitch through
    its FortiLink controller, Switch Engine as the Helper alias extreme_exos, Fabric Engine as the Auditor catalogue
    fabric-engine and the target alias voss, Cisco, and Admin Switch Engine and Fabric Engine devices."""
    documents = copy.deepcopy(harness.CONFIGURE)
    documents["helper"]["inventory"]["devices"] += [
        helper_target("fortigate-fex", "fortios", "192.0.2.11"), helper_target("fortiadc", "fortiadc", "192.0.2.12"),
        helper_target("switch-engine", "extreme_exos", "192.0.2.13")]
    auditor = documents["auditor"]
    auditor["catalog"] = "fabric-engine"
    edge = auditor["inventory"]["devices"][0]
    key, pin = public_key()
    edge.update(host_key=key, host_key_fingerprint=pin)
    fabric, fabric_pin = public_key()
    auditor["inventory"]["devices"] += [
        {"name": "fortiswitch", "platform": "fortiswitch", "address": None, "port": None, "role": "perimeter",
         "credential": "ro", "host_key_fingerprint": None, "legacy_ssh": None, "helper": None,
         "auditor": {"channel": "ssh", "source": None, "required_sections": ["switch-controller managed-switch"],
                     "tls_fingerprint": None, "fortilink": {"controller": "edge", "serial": XT_SERIAL}}},
        dict(copy.deepcopy(edge), name="fabric-engine", platform="voss", address="192.0.2.21", host_key=fabric,
             host_key_fingerprint=fabric_pin, auditor=dict(edge["auditor"], required_sections=["ports"]))]
    admin = documents["admin"]["config"]["devices"]
    admin["switch-engine"] = {"platform": "exos", "address": "192.0.2.13", "port": 22, "credential": "rw",
                              "check_credential": "ro", "host_key_fingerprint": "SHA256:" + "A" * 43,
                              "firmware": "33.7.1.6", "legacy_ssh": "rsa-sha1", "accounts": ["admin", "netops-rw"]}
    # A pending enrollment can start with the same prefix as a changed profile.
    admin["exos-pending"] = {"platform": "fabric_engine", "address": "192.0.2.21", "credential": "rw",
                              "check_credential": "ro", "host_key_fingerprint": fabric_pin, "host_key": fabric,
                              "firmware": "9.3.3.0"}
    for name, address, helper_id, auditor_id, admin_id, firmware in (
            ("cisco", "192.0.2.14", "cisco_ios", "cisco-ios", "ios", "15.9(3)M12"),
            ("cisco-xe", "192.0.2.15", "cisco_xe", "cisco-ios", "iosxe", "17.18.2"),
            ("cisco-nxos", "192.0.2.16", "cisco_nxos", "cisco-nxos", "nxos", "9.3(12)")):
        # Inventory uses OS IDs. IOS and IOS XE share one Auditor catalogue.
        assert catalog_key(helper_id) == auditor_id
        documents["helper"]["inventory"]["devices"].append(helper_target(name, helper_id, address))
        key, pin = public_key()
        auditor["inventory"]["devices"].append(
            dict(copy.deepcopy(edge), name=name, platform=helper_id, address=address, host_key=key,
                 host_key_fingerprint=pin, auditor=dict(edge["auditor"], required_sections=["hostname"])))
        admin[name] = {"platform": admin_id, "address": address, "credential": "rw", "check_credential": "ro",
                       "host_key_fingerprint": pin, "host_key": key, "accounts": ["netops-rw", "netops-check"],
                       "firmware": firmware}
    return documents


def xt_runtime(config):
    from fake_exos import FakeExos
    from netops_admin import execute

    device = FakeExos()
    runtime = execute.Runtime(config, lambda _: device, notifier=lambda _: "sent", sleep=device.advance,
                              require_export=False)
    runtime.monotonic = lambda: device.uptime
    return device, runtime


def xt_enroll(config):
    from netops_admin import enrollment

    _, runtime = xt_runtime(config)
    assert enrollment.run(runtime, "switch-engine", "3998")["enrollment"] == "valid"


def xt_prepare(case, run):
    from netops_admin import enrollment

    STATE.mkdir()
    state_key.KEY_DIRECTORY.mkdir()
    harness.command({}, "init", "--audit", "local", "--accept-local-audit")
    harness.command({}, "token", "rotate", "--scope", "read")
    for role, document in xt_documents().items():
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
    # History and journal: an Auditor run with an accepted finding, two Admin enrollments (FortiOS and Switch
    # Engine; both bind the exos-* profiles of 1.0.24) with their journal records.
    case.as_role("auditor", control, STATE, run, True)
    config = load_config(STATE / "admin/config.json")
    case.as_role("admin", case.enroll, config)
    case.as_role("admin", xt_enroll, config)
    files.write_private(WORK / "run", run.encode())
    files.write_private(WORK / "source-profiles.json", json.dumps(enrollment.profile_manifest()).encode())
    files.write_private(WORK / "source-version", __version__.encode())
    return {"admin_devices": len(config.devices), "enrolled": 2}


def xt_changed_profiles(lines):
    """Measure all installed profiles in both images, including those absent from the import table."""
    from netops_admin import enrollment
    from netops_admin.import_state import PREDECESSOR_PROFILES

    before = json.loads((WORK / "source-profiles.json").read_bytes())
    after = enrollment.profile_manifest()
    different = sorted({name for name, _ in before.items() ^ after.items()})
    changed = [name for name in different if name in before and name in after]
    added = [[name, after[name]] for name in different if name not in before]
    removed = [[name, before[name]] for name in different if name not in after]
    # Keep the operator summary as a separate check. Only rows in the fingerprint section count.
    reported = []
    for index, line in enumerate(lines):
        if re.match(r"Admin: \d+ profiles changed their fingerprint since NetOps ", line):
            for row in lines[index + 1:]:
                if not row.startswith("  "):
                    break
                reported.append(row.split()[0])
            break
    # The import table mirrors the declaration (test_admin_import_table_equals_the_declaration).
    # Use it only to label differences. The host independently checks against the release declaration.
    # For a source release outside the table the import lists nothing, so its summary must stay empty.
    table = PREDECESSOR_PROFILES.get((WORK / "source-version").read_text())
    # The import table holds only source fingerprints, so it cannot list additions.
    previous = {name for name in different if name in before}
    expected = previous if table is None else table.keys()
    listed = [] if table is None else sorted(previous)
    # The host compares both counts with the trees: two empty manifests do not differ either.
    result = {"changed_profiles": changed, "added_profiles": added, "removed_profiles": removed,
              "source_profiles": len(before), "target_profiles": len(after)}
    for field, names in (("extra_profiles", previous - expected),
                         ("missing_profiles", expected - previous),
                         ("unreported_profiles", set(listed) - set(reported)),
                         ("unexpected_profiles", set(reported) - set(listed))):
        if names:
            result[field] = sorted(name.removesuffix(".json") for name in names)
    if reported != listed:
        # Only a verified list can satisfy the non-empty XT declaration. Preserve the full
        # measurement for diagnosis even when the summary is missing, duplicated or reordered.
        result.update(changed_profiles=[], measured_profiles=[name.removesuffix(".json") for name in changed],
                      summary_matches=False)
    return result


def xt_pending(lines):
    """Keep every enrollment row and require the command to name the displayed device."""
    rows = []
    for line in lines:
        if "netops admin enroll --device" in line:
            match = re.match(r"  (\S+) \((\w+)\): netops admin enroll --device \1(?:\s|$)", line)
            if not match:
                raise ValueError("invalid pending enrollment row")
            rows.append([match[1], match[2]])
    return rows


def xt_receive(unknown):
    STATE.mkdir()
    state_key.KEY_DIRECTORY.mkdir()
    args = ("import", "--source-key", str(KEY))
    result = subprocess.run([sys.executable, "-B", "-m", "netops", *args], input=DATA.read_bytes(), capture_output=True)
    written = sorted(str(path.relative_to(WORK)) for root in (STATE, state_key.KEY_DIRECTORY)
                     for path in root.rglob("*"))
    if unknown:
        refusal = [line for line in result.stderr.decode().splitlines() if "Import refused:" in line]
        if result.returncode != 2 or result.stdout or len(refusal) != 1 or written:
            raise ValueError("unexpected import refusal")
        return {"import_rc": result.returncode, "written_files": len(written),
                "refusal": [line.split("netops: ", 1)[-1] for line in refusal]}
    if result.returncode != 0:
        raise ValueError("import failed")
    lines = result.stdout.decode().splitlines()
    profiles = xt_changed_profiles(lines)
    helper = json.loads((STATE / "helper/inventory.json").read_bytes())["devices"]
    auditor = json.loads((STATE / "auditor/inventory.json").read_bytes())["devices"]
    return {"import_rc": 0, **profiles,
            "pending_enrollments": xt_pending(lines),
            "helper_platforms": {d["name"]: d["platform"] for d in helper},
            "auditor_platforms": {d["name"]: d["platform"] for d in auditor},
            "auditor_catalog": json.loads((STATE / "auditor/config.json").read_bytes())["catalog"],
            # Masked: the export digest is the only value that depends on the private run.
            "summary": [XT_SUMMARY.sub("<sha256>", line) for line in lines]}


def xt_admin(result):
    from approved_apply import approved_apply
    from netops_admin import enrollment, readiness
    from netops_admin.errors import Rejected
    from netops_admin.request import parse_request

    device, runtime = xt_runtime(load_config(STATE / "admin/config.json"))
    report = readiness.doctor(runtime, "switch-engine")
    supports = [item for item in report["firmware_support"].values() if isinstance(item, dict)]
    request = parse_request(json.dumps({"table": "vlan", "op": "create", "key": "guest",
                                        "changes": {"tag": 3999, "description": "guest wifi"},
                                        "reason": "add the guest VLAN", "user_request": "create a guest VLAN",
                                        "request_id": "request-xt-rehearsal"}).encode())
    try:
        approved_apply(runtime, "switch-engine", request)
        refused = []
    except Rejected as error:
        refused = list(error.reason_codes)
    writes_refused = len(device.applied_blocks)
    enrolled = enrollment.run(runtime, "switch-engine", "3998")["enrollment"]
    record = approved_apply(runtime, "switch-engine", request)
    # The firmware read back equals the configured one (a dotted version would read as an address in a report).
    result.update(identity_platform=report["platform"], identity_firmware=report["firmware"] == "33.7.1.6",
                  support_platforms=sorted({item.get("platform") for item in supports} - {None}),
                  supported_tables=len(supports),
                  enrollment_check=[c["status"] for c in report["checks"] if c["check"] == "enrollment"],
                  write_refused=refused, writes_before_enrollment=writes_refused, enrollment=enrolled,
                  write_after_enrollment=record["result"], vlan=device.vlans.get("guest", {}).get("tag"))
    # The Admin role writes only below its own state directory; the host reads the result and removes it.
    files.write_private(STATE / "admin/xt-admin.json", json.dumps(result).encode())


def xt_exercise(step, run):
    started = time.monotonic()
    log = {"version": __version__}
    files.RUNTIME.mkdir(mode=0o711)
    case = EnvelopeTests()
    case.state = STATE
    if STATE == SOURCE:
        os.environ["NETOPS_AUDITOR_SUPPRESSIONS"] = str(STATE / "auditor/source-waivers.json")
    if step == "xt-source":
        log.update(xt_prepare(case, run))
    elif step in ("xt-export", "xt-export-unknown"):
        data = harness.command({}, "export")
        if step == "xt-export-unknown":
            # One platform ID outside the table, sealed by the 1.0.24 export format with the source key.
            key = base64.b64decode(KEY.read_bytes())
            _, payload = export_format.open_export(data, key)
            payload["helper"]["inventory"]["devices"][-1]["platform"] = "unknown_os"
            data = export_format.seal(payload, key)
        files.write_private(DATA, data)
        log["export_bytes"] = len(data)
    elif step in ("xt-import", "xt-import-unknown"):
        log.update(xt_receive(step == "xt-import-unknown"))
    elif step == "xt-start":
        case.original = base64.b64decode(KEY.read_bytes())
        _, case.payload = export_format.open_export(DATA.read_bytes(), case.original)
        case.as_role("auditor", control, STATE, run, True)
        case.check_server()
        log["instance_starts"] = starts(1)
        case.as_role("helper", case.helper_read)
        log["helper_events"] = len((STATE / "helper/operations.jsonl").read_bytes().splitlines())
    elif step == "xt-admin":
        case.as_role("admin", xt_admin, {})
        log.update(json.loads((STATE / "admin/xt-admin.json").read_bytes()))
        (STATE / "admin/xt-admin.json").unlink()
    else:
        raise ValueError("unexpected step")
    log["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    cleaned, _ = redact(log, (KEY.read_text().strip(),))
    return json.dumps(cleaned, sort_keys=True)


if __name__ == "__main__":
    step, run = sys.argv[1:]
    if step.startswith("xt-"):
        try:
            print(step, run, xt_exercise(step, run))
        except Exception as error:
            lines = [str(f.lineno) for f in traceback.extract_tb(error.__traceback__) if f.filename == __file__]
            print("FAILED", type(error).__name__, *lines)
            sys.exit(1)
        sys.exit(0)
    try:
        print(step, run, *exercise(step, run))
    except Exception as error:
        # Only frame numbers and exception type can leave the private container.
        lines = [str(f.lineno) for f in traceback.extract_tb(error.__traceback__) if f.filename == __file__]
        print("FAILED", type(error).__name__, *lines)
        sys.exit(1)
