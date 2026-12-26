"""Restore of a protected NetOps FortiOS archive on a standalone FortiGate of the same model and build.

``admin fortios-restore`` (operator command, not MCP) has four modes:

1. Preview (no ``--confirm``): the write account reads the identity (``get system status``), the configuration
   checksum (``diagnose sys ha checksum show``), ``reboot-upon-config-restore`` and the restart gate of FortiOS
   maintenance (automatic configuration save, the own SSH session only, no conserve mode, the active flash image is
   the running build).  The archive is authenticated with ``NETOPS_BACKUP_KEY``; it must hold a complete, unmasked
   global export whose header names the running model, version and build.  An archive of format 2 binds the serial
   number in its authenticated part; an archive of format 1 (NetOps 1.0.20) does not prove its origin, so the
   operator names the source serial with ``--expected-serial`` and the plan binds its SHA-256.  A console checked
   within 15 minutes (``--console-verified-at``) is required.
2. Apply (``--confirm PLAN_SHA256``): Admin takes the device and target locks, then reads everything again and
   requires the approved plan hash.  It exports the current configuration over the pinned HTTPS session as the
   protected pre-image, requires the approved configuration checksum before and after that export, seals the
   pre-image (format 2) into the private ``--directory`` and reads it back.  Then it uploads the archive once with
   ``POST /api/v2/monitor/system/config/restore`` (``source`` upload, ``scope`` global, ``file_content`` base64).
   The journal notes the upload before the request; Admin never repeats it.  The journal and the result keep the
   answer without configuration or secrets (``upload_answer``: ``http_status``, an allowed ``status`` and an integer
   ``error`` when present; free text is discarded).  FortiOS processes an accepted restore after its answer in the same login session, so that session
   is not logged out (FortiOS ends it with the restart); a refused restore is logged out.  FortiOS restarts after
   the restore.  Until the uptime proves a start after the upload, verify answers ``restarting`` with
   ``fortios_restore_restart_pending``.
3. Verify (``--verify CHANGE_ID --confirm PLAN_SHA256``): the HTTPS credential of the plan for the control export
   must be set in the operator environment, else verify is rejected before any access to the FortiGate; verify opens
   and seals no archive and needs no ``NETOPS_BACKUP_KEY``.  The check account and the write account read the identity and the configuration checksum again
   (both must agree); the uptime must prove a start after the upload (the earliest start that the uptime and its
   resolution of a minute allow is not before ``sent_at``, and lies after the start that the uptime read before the
   upload shows).  A start that an earlier verify of the same change proved this way is kept in the journal and
   counts while the current uptime shows no older start.  A new HTTPS export must have the canonical configuration
   digest of the archive (header comments left out, ``ENC`` values and encrypted multi-line PEM values such as
   ``private-key`` of ``config vpn certificate local`` compared as present only).  The configuration
   checksum of the check account is then the verified state.  A restore that is not verified within 15 minutes ends
   ``unknown``: the device stays blocked until a person proves its state or returns it through the console.
4. Undo (``--undo CHANGE_ID``): a new restore, with its own preview and approval, of the sealed pre-image of a
   confirmed restore; the device must still hold the verified state of that restore.  Its verify also requires the
   independent configuration checksum to equal the checksum of the device when the pre-image was exported.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
from hmac import compare_digest
from pathlib import Path
import re
import time
from uuid import uuid4

from netops_core import tested
from netops_core.api import AccessError, AuditSessionLost, Capability, CapabilityKind, PluginResources, Rejected
from netops_core.domain import Role
from netops_core.session import SessionError
from netops_core.validation import unprintable_character

from . import backup, fortios_maintenance as maintenance
from .fortios_maintenance import _reject, _require

KIND = "fortios-restore"
FORMAT = "netops-fortios-restore-v1"
RESTORE = backup.RESTORE
REBOOT_SETTING = "get system global | grep reboot-upon-config-restore"
UPTIME = "get system performance status | grep Uptime"
UPTIME_VALUE = re.compile(r"(\d+) days?,\s*(\d+) hours?,\s*(\d+) minutes?(?:,\s*(\d+) seconds?)?")
CONSOLE_SECONDS = 900
VERIFY_SECONDS = 900
RECONNECT_SECONDS = 20
SHA = re.compile(r"[0-9a-f]{64}")
ENC_VALUE = re.compile(rb"^(\s*set [A-Za-z0-9_.-]+ )ENC [A-Za-z0-9+/=]+$")
# a quoted PEM value over several lines (FortiOS 7.6 config vpn certificate local: set private-key "PEM format key
# encrypted with a password", set certificate "PEM format certificate"); only an encrypted block is reduced
PEM_START = re.compile(rb'^(\s*set [A-Za-z0-9_.-]+ )"-----BEGIN ([A-Z0-9 ]+)-----$')
PEM_LIMIT = 4096
# (model of get system status, version, build) with a live restore and undo (release/support-evidence.json
# fortios.admin.restore-60f-3752.1021, 2026-12-11): on a standalone FortiGate-60F with FortiOS 7.6.9 build3752 a
# restore and its undo ended confirmed after the restart (write and check account readback, canonical digest). Any
# other model or build stays untested.
MEASURED = frozenset({("FortiGate-60F", "7.6.9", 3752)})
INVALID = "fortios_restore_request_invalid"
IDENTITY = "fortios_restore_identity_mismatch"
MISMATCH = "fortios_restore_readback_mismatch"
# verify within the window before the uptime proves a start after the upload: not yet a mismatch, keep observing
PENDING = "fortios_restore_restart_pending"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _encrypted_pem(lines, index):
    """(canonical line, index after the block) of an encrypted PEM value that starts at lines[index], else None.

    Live finding (FortiGate-60F 7.6.9 build3752): every export encrypts the private-key of each
    local certificate again (same length, other text).  The block counts as encrypted when its label says so
    (ENCRYPTED PRIVATE KEY) or its first line is the legacy header Proc-Type: 4,ENCRYPTED.  A public certificate
    is never encrypted again and stays as exported."""
    match = PEM_START.match(lines[index])
    if match is None:
        return None
    label = match[2]
    if b"ENCRYPTED" not in label.split() and not (index + 1 < len(lines)
                                                  and lines[index + 1].startswith(b"Proc-Type: 4,ENCRYPTED")):
        return None
    end = b"-----END " + label + b'-----"'
    for after in range(index + 1, min(len(lines), index + 1 + PEM_LIMIT)):
        if lines[after].strip() == end:
            return b'%s"-----BEGIN %s----- ENC -----END %s-----"' % (match[1], label, label), after + 1
        if lines[after].lstrip().startswith(b"set ") or b'"' in lines[after]:
            return None
    return None


def canonical_digest(data):
    """SHA-256 of a FortiOS export without its leading header comments (export time, file version, exporting user)
    and with every ENC secret and every encrypted multi-line PEM value (private-key of a local certificate) reduced
    to its presence: FortiOS encrypts such a secret again on each export.  The attribute, the PEM label and every
    other line (a public certificate too) stay, so another certificate or a missing key changes the digest."""
    lines = [line.rstrip() for line in data.replace(b"\r", b"").split(b"\n")]
    start = 0
    while start < len(lines) and lines[start].startswith(b"#"):
        start += 1
    kept = []
    index = start
    while index < len(lines):
        block = _encrypted_pem(lines, index)
        if block is not None:
            line, index = block
            kept.append(line)
            continue
        kept.append(ENC_VALUE.sub(rb"\1ENC", lines[index]))
        index += 1
    return _sha(b"\n".join(kept))


def header_model(model):
    """The model of the configuration header for the model of get system status (FortiGate-60F: FGT60F)."""
    for prefix, short in (("FortiGate-VM", "FGVM"), ("FortiGate-", "FGT"), ("FortiWiFi-", "FWF")):
        if model.startswith(prefix) and len(model) > len(prefix):
            return short + model[len(prefix):]
    return None


def _console(when, now):
    try:
        date = datetime.fromisoformat(when) if isinstance(when, str) else None
        fresh = date is not None and date.tzinfo is not None and 0 <= now - date.timestamp() <= CONSOLE_SECONDS
    except (ValueError, OverflowError):
        fresh = False
    _require(fresh, "fortios_console_unverified",
             "A separate console of the FortiGate must be proven to answer within 15 minutes (--console-verified-at)")


def _text(value, name):
    _require(isinstance(value, str) and 0 < len(value) <= 1024 and value.strip()
             and unprintable_character(value) is None, INVALID, "Provide printable " + name)
    return value


def _https(request):
    target = request.get("https") or {}
    host, port, pin, login = (target.get(key) for key in ("host", "port", "tls_sha256", "login"))
    _require(isinstance(host, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}", host)
             and type(port) is int and 1 <= port <= 65535 and isinstance(pin, str) and SHA.fullmatch(pin)
             and (login is None or isinstance(login, str) and re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}", login)),
             INVALID, "Provide the HTTPS host, port, leaf certificate SHA-256 and optional login")
    return {"host": host, "port": port, "tls_sha256": pin, "login": login}


def _target(runtime, name):
    device = runtime.config.devices.get(name)
    _require(device is not None and device.platform == "fortios", INVALID,
             "Name a FortiOS device from the Admin inventory")
    _require(not device.protected_device, "clear_protected_target", "The FortiGate is protected")
    _require((device.fortios_maintenance or {}).get("allow_restore") is True, "opt_in_required",
             "Enable allow_restore for the FortiGate in its fortios_maintenance inventory")
    return device


def _check_reader(access):
    """The check account as a reader for the maintenance parsers (independent session)."""
    class Reader:
        credential = access.check_credential

        @staticmethod
        def query_status(command):
            return access.check_query_status(command)
    return Reader()


def _uptime(access):
    """The uptime of ``get system performance status`` in seconds and the resolution of the answer.  FortiOS 7.6.9
    lists whole minutes (``Uptime: 2 days,  10 hours,  22 minutes``, read live from the lab FortiGate-60F), so the
    true uptime lies in [value, value + 60); an answer with seconds has a resolution of one second."""
    value = maintenance._key_value(maintenance._read(access, UPTIME), "Uptime", UPTIME)
    match = UPTIME_VALUE.fullmatch(value)
    if match is None:
        maintenance._unreadable(UPTIME)
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds, 60 if match[4] is None else 1


def _uptime_reading(runtime, access):
    """Uptime, its resolution, the host budget time taken before the read (the read cannot happen earlier) and the
    one taken after its answer (the read cannot happen later)."""
    read_at = runtime.store.budget_now()
    uptime, resolution = _uptime(access)
    return {"uptime": uptime, "resolution": resolution, "read_at": read_at, "answered_at": runtime.store.budget_now()}


def _restart_proven(baseline, sent, reading):
    """Whether FortiOS started after the upload was sent.  An uptime u of resolution r read not before t means a
    start after t - u - r; the restart is proven only when that earliest start is not before ``sent_at``.  The
    baseline is the uptime read before the upload: the new start must also lie after the start it shows.  A start
    that the resolution cannot place after the upload, or a record without a baseline, is never taken as proof."""
    def valid(entry):
        return (isinstance(entry, dict) and all(type(entry.get(key)) in (int, float) for key in ("uptime", "read_at"))
                and entry.get("resolution") in (1, 60))
    if not valid(baseline) or not valid(reading) or type(sent) not in (int, float):
        return False
    earliest_start = reading["read_at"] - reading["uptime"] - reading["resolution"]
    previous_start = baseline["read_at"] - baseline["uptime"]
    return earliest_start >= sent and earliest_start > previous_start


def _restart_proof(record, sent, reading):
    """The journal entry of a restart that this verify proved with its own reading after ``sent_at``: bound to the
    change ID and ``sent_at`` and keeping the earliest start that the reading allows."""
    return {"change_id": record["change_id"], "sent_at": sent, "read_at": reading["read_at"],
            "earliest_start": reading["read_at"] - reading["uptime"] - reading["resolution"]}


def _proof_holds(record, sent, reading):
    """Whether a restart proven by an earlier verify of this change still accounts for the current reading.

    The uptime of FortiOS 7.6 has a resolution of a minute, so a later reading may no longer place the start after
    the upload by itself although an earlier one did.  The proof counts only when it names this change and its
    ``sent_at``, was read after ``sent_at``, places the start not before ``sent_at`` and after the start before the
    upload, and the current reading does not show an older start: the latest start it allows (answer time minus
    uptime) is not before the proven earliest start.  Any other journal entry is never taken as proof."""
    proof = record.get("restart_proof")
    baseline = record.get("upload_baseline")
    if (not isinstance(proof, dict) or not isinstance(baseline, dict) or proof.get("change_id") != record["change_id"]
            or type(sent) not in (int, float) or proof.get("sent_at") != sent
            or any(type(proof.get(key)) not in (int, float) for key in ("read_at", "earliest_start"))
            or any(type(baseline.get(key)) not in (int, float) for key in ("read_at", "uptime"))
            or any(type(reading.get(key)) not in (int, float) for key in ("answered_at", "uptime"))):
        return False
    return (proof["read_at"] > sent and proof["earliest_start"] >= sent
            and proof["earliest_start"] > baseline["read_at"] - baseline["uptime"]
            and reading["answered_at"] - reading["uptime"] >= proof["earliest_start"])


def _device_state(access, *, undo=False):
    identity = maintenance._identity(access)
    _require(identity["mode"] == "standalone", "fortios_restore_not_standalone",
             "The restore supports a standalone FortiGate only")
    setting = maintenance._key_value(maintenance._read(access, REBOOT_SETTING), "reboot-upon-config-restore",
                                     REBOOT_SETTING)
    _require(setting == "enable", "fortios_restore_reboot_disabled",
             "reboot-upon-config-restore must be enabled: the restored configuration is verified after the restart")
    restart_gate = maintenance._guard_gate(access, identity, undo=undo)
    return identity, maintenance._configuration_checksum(access), restart_gate


def _archive(host, path, key, identity, expected_serial):
    data, binding = backup.read_archive(path, key, admin=host)
    _, complete = backup._sections(data)
    backup._require_sections(complete)
    header = backup.header_identity(data)
    _require(binding is None or {key_: binding[key_] for key_ in ("model", "version", "build")} == header,
             "backup_invalid", "The archive binding and its configuration header disagree")
    running = {"model": header_model(identity["model"]), "version": identity["version"], "build": identity["build"]}
    _require(header == running, IDENTITY, "The archive was exported from another model, version or build")
    # format 1 is exactly a NetOps 1.0.20 archive: from 1.0.21 admin backup writes only format 2 (it refuses an export
    # whose serial number neither REST status nor SSH proves), so --expected-serial is required only for released archives
    info = {"format": 1 if binding is None else 2, "sha256": _sha(data), "canonical_sha256": canonical_digest(data),
            "bytes": len(data), **header}
    if binding is not None:
        serial = binding["serial"]
        _require(expected_serial is None or expected_serial == serial, IDENTITY,
                 "The archive was sealed for another serial number than --expected-serial")
        info["serial_source"] = "archive"
    else:
        _require(expected_serial is not None, IDENTITY,
                 "A NetOps 1.0.20 archive does not bind its device: name the source serial with --expected-serial")
        serial = expected_serial
        info["serial_source"] = "operator"
    info["serial_sha256"] = maintenance._serial(serial)
    _require(info["serial_sha256"] == identity["serial_sha256"], IDENTITY,
             "The archive belongs to another FortiGate (serial number)")
    return data, info


def _undo_source(runtime, device, change_id):
    original = runtime.store.operation(change_id) if isinstance(change_id, str) else None
    _require(original is not None and original.get("kind") == KIND and original.get("device") == device.name
             and original.get("result") == "confirmed" and isinstance(original.get("preimage"), dict)
             and isinstance(original.get("verified_checksum"), str), "fortios_restore_undo_unavailable",
             "Name a confirmed fortios-restore of this device with a sealed pre-image")
    return Path(original["preimage"]["path"]), original


def _request(state, supplied):
    _require(isinstance(supplied, dict), INVALID, "Provide the restore request")
    allowed = {"archive", "undo", "expected_serial", "https", "directory", "console_verified_at", "request_id",
               "reason", "user_request", "endpoint_impact"}
    _require(supplied.keys() <= allowed, INVALID, "The restore request contains unknown fields")
    _require((supplied.get("archive") is None) != (supplied.get("undo") is None), INVALID,
             "Name either an archive (--input) or a confirmed restore to undo (--undo)")
    request_id = supplied.get("request_id")
    _require(isinstance(request_id, str) and state.REQUEST_NAME.fullmatch(request_id), INVALID, "Provide a valid request_id")
    for key in ("reason", "user_request", "endpoint_impact", "console_verified_at"):
        _text(supplied.get(key), key)
    serial = supplied.get("expected_serial")
    _require(serial is None or isinstance(serial, str) and backup.SERIAL.fullmatch(serial), INVALID,
             "--expected-serial must be a FortiGate serial number")
    _require(supplied.get("undo") is None or serial is None, INVALID,
             "An undo restores a pre-image that binds its serial number; omit --expected-serial")
    directory = supplied.get("directory")
    _require(isinstance(directory, str) and directory.startswith("/"), INVALID,
             "Provide the absolute private directory for the pre-image")
    archive = supplied.get("archive")
    _require(archive is None or isinstance(archive, str) and archive.startswith("/"), INVALID,
             "Provide the absolute path of the archive")
    return {**supplied, "https": _https(supplied)}


def _build(host, runtime, device, access, request, key, *, preview):
    _console(request["console_verified_at"], runtime.store.budget_now())
    _require(request["endpoint_impact"] == device.name, "endpoint_impact_required",
             "Approve the interruption of the whole FortiGate: endpoint_impact must name the device")
    identity, checksum, restart_gate = _device_state(access, undo=request.get("undo") is not None)
    directory = backup._backup_destination(Path(request["directory"]))
    original = None
    if request.get("undo") is not None:
        source, original = _undo_source(runtime, device, request["undo"])
        _require(compare_digest(checksum, original["verified_checksum"]), "fortios_restore_undo_unavailable",
                 "The FortiGate no longer holds the verified state of the restore; the undo needs that state")
    else:
        source = Path(request["archive"])
    try:
        backup._private_directory(source.parent)
    except Rejected:
        _reject("backup_invalid", "The archive must lie in a private directory of the operator")
    _, archive = _archive(host, source, key, identity, request.get("expected_serial"))
    # the configuration checksum of the device when the archive was exported, comparable after the restore: known for
    # a pre-image (its export was bracketed by the approved checksum), not kept by admin backup (None)
    archive["configuration_checksum"] = None
    if original is not None:
        _require(archive["sha256"] == original["preimage"]["sha256"], "backup_invalid",
                 "The sealed pre-image changed since its restore")
        archive["configuration_checksum"] = original["plan"]["configuration_checksum"]
    https = request["https"]
    if preview:
        with backup._authorization(https["host"], https["port"], https["tls_sha256"], https["login"]) as credentials:
            _https_serial(https, credentials, identity, archive["serial_sha256"])
    support = firmware_support(identity)
    # the archive build equals the running build (checked above): a restore of the same build is not gated
    host.gate.decide(host.gate.restore_kind(str(archive["build"]), str(identity["build"])), support, platform="fortios",
                     device=device.name, preview=True)
    plan = {"format": FORMAT, "device": device.name, "platform": "fortios", "table": KIND,
            "op": "undo" if original is not None else "restore",
            "inventory": {"address": device.address, "port": device.port,
                          "host_key_fingerprint": device.host_key_fingerprint},
            "before": identity, "configuration_checksum": checksum, "gate": restart_gate,
            "archive": {**archive, "path": str(source)}, "undo_of": request.get("undo"),
            "expected_serial_sha256": (maintenance._serial(request["expected_serial"])
                                       if request.get("expected_serial") else None),
            "https": https, "directory": str(directory), "console_verified_at": request["console_verified_at"],
            "endpoint_impact": {"scope": "fortigate", "segments": "all", "restart": True},
            "commands": ["POST %s (source upload, scope global)" % RESTORE],
            "rescue": "console",
            "return_note": ("Undo restores the sealed pre-image with its own approved preview; without a verified "
                            "restore, return the pre-image through the console."),
            "firmware_support": support}
    plan["plan_sha256"] = maintenance._digest({**plan, "request": {key_: request.get(key_) for key_ in (
        "reason", "user_request", "request_id")}})
    return plan


def firmware_support(identity):
    """tested on a model and build with a live restore and undo (MEASURED), else untested; tested_versions names the
    measured builds."""
    measured = (identity["model"], identity["version"], identity["build"]) in MEASURED
    return {"status": tested.TESTED if measured else tested.UNTESTED, "platform": "FortiOS", "model": identity["model"],
            "device_version": "%s build%04d" % (identity["version"], identity["build"]),
            "tested_versions": ["%s %s build%04d" % entry for entry in sorted(MEASURED)], "message": None}


def _result(record):
    plan = record["plan"]
    return {"result": record["result"], "device": record["device"], "operation": plan["op"],
            "change_id": record["change_id"], "plan_sha256": plan["plan_sha256"],
            "upload_sent": record.get("sent_at") is not None, "firmware_support": plan["firmware_support"],
            **({"upload_answer": record["upload_answer"]} if record.get("upload_answer") else {}),
            **({"preimage": {key: record["preimage"][key] for key in ("artifact", "sha256")}}
               if record.get("preimage") else {}),
            **({"readback": record["readback"]} if "readback" in record else {}),
            **({"reason_codes": record["reason_codes"]} if record.get("reason_codes") else {})}


def _complete(host, runtime, record, result, code=None, readback=None):
    if readback:
        record["readback"] = readback
    record.pop("reason_codes", None)
    return _result(host.execute.finish(runtime, record, result, reason=code, reason_code=code,
                                       verified_clear_config=result == "confirmed"))


def _serial_number(access):
    return maintenance._one(r"^Serial-Number: (" + maintenance.SERIAL + r")\s*$",
                            maintenance._read(access, maintenance.STATUS), maintenance.STATUS)


def source_identity(resources: PluginResources, runtime):
    """For admin backup when REST status does not report the serial number: the model of the configuration header,
    version, build and serial number that the write account reads with get system status on the inventory FortiGate."""
    host = resources.services.host
    device = runtime.config.devices.get(resources.target)
    if device is None or device.platform != "fortios":
        raise Rejected(["Name a FortiOS device from the Admin inventory"], reason_codes=["backup_request_invalid"])
    try:
        with host.access.operation(runtime.access_factory(device)) as access:
            identity = maintenance._identity(access)
            serial = _serial_number(access)
    except AuditSessionLost:
        raise
    except (OSError, AccessError, SessionError):
        raise Rejected(["Could not read the SSH identity of the FortiGate"],
                       reason_codes=["fortios_maint_unreadable"]) from None
    return {"model": header_model(identity["model"]), "version": identity["version"], "build": identity["build"],
            "serial": serial}


def _https_serial(https, credentials, identity, approved_serial_sha256):
    """The serial number of the HTTPS target (REST status of the same login and pin as the export and the upload);
    it must be the FortiGate that the SSH identity and the approved plan name, else the restore is refused."""
    status = backup.rest_status(https["host"], https["port"], https["tls_sha256"], credentials)
    _require(status is not None and status["version"] == identity["version"] and status["build"] == identity["build"]
             and compare_digest(maintenance._serial(status["serial"]), identity["serial_sha256"])
             and compare_digest(identity["serial_sha256"], approved_serial_sha256), IDENTITY,
             "The HTTPS target is not the approved FortiGate: its REST status must report the serial number, "
             "version and build that SSH reads")
    return status["serial"]


def _seal_preimage(host, directory, device, data, identity, serial, key):
    """Seal the pre-image in format 2: the serial number of the running FortiGate is bound, not kept in the plan."""
    binding = {"model": header_model(identity["model"]), "version": identity["version"], "build": identity["build"],
               "serial": serial}
    name = "preimage-%s-%s-%s.netops-backup" % (device.name, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()),
                                                  uuid4().hex)
    sealed_sha256 = backup.seal_new(directory, name, data, key, binding, admin=host)
    return {"artifact": name, "path": str(Path(directory) / name), "sha256": _sha(data),
            "canonical_sha256": canonical_digest(data), "sealed_sha256": sealed_sha256}


def _execute(host, runtime, device, access, record, key):
    plan = record["plan"]
    https = plan["https"]
    try:
        with backup._authorization(https["host"], https["port"], https["tls_sha256"], https["login"]) as credentials:
            # the HTTPS target of the export and the upload must be the FortiGate of the SSH identity and the plan
            identity = maintenance._identity(access)
            serial = _https_serial(https, credentials, identity, plan["before"]["serial_sha256"])
            data = backup.export_global(https["host"], https["port"], https["tls_sha256"], credentials)
            _, complete = backup._sections(data)
            backup._require_sections(complete)
            header = backup.header_identity(data)
            _require(header == {"model": header_model(identity["model"]), "version": identity["version"],
                                "build": identity["build"]}, IDENTITY,
                     "The pre-image export does not belong to the approved FortiGate")
            _require(compare_digest(maintenance._configuration_checksum(access), plan["configuration_checksum"]),
                     "plan_changed", "The configuration changed while Admin exported the pre-image; preview again")
            record["preimage"] = _seal_preimage(host, plan["directory"], device, data, identity, serial, key)
            runtime.store.save(record)
            host.execute.step(runtime, record, "preimage_sealed")
            archive, _ = backup.read_archive(Path(plan["archive"]["path"]), key, admin=host)
            _require(_sha(archive) == plan["archive"]["sha256"], "plan_changed", "The archive changed after approval")
            # the start of FortiOS before the upload: verify proves a restart only by a start after sent_at
            record["upload_baseline"] = _uptime_reading(runtime, access)

            def sent():
                record["sent_at"] = runtime.store.budget_now()
                runtime.store.save(record)

            outcome, answer = backup.upload_restore(https["host"], https["port"], https["tls_sha256"], credentials,
                                                    archive, sent)
            if outcome in ("accepted", "dropped"):
                # FortiOS processes an accepted restore after its answer in this session and refuses it once the
                # session is logged out (live, FortiGate-60F 7.6.9 build3752: CMDB denied request from
                # unauthenticated admin session, no restart).  The restart ends the session; a lost answer may be
                # an accepted restore as well.  A refusal is logged out as before.  Kept before the journal write
                # below: a failing write must not log the session of an accepted restore out.
                credentials.keep()
            # the fields of the answer without configuration or secrets (none when the answer was lost)
            record["upload_answer"] = answer
            runtime.store.save(record)
    except Rejected as error:
        if record.get("sent_at") is None:
            return _complete(host, runtime, record, "rejected", error.reason_codes[0])
        return _complete(host, runtime, record, "unknown", "fortios_restore_upload_failed")
    except AuditSessionLost:
        raise
    except (OSError, AccessError, SessionError):
        if record.get("sent_at") is None:
            return _complete(host, runtime, record, "rejected", "fortios_maint_unreadable")
        return _complete(host, runtime, record, "unknown", "fortios_restore_upload_failed")
    host.execute.step(runtime, record, "upload_sent", outcome)
    if outcome in ("accepted", "dropped"):
        return _complete(host, runtime, record, "restarting")
    # An explicit refusal after the request: the effect is unproven and the upload is never repeated.
    return _complete(host, runtime, record, "unknown", "fortios_restore_upload_failed")


def _verify(host, runtime, device, change_id, plan_sha256):
    record = runtime.store.operation(change_id) if isinstance(change_id, str) else None
    _require(record is not None and record.get("kind") == KIND and record["device"] == device.name
             and record["plan"]["plan_sha256"] == plan_sha256, "plan_changed",
             "Name a recorded fortios-restore of this device and its exact plan_sha256")
    plan = record["plan"]
    _require(plan["inventory"] == {"address": device.address, "port": device.port,
                                   "host_key_fingerprint": device.host_key_fingerprint},
             "plan_changed", "The inventory of the FortiGate changed after approval")
    if record.get("result") in ("confirmed", "unknown", "rejected"):
        # a finished restore is reported as recorded; an unknown one is settled by a person, never by a new upload
        return _result(record)
    sent = record.get("sent_at")
    _require(record.get("result") == "restarting" and sent is not None, MISMATCH,
             "The journal has no sent restore to verify")
    now = runtime.store.budget_now()
    if not 0 <= now - sent <= VERIFY_SECONDS:
        return _complete(host, runtime, record, "unknown", MISMATCH)
    # the control export needs the HTTPS credential of the plan (verify opens and seals no archive, so no
    # NETOPS_BACKUP_KEY): refuse before any access to the FortiGate
    backup._credential(plan["https"]["login"])
    last = record.get("last_verification_at", sent)
    if now - last < RECONNECT_SECONDS:
        runtime.sleep(RECONNECT_SECONDS - (now - last))
    record["last_verification_at"] = runtime.store.budget_now()
    runtime.store.save(record)
    before = plan["before"]
    try:
        with host.access.operation(runtime.access_factory(device)) as access:
            # the write account proves the restart first; only then the check account reads the identity and the
            # configuration checksum in its own session, so its reading cannot predate the restart
            identity = maintenance._identity(access)
            reading = _uptime_reading(runtime, access)
            checksum = maintenance._configuration_checksum(access)
            restarted = _restart_proven(record.get("upload_baseline"), sent, reading)
            if restarted:
                proof = _restart_proof(record, sent, reading)
                stored = record.get("restart_proof")
                if not (_proof_holds(record, sent, reading) and stored["earliest_start"] >= proof["earliest_start"]):
                    # keep the tightest proven start: a later verify whose reading falls into an unfavourable
                    # phase of the minute still knows that FortiOS restarted after the upload
                    record["restart_proof"] = proof
                    runtime.store.save(record)
                source = "reading"
            elif _proof_holds(record, sent, reading):
                restarted, source = True, "journal"
            if restarted:
                check = _check_reader(access)
                independent = maintenance._identity(check)
                independent_checksum = maintenance._configuration_checksum(check)
        if not restarted:
            # no proven start after the upload (yet): the check account is not read; keep observing within the
            # window, then unknown
            readback = {"uptime_seconds": reading["uptime"], "uptime_resolution_seconds": reading["resolution"],
                        "restart_after_upload": False}
            return {**_result(record), "result": "restarting", "readback": readback, "reason_codes": [PENDING]}
        https = plan["https"]
        with backup._authorization(https["host"], https["port"], https["tls_sha256"], https["login"]) as credentials:
            data = backup.export_global(https["host"], https["port"], https["tls_sha256"], credentials)
        _, complete = backup._sections(data)
        backup._require_sections(complete)
    except Rejected as error:
        return {**_result(record), "result": "restarting", "reason_codes": error.reason_codes}
    except AuditSessionLost:
        raise
    except (OSError, AccessError, SessionError):
        return {**_result(record), "result": "restarting", "reason_codes": ["fortios_maint_unreadable"]}
    fields = ("model", "version", "build", "serial_sha256", "mode")
    readback = {"identity": {key_: identity[key_] for key_ in fields}, "uptime_seconds": reading["uptime"],
                "uptime_resolution_seconds": reading["resolution"], "restart_after_upload": True,
                "restart_proof": source,
                "configuration_checksum": independent_checksum, "write_account_checksum": checksum,
                "canonical_sha256": canonical_digest(data),
                "check_account": (all(independent[key_] == before[key_] for key_ in fields)
                                  and compare_digest(independent_checksum, checksum))}
    exported = plan["archive"].get("configuration_checksum")
    if exported is not None:
        # the canonical digest counts ENC values and encrypted PEM values as present only; the checksum of the
        # pre-image export also tells a secret encrypted again from another secret
        readback["archive_checksum_match"] = compare_digest(independent_checksum, exported)
    if (not readback["check_account"] or any(identity[key_] != before[key_] for key_ in fields)
            or readback["canonical_sha256"] != plan["archive"]["canonical_sha256"]
            or readback.get("archive_checksum_match") is False):
        return _complete(host, runtime, record, "unknown", MISMATCH, readback)
    # the state an undo needs is the one the check account read independently (equal to the write account read)
    record["verified_checksum"] = independent_checksum
    return _complete(host, runtime, record, "confirmed", readback=readback)


def check_pending(runtime, device, *, records=None):
    """Refuse every other write while a restore of this device is running, restarting or unverified."""
    for record in runtime.store.records() if records is None else records:
        if (record.get("kind") == KIND and record.get("device") == device.name
                and (record.get("status") == "running" or record.get("result") == "restarting")):
            _reject("operation_unfinished", "A FortiOS restore of this device requires verification")


def recover(resources: PluginResources, runtime, record):
    """Settle an interrupted restore: without a sent upload it is refused, else its result is unknown (blocked)."""
    host = resources.services.host
    if record.get("sent_at") is None:
        _complete(host, runtime, record, "rejected", "fortios_restore_upload_failed")
    else:
        _complete(host, runtime, record, "unknown", "fortios_restore_upload_failed")
    return record


def _prior(runtime, device, request_id, request_sha):
    existing = runtime.store.operation_for_request(request_id)
    if existing is None:
        return None
    _require(existing.get("kind") == KIND and existing["device"] == device.name
             and existing.get("request_sha256") == request_sha,
             "request_id_reused", "The request ID already belongs to another operation")
    _require(existing["status"] != "running", "request_id_running",
             "The restore request is incomplete; inspect or recover it")
    return _result(existing)


@dataclass(frozen=True, slots=True)
class RestoreRequest:
    """The runtime and operator arguments for one restore or verification."""

    runtime: object = field(repr=False)
    request: dict | None = field(default=None, repr=False)
    expected_plan_sha256: str | None = None
    verify: str | None = None


def run(resources: PluginResources, call: RestoreRequest):
    """Preview without a hash, apply with the approved plan_sha256, or verify a sent restore (verify=change_id)."""
    host: backup.BackupHost = resources.services.host
    runtime, device_name, request = call.runtime, resources.target, call.request
    expected_plan_sha256, verify = call.expected_plan_sha256, call.verify
    if expected_plan_sha256 is not None or verify is not None:
        _require(isinstance(expected_plan_sha256, str) and SHA.fullmatch(expected_plan_sha256), "plan_changed",
                 "Pass the 64 lowercase hexadecimal digits of the approved plan_sha256")
    device = _target(runtime, device_name)
    if verify is not None:
        _require(request is None, INVALID, "Verify takes only the change ID and the plan_sha256")
        with runtime.store.lock(device.name), host.execute.device_lock(device):
            return _verify(host, runtime, device, verify, expected_plan_sha256)
    key = backup._key()
    with runtime.store.lock(device.name), host.execute.device_lock(device):
        request = _request(host.state, request)
        request_sha = maintenance._digest({"device": device_name, "request": request})
        applying = expected_plan_sha256 is not None
        if applying:
            with runtime.store.admission():
                host.execute.check_submission_owner(runtime, request["request_id"])
                repeated = _prior(runtime, device, request["request_id"], request_sha)
                if repeated is not None:
                    _require(repeated["plan_sha256"] == expected_plan_sha256, "plan_changed",
                             "The stored restore was approved under a different plan")
                    return repeated
                host.execute.write_preflight(runtime, device)
                host.execute.redeem_preview(runtime, device_name, KIND, request_sha, expected_plan_sha256,
                                            "plan_changed", minimum_age=RECONNECT_SECONDS)
        with ExitStack() as stack:
            access = stack.enter_context(host.access.operation(runtime.access_factory(device)))
            plan = _build(host, runtime, device, access, request, key, preview=not applying)
            digest = plan["plan_sha256"]
            result = {"result": "ready", "device": device.name, "plan_sha256": digest, "plan": plan}
            if not applying:
                warnings = maintenance.save_warnings(access, undo=True) if plan["op"] == "undo" else []
                host.execute.issue_preview(runtime, device_name, KIND, request_sha, digest)
                return {**result, **({"warnings": warnings} if warnings else {})}
            _require(compare_digest(digest, expected_plan_sha256), "plan_changed",
                     "The FortiGate, the archive or the request changed since the preview")
            with runtime.store.admission():
                host.execute.check_submission_owner(runtime, request["request_id"])
                host.execute.write_preflight(runtime, device)
                record = {"change_id": uuid4().hex, "device": device.name, "kind": KIND, "status": "running",
                          "request_id": request["request_id"], "request_sha256": request_sha,
                          "created_at_epoch": time.time(), "budget_at_epoch": runtime.store.budget_now(),
                          "plan": plan, "steps": []}
                runtime.store.save(record)
                host.execute.audit_start(runtime, record, platform="fortios", table=KIND, op=plan["op"],
                                         plan_sha256=digest, request_sha256=request_sha,
                                         reason_characters=len(request["reason"]),
                                         user_request_characters=len(request["user_request"]), commands=1)
            return _execute(host, runtime, device, access, record, key)


CAPABILITY = Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, KIND, handler=run)
