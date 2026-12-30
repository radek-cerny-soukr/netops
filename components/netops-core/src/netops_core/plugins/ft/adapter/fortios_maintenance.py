"""Plan, run and verify disruptive FortiOS operations against pinned devices."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import stat
import time
from uuid import uuid4

from netops_core import tested
from netops_core.api import AccessError, AuditSessionLost, Capability, CapabilityKind, PluginResources, Rejected
from netops_core.domain import Role
from netops_core.host import AdminHost
from netops_core.session import SessionError
from netops_core.validation import unprintable_character

from . import fortios_cfg_save


HA_ACTIONS = ("ha-failover", "ha-clear", "ha-return")
RESTART_ACTIONS = ("restart", "restart-switch", "restart-ap")
FIRMWARE_ACTIONS = ("firmware", "firmware-switch-stage", "firmware-switch", "firmware-ap")
ACTIONS = ("status", *HA_ACTIONS, *RESTART_ACTIONS, *FIRMWARE_ACTIONS, "verify")
KIND = "fortios-maintenance"
FORMAT = "netops-fortios-maintenance-v1"
CONSOLE_SECONDS = 900
VERIFY_SECONDS = 900
FIRMWARE_VERIFY_SECONDS = 3600
RECONNECT_SECONDS = 20
MEASURED_ACTIONS = frozenset()
GATE = "_gate"
SHA = re.compile(r"[0-9a-f]{64}")
SERIAL = r"[A-Z0-9]{10,20}"
VERSION = re.compile(r"(\d+\.\d+\.\d+)(?:[,-]build|\s*\()(\d{1,5})\)?")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,125}\.out", re.IGNORECASE)
HEX = r"(?:[a-fA-F0-9]{2} ){15}[a-fA-F0-9]{2}"
STATUS = "get system status"
HA_STATUS = "get system ha status"
HA_DIAG = "diagnose sys ha status"
HA_CHECKSUM = "diagnose sys ha checksum cluster"
HA_AGE = "diagnose sys ha dump-by group | grep uptime/reset_cnt"
FLASH = "diagnose sys flash list"
SESSIONS = "get system admin list"
CONSERVE = "diagnose hardware sysinfo conserve"
FEDERATED = "show system federated-upgrade"
FEDERATED_IDLE = {"disabled", "done", "cancelled", "dry-run-done"}
AP_STATUS = "get wireless-controller wtp-status"
AP_IMAGES = "execute wireless-controller list-wtp-image"
SWITCH_STATUS = "execute switch-controller get-conn-status"
SWITCH_SOFTWARE = "execute switch-controller switch-software"
CERTIFIED = "certified"


def without_preview(action):
    return action in ("status", "verify")


def _reject(code, message):
    raise Rejected([message], reason_codes=[code])


def _require(condition, code, message):
    if not condition:
        _reject(code, message)


def _unreadable(command):
    _reject("fortios_maint_unreadable", "FortiOS did not report an unambiguous answer for " + command)


def _one(pattern, text, command, *, flags=re.MULTILINE):
    matches = re.findall(pattern, text, flags)
    if len(matches) != 1:
        _unreadable(command)
    return matches[0]


def _digest(document):
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _serial(serial):
    return hashlib.sha256(serial.encode("ascii")).hexdigest()


def _read(access, command):
    try:
        rc, output = access.query_status(command)
    except AuditSessionLost:
        raise
    except (OSError, SessionError, AccessError) as error:
        if (getattr(error, "code", None) in ("timeout", "idle_timeout")
                or re.search(r"timeout|timed out", str(error), re.IGNORECASE)):
            _reject("fortios_maint_read_timeout", "FortiOS read timed out")
        _unreadable(command)
    if rc or not isinstance(output, str):
        _unreadable(command)
    return output.replace("\r", "")


def _identity(access):
    text = _read(access, STATUS)
    model, version, build = _one(r"^Version: (FortiGate-[\w-]+) v(\d+\.\d+\.\d+),build(\d+),", text, STATUS)
    serial = _one(r"^Serial-Number: (" + SERIAL + r")\s*$", text, STATUS)
    mode = _one(r"^Current HA mode: ([\w,-]+(?: [\w-]+)?)[ \t]*$", text, STATUS)
    signature = _one(r"^Firmware Signature: ([\w-]+)\s*$", text, STATUS)
    return {"model": model, "version": version, "build": int(build), "serial_sha256": _serial(serial),
            "mode": mode, "signature": signature}


def _key_value(text, key, command):
    return _one(r"^\s*" + re.escape(key) + r"[ \t]*:[ \t]*([^\n]*?)[ \t]*$", text, command)


def _election_read(access, command, key=None):
    try:
        output = _read(access, command)
        return output if key is None else _key_value(output, key, command)
    except Rejected:
        return ""


def _ha_checksums(text):
    blocks = re.split(r"^=+ (" + SERIAL + r") =+[ \t]*$", text, flags=re.MULTILINE)
    listings = {}
    for serial, section in zip(blocks[1::2], blocks[2::2], strict=True):
        # The cluster command prints separate debugzone and checksum sections; a
        # repeated all value is expected there only when both sections agree.
        content = re.split(r"^checksum[ \t]*$", section, flags=re.MULTILINE)
        if len(content) != 2 or serial in listings:
            _unreadable(HA_CHECKSUM)
        debug = _one(r"^all: (" + HEX + r")[ \t]*$", content[0], HA_CHECKSUM)
        checksum = _one(r"^all: (" + HEX + r")[ \t]*$", content[1], HA_CHECKSUM)
        _require(debug.casefold() == checksum.casefold(), "fortios_ha_config_unsynced",
                 "HA debugzone and configuration checksum differ")
        listings[serial] = checksum.replace(" ", "").lower()
    return listings


def _unique_pairs(rows, command):
    values = dict(rows)
    if len(rows) != len(values):
        _unreadable(command)
    return values


def _ha(access, identity, *, secondary_restart=False):
    status = _read(access, HA_STATUS)
    _require(_key_value(status, "Mode", HA_STATUS) == "HA A-P"
             and _one(r"^number of member: (\d+)\s*$", status, HA_STATUS) == "2"
             and _one(r"^number of vcluster: (\d+)\s*$", status, HA_STATUS) == "1",
             "fortios_ha_not_ap_pair", "Maintenance requires two active-passive members and one virtual cluster")
    _require(_key_value(status, "HA Health Status", HA_STATUS) == "OK", "fortios_ha_unhealthy",
             "The FortiGate reports unhealthy HA")
    vcluster_id, local_state = _one(r"^vcluster (\d+): (work|standby)\b", status, HA_STATUS)
    vcluster = int(vcluster_id)
    roles = _unique_pairs(re.findall(r"^(Primary|Secondary): (?:[^,\n]+, )?(" + SERIAL
                                    + r"), HA operating index = \d+[ \t]*$", status, re.MULTILINE), HA_STATUS)
    _require(set(roles) == {"Primary", "Secondary"} and len(set(roles.values())) == 2,
             "fortios_ha_roles_disagree", "HA primary and secondary are ambiguous")
    identities = {_serial(serial): role for role, serial in roles.items()}
    _require(identities.get(identity["serial_sha256"], "").lower() == identity["mode"].removeprefix("a-p, "),
             "fortios_ha_roles_disagree", "The local identity and HA roles disagree")
    _require((local_state == "work") == (identity["mode"] == "a-p, primary"),
             "fortios_ha_roles_disagree", "The virtual cluster state and the local role disagree")
    indices = _unique_pairs(re.findall(r"^[^,\n]+, (" + SERIAL
                                      + r"), HA cluster index = (\d+)[ \t]*$", status, re.MULTILINE), HA_STATUS)
    if set(indices) != set(roles.values()) or len(set(indices.values())) != 2:
        _unreadable(HA_STATUS)
    sync_section = _one(r"^Configuration Status:\n([\s\S]*?)^System Usage stats:", status, HA_STATUS)
    sync = _unique_pairs(re.findall(r"^\s*(" + SERIAL + r")\(updated \d+ seconds? ago\): ([\w-]+)[ \t]*$",
                                    sync_section, re.MULTILINE), HA_STATUS)
    _require(sync == dict.fromkeys(roles.values(), "in-sync"), "fortios_ha_config_unsynced",
             "The local FortiGate does not report both members in-sync")
    checksum = _ha_checksums(_read(access, HA_CHECKSUM))
    _require(set(checksum) == set(roles.values()) and len(set(checksum.values())) == 1,
             "fortios_ha_config_unsynced", "The local FortiGate does not report matching checksums for both members")
    diag = _election_read(access, HA_DIAG) if secondary_restart else _read(access, HA_DIAG)
    priorities = {}
    for serial, role, priority in re.findall(
            r"^(" + SERIAL + r"):\s+(Primary|Secondary), serialno_prio=\d+, usr_priority=(\d+),", diag, re.MULTILINE):
        if serial in priorities or roles.get(role) != serial:
            _reject("fortios_ha_roles_disagree", "HA diagnostic roles disagree")
        priorities[serial] = int(priority)
    if not secondary_restart and set(priorities) != set(roles.values()):
        _unreadable(HA_DIAG)
    settings = {}
    for name in ("ha-mgmt-status", "ha-uptime-diff-margin", "override", "monitor", "session-pickup"):
        command = "get system ha | grep " + name
        if secondary_restart and name in ("ha-uptime-diff-margin", "override"):
            settings[name] = _election_read(access, command, name)
        else:
            settings[name] = _key_value(_read(access, command), name, command)
    monitor = settings["monitor"].replace('"', "").split()
    settings["monitor"] = monitor
    if monitor:
        section = _one(r"^MONDEV stats:\n([\s\S]*?)^number of member:", status, HA_STATUS)
        counters = re.split(r"^\s*(" + SERIAL + r")\(updated \d+ seconds? ago\):[ \t]*$", section, flags=re.MULTILINE)
        ports = _unique_pairs([(serial, dict(re.findall(r"^\s*(\S+): [^,]*, (up|down)\b", body, re.MULTILINE)))
                               for serial, body in zip(counters[1::2], counters[2::2], strict=True)], HA_STATUS)
        _require(set(ports) == set(roles.values()) and all(port.get(name) == "up" for port in ports.values() for name in monitor),
                 "fortios_ha_unhealthy", "A monitored interface is down or could not be verified")
    failover_command = "execute ha failover status %d" % vcluster
    flag = _key_value(_read(access, failover_command), "failover status", failover_command)
    if flag not in ("set", "unset"):
        _unreadable(failover_command)
    return {"roles": identities, "indexes": {_serial(s): int(i) for s, i in indices.items()},
            "priorities": {_serial(s): p for s, p in priorities.items()},
            "group_id": int(_key_value(status, "Group ID", HA_STATUS)),
            "group_name": _key_value(status, "Group Name", HA_STATUS),
            "vcluster": vcluster, "checksum": next(iter(checksum.values())),
            "settings": settings, "forced": flag == "set"}


def _configuration_checksum(access):
    command = "diagnose sys ha checksum show"
    values = re.findall(r"^all: (" + HEX + r")[ \t]*$", _read(access, command), re.MULTILINE)
    if len(values) != 2 or values[0].lower() != values[1].lower():
        _unreadable(command)
    return values[0].replace(" ", "").lower()


def _flash(access, state):
    text = _read(access, FLASH)
    rows = re.findall(r"^([12])[ \t]+(\S+-FW-build(\d+)-\d+)[ \t]+(\d+)[ \t]+\d+[ \t]+\d+%[ \t]+(Yes|No)[ \t]*$",
                      text, re.MULTILINE)
    if len(rows) != 2 or {row[0] for row in rows} != {"1", "2"} or sum(row[4] == "Yes" for row in rows) != 1:
        _unreadable(FLASH)
    current = next(row for row in rows if row[4] == "Yes")
    if int(current[2]) != state["build"]:
        _reject("fortios_boot_image_pending", "The active flash image differs from the running build")
    return [{"partition": int(number), "image": image, "active": active == "Yes"}
            for number, image, _, _, active in sorted(rows)], int(current[3]) * 1024


def _uptime(access):
    command = "get system performance status | grep Uptime"
    value = _key_value(_read(access, command), "Uptime", command)
    match = re.fullmatch(r"(\d+) days?,\s*(\d+) hours?,\s*(\d+) minutes?(?:,\s*(\d+) seconds?)?", value)
    if match is None:
        _unreadable(command)
    days, hours, minutes, seconds = (int(value or 0) for value in match.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def _sessions(access):
    rows = _read(access, SESSIONS).strip().splitlines()
    if not rows or rows[0].split() != ["username", "local", "device", "vdom", "profile", "remote", "started"]:
        _unreadable(SESSIONS)
    parsed = [row.split() for row in rows[1:] if row.strip()]
    if any(len(row) != 8 for row in parsed):
        _unreadable(SESSIONS)
    return parsed


def _require_own_session_only(access, sessions):
    """Refuse unless the only administrator session is the SSH session of the write account.

    The refusal names every other session by user and type (ssh, https, console, ...), never by address."""
    login = access.credential.login
    own = [index for index, row in enumerate(sessions) if row[0] == login and row[1] == "ssh"]
    others = [row for index, row in enumerate(sessions) if index not in own[:1]]
    if not others and own:
        return
    named = [", ".join("%s (%s)" % (row[0], row[1]) for row in others)] if others else []
    if not own:
        named.append("no SSH session of the write account %s" % login)
    _reject("fortios_admin_sessions",
            "FortiOS reports another or an unidentified administrator session: " + "; ".join(named))


def _save_mode(access):
    command = "get system global | grep cfg-save"
    return _key_value(_read(access, command), "cfg-save", command)


def _require_automatic_save(mode):
    _require(mode == fortios_cfg_save.AUTOMATIC, fortios_cfg_save.NOT_AUTOMATIC,
             fortios_cfg_save.refusal(mode) if mode in fortios_cfg_save.LOST
             else "FortiOS must be in automatic configuration save mode")


def save_warnings(access, *, undo=False) -> list:
    """The preview warnings about cfg-save of a write that an unreadable mode does not refuse: the FortiAP upgrade,
    which sets image-download in the FortiGate configuration, and the undo of a restore, which no mode refuses."""
    describe = fortios_cfg_save.restore_undo_warnings if undo else fortios_cfg_save.mode_warnings
    try:
        mode = _save_mode(access)
    except Rejected:
        return describe(None)
    if not undo:
        _require_automatic_save(mode)
    return describe(mode)


def _guard_gate(access, state, *, firmware=False, image_size=None, undo=False):
    if not undo:
        _require_automatic_save(_save_mode(access))
    command = "get system global | grep revision-backup-on-logout"
    revision_output = _read(access, command)
    # Diskless FortiOS devices can omit this informational setting.
    revision = _key_value(revision_output, "revision-backup-on-logout", command) if revision_output.strip() else None
    _require_own_session_only(access, _sessions(access))
    memory = _read(access, CONSERVE)
    _require(_key_value(memory, "memory conserve mode", CONSERVE) == "off", "fortios_conserve_mode",
             "FortiOS is in conserve mode")
    flash, size = _flash(access, state)
    if firmware:
        total = int(_one(r"^total RAM:\s+(\d+) MB", memory, CONSERVE))
        used = int(_one(r"^memory used:\s+(\d+) MB", memory, CONSERVE))
        _require(image_size <= min(size, (total - used) * 1024 * 1024), "fortios_disk_insufficient",
                 "The firmware does not fit the boot partition or available RAM")
    return {"flash": flash, "revision_backup_on_logout": revision}


def _private_file(filename, *, evidence=False):
    """Read an operator-owned regular file without following its final path component."""
    if not filename:
        raise ValueError("missing file")
    limit = 8192 if evidence else 64 * 1024 * 1024
    with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("file is not private")
        if not 0 < info.st_size <= limit:
            raise ValueError("file size is out of bounds")
        if evidence:
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("evidence size is out of bounds")
            return json.loads(data)
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _fresh(when, now):
    if not isinstance(when, str):
        return False
    try:
        date = datetime.fromisoformat(when)
        return date.tzinfo is not None and 0 <= now - date.timestamp() <= CONSOLE_SECONDS
    except (ValueError, OverflowError):
        return False


def _evidence(device, state, checksum, now, *, require_console):
    settings = device.fortios_maintenance or {}
    path = settings.get("backup")
    try:
        digest = _private_file(path)
        captured = _private_file(path + ".json", evidence=True)
    except (OSError, ValueError, RecursionError):
        _reject("fortios_backup_unverified", "A private backup and its capture evidence are required")
    expected = {"device": device.name, "backup_sha256": digest, "serial_sha256": state["serial_sha256"],
                "version": state["version"], "build": state["build"], "configuration_checksum": checksum}
    _require(isinstance(captured, dict) and all(captured.get(key) == value for key, value in expected.items())
             and type(captured.get("build")) is int and _fresh(captured.get("captured_at"), now),
             "fortios_backup_unverified", "The backup does not match the current identity, firmware and configuration")
    result = {"backup_sha256": digest, "backup_captured_at": captured["captured_at"], "console_verified_at": None}
    if not require_console:
        return result
    try:
        console = _private_file(settings.get("console_evidence"), evidence=True)
        ready = (isinstance(console, dict) and console.get("device") == device.name
                 and console.get("backup_sha256") == digest and _fresh(console.get("verified_at"), now))
    except (OSError, ValueError, RecursionError):
        ready = False
    _require(ready, "fortios_console_unverified",
             "A working console must be attested within 15 minutes for this backup and device")
    return {**result, "console_verified_at": console["verified_at"]}


def _version(version, build):
    return (*map(int, version.split(".")), build)


def _firmware_request(request, current, action):
    version, build = request.get("target_version"), request.get("target_build")
    invalid = "fortios_maint_request_invalid"
    _require(isinstance(version, str) and re.fullmatch(r"\d{1,2}\.\d{1,2}\.\d{1,2}", version)
             and type(build) is int and 0 < build <= 99999, invalid, "Provide target_version and target_build")
    target = _version(version, build)
    running = _version(current["version"], current["build"])
    _require(target != running, "fortios_image_no_change", "The target is the running firmware")
    _require(target > running, "fortios_downgrade_refused", "Firmware downgrade is outside maintenance")
    path = request.get("upgrade_path")
    pattern = r"\d{1,2}\.\d{1,2}\.\d{1,2}-build\d{1,5}"
    _require(request.get("upgrade_path_verified") is True and isinstance(path, list) and 2 <= len(path) <= 16
             and all(isinstance(item, str) and re.fullmatch(pattern, item) for item in path),
             "fortios_upgrade_path_unverified", "Declare and verify the firmware upgrade path from the running build")
    steps = [_version(text, int(number)) for text, number in (entry.split("-build") for entry in path)]
    _require(steps[:2] == [running, target] and all(a < b for a, b in zip(steps, steps[1:])),
             "fortios_upgrade_path_unverified", "The target must be the next step from the running build")
    if action != "firmware":
        _require(request.get("compatibility_verified") is True, "fortios_upgrade_path_unverified",
                 "Confirm the managed firmware compatibility with the controller")
    name, digest, size, source = (request.get(key) for key in ("image", "image_sha256", "image_size_bytes", "source"))
    _require(isinstance(name, str) and FILE.fullmatch(name) and isinstance(digest, str) and SHA.fullmatch(digest)
             and type(size) is int and 0 < size <= 2**31, invalid, "Provide the image file name, SHA-256 and size")
    model = current["model"].removeprefix("FortiGate-")
    models = {model.casefold()}
    if action == "firmware":
        models.update(("fgt_" + model.casefold(), "fgt" + model.casefold()))
    if action == "firmware-ap":
        models.add("fap_" + model.removeprefix("FP").casefold())
    if action in ("firmware-switch", "firmware-switch-stage"):
        models.add("fsw_" + model.removeprefix("S").casefold())
    if action != "firmware":
        _require(any(re.match(re.escape(item) + r"[-_.]", name, re.IGNORECASE) for item in models),
                 "fortios_image_model_mismatch", "The image name does not carry the managed device model")
    else:
        _require(any(re.match(re.escape(item) + r"[-_.]", name, re.IGNORECASE) for item in models if item.startswith("fgt")),
                 "fortios_image_model_mismatch", "The image name does not carry the FortiGate model")
    encoded_build = re.search(r"[-_](?:build|b)(\d{1,5})(?=[-_.])", name, re.IGNORECASE)
    _require(encoded_build is not None and int(encoded_build[1]) == build,
             "fortios_image_model_mismatch", "The image name does not carry the requested build")
    _require(source in ("tftp", "ftp", "usb") and (source != "usb" or action == "firmware"),
             invalid, "Use TFTP, anonymous FTP, or USB for a FortiGate image")
    server = request.get("server")
    if source != "usb":
        try:
            address = ipaddress.IPv4Address(server) if isinstance(server, str) else None
        except ValueError:
            address = None
        _require(address is not None and not (address.is_unspecified or address.is_multicast or address.is_loopback),
                 invalid, "Provide a usable IPv4 address for the operator's image server")
    else:
        _require(server is None, invalid, "USB images have no server")
    return {"name": name, "sha256": digest, "bytes": size, "server": server, "source": source, "version": version,
            "build": build, "upgrade_path": path}


def _federated_config_idle(access):
    text = _read(access, FEDERATED)
    status = _one(r"^\s*set status ([-\w]+)[ \t]*$", text, FEDERATED)
    # FortiOS calls the reboot phase "confirmed"; it is still active.
    _require(status in FEDERATED_IDLE, "fortios_auto_upgrade_pending",
             "A federated upgrade is scheduled or active")
    if status == "disabled" and re.search(r"^\s*set upgrade-schedule (?!0[ \t]*$)\S", text, re.MULTILINE):
        _reject("fortios_auto_upgrade_pending", "A federated upgrade is scheduled")


def _federated(access):
    _federated_config_idle(access)
    command = "execute federated-upgrade status"
    status = _read(access, command)
    local = _key_value(status, "Local status", command)
    includes = _key_value(status, "Includes this FortiGate", command)
    _require(local in FEDERATED_IDLE and includes in ("no", "yes") and (local != "disabled" or includes == "no"),
             "fortios_auto_upgrade_pending", "A federated upgrade is scheduled or active")


def _switch(access, serial):
    command = SWITCH_STATUS + " " + serial
    text = _read(access, command)
    _require(_key_value(text, "Admin Status", command) == "Authorized", "fortios_fsw_not_managed",
             "The FortiSwitch is not authorized by the controller")
    connection = _key_value(text, "Connection", command)
    _require(connection in ("Connected (capwap)", "Disconnected", "Not connected", "Down") or
             connection.startswith("Disconnected ("), "fortios_maint_unreadable", "Unknown FortiSwitch connection state")
    if connection != "Connected (capwap)":
        return {"online": False}
    reported = _key_value(text, "Serial-Number", command)
    _require(serial == reported, "fortios_fsw_not_managed", "The controller reported a different FortiSwitch identity")
    image = _key_value(text, "Image Version", command)
    model = _one(r"^([A-Z0-9]+)-v", image, command)
    # A running switch reports the join time, even when it does not report uptime.
    ports = _unique_pairs(re.findall(
        r"^[ \t]*(port\d+)[ \t]+(?:up|down)[ \t]+\S+[ \t]+\S+[ \t]+(?:yes|no)[ \t]+(?:yes|no)[ \t]+([^\n]*?)\s*$",
        text, re.MULTILINE), command)
    if not ports:
        _unreadable(command)
    return dict(_managed_version(image, command), online=True, model=model, serial_sha256=_serial(serial),
                joined=_key_value(text, "Join Time", command), ports=sorted(ports),
                poe_ports=sorted(port for port, power in ports.items() if power == "Delivering Power"))


def _managed_version(image, command):
    version, build = _one(VERSION.pattern, image, command)
    return {"version": version, "build": int(build)}


def _aps(access):
    text = _read(access, AP_STATUS)
    blocks = re.split(r"^WTP: (" + SERIAL + r")[ \t][^\n]*$", text, flags=re.MULTILINE)
    if blocks[0].strip():
        _unreadable(AP_STATUS)
    states = []
    for serial, block in zip(blocks[1::2], blocks[2::2], strict=True):
        if _key_value(block, "wtp-id", AP_STATUS) != serial:
            _unreadable(AP_STATUS)
        connection = _key_value(block, "connection-state", AP_STATUS)
        online = connection == "Connected"
        if not online and connection not in ("Disconnected", "Discovery", "Connecting", "Denied"):
            _unreadable(AP_STATUS)
        state = {"online": online, "parent": _key_value(block, "parent-wtp-id", AP_STATUS)}
        if online:
            image = _key_value(block, "software-version", AP_STATUS)
            model = _one(r"^([A-Z0-9]+)-v", image, AP_STATUS)
            state.update(_managed_version(image, AP_STATUS), model=model, serial_sha256=_serial(serial),
                         joined=_key_value(block, "join-time", AP_STATUS))
            progress = re.findall(r"^[ \t]*image-download-progress[ \t]*:[ \t]*(\d{1,3})[ \t]*$", block, re.MULTILINE)
            state["download_progress"] = int(progress[0]) if len(progress) == 1 else None
            state["switches"] = sorted({_serial(s) for s in re.findall(
                r"^[ \t]*sys name[ \t]*:[ \t]*(S[A-Z0-9]{9,19})[ \t]*$", block, re.MULTILINE)})
        states.append((serial, state))
    return _unique_pairs(states, AP_STATUS)


def _setting(access, path, key):
    command = "show full-configuration " + path + " | grep " + key
    return _one(r"^[ \t]*set " + re.escape(key) + r"[ \t]+([^\n]+?)[ \t]*$", _read(access, command), command)


def _topology(access, serial, root_sha):
    text = _read(access, SWITCH_STATUS)
    sections = re.split(r"^[ \t]*FortiLink interface : (\S+)[ \t]*$", text, flags=re.MULTILINE)
    links = []
    for interface, body in zip(sections[1::2], sections[2::2], strict=True):
        switches = set(re.findall(r"^(" + SERIAL + r")[ \t]+v[\d.]+ .*?Authorized/(?:Up|Down)",
                                  body, re.MULTILINE))
        if serial in switches:
            links.append((interface, switches))
    if len(links) != 1 or not TOKEN.fullmatch(links[0][0]):
        _unreadable(SWITCH_STATUS)
    interface, switches = links[0]
    command = "execute switch-controller get-physical-conn standard " + interface
    topology = _read(access, command)
    edges = re.findall(r"^(" + SERIAL + r")\([^\n()]+\)[ \t]+<<-+>>[ \t]+(" + SERIAL
                       + r")\([^\n()]+\)[ \t]*$", topology, re.MULTILINE)
    roots = {item for edge in edges for item in edge if _serial(item) == root_sha}
    nodes = set().union(*map(set, edges)) if edges else set()
    if len(roots) != 1 or not switches <= nodes or any("<<" in row for row in topology.splitlines()
                                                      if not re.match(r"^" + SERIAL + r"\(", row)):
        _unreadable(command)

    def reached(excluded):
        visited = set(roots)
        while True:
            next_nodes = {b for edge in edges for a, b in (edge, edge[::-1])
                          if a in visited and b not in visited and b != excluded}
            if not next_nodes:
                return visited
            visited.update(next_nodes)

    if not switches <= reached(None):
        _unreadable(command)
    downstream = sorted(switches - reached(serial) - {serial})
    graph = sorted({tuple(sorted((_serial(a), _serial(b)))) for a, b in edges})
    return interface, downstream, graph


def _management_path(access, serial, downstream, declaration, *, ap=False):
    # A matching learned source MAC is positive evidence even if the operator
    # supplies a declaration. Missing or unstable ARP/MAC rows prove nothing.
    try:
        sessions = [row for row in _sessions(access) if row[0] == access.credential.login and row[1] == "ssh"]
        if len(sessions) != 1:
            raise ValueError
        source = str(ipaddress.IPv4Address(sessions[0][5].rsplit(":", 1)[0]))
        ingress = sessions[0][2].split(":", 1)[0]
        arp = _read(access, "get system arp")
        mac = _one(r"^" + re.escape(source) + r"[ \t]+\d+[ \t]+([a-fA-F0-9:]{17})[ \t]+"
                   + re.escape(ingress) + r"[ \t]*$", arp, "get system arp").lower()
    except (ValueError, Rejected):
        return "declared" if declaration else "unresolved"
    for affected in (() if ap else (serial, *downstream)):
        command = "diagnose switch-controller switch-info mac-table " + affected
        try:
            learned = _read(access, command)
        except Rejected:
            continue
        if re.search(r"^MAC: " + re.escape(mac) + r"[ \t]", learned, re.MULTILINE | re.IGNORECASE):
            return "through"
    return "declared" if declaration else "unresolved"


def _managed(access, identity, action, serial, request):
    ap = action in ("restart-ap", "firmware-ap")
    aps = _aps(access)
    downstream = []
    if ap:
        state = aps.get(serial, {"online": False})
        _require(state["online"], "fortios_fap_not_managed", "The FortiAP is not connected")
        path = "wireless-controller wtp " + serial
        profile = _setting(access, path, "wtp-profile").strip('"')
        _require(TOKEN.fullmatch(profile), "fortios_maint_unreadable", "The FortiAP profile is not readable")
        local = _setting(access, path, "image-download")
        global_setting = _setting(access, "wireless-controller global", "image-download")
        _require(local in ("enable", "disable") and global_setting in ("enable", "disable"),
                 "fortios_maint_unreadable", "The FortiAP image-download settings could not be verified")
        _require(state["download_progress"] in (None, 0), "fortios_auto_upgrade_pending",
                 "The FortiAP is downloading a firmware image")
        if action == "firmware-ap":
            _require(local == global_setting == "disable", "fortios_auto_upgrade_pending",
                     "The FortiAP or the wireless controller has automatic image download enabled")
            for other in aps.keys() - {serial}:
                _require(_setting(access, "wireless-controller wtp " + other, "image-download") == "disable",
                         "fortios_auto_upgrade_pending", "Another FortiAP can automatically download staged images")
        elif local == "enable" or global_setting == "enable":
            _federated_config_idle(access)
            _require(state["download_progress"] == 0 and
                     _read(access, AP_IMAGES).strip() == "There is no WTP Images stored on the AC.",
                     "fortios_auto_upgrade_pending", "A FortiAP download or staged image could not be ruled out")
        _require(not any(item["parent"] == serial for item in aps.values()), "fortios_downstream_switch",
                 "A mesh FortiAP depends on this target")
        profile_read = "show full-configuration wireless-controller wtp-profile " + profile + " | grep vaps"
        profile_text = _read(access, profile_read)
        vaps = re.findall(r"^[ \t]*set vaps[ \t]+([^\n]+)$", profile_text, re.MULTILINE)
        ssids = sorted(set(re.findall(r'"([^"\n]+)"', "\n".join(vaps))))
        impact = {"ssid_interfaces": ssids, "profile": profile, "fortiswitches": state["switches"]}
    else:
        state = _switch(access, serial)
        _require(state["online"], "fortios_fsw_not_managed", "The FortiSwitch is not connected")
        path = "switch-controller managed-switch " + serial
        _require(_setting(access, path, "firmware-provision") == "disable"
                 and _setting(access, path, "firmware-provision-latest") == "disable",
                 "fortios_auto_upgrade_pending", "Automatic FortiSwitch firmware provisioning is enabled")
        link, downstream, graph = _topology(access, serial, identity["serial_sha256"])
        detected = sorted(_serial(name) for name, item in aps.items()
                          if state["serial_sha256"] in item.get("switches", []))
        lldp = "diagnose switch-controller switch-info lldp neighbors-summary " + serial
        neighbors = _read(access, lldp)
        port_rows = re.findall(r"^[ \t]+(port\d+)[ \t]+(?:Up|Down)[ \t]+([^\n]*)$", neighbors, re.MULTILINE)
        _require(set(state["ports"]) == {port for port, _ in port_rows}, "fortios_maint_unreadable",
                 "The FortiSwitch LLDP output does not cover every port")
        impact = {"fortilink": link, "topology": graph, "ports": state["ports"], "poe_ports": state["poe_ports"],
                  "fortiaps": detected, "downstream": list(map(_serial, downstream))}
        declared = request.get("downstream", [])
        _require(declared == downstream, "fortios_downstream_switch",
                 "A downstream FortiSwitch must be explicitly included in the interruption")
    management = _management_path(access, serial, downstream, request.get("management_path_declared"), ap=ap)
    _require(management != "through" and (management != "unresolved" or action == "firmware-switch-stage"),
             "fortios_mgmt_path_through_target", "The management path through the target cannot be excluded")
    return {key: state[key] for key in ("model", "version", "build", "serial_sha256")}, impact, state["joined"]


def _target(runtime, name):
    device = runtime.config.devices.get(name)
    _require(device is not None and device.platform == "fortios", "fortios_maint_request_invalid",
             "Name a FortiOS device from the Admin inventory")
    return device


def _peer(runtime, device):
    settings = device.fortios_maintenance or {}
    name = settings.get("ha_peer")
    if name is None:
        return None
    peer = runtime.config.devices.get(name)
    _require(peer is not None and peer.platform == "fortios"
             and (peer.fortios_maintenance or {}).get("ha_peer") == device.name
             and peer.name != device.name and peer.address != device.address
             and peer.host_key_fingerprint != device.host_key_fingerprint and peer.host_key and device.host_key,
             "fortios_ha_peer_not_enrolled", "HA requires reciprocal inventory members with distinct addresses and pins")
    return peer


@contextmanager
def _locked(host, runtime, devices):
    with ExitStack() as stack:
        for device in sorted(devices, key=lambda member: member.name):
            stack.enter_context(runtime.store.lock(device.name))
            stack.enter_context(host.execute.device_lock(device))
        yield


def _accesses(host, runtime, stack, devices):
    return [stack.enter_context(host.access.operation(runtime.access_factory(device)))
            for device in devices]


def _states(accesses, *, allow_upgrade=False, restart=False):
    identities = [_identity(access) for access in accesses]
    active_passive = identities[0]["mode"].startswith("a-p, ")
    if not active_passive:
        _require(identities[0]["mode"] == "standalone" and len(identities) == 1, "fortios_ha_not_ap_pair",
                 "Maintenance supports a standalone FortiGate or an active-passive pair")
        return identities, []
    _require(len(identities) == 2, "fortios_ha_peer_not_enrolled", "Enroll the other FortiGate HA member")
    _require(identities[1]["mode"].startswith("a-p, "), "fortios_ha_not_ap_pair", "The peer is not in active-passive HA")
    _require(identities[0]["serial_sha256"] != identities[1]["serial_sha256"],
             "fortios_ha_peer_not_enrolled", "The two addresses lead to the same FortiGate")
    _require(allow_upgrade or all(identities[0][key] == identities[1][key] for key in ("model", "version", "build")),
             "fortios_ha_version_mismatch", "The HA members run different firmware or models")
    secondary_restart = restart and identities[0]["mode"] == "a-p, secondary"
    cluster = [_ha(access, identity, secondary_restart=secondary_restart)
               for access, identity in zip(accesses, identities, strict=True)]
    left, right = cluster
    _require(all(left[key] == right[key] for key in ("roles", "indexes", "group_id", "group_name", "vcluster"))
             and (secondary_restart or left["priorities"] == right["priorities"])
             and set(left["roles"]) == {item["serial_sha256"] for item in identities},
             "fortios_ha_roles_disagree", "The members disagree on HA membership, roles or indexes")
    _require(left["checksum"] == right["checksum"], "fortios_ha_config_unsynced",
             "The FortiGate members report different configuration checksums")
    return identities, cluster


def _own_session(access):
    rows = [row for row in _sessions(access) if row[0] == access.credential.login and row[1] == "ssh"]
    if len(rows) != 1:
        _unreadable(SESSIONS)
    return rows[0]


def _member_management(access, device, state):
    if state["settings"]["ha-mgmt-status"] != "enable":
        return False
    command = "show system ha"
    interfaces = _one(r"^[ \t]+config ha-mgmt-interfaces\n([\s\S]*?)^[ \t]+end[ \t]*$",
                      _read(access, command), command)
    names = re.findall(r'^[ \t]+set interface "([\w.-]+)"[ \t]*$', interfaces, re.MULTILINE)
    try:
        # The local endpoint of the held session is evidence that it arrived
        # through a reserved management interface of this member.
        ingress, local = _own_session(access)[2].split(":", 1)
        local = local.rsplit(":", 1)[0].strip("[]")
        return ingress in names and ipaddress.ip_address(local) == ipaddress.ip_address(device.address)
    except ValueError:
        return False


def _protected(device, impact, serial, downstream):
    protected = set(device.protected.get("interface", ()))
    affected = {serial, *impact.get("ports", ()), *impact.get("ssid_interfaces", ())}
    affected.update(serial + ":" + port for port in impact.get("ports", ()))
    if impact.get("fortilink"):
        affected.add(impact["fortilink"])
    return bool(protected & affected or any(name.partition(":")[0] in downstream for name in protected))


def _ha_ages(access, members):
    rows = re.findall(r"^[ \t]*'(" + SERIAL + r")': ha_prio/o=\d+/\d+, link_failure=0, pingsvr_failure=0, "
                      r"flag=0x[0-9a-fA-F]+, mem_failover=0, uptime/reset_cnt=(\d+)/\d+(?:,.*)?[ \t]*$",
                      _election_read(access, HA_AGE), re.MULTILINE)
    ages = {serial: int(age) for serial, age in rows}
    if len(rows) == len(members) and {_serial(serial) for serial in ages} == members:
        return ages
    return {}


def _secondary_restart_keeps_primary(accesses, cluster, primary, secondary):
    local, other = cluster
    settings, peer_settings = local["settings"], other["settings"]
    margin = settings["ha-uptime-diff-margin"]
    priorities = local["priorities"]
    members = {primary, secondary}
    if (settings["override"] != "disable" or peer_settings["override"] != "disable"
            or settings["monitor"] != peer_settings["monitor"] or margin != peer_settings["ha-uptime-diff-margin"]
            or not re.fullmatch(r"[0-9]{1,5}", margin) or not 1 <= int(margin) <= 65535
            or priorities != other["priorities"] or priorities.keys() != members
            or not all(0 <= priority <= 255 for priority in priorities.values())):
        return False
    ages, peer_ages = (_ha_ages(access, members) for access in accesses)
    if not ages or ages != peer_ages:
        return False
    relative = {_serial(serial): age for serial, age in ages.items()}
    # Both ages can have a nonzero offset. Compare the difference: restarting
    # the secondary resets its HA age and can only increase the primary's lead.
    if relative[primary] - relative[secondary] > int(margin):
        return True
    if priorities[primary] != priorities[secondary]:
        return priorities[primary] > priorities[secondary]
    return _serial(max(ages)) == primary


def _plan_cluster(devices, accesses, identities, cluster, action, request):
    writer, peer = identities
    local, other = cluster
    current = writer["serial_sha256"]
    remote = peer["serial_sha256"]
    primary = next(serial for serial, role in local["roles"].items() if role == "Primary")
    declared_path = False
    if action in (*HA_ACTIONS, "restart", "firmware"):
        # _states has verified two pinned sessions, HA health and matching checksums.
        declared_path = ((action in HA_ACTIONS or (action == "restart" and current != primary))
                         and all(state["settings"]["ha-mgmt-status"] == "disable" for state in cluster)
                         and bool(request.get("management_path_declared")))
        _require(declared_path or all(_member_management(access, device, state)
                                     for access, device, state in zip(accesses, devices, cluster, strict=True)),
                 "fortios_mgmt_path_lost",
                 "Use both reserved HA interfaces or declare a verified recovery path for HA role actions or a secondary restart")
    if action in ("ha-failover", "firmware", "restart"):
        _require(not (local["forced"] or other["forced"]), "fortios_ha_failover_active",
                 "A forced HA failover is already active")
    if action not in ("restart", "ha-clear", "ha-return"):
        _require(current == primary, "fortios_ha_roles_disagree", "Run this action on the HA primary")
    if action in ("ha-clear", "ha-return"):
        _require(not other["forced"] and (local["forced"] or action == "ha-return"), "fortios_ha_failover_active",
                 "Select the member where failover is set, with the other member clear")
    if action == "ha-return":
        _require(request.get("return_to") in {device.name for device in devices}, "fortios_maint_request_invalid",
                 "Name the former primary as return_to")
    predicted = None
    possible_preemption = False
    priorities = local["priorities"]
    override = (local["settings"]["override"] == other["settings"]["override"] == "enable"
                and priorities == other["priorities"] and priorities.keys() == {current, remote})
    prefer_current = override and priorities[current] > priorities[remote]
    if action == "ha-failover":
        predicted = remote
    elif action == "restart":
        if current == primary:
            # The peer takes over during boot. A priority-based return is
            # deterministic only when both members have override enabled.
            if prefer_current:
                predicted = current
            elif override:
                predicted = remote
        elif override:
            _require(not (declared_path and prefer_current), "fortios_ha_roles_disagree",
                     "Use reserved management for a secondary that can become primary after restart")
            if not prefer_current:
                predicted = remote
        elif _secondary_restart_keeps_primary(accesses, cluster, primary, current):
            predicted = primary
        else:
            possible_preemption = True
    switch_note = {
        "ha-failover": "Use ha-clear or ha-return on the forced member after verification.",
        "ha-return": "Verify the cleared flags and observe the resulting roles. HA election determines the primary.",
        "ha-clear": "Verify the cleared flags and observe the resulting roles.",
    }.get(action)
    impact = {"scope": "ha-cluster", "group_id": local["group_id"], "group_name": local["group_name"],
              "session_pickup": local["settings"]["session-pickup"], "monitor": local["settings"]["monitor"],
              "outage_primary": remote if action == "restart" and current == primary else primary,
              "predicted_primary_sha256": predicted}
    if action == "ha-return":
        impact["return_to"] = request["return_to"]
    if declared_path:
        impact["management_path"] = "operator-declared cluster management"
    if action == "restart":
        impact["controller_interrupted"] = current == primary or possible_preemption
        impact["failback_after_boot"] = current == primary and prefer_current
        if possible_preemption:
            impact["management_warning"] = ("The returning member may become primary, interrupt cluster SSH, "
                                            "and change the host key presented at the cluster address.")
    if action == "firmware":
        command = "get system ha | grep upgrade-mode"
        mode, peer_mode = (_key_value(_read(access, command), "upgrade-mode", command) for access in accesses)
        _require(mode == peer_mode and mode in ("uninterruptible", "simultaneous"),
                 "fortios_ha_interruptible_upgrade", "The members must agree on upgrading the whole cluster")
        _require(mode != "simultaneous" or request.get("allow_full_outage") is True,
                 "fortios_ha_interruptible_upgrade", "Explicitly approve the simultaneous cluster outage")
        impact["upgrade_mode"] = mode
    return impact, switch_note


def _staged(access, image, model, image_id, *, ap=False):
    command = AP_IMAGES if ap else SWITCH_SOFTWARE + " list-available"
    text = _read(access, command)
    # Match the exact image ID, model and release on a single row. The image
    # hash identifies the operator-provided file; the controller lists no hash.
    rows = [line.split() for line in text.splitlines() if image_id in line.split()]
    if not rows:
        return False
    _require(len(rows) == 1, "fortios_image_not_staged", "The staged image ID is ambiguous")
    row = rows[0]
    version, build = image["version"], image["build"]
    same_build = any(re.fullmatch(r"(?:v?" + re.escape(version) + r"[-,])?build0*" + str(build), token,
                                  re.IGNORECASE) for token in row)
    _require(model in row and same_build, "fortios_image_model_mismatch", "The staged image model or build differs")
    return True


def _filename_arguments(image):
    return [image["source"], image["name"], *([image["server"]] if image["server"] else [])]


def _commands(action, cluster, serial, image, request):
    if action in HA_ACTIONS:
        if action == "ha-return" and not cluster[0]["forced"]:
            return []
        verb = "set" if action == "ha-failover" else "unset"
        return ["execute ha failover %s %d" % (verb, cluster[0]["vcluster"]), "y"]
    if action == "restart":
        return ["execute reboot", "y"]
    if action == "restart-switch":
        return ["execute switch-controller switch-action restart swtp switch-id " + serial, "y"]
    if action == "restart-ap":
        return ["execute wireless-controller reset-wtp " + serial, "y"]
    if action == "firmware":
        return [" ".join(["execute restore image", *_filename_arguments(image)]), "y", "n (unsigned-image prompt)"]
    if action == "firmware-switch-stage":
        return [" ".join([SWITCH_SOFTWARE, "upload", *_filename_arguments(image)])]
    if action == "firmware-switch":
        return [SWITCH_SOFTWARE + " upgrade " + serial + " " + request["image_id"], "y"]
    return [" ".join(["execute wireless-controller upload-wtp-image", *_filename_arguments(image)]),
            "config wireless-controller wtp", "edit " + serial, "set image-download enable", "next", "end",
            "execute wireless-controller reset-wtp " + serial, "y"]


def _build(gate, devices, accesses, action, request, now):
    identities, cluster = _states(accesses, restart=action == "restart")
    device, access, identity = devices[0], accesses[0], identities[0]
    if action == "status":
        return {"result": "confirmed", "device": device.name, "members": identities, "cluster": cluster}
    if action in HA_ACTIONS:
        _require(cluster, "fortios_ha_not_ap_pair", "This action requires an active-passive HA pair")
    checksum = cluster[0]["checksum"] if cluster else _configuration_checksum(access)
    note = None
    if cluster:
        impact, note = _plan_cluster(devices, accesses, identities, cluster, action, request)
    else:
        impact = {"scope": "fortigate", "segments": "all", "fortilink_and_fortiaps": "controller interruption"}
    managed = action not in (*HA_ACTIONS, "restart", "firmware")
    target, joined = None, None
    observed_impact = {}
    if managed:
        target, impact, joined = _managed(access, identity, action, request["serial"], request)
        impact["scope"] = "controller-storage" if action == "firmware-switch-stage" else "managed-device"
        observed_impact = {key: impact.pop(key) for key in ("poe_ports", "fortiaps") if key in impact}
    _require(not any(member.protected_device for member in devices) and
             (not managed or action == "firmware-switch-stage" or not any(
                 _protected(member, impact, request["serial"], request.get("downstream", [])) for member in devices)),
             "clear_protected_target", "The maintenance affects a protected device or interface")
    if managed:
        expected_impact = request["serial"]
    elif cluster:
        expected_impact = cluster[0]["group_name"] or str(cluster[0]["group_id"])
    else:
        expected_impact = device.name
    _require(request.get("endpoint_impact") == expected_impact, "endpoint_impact_required",
             "Approve the affected device, HA group or managed serial as endpoint_impact")
    if action in FIRMWARE_ACTIONS:
        for member in accesses:
            _federated(member)
        image = _firmware_request(request, target or identity, action)
        if action in ("firmware-switch-stage", "firmware-switch"):
            image_id = request.get("image_id")
            _require(isinstance(image_id, str) and TOKEN.fullmatch(image_id), "fortios_maint_request_invalid",
                     "Name the exact FortiSwitch image ID")
            staged = _staged(access, image, target["model"], image_id)
            _require(staged == (action == "firmware-switch"), "fortios_image_not_staged",
                     "The approved image must be staged first, or its ID must be free for staging")
        if action == "firmware":
            note = "Return the previous flash partition from the console and restore the pre-upgrade backup."
    else:
        image = None
    gates, warnings = [], []
    if action in ("restart", "firmware"):
        selected = range(len(accesses)) if action == "firmware" else range(1)
        gates = [_guard_gate(accesses[i], identities[i], firmware=action == "firmware",
                             image_size=image["bytes"] if image else None) for i in selected]
    elif action == "firmware-ap":
        warnings = save_warnings(access)
        if warnings:
            note = "The operation has no automatic undo. " + fortios_cfg_save.UNREADABLE_NOTE
    # Read evidence last so an expired proof cannot be used after long reads.
    require_console = action in FIRMWARE_ACTIONS or (action == "restart" and not cluster)
    evidence = [_evidence(member, state, checksum, now(), require_console=require_console)
                for member, state in zip(devices, identities, strict=True)]
    if not cluster and not managed:
        _require(request.get("management_path_declared"), "fortios_mgmt_path_lost",
                 "Declare the independent management or console path during the interruption")
    plan = {"format": FORMAT, "device": device.name, "platform": "fortios", "table": KIND, "op": action,
            "inventory": [{"device": member.name, "address": member.address, "port": member.port,
                           "host_key_fingerprint": member.host_key_fingerprint} for member in devices],
            "before": identities, "cluster": cluster, "configuration_checksum": checksum, "gates": gates,
            "evidence": evidence, "image": image, "target": target, "endpoint_impact": impact,
            "management_path_declared": request.get("management_path_declared"),
            "rescue": ("console" if require_console else "controller SSH" if managed
                       else impact.get("management_path", "reserved HA management")),
            "commands": _commands(action, cluster, request.get("serial"), image, request),
            "return_note": note or "The operation has no automatic undo.",
            "firmware_support": {"status": "measured" if (identity["model"], identity["version"],
                                                          identity["build"], action) in MEASURED_ACTIONS else "untested"}}
    # admin_gate: a maintenance action without a measurement of this model, build and action is untested
    support = {"status": tested.TESTED if plan["firmware_support"]["status"] == "measured" else tested.UNTESTED,
               "device_version": "%s build%04d" % (identity["version"], identity["build"]), "tested_versions": []}
    decision = gate.evaluate(gate.MAINTENANCE, support, platform="fortios", device=device.name)
    if decision["gate"] == gate.ALLOWED:
        plan["security_modes"] = gate.plan_field(decision)
    plan["plan_sha256"] = _digest({**plan, "request": request})
    if observed_impact:
        plan["observed_impact"] = observed_impact
    return {"result": "ready", "plan_sha256": plan["plan_sha256"], "plan": plan,
            **({"warnings": warnings} if warnings else {}),
            "baseline": {"joined": joined, "uptime": _uptime(access) if action == "restart" else None},
            GATE: decision}


def _request(state, action, supplied):
    invalid = "fortios_maint_request_invalid"
    _require(action in ACTIONS and isinstance(supplied, dict), invalid, "Choose one FortiOS maintenance action")
    if action in ("status", "verify"):
        _require(not supplied, invalid, "This action takes no maintenance request")
        return {}
    managed = action not in (*HA_ACTIONS, "restart", "firmware")
    allowed = {"request_id", "reason", "user_request", "endpoint_impact", "management_path_declared"}
    if managed:
        allowed.update(("serial", "downstream"))
    if action == "ha-return":
        allowed.add("return_to")
    if action in FIRMWARE_ACTIONS:
        allowed.update(("target_version", "target_build", "image", "image_sha256", "image_size_bytes",
                        "source", "server", "upgrade_path", "upgrade_path_verified", "allow_full_outage",
                        "compatibility_verified", "image_id"))
    _require(supplied.keys() <= allowed, invalid, "The maintenance request contains unknown fields")
    request_id = supplied.get("request_id")
    _require(isinstance(request_id, str) and state.REQUEST_NAME.fullmatch(request_id), invalid,
             "Provide a valid request_id")
    for key in ("reason", "user_request", "endpoint_impact", "management_path_declared", "return_to"):
        if key in supplied or key in ("reason", "user_request"):
            value = supplied.get(key)
            _require(isinstance(value, str) and 0 < len(value) <= 1024 and value.strip()
                     and unprintable_character(value) is None, invalid, "Provide printable " + key)
    if managed:
        serial = supplied.get("serial")
        prefix = "F" if action in ("restart-ap", "firmware-ap") else "S"
        _require(isinstance(serial, str) and re.fullmatch(SERIAL, serial) and serial.startswith(prefix), invalid,
                 "Name a single managed device by serial number")
        downstream = supplied.get("downstream", [])
        _require(isinstance(downstream, list) and len(downstream) <= 64
                 and all(isinstance(item, str) and re.fullmatch(SERIAL, item) and item.startswith("S") for item in downstream)
                 and sorted(set(downstream)) == downstream and serial not in downstream, invalid,
                 "List exact downstream FortiSwitch serials once each in sorted order")
    return supplied


QUESTIONS = {
    "restart": r"^This operation will reboot the system ![ \t]*$",
    "ha-failover": r"^Caution: This command will trigger an HA failover\.[ \t]*$",
    "ha-return": r"^Caution: This command (?:may|will) trigger an HA failover\.[ \t]*$",
    "ha-clear": r"^Caution: This command (?:may|will) trigger an HA failover\.[ \t]*$",
    "restart-switch": r"^This operation will reboot (?:the|all specified) FortiSwitch(?:es)?[ !.]*$",
    "restart-ap": r"^This operation will reboot all specified WTP![ \t]*$",
    "firmware": r"^This operation will replace the current firmware version(?: and reboot the system)?![ \t]*$",
    "firmware-switch": r"^This operation will (?:upgrade|replace) the (?:specified )?FortiSwitch firmware[ !.]*$",
    "firmware-ap": r"^This operation will reboot all specified WTP![ \t]*$",
}
IMAGE_ACCEPTED = re.compile(
    r"^[ \t]*(?:Firmware image signature verified[.!]?|Signature verification succeeded[.!]?|"
    r"Get image from (?:tftp|ftp) server OK\.|Checking new firmware integrity \.\.\. pass)[ \t]*$", re.MULTILINE)
UNSIGNED_IMAGE = re.compile(r"firmware failed signature validation|cannot verify the authenticity of this firmware",
                            re.IGNORECASE)


def _ap_prompt_spec():
    try:
        from .exec_fortios import prompt_spec
    except ImportError:
        _reject("fortios_maint_write_failed", "The FortiAP configuration executor is unavailable")
    return prompt_spec


def _set_ap_download(access, serial, *, enable, prompt_spec):
    hostname = _key_value(_read(access, STATUS), "Hostname", STATUS)
    _require(TOKEN.fullmatch(hostname), "fortios_maint_unreadable", "The FortiGate hostname is unreadable")
    command = "set image-download enable" if enable else "set image-download disable"
    access.apply(["config wireless-controller wtp", "edit " + serial, command, "next", "end"], prompt_spec(hostname))
    current = _setting(access, "wireless-controller wtp " + serial, "image-download")
    _require(current == ("enable" if enable else "disable"), "fortios_maint_readback_mismatch",
             "The FortiAP image-download setting could not be verified")


def _version_matches(state, expected):
    return all(state[key] == expected[key] for key in ("version", "build"))


def _check_readback(runtime, accesses, record, *, serial=None):
    plan = record["plan"]
    action = plan["op"]
    identities, states = _states(accesses, allow_upgrade=action == "firmware")
    for current, before in zip(identities, plan["before"], strict=True):
        if any(current[key] != before[key] for key in ("model", "serial_sha256")):
            return False, {}
        if current["mode"].startswith("a-p") != before["mode"].startswith("a-p"):
            return False, {}
        if action == "firmware":
            if not _version_matches(current, plan["image"]) or current["signature"] != CERTIFIED:
                return False, {}
        elif not _version_matches(current, before):
            return False, {}
    readback = {"members": identities}
    if states:
        previous = plan["cluster"][0]
        if any(states[0][key] != previous[key] for key in ("group_id", "group_name", "vcluster")):
            return False, {}
        readback["ha_roles"] = states[0]["roles"]
        if action not in ("firmware", "firmware-ap") and states[0]["checksum"] != plan["configuration_checksum"]:
            return False, readback
        primary = plan["endpoint_impact"].get("predicted_primary_sha256")
        if primary and states[0]["roles"].get(primary) != "Primary":
            return False, readback
        legacy_return = action == "ha-return" and "return_to" not in plan["endpoint_impact"]
        forced = [action == "ha-failover" or legacy_return, False] if action in HA_ACTIONS else [
            item["forced"] for item in plan["cluster"]]
        if [item["forced"] for item in states] != forced:
            return False, readback
        readback["ha_forced"] = {member["serial_sha256"]: state["forced"]
                                 for member, state in zip(identities, states, strict=True)}
        if action == "ha-return" and "return_to" in plan["endpoint_impact"]:
            alias = plan["endpoint_impact"]["return_to"]
            readback["return_to"] = {"device": alias, "role": next(
                states[0]["roles"][member["serial_sha256"]]
                for entry, member in zip(plan["inventory"], identities, strict=True) if entry["device"] == alias)}
    elif action != "firmware":
        if _configuration_checksum(accesses[0]) != plan["configuration_checksum"]:
            # An AP firmware upgrade has a temporary setting, verified and
            # restored below before requiring the original checksum.
            if action != "firmware-ap":
                return False, readback
    if action in HA_ACTIONS:
        return True, readback
    if action == "firmware":
        for access, identity, gate in zip(accesses, identities, plan["gates"], strict=True):
            flash, _ = _flash(access, identity)
            previous = next(row["image"] for row in gate["flash"] if row["active"])
            if not any(row["image"] == previous and not row["active"] for row in flash):
                return False, readback
        return True, readback
    if action == "restart":
        uptime = _uptime(accesses[0])
        elapsed = runtime.store.budget_now() - record["sent_at"]
        readback["uptime_seconds"] = uptime
        # The device may round to minutes. Require both a drop and a boot
        # within the observation window measured from the affirmative line.
        return 0 <= uptime < elapsed and uptime < record["maintenance_baseline"]["uptime"], readback
    before = plan["target"]
    target = (_aps(accesses[0]).get(serial, {"online": False})
              if action in ("restart-ap", "firmware-ap") else _switch(accesses[0], serial))
    if not target["online"]:
        return False, readback
    readback["target"] = {key: target[key] for key in ("model", "version", "build", "serial_sha256")}
    if any(target[key] != before[key] for key in ("model", "serial_sha256")):
        return False, readback
    if action in ("firmware-ap", "firmware-switch"):
        return _version_matches(target, plan["image"]), readback
    before_join = record["maintenance_baseline"]["joined"]
    readback["joined"] = target["joined"]
    try:
        pattern = "%a %b %d %H:%M:%S %Y"
        delta = datetime.strptime(target["joined"], pattern) - datetime.strptime(before_join, pattern)
        # FortiOS can report the same join one second apart on successive reads.
        rejoined = delta.total_seconds() > 1
    except (ValueError, TypeError):
        rejoined = False
    return rejoined and _version_matches(target, before), readback


def _result(record):
    plan = record["plan"]
    return {"result": record["result"], "device": record["device"], "operation": plan["op"],
            "change_id": record["change_id"], "plan_sha256": plan["plan_sha256"],
            "restart_sent": record.get("sent_at") is not None, "firmware_support": plan["firmware_support"],
            **({"cleanup_required": True} if record.get("ap_cleanup_required") else {}),
            **({"readback": record["readback"]} if "readback" in record else {}),
            **({"reason_codes": record["reason_codes"]} if record.get("reason_codes") else {})}


def _complete(host, runtime, record, result, code=None, readback=None):
    if readback:
        record["readback"] = readback
    record.pop("reason_codes", None)
    clear = result == "confirmed" or (record.get("sent_at") is None and not record.get("ap_cleanup_required"))
    return _result(host.execute.finish(runtime, record, result, reason=code, reason_code=code,
                                       verified_clear_config=clear))


def _track_sent(runtime, record):
    record["sent_at"] = runtime.store.budget_now()
    runtime.store.save(record)


def _execute(host, runtime, accesses, record):
    plan = record["plan"]
    action, serial = plan["op"], record.get("maintenance_serial")
    access = accesses[0]
    if action == "ha-return" and not plan["commands"]:
        try:
            confirmed, readback = _check_readback(runtime, accesses, record)
        except Rejected as error:
            return _complete(host, runtime, record, "unknown", error.reason_codes[0])
        return (_complete(host, runtime, record, "confirmed", readback=readback) if confirmed
                else _complete(host, runtime, record, "unknown", "fortios_maint_readback_mismatch", readback))
    launch = plan["commands"][0]
    try:
        if action == "firmware-ap":
            # Resolve the configuration dependency before staging anything on the controller.
            prompt_spec = _ap_prompt_spec()
            access.fortios_maintenance_command(launch, seconds=120)
            image = plan["image"]
            _require(_staged(access, image, plan["target"]["model"], image["name"], ap=True),
                     "fortios_image_not_staged", "The controller did not list the uploaded FortiAP image")
            record["ap_cleanup_required"] = True
            runtime.store.save(record)
            _set_ap_download(access, serial, enable=True, prompt_spec=prompt_spec)
            launch = plan["commands"][-2]
        question = QUESTIONS.get(action)
        required = action in ("restart", "restart-ap", "ha-failover", "firmware", "firmware-ap")
        result, reply = access.fortios_maintenance_command(
            launch, question=question, required=required, sent=lambda: _track_sent(runtime, record),
            seconds=120 if action in FIRMWARE_ACTIONS else 30)
        if question and not required:
            # Optional dialogs can also return cleanly without a question.
            if record.get("sent_at") is None:
                _track_sent(runtime, record)
        if result == "unsigned" or (action == "firmware" and UNSIGNED_IMAGE.search(reply)):
            return _complete(host, runtime, record, "unknown", "fortios_image_unsigned")
        if action == "firmware" and not IMAGE_ACCEPTED.search(reply):
            return _complete(host, runtime, record, "unknown", "fortios_maint_write_failed")
        if action == "firmware-switch-stage":
            if _staged(access, plan["image"], plan["target"]["model"], record["maintenance_image_id"]):
                return _complete(host, runtime, record, "confirmed")
            return _complete(host, runtime, record, "unknown", "fortios_image_not_staged")
    except SessionError as error:
        # A dropped reboot dialog after the affirmative line remains pending.
        if (record.get("sent_at") is None or action == "firmware"
                or error.code not in ("disconnected", "timeout", "idle_timeout")):
            return _complete(host, runtime, record, "unknown", "fortios_maint_write_failed")
    except AuditSessionLost:
        raise
    except (OSError, AccessError, Rejected) as error:
        if record.get("ap_cleanup_required") and record.get("sent_at") is None:
            try:
                _set_ap_download(access, serial, enable=False, prompt_spec=prompt_spec)
                record["ap_cleanup_required"] = False
            except AuditSessionLost:
                raise
            except (OSError, SessionError, AccessError, Rejected):
                pass
        code = error.reason_codes[0] if isinstance(error, Rejected) else "fortios_maint_write_failed"
        return _complete(host, runtime, record, "unknown", code)

    if action in HA_ACTIONS:
        try:
            confirmed, readback = _check_readback(runtime, accesses, record)
            if confirmed:
                return _complete(host, runtime, record, "confirmed", readback=readback)
        except Rejected:
            pass
        return _complete(host, runtime, record, "switching")
    return _complete(host, runtime, record, "restarting")


def _verify(host, runtime, devices, change_id, plan_sha256):
    record = runtime.store.operation(change_id)
    _require(record is not None and record.get("kind") == KIND and record["device"] == devices[0].name
             and record["plan"]["plan_sha256"] == plan_sha256,
             "plan_changed", "Name a recorded maintenance operation and its exact plan_sha256")
    plan = record["plan"]
    pins = [(item["device"], item["address"], item["port"], item["host_key_fingerprint"]) for item in plan["inventory"]]
    _require(pins == [(item.name, item.address, item.port, item.host_key_fingerprint) for item in devices],
             "plan_changed", "The maintenance inventory changed after approval")
    if record.get("result") == "confirmed":
        return _result(record)
    sent = record.get("sent_at")
    pending = record.get("result") in ("restarting", "switching") and sent is not None
    cleanup = record.get("ap_cleanup_required") is True
    _require(pending or cleanup,
             "fortios_maint_readback_mismatch", "The journal has no pending acknowledged action to verify")
    now = runtime.store.budget_now()
    window = FIRMWARE_VERIFY_SECONDS if plan["op"] in FIRMWARE_ACTIONS else VERIFY_SECONDS
    observing = pending and 0 <= now - sent <= window
    if not observing and not cleanup:
        return _complete(host, runtime, record, "unknown", "fortios_maint_readback_mismatch")
    last_read = record.get("last_verification_at", sent or record["budget_at_epoch"])
    if now - last_read < RECONNECT_SECONDS:
        runtime.sleep(RECONNECT_SECONDS - (now - last_read))
    record["last_verification_at"] = runtime.store.budget_now()
    runtime.store.save(record)
    code = "fortios_maint_readback_mismatch"
    with ExitStack() as stack:
        try:
            accesses = _accesses(host, runtime, stack, devices)
            serial = record.get("maintenance_serial")
            confirmed, readback = (_check_readback(runtime, accesses, record, serial=serial)
                                   if observing else (False, {}))
            if cleanup and (confirmed or not observing):
                identities, _ = _states(accesses)
                _require(all(actual["serial_sha256"] == before["serial_sha256"]
                             for actual, before in zip(identities, plan["before"], strict=True))
                         and not any(member.protected_device for member in devices),
                         "fortios_maint_readback_mismatch", "The approved FortiAP controller identity is unverified")
                path = "wireless-controller wtp " + serial
                if _setting(accesses[0], path, "image-download") != "disable":
                    _set_ap_download(accesses[0], serial, enable=False, prompt_spec=_ap_prompt_spec())
                restored = _states(accesses)[1] if len(accesses) > 1 else []
                checksum = restored[0]["checksum"] if restored else _configuration_checksum(accesses[0])
                record["ap_cleanup_required"] = checksum != plan["configuration_checksum"]
                confirmed = confirmed and not record["ap_cleanup_required"]
            if confirmed:
                return _complete(host, runtime, record, "confirmed", readback=readback)
        except Rejected as error:
            code = error.reason_codes[0]
        except AuditSessionLost:
            raise
        except (OSError, AccessError, SessionError):
            code = "fortios_maint_readback_mismatch"
    if not observing:
        return _complete(host, runtime, record, "unknown", code)
    return {**_result(record), "reason_codes": [code]}


def recover(resources: PluginResources, runtime, record):
    """Settle an interrupted maintenance journal without repeating a write."""
    _complete(resources.services.host, runtime, record, "unknown", "fortios_maint_write_failed")
    return record


def _prior(runtime, device, request_id, request_sha):
    existing = runtime.store.operation_for_request(request_id)
    if existing is None:
        return None
    _require(existing.get("kind") == KIND and existing["device"] == device.name
             and existing.get("request_sha256") == request_sha,
             "request_id_reused", "The request ID already belongs to another operation")
    if existing["status"] == "running":
        _reject("request_id_running", "The maintenance request is incomplete; inspect or recover it")
    return _result(existing)


def check_pending(runtime, device, *, records=None):
    for record in runtime.store.records() if records is None else records:
        if (record.get("kind") == KIND and (record["status"] == "running" or record.get("ap_cleanup_required")
                                            or record.get("result") in ("switching", "restarting"))
                and any(member["device"] == device.name for member in record["plan"]["inventory"])):
            _reject("operation_unfinished", "A maintenance operation on this device or peer requires verification")


def _write_ready(host, runtime, devices):
    for device in devices:
        host.execute.write_preflight(runtime, device)


@dataclass(frozen=True, slots=True)
class MaintenanceRequest:
    """Admin supplies its runtime separately from the operator's maintenance parameters."""

    runtime: object = field(repr=False)
    action: str
    request: dict | None = field(default=None, repr=False)
    expected_plan_sha256: str | None = None
    change_id: str | None = None


def run(resources: PluginResources, call: MaintenanceRequest):
    """Preview without a plan hash, or verify a recorded execution by change ID and hash."""
    host: AdminHost = resources.services.host
    runtime, device_name, action = call.runtime, resources.target, call.action
    expected_plan_sha256, change_id = call.expected_plan_sha256, call.change_id
    request = _request(host.state, action, {} if call.request is None else call.request)
    applying = action not in ("status", "verify") and expected_plan_sha256 is not None
    if applying or action == "verify":
        _require(isinstance(expected_plan_sha256, str) and SHA.fullmatch(expected_plan_sha256),
                 "plan_changed", "Pass the 64 lowercase hexadecimal digits of the approved plan_sha256")
    device = _target(runtime, device_name)
    if action not in ("status", "verify"):
        opt_in = "allow_failover" if action in HA_ACTIONS else (
            "allow_restart" if action in RESTART_ACTIONS else "allow_firmware")
        _require(not device.protected_device, "clear_protected_target", "The FortiGate is protected")
        _require((device.fortios_maintenance or {}).get(opt_in) is True, "opt_in_required",
                 "Enable this action for the FortiGate in fortios_maintenance inventory")
    peer = _peer(runtime, device)
    devices = [device, peer] if peer else [device]
    if action not in ("status", "verify"):
        _require(not peer or not peer.protected_device, "clear_protected_target", "The FortiGate HA peer is protected")
    with _locked(host, runtime, devices), ExitStack() as stack:
        if action == "verify":
            return _verify(host, runtime, devices, change_id, expected_plan_sha256)
        request_sha = _digest({"device": device_name, "op": action, "request": request})
        if applying:
            with runtime.store.admission():
                host.execute.check_submission_owner(runtime, request["request_id"])
                repeated = _prior(runtime, device, request["request_id"], request_sha)
                if repeated is not None:
                    _require(repeated["plan_sha256"] == expected_plan_sha256, "plan_changed",
                             "The stored maintenance operation was approved under a different plan")
                    return repeated
                _write_ready(host, runtime, devices)
                host.execute.redeem_preview(runtime, device_name, KIND, request_sha, expected_plan_sha256,
                                            "plan_changed", minimum_age=RECONNECT_SECONDS)
        accesses = _accesses(host, runtime, stack, devices)
        built = _build(host.gate, devices, accesses, action, request, runtime.store.budget_now)
        if action == "status":
            return built
        decision = built.pop(GATE)
        if decision["gate"] != host.gate.ALLOWED:
            # A refused preview has no ticket or plan_sha256.
            refused = host.gate.refusal(decision, host.gate.MAINTENANCE)
            if applying:
                raise refused
            return {"result": "refused", "device": device_name, "reasons": refused.reasons,
                    "reason_codes": refused.reason_codes, "reason_details": refused.reason_details,
                    "operation": action, "firmware_support": decision["refusal"]["firmware_support"],
                    "commands": list(built["plan"].get("commands") or [])}
        baseline = built.pop("baseline")
        digest = built["plan_sha256"]
        if not applying:
            host.execute.issue_preview(runtime, device_name, KIND, request_sha, digest)
            return built
        _require(digest == expected_plan_sha256, "plan_changed", "The live maintenance plan changed after preview")
        with runtime.store.admission():
            host.execute.check_submission_owner(runtime, request["request_id"])
            repeated = _prior(runtime, device, request["request_id"], request_sha)
            if repeated is not None:
                _require(repeated["plan_sha256"] == expected_plan_sha256, "plan_changed",
                         "The stored maintenance operation was approved under a different plan")
                return repeated
            _write_ready(host, runtime, devices)
            record = {"change_id": uuid4().hex, "device": device_name, "kind": KIND, "status": "running",
                      "request_id": request["request_id"], "request_sha256": request_sha,
                      "created_at_epoch": time.time(), "budget_at_epoch": runtime.store.budget_now(),
                      "plan": built["plan"], "maintenance_baseline": baseline,
                      "maintenance_serial": request.get("serial"), "maintenance_image_id": request.get("image_id"),
                      "steps": []}
            runtime.store.save(record)
            host.execute.audit_start(runtime, record, platform="fortios", table=KIND, op=action,
                                     plan_sha256=digest, request_sha256=request_sha,
                                     reason_characters=len(request["reason"]),
                                     user_request_characters=len(request["user_request"]),
                                     commands=len(record["plan"]["commands"]))
        return _execute(host, runtime, accesses, record)


CAPABILITY = Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, KIND, handler=run)
