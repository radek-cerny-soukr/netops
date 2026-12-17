"""FortiADC reboot verification and read-only firmware upgrade planning."""
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from hashlib import sha256
import json
import re
import time

from netops_core.api import AccessError, AuditSessionLost, Rejected
from netops_core.inputs import InputError, read_regular
from ..plan import fortiadc, fortiadc_plan

REBOOT = "reboot"
FIRMWARE = "firmware-upgrade"
TABLES = frozenset((REBOOT, FIRMWARE))
REBOOT_COMMAND = "execute reboot"
STATUS = "get system status"
DISK = "diagnose hardware get sysinfo df"
PROOF_SECONDS = 900


def refuse(text, code):
    return Rejected([text], reason_codes=[code])


@dataclass(frozen=True)
class MaintenanceAction:
    table: str
    key: str
    image: dict | None = None

    @property
    def commands(self):
        return [REBOOT_COMMAND] if self.table == REBOOT else []


def target(request, device):
    if device.protected_device:
        raise refuse("FortiADC is protected against device-wide maintenance", "clear_protected_target")
    if request.key != device.name or request.endpoint_impact != request.key:
        raise refuse("key and endpoint_impact must name the FortiADC inventory device", "endpoint_impact_required")
    if not getattr(device, "fortiadc_maintenance", None):
        raise refuse("configure a FortiADC backup and console verification for maintenance", "opt_in_required")
    if request.table == REBOOT:
        if request.changes:
            raise refuse("FortiADC reboot requires empty changes", "clear_invalid_target")
        return MaintenanceAction(request.table, request.key)
    if not device.fortiadc_maintenance.get("firmware_planning"):
        raise refuse("FortiADC firmware planning requires explicit device opt-in", "opt_in_required")
    data = request.changes
    if (set(data) != {"target-version", "image-sha256", "image-size-bytes", "upgrade-path-verified"}
            or data["upgrade-path-verified"] != "yes"
            or not isinstance(data["target-version"], str) or not fortiadc_plan.FIRMWARE.fullmatch(data["target-version"])
            or not isinstance(data["image-sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", data["image-sha256"])
            or type(data["image-size-bytes"]) is not int or data["image-size-bytes"] <= 0):
        raise refuse("supply the approved next firmware version, image SHA-256, byte size and verified upgrade path",
                     "clear_invalid_target")
    return MaintenanceAction(request.table, request.key, dict(data))


def _field(text, pattern):
    values = re.findall(pattern, text, re.MULTILINE)
    if len(values) != 1:
        raise ValueError("missing or ambiguous FortiADC status field")
    return values[0]


def identity(text):
    text = "\n".join(fortiadc.clear_body(text, STATUS))
    try:
        firmware = fortiadc_plan.firmware_of(text)
    except Rejected:
        raise ValueError("unrecognized FortiADC firmware") from None
    serial = _field(text, r"^Serial-Number:[ \t]+([A-Z0-9]{8,32})$")
    reboot = _field(text, r"^Last Reboot:[ \t]+(.+)$")
    # The CLI prints a zone abbreviation. The comparison is bound to the same chassis and zone.
    match = re.fullmatch(
        r"([A-Za-z]{3} +[A-Za-z]{3} +\d{1,2} +\d\d:\d\d:\d\d) ([A-Za-z0-9+:-]+) (\d{4})", reboot
    )
    if match is None:
        raise ValueError("unrecognized FortiADC reboot time")
    clock, zone, year = match.groups()
    stamp = datetime.strptime(" ".join((clock, year)), "%a %b %d %H:%M:%S %Y")
    return {"firmware": firmware, "identity_sha256": sha256(serial.encode("ascii")).hexdigest(),
            "last_reboot": stamp.isoformat(timespec="seconds"), "zone": zone}


def _free_bytes(value):
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", value)
    if match is None:
        raise ValueError("invalid FortiADC disk value")
    return int(Decimal(match[1]) * 1024 ** (" KMGT".index(match[2]) if match[2] else 0))


def _capacity(text):
    rows = fortiadc.clear_body(text, DISK)
    if not rows or rows[0].split() != ["Filesystem", "Size", "Used", "Available", "Use%", "Mounted", "on"]:
        raise ValueError("missing FortiADC disk heading")
    values = {}
    for row in rows[1:]:
        columns = row.split()
        if len(columns) != 6:
            raise ValueError("incomplete FortiADC disk row")
        mount = columns[-1]
        if mount in ("/", "/data"):
            if mount in values:
                raise ValueError("duplicate FortiADC system filesystem")
            values[mount] = _free_bytes(columns[3])
    if set(values) != {"/", "/data"}:
        raise ValueError("missing FortiADC system filesystem")
    return values


def _private(status):
    if status.st_mode & 0o077:
        raise InputError("untrusted recovery evidence permissions")


def recovery_evidence(device, *, now=None):
    paths = device.fortiadc_maintenance
    try:
        backup = read_regular(paths["backup_file"], 64 * 1024 * 1024, follow=False, judge=_private)
        if not backup:
            raise InputError("empty backup")
    except (OSError, InputError):
        raise refuse("the FortiADC configuration backup is missing, empty or unreadable",
                     "fortiadc_backup_unverified") from None
    digest = sha256(backup).hexdigest()
    try:
        proof = json.loads(read_regular(paths["console_check_file"], 4096, follow=False, judge=_private))
        if (not isinstance(proof, dict) or set(proof) != {"device", "backup_sha256", "verified_at"}
                or proof["device"] != device.name or proof["backup_sha256"] != digest
                or type(proof["verified_at"]) is not int
                or not 0 <= (time.time() if now is None else now) - proof["verified_at"] <= PROOF_SECONDS):
            raise ValueError("unverified console")
    except (OSError, InputError, ValueError):
        raise refuse("the current independent FortiADC console verification is missing or expired",
                     "fortiadc_console_unverified") from None
    return {"backup_sha256": digest, "console_verified_at": proof["verified_at"]}


def licensed_identity(status):
    before = identity(status)
    if not re.search(r"(?m)^VM Registration:[ \t]+Valid: License has been successfully authenticated", status):
        raise refuse("FortiADC did not report a valid VM license", "fortiadc_license_unverified")
    return before


def observe(access, device, action):
    read = access.query
    evidence = recovery_evidence(device)
    try:
        before = licensed_identity(read(STATUS))
        if fortiadc.read_ha(access)[0] != "standalone":
            raise refuse("FortiADC maintenance requires a standalone device", "fortiadc_maintenance_requires_standalone")
        free = _capacity(read(DISK))
    except AuditSessionLost:
        raise
    except (AccessError, OSError, ValueError) as exc:
        if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
            raise refuse("FortiADC maintenance read timed out", "fortiadc_action_read_timeout") from None
        raise refuse("FortiADC version, reboot time or disk capacity could not be verified",
                     "fortiadc_maintenance_unreadable") from None
    if min(free.values()) <= 0 or (action.image and free["/data"] < action.image["image-size-bytes"]):
        raise refuse("FortiADC reported insufficient free system disk space", "fortiadc_disk_insufficient")
    if action.image and tuple(map(int, re.findall(r"\d+", action.image["target-version"]))) <= tuple(
            map(int, re.findall(r"\d+", before["firmware"]))):
        raise refuse("the requested FortiADC version must be newer than the running firmware", "clear_invalid_target")
    return {**before, **evidence, "license_valid": True, "disk_space_verified": True}


def prediction(action, before):
    if action.image:
        return {**action.image, "execution": "manual"}
    return {"firmware": before["firmware"], "identity_sha256": before["identity_sha256"], "reboot_observed": True}


def restarted(before, after):
    return (all(before[key] == after[key] for key in ("firmware", "identity_sha256", "zone"))
            and after["last_reboot"] > before["last_reboot"])
