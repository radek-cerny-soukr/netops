"""Private running/startup backups of Fabric Engine configuration text."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from netops.redaction import redact
from netops_core import fabric_engine as fe, fabric_engine_config as config, fabric_engine_ssh, hostkey, session, ssh
from netops_core.sftp import FABRIC_ENGINE_CONFIG_PATH, SftpError, read_fabric_engine_configuration

from . import backup, exec_fabric_engine
from .errors import Rejected

MAGIC = b"NETOPS-FABRIC-ENGINE-BACKUP\x00\x01"
RUNNING_COMMAND = "show running-config | no-more"
BOOT_CHOICE_COMMAND = "show boot config choice"
MAX_BYTES = ssh.CAPTURE_MAX_BYTES
MAX_HEADER = 16 * 1024
_UNCAPTURED = ("auxiliary_files",)
_BOOT_CHOICE = re.compile(r'choice (primary|secondary) (config-file|backup-config-file) "([^"]+)"')
_HEADER = re.compile(r"(?im)^[ \t]*(?:config|configure) terminal[ \t\r]*$")
_END = re.compile(r"(?m)^[ \t]*end[ \t\r]*$")
_CONTROL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)")
_SECTION = re.compile(r"# [A-Z][A-Z0-9 /_-]* CONFIGURATION")
_SENSITIVE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:aaa|auth(?:entication)?|certificates?|communities|community|credential|"
    r"enc|encrypted|key(?:-?string)?|local(?:ized)?-?key|passwd|passphrase|password|"
    r"passwords|pre-?shared-?key|private|priv(?:acy)?|psk|radius|radsec|secret|snmp-server|"
    r"tacacs\+?|token|username|usm)(?:$|[^a-z0-9])"
)


@dataclass(frozen=True)
class Configuration:
    origin: str
    data: bytes = field(repr=False)
    parsed: config.Snapshot = field(repr=False)

    def metadata(self):
        return backup._metrics(self.data)


@dataclass(frozen=True)
class Snapshot:
    endpoint: str
    pin: str
    identity: fe.Identity
    captured_at: str
    choices: tuple[tuple[str, str, str], ...]
    running: Configuration | None
    startup: Configuration | None
    issues: tuple[str, ...]
    timer_pending: bool | None

    @property
    def startup_path(self):
        return next((path for image, choice, path in self.choices
                     if image == "primary" and choice == "config-file"), None)

    @property
    def configurations_complete(self):
        return bool(self.running and self.startup and self.identity.build and not self.issues)

    def metadata(self):
        components = {"running": None if self.running is None else self.running.metadata(),
                      "startup": None if self.startup is None else self.startup.metadata()}
        return {
            "platform": fe.PLATFORM, "endpoint": self.endpoint, "ssh_sha256": self.pin,
            "model": self.identity.model, "version": self.identity.version, "build": self.identity.build,
            "captured_at": self.captured_at, "boot_config_choices": self.choices,
            "components": components, "configurations_complete": self.configurations_complete,
            "device_complete": False, "device_result": "partial", "issues": self.issues,
            "uncaptured": _UNCAPTURED, "timer_pending": self.timer_pending,
        }


def accept_configuration(data, origin):
    """Check capture boundaries and retain the original bytes for private storage."""
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_BYTES or _CONTROL.search(data):
        raise backup._reject("backup_incomplete", "Fabric Engine configuration capture is invalid")
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        raise backup._reject("backup_incomplete", "Fabric Engine configuration is not UTF-8") from None
    parsed = config.parse_config(text, origin=origin)
    if (not parsed.complete or not parsed.entries or len(_HEADER.findall(text)) != 1
            or len(_END.findall(text)) != 1):
        raise backup._reject("backup_incomplete", "Fabric Engine configuration capture is incomplete")
    return Configuration(origin, data, parsed)


def _identity(device):
    try:
        pinned = hostkey.pinned_line(device.address, device.port, device.host_key_fingerprint, device.host_key)
    except hostkey.HostKeyError:
        raise backup._reject("backup_identity_mismatch", "Could not verify the Fabric Engine SSH host key") from None
    return f"{device.address.lower()}:{device.port}", device.host_key_fingerprint, pinned


def read_startup(device, credential, path):
    """Read an explicitly selected intflash file using the same inventory pin as the ACLI session."""
    _, _, key = _identity(device)
    try:
        data = read_fabric_engine_configuration(
            device.address, device.port, credential, key, path, legacy_ssh=device.legacy_ssh
        )
    except SftpError:
        raise backup._reject("backup_startup_transfer_failed", "Fabric Engine pinned SFTP read failed") from None
    return accept_configuration(data, "startup")


def _boot_choices(data):
    """Read the named choices from the captured ACLI table, without choosing an alternate image."""
    fields = {}
    for raw in data.decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line.startswith("choice "):
            continue
        match = _BOOT_CHOICE.fullmatch(line)
        if match is None or match.group(1, 2) in fields:
            return ()
        if not FABRIC_ENGINE_CONFIG_PATH.fullmatch(match[3]):
            return ()
        fields[match.group(1, 2)] = match[3]
    if ("primary", "config-file") not in fields:
        return ()
    return tuple(sorted((image, choice, path) for (image, choice), path in fields.items()))


def _read(shell, command, name, issues):
    try:
        result = shell.run(command)
    except session.SessionError as error:
        issues.append(f"{name}_{error.code}")
        return None
    if result.rc or not result.complete:
        issues.append(f"{name}_{'refused' if result.refusal else 'incomplete'}")
        return None
    return result.stdout


def _timer_pending(software):
    if software is not None:
        try:
            return exec_fabric_engine.countdown(software.decode("utf-8")) is not None
        except (Rejected, UnicodeDecodeError):
            pass
    return None


def capture(device, credential, *, session_factory=fabric_engine_ssh.open_session, startup_reader=read_startup):
    """Capture the running text and selected primary startup file with explicit per-source status."""
    endpoint, pin, _ = _identity(device)
    issues = []
    running = startup = identity = timer = None
    choices = ()
    try:
        with session_factory(device, credential) as shell:
            if shell.enable().mode != "privileged_exec":
                raise backup._reject("backup_privilege_unverified", "Fabric Engine requires Privileged EXEC")
            info = _read(shell, fe.SYS_INFO, "identity", issues)
            soft = _read(shell, fe.SOFTWARE, "software", issues)
            identity = fe.identity(info, soft)
            if identity is None:
                raise backup._reject("backup_identity_unavailable", "Fabric Engine device identity is unavailable")
            if identity.build is None:
                issues.append("build_unverified")
            timer = _timer_pending(soft)

            boot = _read(shell, BOOT_CHOICE_COMMAND, "boot_choice", issues)
            if boot is not None:
                choices = _boot_choices(boot)
                if not choices:
                    issues.append("boot_choice_unverified")
            body = _read(shell, RUNNING_COMMAND, "running", issues)
            if body is not None:
                try:
                    running = accept_configuration(body, "running")
                except Rejected:
                    issues.append("running_incomplete")
            if choices:
                primary = next(path for image, choice, path in choices
                               if image == "primary" and choice == "config-file")
                try:
                    startup = startup_reader(device, credential, primary)
                except Rejected as error:
                    issues.append(error.reason_codes[0])
                if startup is not None:
                    again = _read(shell, BOOT_CHOICE_COMMAND, "boot_choice_recheck", issues)
                    if again is None or _boot_choices(again) != choices:
                        startup = None
                        issues.append("startup_choice_unverified")
            final_timer = _timer_pending(_read(shell, fe.SOFTWARE, "software_recheck", []))
            if timer is True or final_timer is True:
                timer = True
            elif timer is not False or final_timer is not False:
                timer = None
    except session.SessionError as error:
        if identity is None:
            raise backup._reject("backup_" + error.code, "Fabric Engine ACLI session failed") from None
        issues.append("session_" + error.code)
    if not running and not startup:
        raise backup._reject("backup_incomplete", "Neither Fabric Engine configuration could be verified")
    return Snapshot(endpoint, pin, identity, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    choices, running, startup, tuple(issues), timer)


def redact_configuration(configuration):
    """Produce a readable preview. Unrecognized syntax and credential lines stay in the sealed archive."""
    unknown = {entry.line for entry in configuration.parsed.unparsed}
    lines = []
    private_block = False
    for number, raw in enumerate(configuration.data.decode("utf-8").split("\n"), 1):
        line = raw.removesuffix("\r")
        stripped = line.strip()
        if "-----BEGIN " in stripped:
            private_block = True
        if private_block:
            lines.append("[REDACTED]")
            if "-----END " in stripped:
                private_block = False
        elif (number in unknown or _SENSITIVE.search(stripped)
              or stripped.startswith(("#", "!")) and not _SECTION.fullmatch(stripped)):
            lines.append("[REDACTED]")
        else:
            lines.append(redact(line)[0])
    return lines


def _archive(snapshot):
    metadata = json.dumps(snapshot.metadata(), sort_keys=True, ensure_ascii=True).encode("ascii")
    if len(metadata) > MAX_HEADER:
        raise backup._reject("backup_incomplete", "Fabric Engine backup metadata exceeds its size limit")
    running = snapshot.running.data if snapshot.running else b""
    startup = snapshot.startup.data if snapshot.startup else b""
    return metadata + b"\n" + running + startup


def _load(source, key):
    backup._backup_destination(source.parent)
    data = backup._read_backup(source, key, magic=MAGIC, maximum=2 * MAX_BYTES + MAX_HEADER + 1)
    header, separator, body = data.partition(b"\n")
    try:
        if not separator or len(header) > MAX_HEADER:
            raise ValueError()
        stored = json.loads(header)
        identity = fe.Identity(stored["model"], stored["version"], stored["build"])
        configs = []
        for origin in ("running", "startup"):
            part = stored["components"][origin]
            if part is None:
                configs.append(None)
                continue
            size = part["bytes"]
            if type(size) is not int or not 0 < size <= len(body):
                raise ValueError()
            value = accept_configuration(body[:size], origin)
            if value.metadata() != part:
                raise ValueError()
            configs.append(value)
            body = body[size:]
        if body or not any(configs):
            raise ValueError()
        snapshot = Snapshot(stored["endpoint"], stored["ssh_sha256"], identity, stored["captured_at"],
                            tuple(tuple(row) for row in stored["boot_config_choices"]), *configs,
                            tuple(stored["issues"]), stored["timer_pending"])
        if _archive(snapshot) != data:
            raise ValueError()
    except (AttributeError, IndexError, KeyError, TypeError, UnicodeError, ValueError, Rejected):
        raise backup._reject("backup_invalid", "Fabric Engine backup metadata or integrity is invalid") from None
    return snapshot


def load(source):
    """Open an authenticated private archive for inspection or restore planning."""
    return _load(source, backup._key())


def inspect(source):
    snapshot = load(source)
    return {**snapshot.metadata(), "configuration": {
        origin: redact_configuration(value) if value else None
        for origin, value in (("running", snapshot.running), ("startup", snapshot.startup))
    }}


def run(device, credential, directory, keep, *, collect=capture):
    """Perform the read-only capture and atomically store an authenticated encrypted archive."""
    if type(keep) is not int or not 1 <= keep <= 365:
        raise backup._reject("backup_request_invalid", "Fabric Engine backup retention is outside its supported range")
    destination = backup._backup_destination(directory)
    key = backup._key()
    snapshot = collect(device, credential)
    if backup._backup_destination(directory) != destination:
        raise backup._reject("backup_destination_unsafe", "Fabric Engine backup destination changed")
    target = sha256(f"{snapshot.endpoint}/{snapshot.pin}/{snapshot.startup_path}".encode()).hexdigest()[:32]
    # Incomplete captures never replace a fully captured pair in retention.
    prefix = f"fabric-engine-{target}-{'config' if snapshot.configurations_complete else 'partial'}"
    name, retention_ok, _, sealed = backup._save(destination, prefix, _archive(snapshot), keep, key,
                                                 magic=MAGIC, verify_readback=True)
    return {"result": "confirmed" if snapshot.configurations_complete else "partial",
            "artifact": name, "retention_ok": retention_ok,
            "archive": backup._metrics(sealed), "firmware_support": snapshot.identity.firmware_support(),
            **snapshot.metadata()}
