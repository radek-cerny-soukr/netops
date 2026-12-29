"""Cisco boot selection, bounded NX-OS features and image upgrade preflight."""
from __future__ import annotations

import hashlib
import re

from netops_core.api import Rejected

from . import cisco_restore

BOOT = "cisco-boot"
FEATURE = "nxos-feature"
UPGRADE = "cisco-upgrade"
OP = "upgrade"
TABLES = (BOOT, FEATURE)
IMAGE = r"(?:flash:|flash0:|bootflash:|unix:)/?[A-Za-z0-9][A-Za-z0-9._-]{0,110}\.bin"
LOCAL_BOOT_FILE = r"(?:flash:|flash0:|bootflash:|unix:)/?[A-Za-z0-9][A-Za-z0-9._-]{0,114}"
# These controls leave the Admin scheduler, SSH, routing and management VLAN alone.
FEATURES = {"lldp": "lldp", "scp-server": "scpServer", "sftp-server": "sftpServer"}
BOOT_FIELDS = r"(?im)^(?:BOOT (?:path-list|variable)|NXOS variable|System image file is)\b"
BOOT_CONFIG = "show running-config | include ^boot system"
IMPACT_HEADER = re.compile(r"Module\s+bootable\s+Impact\s+Install-type\s+Reason", re.I)
IMPACT_ROW = re.compile(r"([0-9]+)\s+yes\s+(disruptive|non-disruptive|nondisruptive)\s+[a-z][a-z-]*(?:\s+.*)?", re.I)
IMPACT_FOOTER = "images will be upgraded according to following table:"
INSTALL_STATUS = "show install all status"
INSTALL_BUSY = re.compile(r"^[ \t]*(?:there is an? on[- ]?going installation|"
                          r"(?:an? )?install(?:ation)?(?: operation)? is (?:already )?in progress)\b", re.I | re.M)
INSTALL_IDLE = re.compile(r"(?:no installation has taken place since the last reboot|"
                          r"no install(?:ation)?(?: all)?(?: operation)? (?:is )?in progress|"
                          r"there is no (?:active|on[- ]?going) installation)\.?", re.I)


def scope(platform, snapshot, table, key):
    from ..plan.cisco_routing import Row, Scope, flag, paths, row

    if table == FEATURE:
        feature = "feature " + key
        return Scope((flag((), feature, "enabled"),), (), implicit=True)
    if platform == "nxos":
        boot = row((), "boot nxos", "image", IMAGE)
    else:
        stem = "boot system"
        existing = any(len(path) == 1 and re.fullmatch(rf"{stem} flash {IMAGE}", path[0]) for path in paths(snapshot))
        form = stem + " flash" if existing else stem
        boot = Row((), re.escape(stem), rf"{form} ({IMAGE})", form + " {image}", ("image",),
                   "no boot system", replaces=False)
    return Scope((boot,), (), implicit=True)


def affected(platform, snapshot, table, key, before, after):
    return set()


def validate(platform, snapshot, table, key, before, after):
    from ..plan.cisco_routing import paths

    if table == BOOT:
        if platform == "nxos" and not (after or {}).get("image", "").startswith("bootflash:"):
            raise cisco_restore.refused("select one local boot image", "cisco_boot_scope")
        # Undo from a previously unset boot variable is supported by removal on IOS only.
        return
    if key not in FEATURES:
        raise cisco_restore.refused("the NX-OS feature is outside the supported allowlist", "cisco_feature_scope")
    if key == "lldp" and not after.get("enabled") and any(
            re.match(r"(?:no )?lldp(?: |$)", path[-1]) for path in paths(snapshot)):
        raise cisco_restore.refused("remove explicit LLDP configuration before disabling the feature",
                                   "cisco_feature_in_use")


def check_protected(platform, snapshot, table, key, before, after, protected, impact):
    if impact != key:
        raise cisco_restore.refused("endpoint_impact must name the boot selection or feature", "endpoint_impact_required")


def _feature_state(access, key):
    from ..plan import nxos

    text = cisco_restore.read(access, "show feature")
    if "Feature Name" not in text or (state := nxos.feature_state(text, FEATURES[key])) is None:
        raise cisco_restore.refused("NX-OS did not report the feature state", "cisco_read_unreadable")
    return state


def _image_file(access, platform, image):
    filesystem, name = image.split(":", 1)
    name = name.lstrip("/")
    # Read the parent so a directory listing cannot substitute one of its children for the image.
    output = cisco_restore.read(access, f"dir {filesystem}:")
    if platform == "nxos":
        # NX-OS directory entries carry a trailing slash.
        entry = r"\s*\d+\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s+"
    else:
        # Match the dated and undated listing formats up to the start of the filename.
        entry = (r"\s*\d+\s+-[r-][w-][x-]\s+\d+\s+"
                 r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}"
                 r"(?:\s+\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{2}:\d{2})?)?|<no date>)\s+")
    if not any(re.fullmatch(entry + re.escape(name) + r"\s*", line) for line in output.splitlines()):
        raise cisco_restore.refused("the selected image is not a regular local file", "cisco_image_missing")


def live_checks(access, device, plan, *, observe=False):
    key, table = plan["key"], plan["table"]
    if table == FEATURE:
        state = _feature_state(access, key)
        if observe:
            return {"enabled": "enabled"} if state == "enabled" else {}
        expected = "enabled" if plan["predicted"]["before"].get("enabled") else "disabled"
        if state != expected:
            raise cisco_restore.refused("configured and operational NX-OS feature state differ", "cisco_read_unreadable")
        return ["NX-OS feature state agrees with running configuration"]
    if not observe and (image := plan["predicted"]["after"].get("image")):
        _image_file(access, device.platform, image)
        return ["The selected local file is present. Use the upgrade preflight to verify its checksum."]
    return None if observe else []


def upgrade_request(platform, request):
    length = 64 if platform == "nxos" else 128
    checksum = request.changes.get("checksum")
    fields = {"checksum", "console"}
    if platform == "nxos" and request.changes.get("impact-check") == "run":
        fields.add("impact-check")
    if (request.op != OP or request.table != UPGRADE or not re.fullmatch(IMAGE, request.key)
            or (platform == "nxos" and not request.key.startswith("bootflash:"))
            or set(request.changes) != fields
            or not isinstance(checksum, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", checksum)
            or request.changes.get("console") != "verified" or request.endpoint_impact != request.key):
        raise cisco_restore.refused(
            f"upgrade preview requires a local image, a {length}-hex-digit vendor checksum, console=verified and "
            "endpoint_impact. Only NX-OS accepts the optional impact-check=run.",
            "cisco_upgrade_scope")
    return checksum


def _bundle_commands(boot_command, image):
    return ["configure terminal", "no boot system", f"{boot_command} {image}", "end",
            BOOT_CONFIG, "write memory", "reload"]


def _bundle_selector(platform, running, firmware, boot):
    from ..plan import ios
    from ..plan.cisco_routing import paths

    def reject():
        raise cisco_restore.refused("IOS bundle upgrade requires an empty boot list or one matching local selector",
                                    "cisco_boot_scope")

    snapshot = ios.load(running, firmware)
    selectors = [path[0] for path in paths(snapshot) if len(path) == 1 and path[0].startswith("boot system")]
    if len(selectors) > 1:
        reject()
    current = re.fullmatch(rf"(boot system(?: flash)?) ({LOCAL_BOOT_FILE})", selectors[0]) if selectors else None
    if selectors and current is None:
        reject()
    if platform == "iosxe":
        boot = re.split(r"(?im)^Boot Variables on next reload:\s*$", boot, maxsplit=1)[-1]
    fields = re.findall(r"(?im)^[ \t]*BOOT (?:path-list|variable)(?:[ \t]*[:=][ \t]*(.*)|[ \t]+does not exist)[ \t]*$", boot)
    if len(fields) != 1:
        reject()
    reported = fields[0].strip()
    if current is None and not reported:
        return "boot system"
    match = re.fullmatch(rf"({LOCAL_BOOT_FILE})(?:,\d+)?;?", reported)

    def local_path(value):
        filesystem, filename = value.split(":", 1)
        return filesystem, filename.lstrip("/")

    if current is None or match is None or local_path(current[2]) != local_path(match[1]):
        reject()
    return current[1]


def _nxos_impact(output):
    def reject():
        raise cisco_restore.refused("NX-OS did not show a compatible, bootable image on all listed modules",
                                    "cisco_upgrade_impact_unverified")

    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if re.search(r"incompatible|not compatible|pre-upgrade check failed|--\s*FAIL(?:ED|URE)?\b", output, re.I):
        reject()
    headers = [i for i, line in enumerate(lines) if IMPACT_HEADER.fullmatch(line)]
    footers = [i for i, line in enumerate(lines) if line.casefold() == IMPACT_FOOTER]
    if len(headers) != 1 or len(footers) != 1 or footers[0] <= headers[0] + 1:
        raise cisco_restore.refused("NX-OS did not return a complete impact table", "cisco_read_unreadable")
    table = lines[headers[0] + 1:footers[0]]
    if not re.fullmatch(r"-+(?:\s+-+){4}", table[0]):
        raise cisco_restore.refused("NX-OS did not return a complete impact table", "cisco_read_unreadable")
    modules = {}
    for line in table[1:]:
        row = IMPACT_ROW.fullmatch(line)
        if not row or int(row[1]) in modules:
            reject()
        modules[int(row[1])] = row[2].lower()
    if not modules:
        reject()
    return ("disruptive" if "disruptive" in modules.values() else "non-disruptive"), len(modules)


def _nxos_installer_busy(access):
    output = cisco_restore.read(access, INSTALL_STATUS)
    if INSTALL_BUSY.search(output):
        return True
    if INSTALL_IDLE.fullmatch(output.strip()):
        return False
    raise cisco_restore.refused("NX-OS installer status did not establish that the installer is idle. "
                                "Check show install all status at the console.", "cisco_read_unreadable")


def _run_nxos_impact(access, image):
    recovery = ("Wait for the current operation to finish and check show install all status. "
                "If it remains stuck, contact Cisco TAC and arrange a maintenance-window reload if needed.")
    if _nxos_installer_busy(access):
        raise cisco_restore.refused("NX-OS reports an active installer operation. " + recovery, "cisco_installer_busy")
    try:
        output = cisco_restore.read(access, "show install all impact nxos " + image)
    except Rejected as exc:
        if "cisco_read_timeout" not in exc.reason_codes:
            raise
        try:
            busy = _nxos_installer_busy(access)
        except Rejected:
            advice = "Installer status could not be verified. Check show install all status at the console before retrying."
        else:
            advice = ("NX-OS still reports an active installer operation. " + recovery if busy else
                      "NX-OS reports the installer is now idle. Review show install log and verify image compatibility "
                      "before continuing.")
        raise cisco_restore.refused("NX-OS impact check timed out. " + advice, "cisco_installer_busy") from None
    return _nxos_impact(output)


def upgrade_plan(access, device, request, running, firmware):
    image = request.key
    checksum = upgrade_request(device.platform, request)
    _image_file(access, device.platform, image)
    nexus = device.platform == "nxos"
    read = cisco_restore.read
    identity = read(access, "show version")
    try:
        boot = read(access, "show boot")
    except Rejected as exc:
        if nexus or "cisco_read_unreadable" not in exc.reason_codes:
            raise
        boot = read(access, "show bootvar")
    if not re.search(BOOT_FIELDS, boot):
        raise cisco_restore.refused("Cisco boot state is incomplete", "cisco_read_unreadable")
    command = f"show file {image} sha256sum" if nexus else f"verify /sha512 {image}"
    actual = read(access, command)
    hashes = re.findall(rf"(?i)(?<![0-9a-f])[0-9a-f]{{{len(checksum)}}}(?![0-9a-f])", actual)
    if not hashes or {value.lower() for value in hashes} != {checksum}:
        raise cisco_restore.refused("the image checksum differs from the published checksum", "cisco_image_checksum_mismatch")
    checks = ["The selected local image matches the vendor checksum.",
              "The operator confirmed the console recovery path. Review supported upgrade hops and maintain a known-good boot image."]
    before = {"image_checksum": checksum, "boot_state_sha256": hashlib.sha256(boot.encode()).hexdigest()}
    if nexus:
        if request.changes.get("impact-check") == "run":
            before["impact"], count = _run_nxos_impact(access, image)
            checks.append(f"NX-OS reports {before['impact']} installation across {count} module(s).")
        else:
            checks.append("Verify image compatibility for this model and release before installing.")
        commands = ["install all nxos " + image]
    else:
        try:
            license_state = read(access, "show license summary")
        except Rejected as exc:
            if "cisco_read_unreadable" not in exc.reason_codes:
                raise
            license_state = read(access, "show license")
        if not re.search(r"(?i)\blicen[cs][eia]", license_state):
            raise cisco_restore.refused("the device license state is unreadable", "cisco_read_unreadable")
        before["license_state_sha256"] = hashlib.sha256(license_state.encode()).hexdigest()
        checks.append("IOS license status was read. Verify the target image against the model, license and release notes.")
        install_mode = (device.platform == "iosxe"
                        and re.search(r'(?im)^System image file is "[^"\n]*packages\.conf"$', identity))
        if install_mode:
            commands = [f"install add file {image} activate commit"]
        else:
            selector = _bundle_selector(device.platform, running, firmware, boot)
            commands = _bundle_commands(selector, image)
            checks.append(f"Run the boot selector steps separately. Continue to write memory and reload only if the "
                          f"running boot list contains exactly one line: {selector} {image}.")
    return before, before, checks, commands


def valid_upgrade_plan(plan):
    image, platform = plan["key"], plan["platform"]
    if (plan["table"] != UPGRADE or plan["inverse"] or plan["safeguard_id"] is not None
            or not re.fullmatch(IMAGE, image) or plan.get("endpoint_impact") != image):
        return False
    if platform == "nxos":
        return image.startswith("bootflash:") and plan["commands"] == ["install all nxos " + image]
    if platform not in ("ios", "iosxe"):
        return False
    return (any(plan["commands"] == _bundle_commands(selector, image) for selector in ("boot system", "boot system flash"))
            or platform == "iosxe" and plan["commands"] == [f"install add file {image} activate commit"])
