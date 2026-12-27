"""Plan and execute encrypted EOS configuration restores and boot-image maintenance.

The restore uses a timed configuration session and fresh access checks. Boot maintenance retains the original
image and verifies the reboot from two pinned SSH accounts. Both workflows keep configuration data in memory.

Syntax references: Arista EOS User Manual, Configuration Sessions and Switch Booting Commands.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re

from netops_core.api import Rejected
from netops_core import tested
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan import eos

# measured profile versions of Admin (cEOSLab on GNS3); a physical switch is reported, never assumed tested
TESTED_VERSIONS = [("cEOSLab", "4.36.1F")]
VIRTUAL_MODELS = ("cEOSLab", "vEOS-lab", "vEOS", "cEOS")
MODEL = re.compile(r"^Arista ([A-Za-z0-9][A-Za-z0-9_.+-]{0,63})\s*$", re.M)
IMAGE_LINE = re.compile(r"^Software image version: ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?[A-Z]{1,2})"
                        r"(?:-[A-Za-z0-9.]{1,64})?(?: \([A-Za-z][A-Za-z ]{0,31}\))?\s*$", re.M)
SWI = re.compile(r"EOS(?:64)?-[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?[A-Z]{1,2}\.swi")
BOOT_IMAGE = re.compile(r"^Software image: (?:flash:/?)(\S+)\s*$", re.M)
DIR_ROW = re.compile(r"^\s*-rw[x-]\s+([0-9]+)\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$")
VERIFY = re.compile(r"^verify /sha512 \(flash:/?(\S+)\) = ([0-9a-f]{128})\s*$", re.M)
SESSION_PREFIX = "netops-restore-"
TIMER = "00:10:00"
# statements that keep the management path of Admin: they must be the same in the backup and on the switch
MANAGEMENT_BLOCKS = re.compile(r"^(?:interface Management[0-9/]+|management (?:ssh|api .+)|vrf instance \S+|"
                               r"ip route vrf \S+ .+|ip route 0\.0\.0\.0/0 .+|aaa .+|no aaa .+|username .+|enable .+|"
                               r"ip name-server .+)$")


def refusal(message, code):
    return Rejected([message], reason_codes=[code])


def qualify(show_version: str) -> dict:
    """The model class and the support report of the switch for the Admin profiles."""
    models = MODEL.findall(show_version or "")
    images = IMAGE_LINE.findall(show_version or "")
    if len(models) != 1 or len(images) != 1:
        raise refusal("the switch did not report one Arista model and one software image version",
                      "eos_maintenance_identity_unreadable")
    model, version = models[0], images[0]
    virtual = model in VIRTUAL_MODELS
    support = tested.support("Arista EOS", version, TESTED_VERSIONS, model=model, function="Admin EOS profiles")
    notes = []
    if not virtual:
        notes.append("physical EOS switch: the Admin EOS profile measurements cover cEOSLab; "
                     "poe-port reads the PoE capability of the port live before a write (show poe interface N, "
                     "poe_not_capable without PoE); the DHCP snooping capability of the switch is not read before a "
                     "write")
    return {"model": model, "version": version, "class": "virtual" if virtual else "physical",
            "verified_on_hardware": False, "firmware_support": support, "notes": notes}


def _load(text):
    return eos.load(text, None)


def _statements(snapshot):
    """Top-level statements with their child lines, without the volatile header."""
    return {block.header: tuple(block.children) for block in snapshot.blocks}


def _management(snapshot):
    return {header: children for header, children in _statements(snapshot).items()
            if MANAGEMENT_BLOCKS.fullmatch(header)}


def _accounts(snapshot):
    return sorted({line.split()[1] for line in snapshot.lines if line.startswith("username ") and len(line.split()) > 1})


ROUTE = re.compile(r"^(?:ip|ipv6) route (?:vrf (\S+) )?(\S+)(.*)$")
ROUTING = re.compile(r"^(?:no )?(?:ip routing|ipv6 unicast-routing)(?: vrf (\S+))?(?: .*)?$")
ROUTER = re.compile(r"^router \S+")


def _path_refusal(why):
    return refusal("the management path of Admin is not proven unchanged by the backup (%s); the restore could cut "
                   "the management path" % why, "eos_restore_management_path")


def _addressing(snapshot, name):
    from .exec_eos import _interface_addressing

    return _interface_addressing(snapshot.interface_lines(name))


def _carriers(snapshot, vlan):
    """Interfaces whose switchport carries the VLAN (access, native, voice or trunk allowed list, default all) and the
    members of such a Port-Channel."""
    found = set()
    for name, block in snapshot.interfaces.items():
        if not name.startswith(("Ethernet", "Port-Channel")) or "no switchport" in snapshot.interface_lines(name):
            continue
        values = snapshot._entry("vlan-membership", name, block).attributes
        if values.get("mode", eos.DEFAULT_MODE) == eos.DEFAULT_MODE:
            carried = vlan in (values.get("access-vlan", eos.DEFAULT_VLAN), values.get("voice-vlan"))
        else:
            carried = vlan in (values.get("native-vlan", eos.DEFAULT_VLAN), values.get("access-vlan")) or \
                int(vlan) in eos.vlan_numbers(values.get("allowed-vlans", "all"))
        if carried:
            found.add(name)
    for name in list(found):
        found |= _channel_members(snapshot, name)
    return found


def _channel_members(snapshot, name):
    """The member ports (channel-group N) of Port-Channel N or of its subinterface; empty for any other interface."""
    match = re.fullmatch(r"Port-Channel([1-9][0-9]*)(?:\.[0-9]+)?", name)
    if match is None:
        return set()
    return {member for member in snapshot.interfaces
            if any(re.match(r"^channel-group %s " % match[1], line) for line in snapshot.interface_lines(member))}


def _path_headers(snapshot, holders, vrfs):
    """Statements of the management path in one configuration: the interfaces holding the Admin addresses, the
    interfaces that hold the next hop of a static route of their VRF, the VLAN and every carrying port of each SVI
    among them, the members of every Port-Channel among them (routed or carrying), the VRF instances, the static
    routes, the routing switches and every routing process."""
    interfaces = set(holders)
    headers = set()
    hops = set()
    for block in snapshot.blocks:
        header = block.header
        route = ROUTE.fullmatch(header)
        if route and (route[1] or "default") in vrfs:
            headers.add(header)
            for word in route[3].split():
                if word in snapshot.interfaces:
                    interfaces.add(word)
                elif re.fullmatch(r"[0-9A-Fa-f.:]*[.:][0-9A-Fa-f.:]*", word):
                    hops.add(word)
            continue
        routing = ROUTING.fullmatch(header)
        if (routing and (routing[1] or "default") in vrfs) or ROUTER.match(header):
            headers.add(header)
        elif header in {"vrf instance %s" % vrf for vrf in vrfs}:
            headers.add(header)
    for hop in hops:
        try:
            address = ipaddress.ip_address(hop)
        except ValueError:
            raise _path_refusal("next hop %s" % hop) from None
        for name in snapshot.interfaces:
            vrf, _configured, addresses = _addressing(snapshot, name)
            if vrf in vrfs and any(address.version == item.version and address in item.network for item in addresses):
                interfaces.add(name)
    for name in sorted(interfaces):
        if name.startswith("Vlan") and name[4:].isdecimal():
            vlan = name[4:]
            headers.update(block.header for block in snapshot.blocks
                           if eos.VLAN_HEADER.fullmatch(block.header)
                           and vlan in eos._vlan_list(block.header.split()[1]))
            try:
                interfaces |= _carriers(snapshot, vlan)
            except (Rejected, ValueError):
                raise _path_refusal("the ports of VLAN %s" % vlan) from None
    # a routed Port-Channel (holder or egress of a static route) forwards only through its members: their
    # channel-group lines belong to the path like the Port-Channel block itself
    for name in list(interfaces):
        interfaces |= _channel_members(snapshot, name)
    headers.update("interface %s" % name for name in interfaces)
    return headers


def _management_path(current, backup, targets):
    """Refuse unless the configuration of the actual management path of Admin is the same in the backup."""
    if not targets:
        raise _path_refusal("no management address of Admin was given")
    holders = {}
    for snapshot, label in ((current, "switch"), (backup, "backup")):
        found = {}
        for name in snapshot.interfaces:
            vrf, _configured, addresses = _addressing(snapshot, name)
            for address in addresses:
                if address.ip in targets:
                    found.setdefault(address.ip, set()).add((name, vrf))
        if set(found) != targets:
            raise _path_refusal("the %s holds not every management address %s on an interface"
                                % (label, ", ".join(sorted(map(str, targets)))))
        holders[label] = found
    if holders["switch"] != holders["backup"]:
        raise _path_refusal("the management addresses are on other interfaces or VRFs in the backup")
    names = {name for pairs in holders["switch"].values() for name, _vrf in pairs}
    vrfs = {vrf for pairs in holders["switch"].values() for _name, vrf in pairs}
    old, new = _statements(current), _statements(backup)
    headers = _path_headers(current, names, vrfs) | _path_headers(backup, names, vrfs)
    changed = {header for header in headers if old.get(header) != new.get(header)}
    if changed:
        interfaces = sorted(name for name in current.interfaces.keys() | backup.interfaces.keys()
                            if "interface " + name in changed)
        detail = " on " + ", ".join(interfaces) if interfaces else ""
        summary = "1 statement differs" if len(changed) == 1 else "%d statements differ" % len(changed)
        raise _path_refusal(summary + detail)
    return sorted(names), sorted(vrfs)


def _targets(addresses):
    found = set()
    for value in addresses or ():
        try:
            parsed = ipaddress.ip_address(str(value))
        except ValueError:
            raise _path_refusal("a management address is not an IP address") from None
        found.add(getattr(parsed, "ipv4_mapped", None) or parsed)
    return found


def restore_preflight(backup_text: str, metadata: dict, running_text: str, accounts, *, unsaved: bool,
                      management_addresses) -> dict:
    """Refuse a restore that would cut Admin off or that targets another switch; plan the session-based replace.

    backup_text is the unsealed configuration (backup_eos), metadata its archive header, running_text the current
    show running-config of the write account, accounts the expected account list of the device configuration,
    unsaved whether show running-config diffs is not empty and management_addresses the IP addresses through which
    Admin reaches the switch (writer and check address of the device configuration, resolved). The plan is ready only
    when the configuration of the actual management path (the interfaces holding these addresses, their VLAN and its
    ports, their VRF, static routes and routing processes) is the same in the backup; an unproven path refuses it."""
    if unsaved:
        raise refusal("the switch has unsaved changes; save or discard them before a restore (startup-config is the "
                      "return of last resort)", "eos_restore_unsaved")
    current = _load(running_text)
    if (metadata.get("model"), metadata.get("version")) != (current.model, current.firmware):
        raise refusal("the backup was taken on %s %s, the switch is %s %s" % (
            metadata.get("model"), metadata.get("version"), current.model, current.firmware),
            "eos_restore_identity_mismatch")
    text = backup_text if backup_text.startswith("! Command:") else eos.COMMAND_LINE + "\n" + backup_text
    backup = _load(text)
    if _accounts(backup) != sorted(accounts) or _accounts(current) != sorted(accounts):
        raise refusal("the backup holds other switch accounts than the device configuration; the restore would change "
                      "the account fingerprint or lock Admin out", "eos_restore_accounts_differ")
    if _management(backup) != _management(current):
        raise refusal("the backup changes the management interface, SSH, AAA, the management VRF or default routes; the "
                      "restore could cut the management path", "eos_restore_management_path")
    targets = _targets(management_addresses)
    interfaces, vrfs = _management_path(current, backup, targets)
    old, new = _statements(current), _statements(backup)
    changed = sorted(header for header in old.keys() | new.keys() if old.get(header) != new.get(header))
    digest = hashlib.sha256(backup_text.encode("utf-8")).hexdigest()
    session = SESSION_PREFIX + digest[:12]
    target = "flash:%s.cfg" % session
    addresses = ", ".join(sorted(map(str, targets)))
    return {
        "result": "ready", "backup_sha256": digest, "changed_statements": len(changed),
        "transfer": "copy the unsealed backup to %s over SCP with the write account (outside Admin)" % target,
        "commands": ["configure session %s" % session, "rollback clean-config", "copy %s session-config" % target,
                     "commit timer %s" % TIMER],
        # while the commit timer runs and before the confirmation: no confirmation and no save without both checks
        "verify_before_commit": [
            "readback: show running-config of the write account equals the backup %s (body without the header)"
            % digest[:12],
            "access: a new SSH login of the write account and of the check account to %s answers show version"
            % addresses,
        ],
        "confirm": ["configure session %s commit" % session],
        "return": ["configure session %s abort" % session],
        "after": ["write memory"],
        "order": ["transfer", "commands", "verify_before_commit", "confirm", "after"],
        "rule": "send confirm only after both verify_before_commit checks passed, and write memory only after confirm; "
                "a failed check or no answer sends return (or lets the commit timer return the configuration)",
        "checked": ["unsaved changes: none", "model and EOS version match the backup",
                    "switch accounts unchanged", "management interface, SSH, AAA, VRFs and default routes unchanged",
                    "management path unchanged: %s in VRF %s with its VLAN ports, static routes and routing"
                    % (", ".join(interfaces), ", ".join(vrfs))],
        "executed_by_admin": False,
    }


def _flash(dir_text):
    files = {}
    for line in (dir_text or "").splitlines():
        match = DIR_ROW.match(line)
        if match:
            files[match[2]] = int(match[1])
    if not files:
        raise refusal("the flash listing is not readable", "eos_maintenance_flash_unreadable")
    return files


def boot_plan(image: str, expected_sha512: str, *, boot_config: str, dir_flash: str, verify: str,
              unsaved: bool) -> dict:
    """Plan the boot image change and the planned reload after every precondition is shown."""
    if not SWI.fullmatch(image or ""):
        raise refusal("the image must be an EOS .swi file name on flash", "eos_maintenance_image_invalid")
    if not re.fullmatch(r"[0-9a-f]{128}", expected_sha512 or ""):
        raise refusal("the published SHA-512 of the image is required", "eos_maintenance_image_invalid")
    if unsaved:
        raise refusal("the switch has unsaved changes; a reload would lose them", "eos_restore_unsaved")
    found = BOOT_IMAGE.findall(boot_config or "")
    if len(found) != 1:
        raise refusal("show boot-config does not name one software image", "eos_maintenance_flash_unreadable")
    current = found[0]
    if current == image:
        raise refusal("the switch already boots %s" % image, "eos_maintenance_no_change")
    files = _flash(dir_flash)
    if image not in files:
        raise refusal("%s is not on flash; copy it first" % image, "eos_maintenance_image_missing")
    if current not in files:
        raise refusal("the current boot image %s is not on flash; there is no return image" % current,
                      "eos_maintenance_no_return_image")
    proofs = {name: digest for name, digest in VERIFY.findall(verify or "")}
    if proofs.get(image) != expected_sha512:
        raise refusal("verify /sha512 of %s does not match the published SHA-512" % image,
                      "eos_maintenance_image_checksum")
    return {
        "result": "ready", "image": image, "return_image": current,
        "commands": ["configure terminal", "boot system flash:%s" % image, "end", "write memory"],
        "inverse": ["configure terminal", "boot system flash:%s" % current, "end", "write memory"],
        "reload": ["reload now"],
        "checked": ["configuration saved", "%s on flash, SHA-512 verified" % image,
                    "return image %s kept on flash" % current],
        "requires": ["out-of-band console access during the reload", "a maintenance window naming the switch"],
        "executed_by_admin": False,
    }


BOOT_TABLE = "boot-image"
BOOT_KIND = "eos-boot-image"
BOOT_READ = "show boot-config"
FLASH_READ = "dir flash:"
VERSION_JSON = "show version | json"
RELOAD = "reload now"
BOOT_POLL_SECONDS = 5
BOOT_RETURN = "Use the out-of-band console to re-select and boot the retained image."
BOOT_READ_CODE = "eos_maintenance_readback_unverified"
BOOT_COMMANDS = ("configure terminal", "boot system flash:%s", "end")


def _boot_commands(image):
    return [BOOT_COMMANDS[0], BOOT_COMMANDS[1] % image, BOOT_COMMANDS[2]]


def config_body(text):
    """Compare the configuration across boot metadata and build changes."""
    snapshot = _load(text)
    return "\n".join(line for line in snapshot.lines
                     if line and not line.startswith((*eos.VOLATILE_HEADER, "! device:")))


def config_hash(text):
    return hashlib.sha256(config_body(text).encode("utf-8")).hexdigest()


def _boot_image(text):
    names = BOOT_IMAGE.findall(text)
    if len(names) != 1 or not SWI.fullmatch(names[0]):
        raise refusal("EOS did not report a bootable return image on flash", "eos_maintenance_no_return_image")
    return names[0]


def _read(access, command, *, check=False):
    from netops_core.api import AccessError

    query = access.check_query_status if check else access.query_status
    try:
        rc, text = query(command)
    except (AccessError, TimeoutError) as exc:
        code = ("eos_maintenance_read_timeout" if re.search(r"timed? out|timeout|within", str(exc), re.I)
                or isinstance(exc, TimeoutError) else BOOT_READ_CODE)
        raise refusal("an EOS maintenance read failed", code) from None
    if rc or eos.cli_error("\n" + text) is not None or "--More--" in text:
        raise refusal("an EOS maintenance read was refused or incomplete", BOOT_READ_CODE)
    return text


def _boot_identity(access, *, check=False):
    return version_identity(_read(access, VERSION_JSON, check=check))


def version_identity(text):
    import json
    from math import isfinite

    try:
        data = json.loads(text)
        model, serial, release, epoch = (data[key] for key in ("modelName", "serialNumber", "version", "bootupTimestamp"))
        if (not all(isinstance(value, str) and 0 < len(value) <= 128 for value in (model, serial, release))
                or type(epoch) not in (int, float) or not isfinite(epoch) or epoch <= 0):
            raise ValueError
    except (TypeError, KeyError, ValueError):
        raise refusal("EOS did not report its model, release and boot timestamp", BOOT_READ_CODE) from None
    switch_id = hashlib.sha256((model + "\0" + serial).encode()).hexdigest()
    return switch_id, eos.short_version(release), float(epoch)


def _two_logins(access):
    observed = _boot_identity(access)
    if _boot_identity(access, check=True) != observed:
        raise refusal("the two SSH accounts did not report the same EOS identity and boot",
                      BOOT_READ_CODE)
    return observed


def _sha512(access, image):
    proofs = VERIFY.findall(_read(access, "verify /sha512 flash:" + image))
    if len(proofs) != 1 or proofs[0][0] != image:
        raise refusal("EOS did not report the SHA-512 of the selected image", "eos_maintenance_image_checksum")
    return proofs[0][1]


def _quiet(access):
    from . import exec_eos

    data = exec_eos.sessions(access)
    if any(item["state"] in ("pending", "timer_active") for item in data["sessions"].values()):
        raise refusal("a configuration session is active", "foreign_config_session")
    if _read(access, exec_eos.QUERY_DIFFS).strip():
        raise refusal("EOS has unsaved changes; save or discard them before maintenance", "eos_restore_unsaved")
    return data


def _image_version(image):
    return image.split("-", 1)[1].removesuffix(".swi")


def prepare_boot(access, device, request, running):
    if (request.op != "update" or request.key != BOOT_TABLE
            or set(request.changes) != {"image", "sha512", "console-confirmed"}):
        raise refusal("boot-image update needs image, sha512 and console-confirmed", "eos_maintenance_image_invalid")
    if request.endpoint_impact != BOOT_TABLE or request.changes["console-confirmed"] != "yes":
        raise refusal("acknowledge the reload and confirm access to the out-of-band console",
                      "endpoint_impact_required")
    image, published = request.changes["image"], request.changes["sha512"]
    if (not isinstance(image, str) or not SWI.fullmatch(image)
            or not isinstance(published, str) or not re.fullmatch(r"[0-9a-f]{128}", published)):
        raise refusal("use a flash EOS image filename and its published lowercase SHA-512",
                      "eos_maintenance_image_invalid")
    _quiet(access)
    flash = _read(access, FLASH_READ)
    if not re.search(r"(?:^|\n)Directory of flash:/[ \t]*\r?\n", flash):
        raise refusal("the flash listing is not readable", "eos_maintenance_flash_unreadable")
    files = {match[2]: int(match[1]) for line in flash.splitlines() if (match := DIR_ROW.fullmatch(line))}
    if not files.get(image):
        raise refusal("the requested EOS image is missing from flash", "eos_maintenance_image_missing")
    old = _boot_image(_read(access, BOOT_READ))
    if old == image:
        raise refusal("EOS already selects the requested boot image", "eos_maintenance_no_change")
    if not files.get(old):
        raise refusal("the current boot image is missing from flash", "eos_maintenance_no_return_image")
    switch_id, version, epoch = _two_logins(access)
    if version != _image_version(old) or version != eos.firmware_of(running):
        raise refusal("the selected return image does not name the running EOS release",
                      "eos_maintenance_no_return_image")
    if _sha512(access, image) != published:
        raise refusal("the selected image does not match the published SHA-512", "eos_maintenance_image_checksum")
    before = {"image": old, "sha512": _sha512(access, old), "switch_id": switch_id, "boot_timestamp": epoch}
    after = {"image": image, "sha512": published}
    return _operation_plan(device, request, running, before, after, [*_boot_commands(image), RELOAD],
                           _boot_commands(old),
                           ["running and startup configuration agree", "both SSH accounts see the same EOS boot",
                            "target image checksum verified; the current image remains on flash"], BOOT_RETURN)


def _operation_plan(device, request, running, before, after, commands, inverse, prechecks, rollback):
    from netops_core import __version__
    from netops_core.plan_state import PLAN_FORMAT

    host = current_host(Role.ADMIN)

    version = eos.firmware_of(running)
    profile = host.profiles.find_profile("eos", request.table, version)
    digest = config_hash(running)
    plan = {
        "format": PLAN_FORMAT, "admin_version": __version__, "platform": "eos", "firmware": version,
        "firmware_support": host.profiles.firmware_support(profile, version), "table": request.table, "op": request.op,
        "key": request.key, "device": device.name, "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "reason_characters": len(request.reason),
        "user_request_characters": len(request.user_request), "snapshot_sha256": digest, "rest_sha256": digest,
        "commands": commands, "inverse": inverse, "predicted": {"before": before, "after": after},
        "prechecks": prechecks, "ignored_attributes": [], "inverse_identity_changes": [],
        "rollback_evidence": rollback, "safeguard_id": None,
        **({"endpoint_impact": request.endpoint_impact} if request.endpoint_impact else {}),
    }
    plan["plan_sha256"] = host.engine.plan_digest(plan)
    return plan


def validate_boot_plan(plan):
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    if (plan["platform"] == "eos" and plan["op"] == "update"
            and plan["key"] == plan.get("endpoint_impact") == BOOT_TABLE and plan["safeguard_id"] is None
            and isinstance(before, dict) and isinstance(after, dict)
            and set(before) == {"image", "sha512", "switch_id", "boot_timestamp"}
            and set(after) == {"image", "sha512"}
            and all(isinstance(side["image"], str) and SWI.fullmatch(side["image"])
                    and isinstance(side["sha512"], str) and re.fullmatch(r"[0-9a-f]{128}", side["sha512"])
                    for side in (before, after))
            and before["image"] != after["image"] and isinstance(before["switch_id"], str)
            and re.fullmatch(r"[0-9a-f]{64}", before["switch_id"])
            and type(before["boot_timestamp"]) in (int, float) and before["boot_timestamp"] > 0
            and plan["commands"] == [*_boot_commands(after["image"]), RELOAD]
            and plan["inverse"] == _boot_commands(before["image"])):
        return
    raise refusal("the journal does not contain a valid EOS boot operation", BOOT_READ_CODE)


def _current_boot(access, plan, *, side, rebooted):
    before = plan["predicted"]["before"]
    expected = plan["predicted"][side]
    device, version, stamp = _two_logins(access)
    return (device == before["switch_id"] and version == _image_version(
                (expected if rebooted else before)["image"])
            and (stamp > before["boot_timestamp"] if rebooted else stamp == before["boot_timestamp"])
            and _boot_image(_read(access, BOOT_READ)) == expected["image"]
            and config_hash(access.snapshot()) == plan["snapshot_sha256"])


def _boot_outcome(runtime, access, record, *, reload_sent):
    execute = current_host(Role.ADMIN).execute

    plan = record["plan"]
    failure = None
    if not reload_sent:
        try:
            if _current_boot(access, plan, side="after", rebooted=False):
                access.apply(plan["inverse"], execute.spec(record))
            if _current_boot(access, plan, side="before", rebooted=False):
                return execute.finish(runtime, record, "reverted", "the original boot image is selected")
        except Exception as exc:
            failure = type(exc).__name__
    else:
        device = runtime.config.devices.get(record["device"])
        if device is None:
            return execute.finish(runtime, record, "unknown", BOOT_RETURN, reason_code=BOOT_READ_CODE, block=True)
        wait_seconds = device.eos_boot_wait_seconds
        due = runtime.monotonic() + wait_seconds
        attempts = 1 + (wait_seconds + BOOT_POLL_SECONDS - 1) // BOOT_POLL_SECONDS
        for attempt in range(attempts):
            try:
                if _current_boot(access, plan, side="after", rebooted=True):
                    _quiet(access)
                    execute.step(runtime, record, "postcheck_passed")
                    return execute.finish(runtime, record, "confirmed")
            except Exception as exc:
                failure = type(exc).__name__
            remaining = due - runtime.monotonic()
            if remaining <= 0 or attempt == attempts - 1:
                break
            runtime.sleep(min(BOOT_POLL_SECONDS, remaining))
    if failure:
        execute.step(runtime, record, "boot_readback_failed", failure)
    return execute.finish(runtime, record, "unknown", BOOT_RETURN, reason_code=BOOT_READ_CODE, block=True)


def execute_boot(runtime, access, record):
    execute = current_host(Role.ADMIN).execute

    plan, spec = record["plan"], execute.spec(record)
    try:
        _quiet(access)
        if not _current_boot(access, plan, side="before", rebooted=False):
            raise refusal("EOS boot state changed since the approved plan", "plan_changed")
    except Rejected as exc:
        return execute.finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return execute.finish(runtime, record, "rejected", "EOS boot preflight is unreadable", reason_code=BOOT_READ_CODE)
    execute.step(runtime, record, "change_start")
    try:
        choice = plan["commands"][:-1]
        if (access.apply(choice, spec) != len(choice)
                or not _current_boot(access, plan, side="after", rebooted=False)):
            return _boot_outcome(runtime, access, record, reload_sent=False)
        _quiet(access)
    except Exception:
        return _boot_outcome(runtime, access, record, reload_sent=False)
    execute.step(runtime, record, "reload_started")
    try:
        access.apply([RELOAD], spec)
    except Exception:
        # A reboot may close the SSH channel before the command answers.
        pass
    return _boot_outcome(runtime, access, record, reload_sent=True)


def recover_boot(runtime, access, record):
    execute = current_host(Role.ADMIN).execute

    steps = {step["step"] for step in record["steps"]}
    if "change_start" not in steps:
        return execute.finish(runtime, record, "rejected", "interrupted before any mutation",
                               reason_code="interrupted_before_mutation")
    return _boot_outcome(runtime, access, record, reload_sent="reload_started" in steps)


RESTORE_TABLE = "config-restore"
RESTORE_KIND = "eos-config-restore"
TABLES = frozenset({BOOT_TABLE, RESTORE_TABLE})
KINDS = {BOOT_TABLE: BOOT_KIND, RESTORE_TABLE: RESTORE_KIND}
RESTORE_RETURN = "EOS returns the original configuration on abort or timer expiry before confirmation."
RESTORE_READ_CODE = "eos_restore_readback_unverified"
RESTORE_INPUT_CODE = "eos_restore_input_invalid"
RESTORE_CONSOLE = "Use the out-of-band console to inspect the timed session and recover from the last saved configuration."
RESTORE_STEPS = ("configure session", "rollback clean-config", "copy terminal: session-config", "commit timer",
                 "configure session commit", "write memory")
RESTORE_PATH_BLOCK = re.compile(
    r"^(?:role |(?:ip |ipv6 |mac )?access-list |(?:ip |ipv6 )?prefix-list |route-map |"
    r"management |(?:no )?ip ssh |(?:tacacs|radius)-server |line |aaa |no aaa |username |enable |"
    r"(?:system )?control-plane(?: |$))"
)
RESTORE_INTERFACE_ACL = re.compile(r"^\s+(?:(?:ip|ipv6|mac) access-group|service-policy (?:type pbr )?input)(?: |$)")


def _interface_access_policy(statements):
    return {header: acl for header, children in statements.items() if header.startswith("interface ")
            and (acl := tuple(line for line in children if RESTORE_INTERFACE_ACL.match(line)))}


def _read_restore(device, request):
    from pathlib import Path
    from . import backup_eos

    if request.op != "update" or request.key != RESTORE_TABLE or set(request.changes) != {"archive", "console-confirmed"}:
        raise refusal("config-restore update requires one encrypted archive and console-confirmed", RESTORE_INPUT_CODE)
    if request.endpoint_impact != RESTORE_TABLE or request.changes["console-confirmed"] != "yes":
        raise refusal("acknowledge the device-wide restore and confirm access to the console", "endpoint_impact_required")
    value = request.changes["archive"]
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,1023}", value):
        raise refusal("the encrypted archive needs an absolute local path", RESTORE_INPUT_CODE)
    path = Path(value)
    if ".." in path.parts or path.suffix != ".netops-backup":
        raise refusal("the encrypted archive needs a private .netops-backup path", RESTORE_INPUT_CODE)
    backup = current_host(Role.ADMIN).backup
    backup.backup_destination(path.parent)
    metadata, payload = backup_eos._read_archive(path, backup.key())
    expected_target = hashlib.sha256(f"{device.address.lower()}:{device.port}".encode()).hexdigest()[:32]
    if metadata["target_id"] != expected_target:
        raise refusal("the encrypted archive was made for another EOS SSH target", "eos_restore_identity_mismatch")
    try:
        # Keep terminal control bytes and oversized canonical input lines out of the copy operation.
        text = payload.decode("utf-8", "strict").replace("\r\n", "\n")
        if "\r" in text or any(len(line) > 4094 for line in text.encode().split(b"\n")):
            raise ValueError
        return metadata, payload, text
    except (UnicodeError, ValueError):
        raise refusal("the encrypted configuration does not fit the EOS terminal input", RESTORE_INPUT_CODE) from None


def prepare_restore(access, device, request, running, accounts):
    if any(device.protected.values()):
        raise refusal("a complete configuration restore requires a device without inventory object exclusions",
                      "eos_restore_management_path")
    _quiet(access)
    metadata, payload, text = _read_restore(device, request)
    candidate = eos.COMMAND_LINE + "\n" + text
    targets = set()
    for address in {device.address, device.check_address or device.address}:
        try:
            resolved = access.resolve_addresses(address)
        except OSError:
            raise _path_refusal("the enrolled SSH addresses could not be resolved") from None
        if not resolved:
            raise _path_refusal("an enrolled SSH address could not be resolved")
        targets.update(resolved)
    restore_preflight(text, metadata, running, accounts, unsaved=False, management_addresses=targets)
    current_cfg, candidate_cfg = (_statements(_load(config)) for config in (running, candidate))
    for header in current_cfg.keys() | candidate_cfg.keys():
        if RESTORE_PATH_BLOCK.match(header) and current_cfg.get(header) != candidate_cfg.get(header):
            raise _path_refusal("an access, role or authentication statement differs")
    if _interface_access_policy(current_cfg) != _interface_access_policy(candidate_cfg):
        raise _path_refusal("an interface access policy differs")
    before_hash, after_hash = config_hash(running), config_hash(candidate)
    if before_hash == after_hash:
        raise refusal("the EOS backup config is already active", "eos_maintenance_no_change")
    switch_id, version, epoch = _two_logins(access)
    if version != metadata["version"]:
        raise refusal("the EOS login version differs from the encrypted archive", "eos_restore_identity_mismatch")
    before = {"configuration_sha256": before_hash, "switch_id": switch_id, "boot_timestamp": epoch}
    after = {"configuration_sha256": after_hash, "archive_sha256": hashlib.sha256(payload).hexdigest()}
    return _operation_plan(device, request, running, before, after, list(RESTORE_STEPS), ["configure session abort"],
                           ["archives and both SSH logins identify the same target", "configuration is saved",
                            "switch accounts, AAA and the management path are unchanged"], RESTORE_RETURN), candidate


def validate_restore_plan(plan):
    before, after = (plan["predicted"][side] for side in ("before", "after"))
    if (plan["platform"] == "eos" and plan["op"] == "update"
            and plan["key"] == plan.get("endpoint_impact") == RESTORE_TABLE and plan["safeguard_id"] is None
            and isinstance(before, dict) and isinstance(after, dict)
            and set(before) == {"configuration_sha256", "switch_id", "boot_timestamp"}
            and set(after) == {"configuration_sha256", "archive_sha256"}
            and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in (before["switch_id"], before["configuration_sha256"], *after.values()))
            and before["configuration_sha256"] == plan["snapshot_sha256"] != after["configuration_sha256"]
            and type(before["boot_timestamp"]) in (int, float) and before["boot_timestamp"] > 0
            and plan["commands"] == list(RESTORE_STEPS) and plan["inverse"] == ["configure session abort"]):
        return
    raise refusal("the journal does not contain a valid EOS restore operation", RESTORE_READ_CODE)


def _restore_session(label, access):
    from . import exec_eos

    data = exec_eos.sessions(access)
    return data, (data["sessions"].get(label) or {}).get("state")


def _erase_inactive_session(access, spec, label):
    data, state = _restore_session(label, access)
    if state in ("aborted", "committed") and not data.get("commitTimerSessionName"):
        access.apply([f"no configure session {label}"], spec)
    return label not in _restore_session(label, access)[0]["sessions"]


def _restore_configuration(access, plan, side):
    before = plan["predicted"]["before"]
    switch_id, version, stamp = _two_logins(access)
    return ((switch_id, version, stamp) == (before["switch_id"], plan["firmware"], before["boot_timestamp"])
            and config_hash(access.snapshot()) == plan["predicted"][side]["configuration_sha256"])


def _staged_hash(text, label):
    # The echoed command precedes the stable running-config framing of the session snapshot.
    match = re.search(r"(?m)^! Command: show session-configuration named " + re.escape(label) + r"\r?$", text)
    if match is None:
        raise refusal("EOS did not return a framed session configuration", RESTORE_READ_CODE)
    return config_hash(eos.COMMAND_LINE + "\n" + text[match.end():].lstrip("\r\n"))


def _restore_outcome(runtime, access, record, *, candidate):
    from . import exec_eos

    execute = current_host(Role.ADMIN).execute

    plan, spec = record["plan"], execute.spec(record)
    label = SESSION_PREFIX + record["change_id"][:12]
    try:
        data, state = _restore_session(label, access)
        timer = data.get("commitTimerSessionName")
        if state in ("pending", "timer_active"):
            access.apply([f"configure session {label} abort"], spec)
            data, state = _restore_session(label, access)
        if state in (None, "aborted") and not data.get("commitTimerSessionName") and _restore_configuration(access, plan, "before"):
            _quiet(access)
            if _erase_inactive_session(access, spec, label):
                return execute.finish(runtime, record, "reverted", "the original EOS configuration was verified")
        if candidate and not timer and state in (None, "committed") and _restore_configuration(access, plan, "after"):
            if not _read(access, exec_eos.QUERY_DIFFS).strip():
                if _erase_inactive_session(access, spec, label):
                    return execute.finish(runtime, record, "confirmed")
    except Exception as exc:
        execute.step(runtime, record, "restore_readback_failed", type(exc).__name__)
    return execute.finish(runtime, record, "unknown", RESTORE_CONSOLE, reason_code=RESTORE_READ_CODE, block=True)


def execute_restore(runtime, access, record, device, request):
    from . import exec_eos

    execute = current_host(Role.ADMIN).execute

    plan, spec = record["plan"], execute.spec(record)
    label = SESSION_PREFIX + record["change_id"][:12]
    try:
        _quiet(access)
        _, payload, text = _read_restore(device, request)
        if (hashlib.sha256(payload).hexdigest() != plan["predicted"]["after"]["archive_sha256"]
                or not _restore_configuration(access, plan, "before")):
            raise refusal("the backup or switch changed after preview", "plan_changed")
    except Rejected as exc:
        return execute.finish(runtime, record, "rejected", exc.reasons[0], reason_code=exc.reason_codes[0])
    except Exception:
        return execute.finish(runtime, record, "rejected", "EOS restore preflight is unreadable",
                               reason_code=RESTORE_READ_CODE)
    execute.step(runtime, record, "change_start")
    confirmed = False
    try:
        staged = access.eos_stage_restore(label, text.rstrip("\n"), spec)
        if _staged_hash(staged, label) != plan["predicted"]["after"]["configuration_sha256"]:
            raise refusal("the staged configuration differs from the encrypted backup", RESTORE_READ_CODE)
        data, state = _restore_session(label, access)
        if (state != "pending" or data.get("commitTimerSessionName")
                or any(name != label and row.get("state") == "pending" for name, row in data["sessions"].items())
                or data.get("mergeOnCommit") is not False or data.get("saveToStartupConfigOnCommit") is not False
                or _read(access, exec_eos.QUERY_DIFFS).strip() or not _restore_configuration(access, plan, "before")):
            raise refusal("the EOS session or configuration changed while staging the backup", RESTORE_READ_CODE)
        access.apply([f"configure session {label}", f"commit timer {TIMER}"], spec)
        _, state = _restore_session(label, access)
        if state != "timer_active":
            raise refusal("the EOS restore confirmation timer was not verified", RESTORE_READ_CODE)
        execute.step(runtime, record, "timer_active")
        if not _restore_configuration(access, plan, "after"):
            raise refusal("the restored configuration or its two new SSH logins did not verify", RESTORE_READ_CODE)
        if _restore_session(label, access)[1] != "timer_active":
            raise refusal("the EOS restore timer expired before confirmation", RESTORE_READ_CODE)
        execute.step(runtime, record, "confirm_started")
        confirmed = True
        access.apply([f"configure session {label} commit"], spec)
        data, _ = _restore_session(label, access)
        if data.get("commitTimerSessionName") or not _restore_configuration(access, plan, "after"):
            raise refusal("the EOS restore could not be verified after confirmation", RESTORE_READ_CODE)
        access.apply(["write memory"], spec)
    except Exception:
        return _restore_outcome(runtime, access, record, candidate=confirmed)
    return _restore_outcome(runtime, access, record, candidate=True)


def recover_restore(runtime, access, record):
    execute = current_host(Role.ADMIN).execute

    steps = {step["step"] for step in record["steps"]}
    if "change_start" not in steps:
        return execute.finish(runtime, record, "rejected", "interrupted before any mutation",
                               reason_code="interrupted_before_mutation")
    return _restore_outcome(runtime, access, record, candidate="confirm_started" in steps)
