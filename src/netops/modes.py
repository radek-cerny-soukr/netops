"""Operator command `netops mode`: show and change the security modes of the instance.

Not an MCP tool: run it on the running instance with `docker compose exec netops netops mode ...`.
Changes are written atomically and recorded in the append-only security modes audit.
"""
import json
import os
import sys

from netops_core import security_modes as modes
from netops_core.disclosure_strict.reporting import disclosure_report
from netops_core.firmware_warnings import catalog_platform

from .files import STATE, UIDS
from .state import OperatorAccessError, read_state_settings, require_initialized

HELP = ("show or change the security modes (operator only, not an MCP tool); "
        "run on the running instance: docker compose exec netops netops mode ...")
INVENTORY_LIMIT = 16 * 1024 * 1024


class ModeUsageError(ValueError):
    pass


def directory():
    return STATE / "gateway"


def add_parser(commands):
    mode = commands.add_parser("mode", help=HELP, description=HELP + ". Values of --admin-gate: enforce (default; "
                               "Admin rejects covered operations on unknown or unaccepted unverified firmware) or "
                               "warn (the 1.0.18 behaviour: Admin reports firmware support and leaves its other "
                               "checks in force). Values of --disclosure: strict (default) or standard (1.0.19 "
                               "disclosure).")
    actions = mode.add_subparsers(dest="mode_action", required=True, metavar="{show,set,accept-firmware}")
    actions.add_parser("show", help="effective modes, strict coverage, device exceptions, accepted builds, warnings, config_sha256")
    change = actions.add_parser("set", help="set the instance-wide or a device mode, or clear a device exception")
    operation = change.add_mutually_exclusive_group(required=True)
    operation.add_argument("--admin-gate", choices=modes.AXES["admin_gate"], help="admin_gate value")
    operation.add_argument("--disclosure", choices=modes.AXES["disclosure"], help="disclosure value")
    operation.add_argument("--clear-axis", choices=("disclosure",),
                           help="remove the disclosure setting at the selected scope; NetOps 1.0.19 can read the "
                                "modes file only after all disclosure settings are removed")
    operation.add_argument("--clear", action="store_true", help="with --device: remove the device exception")
    change.add_argument("--device", help="device or target name (an exception for this device only)")
    change.add_argument("--reason", help="why the mode changes (required, recorded in the audit)")
    accept = actions.add_parser("accept-firmware", help="accept one exact firmware build for the Admin gate, "
                                "or revoke an acceptance")
    accept.add_argument("--platform", required=True, help="Admin platform, for example fortios")
    accept.add_argument("--firmware", required=True, help="exact firmware build as Admin reports it")
    accept.add_argument("--device", action="append", default=[], help="device name (repeatable)")
    accept.add_argument("--all-devices", action="store_true", help="every device of the platform")
    accept.add_argument("--revoke", action="store_true", help="remove the matching acceptance instead")
    accept.add_argument("--reason", required=True, help="why (recorded in the audit)")
    return mode


def check_arguments(parser, args):
    if args.mode_action == "set":
        if args.clear and args.device is None:
            parser.error("mode set --clear needs --device")
        if args.reason is None:
            parser.error("mode set requires --reason")
    if args.mode_action == "accept-firmware" and not args.revoke:
        if bool(args.device) == bool(args.all_devices):
            parser.error("mode accept-firmware needs --device NAME (repeatable) or --all-devices; "
                         "an acceptance never applies to every device implicitly")
    if args.mode_action == "accept-firmware" and args.revoke and args.device and args.all_devices:
        parser.error("mode accept-firmware --revoke takes --device or --all-devices, not both")


def euid():
    return os.geteuid()


def actor():
    return "uid=%d" % euid()


def inventory_devices():
    """Device platforms and configured firmware; None when no inventory can be read."""
    from .files import read_private
    found = None
    for path, owner in ((STATE / "helper" / "inventory.json", UIDS["helper"]),
                        (STATE / "auditor" / "inventory.json", UIDS["auditor"])):
        try:
            document = json.loads(read_private(path, INVENTORY_LIMIT, owner))
        except (OSError, ValueError, RecursionError):
            continue
        devices = document.get("devices") if isinstance(document, dict) else None
        if isinstance(devices, list):
            if found is None:
                found = {}
            for item in devices:
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    name = item["name"]
                    platform, _ = found.get(name, (None, None))
                    found[name] = (platform or catalog_platform(item.get("platform")), None)
    try:
        document = json.loads(read_private(STATE / "admin" / "config.json", INVENTORY_LIMIT, UIDS["admin"]))
    except (OSError, ValueError, RecursionError):
        document = None
    devices = document.get("devices") if isinstance(document, dict) else None
    if not isinstance(devices, dict):
        return found
    if found is None:
        found = {}
    for name, item in devices.items():
        platform, _ = found.get(name, (None, None))
        admin_platform = catalog_platform(item.get("platform")) if isinstance(item, dict) else None
        firmware = None
        if admin_platform is not None and platform in (None, admin_platform):
            firmware = item.get("firmware")
        found[name] = (platform or admin_platform, firmware if isinstance(firmware, str) else None)
    return found


def show(*, container=False):
    # Inventory metadata comes from three private role directories. Keep only
    # that read in the operator bootstrap, then work on modes as the gateway.
    inventory = inventory_devices()
    if container:
        from .bootstrap import demote_gateway
        demote_gateway()
    owner = UIDS["gateway"]
    with modes.directory_lock(directory()):
        config = modes.load(directory(), owner)
        record = modes.record_file_change(directory(), owner, config) or modes.last_record(directory(), owner)
    document = config.document or {}
    effective = modes.resolve(config)
    devices = document.get("devices", {})
    warnings = []
    if config.error is not None:
        warnings.append("config_error: " + config.error + "; the default (strictest) mode applies")
    if "disclosure" in document or any("disclosure" in entry for entry in devices.values()):
        warnings.append("NetOps 1.0.19 cannot load this file (config_error; admin_gate falls back to enforce). "
                        "To make it readable by 1.0.19, run netops mode set --clear-axis disclosure "
                        '--reason "Make the modes file readable by 1.0.19" for each configured scope, with '
                        "--device NAME for device exceptions. A rollback uses the preserved 1.0.19 instance.")
    if inventory is None:
        if modes.names(config):
            warnings.append("no Helper, Auditor or Admin inventory could be read; device names were not checked")
    else:
        for name in sorted(modes.names(config) - inventory.keys()):
            warnings.append("device " + name + " is in no Helper, Auditor or Admin inventory; check the name "
                            "(an unknown name leaves the device at the instance-wide mode)")
    report = {
        "file": str(directory() / modes.CONFIG_NAME),
        "config_present": config.present,
        "config_sha256": config.sha256,
        **effective,
        "devices": devices,
        "inventory": {name: disclosure_report(config, name, platform, firmware)
                      for name, (platform, firmware) in (inventory or {}).items()},
        "admin_gate_accept": document.get(modes.ACCEPT_KEY, []),
        "warnings": warnings,
    }
    if config.error is not None:
        report["config_error"] = config.error
    if config.sha256 is not None and record and record.get("config_sha256_after") == config.sha256:
        report["source"] = record.get("source")
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    return 0


def set_mode(args):
    def update(document):
        devices = document.setdefault("devices", {})
        if args.clear:
            if args.device not in devices:
                raise ModeUsageError("device " + args.device + " has no exception to clear")
            del devices[args.device]
        elif args.clear_axis:
            entry = document if args.device is None else devices.get(args.device, {})
            if args.clear_axis not in entry:
                scope = "the instance" if args.device is None else "device " + args.device
                raise ModeUsageError(scope + " has no " + args.clear_axis + " setting to clear")
            del entry[args.clear_axis]
            if args.device is not None and modes.AXES.keys().isdisjoint(entry):
                del devices[args.device]
        else:
            axis = "disclosure" if args.disclosure is not None else "admin_gate"
            if args.device is None:
                document[axis] = getattr(args, axis)
            else:
                entry = devices.setdefault(args.device, {})
                entry[axis] = getattr(args, axis)
                entry["reason"] = args.reason
        if not devices:
            del document["devices"]
        return document
    if args.device is not None:
        modes.check_name(args.device, "--device")
    command = "set"
    if args.clear:
        command = "set --clear"
    elif args.clear_axis:
        command = "set --clear-axis " + args.clear_axis
    return modes.change(directory(), UIDS["gateway"], update, command=command, reason=args.reason, actor=actor())


def accept_firmware(args):
    modes.check_platform(args.platform, "--platform")
    modes.check_firmware(args.firmware, "--firmware")
    for name in args.device:
        modes.check_name(name, "--device")
    if len(set(args.device)) != len(args.device):
        raise ModeUsageError("--device repeats a name")

    def update(document):
        entries = document.get(modes.ACCEPT_KEY, [])
        if args.revoke:
            kept, matched = [], False
            for entry in entries:
                same = entry["platform"] == args.platform and entry["firmware"] == args.firmware
                if same and args.all_devices and entry.get("all_devices"):
                    matched = True
                    continue
                if same and args.device and "devices" in entry:
                    rest = [name for name in entry["devices"] if name not in args.device]
                    if len(rest) != len(entry["devices"]):
                        matched = True
                        if rest:
                            kept.append({**entry, "devices": rest})
                        continue
                if same and not args.device and not args.all_devices:
                    matched = True
                    continue
                kept.append(entry)
            if not matched:
                raise ModeUsageError("no acceptance of " + args.platform + " " + args.firmware
                                     + " matches; see netops mode show")
            entries = kept
        else:
            entry = {"platform": args.platform, "firmware": args.firmware, "reason": args.reason,
                     "accepted": modes.now_text()}
            if args.all_devices:
                entry["all_devices"] = True
            else:
                entry["devices"] = list(args.device)
            entries = entries + [entry]
        if entries:
            document[modes.ACCEPT_KEY] = entries
        else:
            document.pop(modes.ACCEPT_KEY, None)
        return document
    command = "accept-firmware --revoke" if args.revoke else "accept-firmware"
    return modes.change(directory(), UIDS["gateway"], update, command=command, reason=args.reason, actor=actor())


def main(args, *, container=False):
    if euid() != 0:
        raise OperatorAccessError("Use the image default container user for netops mode; remove any --user override")
    require_initialized(STATE)
    if args.mode_action == "show":
        return show(container=container)
    if container:
        from .bootstrap import demote_gateway
        demote_gateway()
    read_state_settings(STATE)
    record = set_mode(args) if args.mode_action == "set" else accept_firmware(args)
    if record is None:
        print("Security modes unchanged; nothing recorded.")
        return 0
    print(json.dumps({"changes": record["changes"], "config_sha256": record["config_sha256_after"]},
                     indent=2, sort_keys=True, ensure_ascii=True))
    print("Recorded in " + modes.AUDIT_NAME + "; the running instance applies it to the next request.")
    sys.stdout.flush()
    return 0
