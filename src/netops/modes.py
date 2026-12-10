"""Operator command `netops mode`: show and change the security modes of the instance.

Not an MCP tool: run it on the running instance with `docker compose exec netops netops mode ...`.
Changes are written atomically and recorded in the append-only security modes audit.
"""
import json
import os
import sys

from netops_core import security_modes as modes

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
                               "Admin refuses changes on firmware NetOps has not verified) or warn (the 1.0.18 "
                               "behaviour: a warning, nothing is blocked).")
    actions = mode.add_subparsers(dest="mode_action", required=True, metavar="{show,set,accept-firmware}")
    actions.add_parser("show", help="effective modes, device exceptions, accepted builds, warnings, config_sha256")
    change = actions.add_parser("set", help="set the instance-wide or a device mode, or clear a device exception")
    change.add_argument("--admin-gate", choices=modes.AXES["admin_gate"], help="admin_gate value")
    change.add_argument("--device", help="device or target name (an exception for this device only)")
    change.add_argument("--clear", action="store_true", help="with --device: remove the device exception")
    change.add_argument("--reason", required=True, help="why the mode changes (recorded in the audit)")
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
        if args.clear and (args.device is None or args.admin_gate is not None):
            parser.error("mode set --clear needs --device and no --admin-gate")
        if not args.clear and args.admin_gate is None:
            parser.error("mode set needs --admin-gate enforce|warn (or --device NAME --clear)")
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


def inventory_names():
    """Device names of the Helper, Auditor and Admin inventories; None when none can be read."""
    from .files import read_private
    found, readable = set(), False
    for path, owner in ((STATE / "helper" / "inventory.json", UIDS["helper"]),
                        (STATE / "auditor" / "inventory.json", UIDS["auditor"])):
        try:
            document = json.loads(read_private(path, INVENTORY_LIMIT, owner))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            continue
        devices = document.get("devices") if isinstance(document, dict) else None
        if isinstance(devices, list):
            readable = True
            found.update(item["name"] for item in devices if isinstance(item, dict) and isinstance(item.get("name"), str))
    try:
        document = json.loads(read_private(STATE / "admin" / "config.json", INVENTORY_LIMIT, UIDS["admin"]))
    except (OSError, ValueError, RecursionError):
        document = None
    devices = document.get("devices") if isinstance(document, dict) else None
    if isinstance(devices, dict):
        readable = True
        found.update(name for name in devices if isinstance(name, str))
    return found if readable else None


def show():
    config = modes.load(directory(), UIDS["gateway"])
    document = config.document or {}
    effective = modes.resolve(config)
    known = inventory_names()
    warnings = []
    if config.error is not None:
        warnings.append("config_error: " + config.error + "; the default (strictest) mode applies")
    if known is None:
        if modes.names(config):
            warnings.append("no Helper, Auditor or Admin inventory could be read; device names were not checked")
    else:
        for name in sorted(modes.names(config) - known):
            warnings.append("device " + name + " is in no Helper, Auditor or Admin inventory; check the name "
                            "(an unknown name leaves the device at the instance-wide mode)")
    report = {
        "file": str(directory() / modes.CONFIG_NAME),
        "config_present": config.present,
        "config_sha256": config.sha256,
        "admin_gate": effective["admin_gate"],
        "admin_gate_source": effective["admin_gate_source"],
        "devices": document.get("devices", {}),
        "admin_gate_accept": document.get(modes.ACCEPT_KEY, []),
        "warnings": warnings,
    }
    if config.error is not None:
        report["config_error"] = config.error
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    return 0


def set_mode(args):
    def update(document):
        devices = document.setdefault("devices", {})
        if args.clear:
            if args.device not in devices:
                raise ModeUsageError("device " + args.device + " has no exception to clear")
            del devices[args.device]
        elif args.device is not None:
            devices[args.device] = {**devices.get(args.device, {}), "admin_gate": args.admin_gate,
                                    "reason": args.reason}
        else:
            document["admin_gate"] = args.admin_gate
        if not devices:
            del document["devices"]
        return document
    if args.device is not None:
        modes.check_name(args.device, "--device")
    command = "set --clear" if args.clear else "set"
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


def main(args):
    if euid() != 0:
        raise OperatorAccessError("Use the image default container user for netops mode; remove any --user override")
    require_initialized(STATE)
    if args.mode_action == "show":
        return show()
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
