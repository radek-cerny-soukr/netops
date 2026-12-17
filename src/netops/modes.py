"""Operator command `netops mode`: show and change the security modes of the instance.

Not an MCP tool: run it on the running instance with `docker compose exec netops netops mode ...`.
Changes are written atomically and recorded in the append-only security modes audit.
"""
import json
import os
import sys

from netops_core import security_modes as modes
from netops_core.config import modes_command
from netops_core.config.modes_command import ModeUsageError, check_arguments

from .files import STATE, UIDS
from .state import OperatorAccessError, read_state_settings


def directory():
    return STATE / "gateway"


def add_parser(commands):
    return modes_command.add_parser(commands, "fortios")


def euid():
    return os.geteuid()


def actor():
    return "uid=%d" % euid()


def inventory_devices():
    """Device platforms and configured firmware; None when no inventory can be read."""
    from .files import read_private

    def read(role, filename):
        try:
            return json.loads(read_private(STATE / role / filename, modes_command.INVENTORY_LIMIT, UIDS[role]))
        except (OSError, ValueError, RecursionError):
            return None

    return modes_command.merge_inventory(read("helper", "inventory.json"), read("auditor", "inventory.json"),
                                         read("admin", "config.json"))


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
    report = modes_command.show_report(config, record, inventory, directory())
    print(modes_command.report_text(report))
    return 0


def set_mode(args):
    update, command = modes_command.set_request(args)
    return modes.change(directory(), UIDS["gateway"], update, command=command, reason=args.reason, actor=actor())


def accept_firmware(args):
    update, command = modes_command.accept_request(args)
    return modes.change(directory(), UIDS["gateway"], update, command=command, reason=args.reason, actor=actor())


def main(args, *, container=False):
    if euid() != 0:
        raise OperatorAccessError("Use the image default container user for netops mode; remove any --user override")
    read_state_settings(STATE)
    if args.mode_action == "show":
        return show(container=container)
    if container:
        from .bootstrap import demote_gateway
        demote_gateway()
    record = set_mode(args) if args.mode_action == "set" else accept_firmware(args)
    print(modes_command.change_text(record))
    if record is not None:
        sys.stdout.flush()
    return 0
