"""Ruckus part of the Admin command line and of the MCP replies.

The role opens the device access and the audit; the errors raised here leave as its own.
"""

from __future__ import annotations

from netops_core.api import ACTION_UNSUPPORTED, OBJECT_MISSING, Rejected, VALUE_INVALID
from netops_core.domain import Role
from netops_core.host import current_host

from ..plan.zoneflex_admin import KIND
from . import ruckus_maintenance

MAINTENANCE_COMMAND = "ruckus-maintenance"


# cli._operate ----------------------------------------------------------------------------------------------------

def check_enrollment(device, args):
    if device.platform == "ruckus_zoneflex" and not args.zoneflex:
        raise Rejected(["ZoneFlex enrollment requires --zoneflex"], reason_codes=[VALUE_INVALID])
    if args.zoneflex and device.platform != "ruckus_zoneflex":
        raise Rejected(["--zoneflex requires a Ruckus ZoneFlex standalone device"], reason_codes=[ACTION_UNSUPPORTED])


def enrolls_without_probe(args) -> bool:
    return args.zoneflex


# cli._main -------------------------------------------------------------------------------------------------------

def require_unleashed(device, name):
    if device is None or device.platform != "ruckus":
        raise Rejected(["device %s is not a Ruckus Unleashed device of the configuration" % name],
                       reason_codes=[OBJECT_MISSING])


def maintenance(args, access, *, plan, audit):
    """access, plan and audit are opened by the role."""
    return ruckus_maintenance.run(
        access, args.device, args.action, scope=args.scope, server=args.server,
        file_name=args.file_name, backup=args.backup, current_backup=args.current_backup, image=args.image,
        target=args.target, plan=plan,
        execute=args.execute, confirm=args.confirm, wait=args.wait, audit=audit)


def maintenance_exit(result, *, unknown):
    """unknown is the role's EXIT_UNKNOWN."""
    cli = current_host(Role.ADMIN).cli
    return {"ready": 0, "confirmed": 0, "rejected": cli.EXIT_REJECTED, "refused": cli.EXIT_REJECTED}.get(
        result["result"], unknown)


# mcp_server ------------------------------------------------------------------------------------------------------

def transaction(record):
    """The transaction of a ZoneFlex change, None for another record."""
    return record.get("zoneflex_transaction") if record.get("kind") == KIND else None
