"""Fortinet part of the Admin command line and of the MCP replies.

The role keeps the parser, the journal, the audit and the approval and asks these functions at the place of the
decision; the errors raised here leave as its own. The role's functions come as parameters.
"""

from __future__ import annotations

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host

from . import exec_fortios, fortios_maintenance, fortios_restore

MAINTENANCE_COMMAND = "fortios-maintenance"
RESTORE_COMMAND = "fortios-restore"
# The kinds of the journal records with an own plan and readback.
MAINTENANCE_KINDS = (fortios_maintenance.KIND, fortios_restore.KIND)
# The platforms whose port bounce and PoE cycle go through the cycle module of the family.
CYCLE_PLATFORMS = ("fortios",)


def cycles(platform, command) -> bool:
    return platform in CYCLE_PLATFORMS


# cli._main -------------------------------------------------------------------------------------------------------

def exports_configuration(device) -> bool:
    """The device can lend its SSH identity to the REST export of the backup."""
    return device.platform == "fortios"


def source_identity(resources, name, runtime):
    """resources is plugin_host.resources."""
    return fortios_restore.source_identity(resources("fortios-restore", "fortios", name), runtime)


def maintenance(args, *, load_config, read_json, build_runtime, run_maintenance):
    if ((args.execute or args.action == "verify") != bool(args.confirm)
            or args.execute and args.action in ("status", "verify")
            or (args.action == "verify") != bool(args.change_id)):
        raise Rejected(["Supply --confirm with --execute or verify, and --change-id for verify"],
                       reason_codes=["fortios_maint_request_invalid"])
    request = read_json(args.request, "maintenance request") if args.request else None
    return run_maintenance(build_runtime(load_config(args.config)), args.device, args.action,
                           request, expected_plan_sha256=args.confirm, change_id=args.change_id)


def maintenance_exit(result, *, unknown):
    """unknown is the role's EXIT_UNKNOWN, here and in restore_exit."""
    return 0 if result["result"] in ("ready", "confirmed", "restarting", "switching") else unknown


def restore_request(args, device):
    """The request of a restore; None for --verify, which only reads a sent one."""
    if args.verify is not None:
        return None
    return {
        "archive": str(args.input.absolute()) if args.input else None, "undo": args.undo,
        "expected_serial": args.expected_serial,
        "https": {"host": args.https_host or (device.address if device else None),
                  "port": args.https_port, "tls_sha256": args.tls_sha256, "login": args.login},
        "directory": str(args.directory.absolute()) if args.directory else None,
        "console_verified_at": args.console_verified_at, "endpoint_impact": args.endpoint_impact,
        "request_id": args.request_id, "reason": args.reason, "user_request": args.user_request}


def restore(args, runtime, request, *, plugin_call):
    """plugin_call is plugin_host.plugin_call; the role has audited a confirmed run."""
    if request is None:
        return plugin_call("fortios-restore", "fortios",
            fortios_restore.RestoreRequest(runtime, expected_plan_sha256=args.confirm, verify=args.verify), target=args.device)
    return plugin_call("fortios-restore", "fortios",
        fortios_restore.RestoreRequest(runtime, request, expected_plan_sha256=args.confirm), target=args.device)


def restore_exit(result, *, unknown):
    cli = current_host(Role.ADMIN).cli
    # restarting is a sent restore that verify has not confirmed yet; only ready and confirmed exit 0
    return {"ready": 0, "confirmed": 0, "restarting": cli.EXIT_NOT_CONFIRMED, "unknown": unknown,
            "rejected": cli.EXIT_REJECTED}.get(result["result"], cli.EXIT_NOT_CONFIRMED)


# mcp_server ------------------------------------------------------------------------------------------------------

def fortios(plan) -> bool:
    return plan.get("platform") == "fortios"


def cleanup_instruction(plan, record, cleanup):
    """The instruction for a safeguard whose removal is not proven, else None."""
    if plan.get("platform") == "fortios" and cleanup and cleanup != "safeguard_removed":
        return exec_fortios.cleanup_pending(record)
    return None


def needs_current_plan(plan, record, cycle_kinds):
    return plan.get("platform") == "fortios" and (plan.get("oneshot") or record.get("kind") in cycle_kinds)
