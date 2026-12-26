"""Extreme part of the Admin command line and of the MCP replies.

The role keeps the parser, the locks of the shared steps, the journal, the audit and the approval. It asks these
functions at the place of the decision and translates the errors raised here into its own. What tests replace in the
role (the runtime, the configuration, the cycle module) comes as a parameter.
"""

from __future__ import annotations

import sys

from netops_core.api import ACTION_UNSUPPORTED, OBJECT_MISSING, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback

from ..audit import management_exos as _management_exos
from ..plan import exos_poe, fabric_engine_pair
from . import backup_exos, backup_fabric_engine, exos_maintenance, exos_restore, exos_save, fabric_engine_restore
from .undo_extreme import KIND, PAIR_KIND, RESTART_KIND

BACKUP_COMMAND = "backup-exos"
UNSEAL_COMMAND = "backup-exos-unseal"
# Commands on one switch of the inventory, with their own plan and approval.
DEVICE_COMMANDS = ("exos-restore", "exos-maintenance")


def ports(value):
    return _management_exos.ports(value)


# cli._operate ----------------------------------------------------------------------------------------------------

def enrollment_options(args):
    """The arguments of enrollment.run for a Fabric Engine enrollment; None for another one."""
    return {"fabric_engine": True} if args.fabric_engine else None


def recovery_pending(settled) -> bool:
    return any(record.get("kind") in (KIND, RESTART_KIND)
               and record.get("status") == "running"
               for record in settled)


def cycle_request(planner, args):
    """planner is the role's view of plan.exos_poe, here and in the functions below."""
    return planner.request(args.device, args.port, args.reason, args.user_request, args.request_id,
                           action=args.command, endpoint_impact=args.endpoint_impact)


def preview_cycle(planner, runtime, args, cycle):
    return planner.preview(runtime, args.device, cycle, action=args.command)


def apply_cycle(planner, runtime, args, cycle):
    return planner.apply(runtime, args.device, cycle, action=args.command,
                         expected_plan_sha256=args.expect_plan_sha256)


# cli._main -------------------------------------------------------------------------------------------------------

def _fabric_engine_files(args, *, require_export, load_config, fabric_engine_restore_request, build_runtime, restore):
    """The keyword arguments after require_export are the role's functions; restore is execute.fabric_engine_restore."""
    host = current_host(Role.ADMIN)
    if args.command == "backup-fabric-engine-inspect":
        host.cli.emit(backup_fabric_engine.inspect(args.input))
        return 0
    if args.command == "backup-fabric-engine-unseal":
        host.cli.emit(fabric_engine_restore.prepare_startup(args.input, args.output))
        return 0
    config = load_config(args.config)
    device = config.devices.get(args.device)
    if device is None or device.platform != "fabric_engine":
        raise Rejected(["A configured Fabric Engine device is required"], reason_codes=[OBJECT_MISSING])
    runtime = build_runtime(config, require_export=require_export)
    if args.command == "fabric-engine-restore":
        if args.verify:
            if args.restart:
                raise Rejected(["Use recover to verify an Admin restart restore after startup"],
                               reason_codes=[ACTION_UNSUPPORTED])
            with runtime.store.lock(device.name), host.execute.device_lock(device):
                access = runtime.access_factory(device)
                result = fabric_engine_restore.verify_configuration(device, access.credential, args.input, args.candidate)
        else:
            request = fabric_engine_restore_request(device.name, args.candidate, args.reason, args.user_request,
                                                    args.request_id)
            result = restore(runtime, device, args.input, request, expected_plan=args.confirm,
                             console_verified_at=args.console_verified_at, restart=args.restart)
    else:
        with runtime.store.lock(device.name), host.execute.device_lock(device):
            access = runtime.access_factory(device)
            if args.preview:
                result = {"result": "ready", **backup_fabric_engine.capture(device, access.credential).metadata()}
            else:
                result = backup_fabric_engine.run(device, access.credential, args.directory, args.keep)
    host.cli.emit(result)
    if result["result"] == "refused":
        return host.cli.EXIT_REJECTED
    return 0 if result["result"] in ("ready", "confirmed", "matched") else host.cli.EXIT_NOT_CONFIRMED


def run_device_command(args, runtime, device):
    """exos-restore or exos-maintenance; the role has opened the runtime and audited a confirmed run."""
    next_update = 0

    def progress(elapsed, limit):
        nonlocal next_update
        if elapsed >= next_update:
            next_update = int(elapsed) + 30
            print("Waiting for the switch to disconnect after reboot (%d/%d s)." % (elapsed, limit),
                  file=sys.stderr, flush=True)

    if args.command == "exos-restore":
        result = exos_restore.run(runtime, device, args.file, backup=args.backup, restart=args.restart,
                                  console_verified_at=args.console_verified_at, confirm=args.confirm,
                                  progress=role_callback(progress))
    else:
        result = exos_maintenance.run(runtime, device, args.action, server=args.server, image=args.image,
                                      vr=args.vr, version=args.version, partition=args.partition,
                                      console_verified_at=args.console_verified_at, confirm=args.confirm,
                                      progress=role_callback(progress))
    return result


def device_command_exit(result, *, unknown):
    """unknown is the role's EXIT_UNKNOWN."""
    cli = current_host(Role.ADMIN).cli
    # restarting (not yet verified) and incomplete (a restore whose requested restart was refused) are no
    # success: only a preview, a read and a confirmed write exit 0
    return {"ready": 0, "read": 0, "confirmed": 0, "unknown": unknown,
            "incomplete": cli.EXIT_NOT_CONFIRMED, "refused": cli.EXIT_REJECTED}.get(result["result"], cli.EXIT_NOT_CONFIRMED)


def backup(args):
    return backup_exos.run(args.host, args.port, args.login, args.ssh_sha256, args.file, args.directory,
                           args.keep, args.confirm, identity=args.identity, legacy=args.legacy_ssh,
                           host_key=args.host_key)


def unseal(args):
    return backup_exos.unseal(args.input, args.output)


# mcp_server ------------------------------------------------------------------------------------------------------

def switch_engine(plan) -> bool:
    return plan.get("platform") == "exos"


def is_pair(record) -> bool:
    return record.get("kind") == PAIR_KIND


def transaction(record):
    """The transaction of a guarded Fabric Engine change, None for another record."""
    return record.get("fabric_engine_transaction") if record.get("kind") == KIND else None


def explicit_save(record, steps):
    """Whether the startup-config save was written and read back; None for another operation."""
    if record.get("kind") == exos_save.KIND:
        return "change_applied" in steps and "postcheck_passed" in steps
    return None


def cycle_action(platform, table):
    """The cycle that a table of the request names on Switch Engine, else None."""
    if platform == "exos":
        if table == exos_poe.ACTION:
            return exos_poe.ACTION
        if table == exos_poe.BOUNCE:
            return exos_poe.BOUNCE
    return None


def cycles(platform) -> bool:
    return platform == "exos"


def apply_approved_cycle(planner, runtime, device, request, action, expected_plan_sha256):
    return planner.apply(runtime, device, request, action=action, require_preview=True,
                         expected_plan_sha256=expected_plan_sha256)


def preview_requested_cycle(planner, runtime, device, request, action):
    return planner.preview(runtime, device, request, action=action)


def journal_request(tool, body):
    """(request, fingerprint) of a pair apply, None for another tool."""
    if tool == "admin_fabric_engine_pair_apply":
        requests = fabric_engine_pair.requests(**body)
        return requests[0], fabric_engine_pair.request_fingerprint(requests)
    return None
