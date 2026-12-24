from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from netops_admin import plugin_host
from netops_core.host import role_callback
from netops_admin import __version__, changeset, gate, ios, public_output
from netops_admin.execute import run_maintenance
from netops_admin.engine import build_plan, verify
from netops_admin.errors import Rejected, shown
from netops_admin.jsontext import loads
from netops_admin.profiles import PLATFORMS
from netops_core.firmware_warnings import firmware_result
from netops_core.inputs import InputError, read_regular
from netops_admin.request import parse_request

fortios_maintenance = plugin_host.exports("fortios_maintenance")
# The Switch Engine (EXOS) port lists of the Extreme plugin's audit layer, through the registry.
_management_exos = plugin_host.xt_layer("audit.management_exos")

MAX_FILE_BYTES = 16 * 1024 * 1024 + 1
POLICY_FIELDS = frozenset(("protected",))
EXIT_MISMATCH = 1
EXIT_REJECTED = 3
EXIT_UNKNOWN = 7


def _read(path: Path) -> bytes:
    try:
        return read_regular(path, MAX_FILE_BYTES)
    except OSError as exc:
        raise Rejected(["%s cannot be read: %s" % (shown(path.name), exc.strerror or type(exc).__name__)]) from None
    except InputError as exc:
        raise Rejected(["%s cannot be read: %s" % (shown(path.name), exc)]) from None


def _json(path: Path, label: str):
    return loads(_read(path), label)


def _read_plan(path: Path, label: str):
    """Read an exported plan without the response metadata that is outside its digest."""
    plan = _json(path, label)
    if isinstance(plan, dict) and plan.get("strict_layer") is None:
        plan.pop("strict_layer", None)
    return plan


def _policy(path):
    if path is None:
        return {}
    data = _json(path, "policy")
    if not isinstance(data, dict) or set(data) - POLICY_FIELDS:
        raise Rejected(["policy may hold only: %s" % ", ".join(sorted(POLICY_FIELDS))])
    protected = data.get("protected", {})
    if not isinstance(protected, dict) or not all(
        isinstance(table, str) and isinstance(names, list) and all(isinstance(name, str) for name in names)
        for table, names in protected.items()
    ):
        raise Rejected(["policy protected must map a table to a list of names"])
    return protected


def _ports(value):
    if value is None:
        return None
    try:
        return _management_exos.ports(value)
    except ValueError:
        raise Rejected(["--ports is not a port list"]) from None


def _emit(document) -> None:
    document = public_output.response(document)
    sys.stdout.write(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


LEGACY_MEMBER_COMMANDS = ("pool-member", "pool-member-add", "pool-member-remove")
LEGACY_MEMBER_GUIDE = (
    "Use admin preview and admin apply with table load-balance pool/pool_member. "
    "See docs/admin-configuration.md#fortiadc-pool-member."
)
EXIT_NOT_CONFIRMED = 4
EXIT_NOT_READY = 5
EXIT_CONFIRMED_BLOCKED = 6


def build_runtime(config, *, require_export=True):
    from netops_admin import execute

    def factory(device):
        from netops_admin.access import DeviceAccess

        return DeviceAccess(device)

    notifier = None
    if config.notify is not None:
        from netops_admin.notify import NtfyNotifier

        notifier = NtfyNotifier(config.notify.server, config.notify.topic_file, config.notify.timeout_seconds,
                                config.notify.x509_strict)
    return execute.Runtime(config, factory, notifier=notifier, require_export=require_export)


def _operate(args, finish, *, require_export=True) -> int:
    from netops_admin import execute
    from netops_admin.config import load_config

    def emit(document):
        _emit(finish(document))

    config = load_config(args.config)
    if args.command == "enroll" and (device := config.devices.get(args.device)) is not None:
        if device.platform == "ruckus_zoneflex" and not args.zoneflex:
            raise Rejected(["ZoneFlex enrollment requires --zoneflex"])
        if args.zoneflex and device.platform != "ruckus_zoneflex":
            raise Rejected(["--zoneflex requires a Ruckus ZoneFlex standalone device"])
    if args.command == "status":
        runtime = build_runtime(config, require_export=require_export)
        store = runtime.store
        if args.change_id is None and args.request_id:
            submitted = store.submission_result(args.request_id, lambda record: execute.status_record(runtime, record))
            if submitted is not None:
                emit(submitted)
                return 0
            record = store.operation_for_request(args.request_id, strict=False)
        else:
            record = None if args.change_id is None else store.operation(args.change_id)
        if record is None:
            raise Rejected(["no operation matches"])
        emit(execute.status_record(runtime, record))
        return 0

    runtime = build_runtime(config) if require_export else build_runtime(config, require_export=False)
    if (args.command in ("apply", "recover", "enroll", "unblock", "notify-retry")
            or args.command in ("undo", *execute.CYCLE_KINDS) and not args.preview):
        runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
    if args.command == "doctor":
        from netops_admin import readiness
        if args.oneshot:
            report = readiness.doctor(runtime, args.device, oneshot=True)
        else:
            report = readiness.doctor(runtime, args.device, local=args.local, allow_lab=True)
        emit(report)
        return 0 if report["local_ready" if args.local else "ready"] else EXIT_NOT_READY
    if args.command == "preview":
        result = execute.preview(runtime, args.device, parse_request(_read(args.request)), allow_lab=True)
        emit(result)
        return 0 if result["result"] == "ready" else EXIT_REJECTED
    if args.command == "enroll":
        from netops_admin import enrollment
        if args.oneshot:
            record = enrollment.run(runtime, args.device, args.probe, oneshot=True)
        elif args.fabric_engine:
            record = enrollment.run(runtime, args.device, args.probe, fabric_engine=True)
        elif args.linux or args.zoneflex:
            record = enrollment.run(runtime, args.device, None)
        else:
            record = enrollment.run(runtime, args.device, args.probe)
        emit(record)
        return 0 if record.get("enrollment") == "valid" else EXIT_NOT_CONFIRMED
    if args.command == "unblock":
        emit({"device": args.device, "unblocked": execute.unblock(runtime, args.device, args.reason)})
        return 0
    if args.command == "notify-retry":
        emit(execute.notify_retry(runtime, args.change_id))
        return 0
    if args.command == "recover":
        settled = execute.recover(runtime, args.device)
        emit({"device": args.device, "settled": settled})
        if any(record.get("kind") in (execute.FABRIC_ENGINE_KIND, execute.FABRIC_ENGINE_RESTART_KIND)
               and record.get("status") == "running"
               for record in settled):
            return EXIT_NOT_CONFIRMED
        if any(execute.blocks(r.get("result"), r.get("reason")) and r.get("device_blocked") is not False for r in settled):
            return EXIT_CONFIRMED_BLOCKED
        return EXIT_NOT_CONFIRMED if any(r.get("result") == "unknown" and (r.get("plan") or {}).get("oneshot")
                                         for r in settled) else 0
    target = runtime.config.devices.get(args.device) if args.command in execute.CYCLE_KINDS else None
    if target is not None and (target.platform in ("eos", "fortios", "junos", *ios.PLATFORMS)
                               or (target.platform == "nxos" and args.command == "port-bounce")):
        if target.platform == "junos":
            from netops_admin import junos_cycle as cycle_adapter
        elif target.platform == "fortios":
            from netops_admin.fortinet_execution import exec_fortios as cycle_adapter
        elif target.platform == "nxos":
            from netops_admin import exec_nxos as cycle_adapter
        elif target.platform in ios.PLATFORMS:
            from netops_admin import ios_cycle as cycle_adapter
        else:
            from netops_admin import eos_cycle as cycle_adapter
        cycle = cycle_adapter.request(args.command, args.device, args.port, args.reason, args.user_request,
                                  args.request_id, args.endpoint_impact)
        if args.preview:
            result = cycle_adapter.preview(runtime, args.device, args.command, cycle)
            emit(result)
            return 0 if result["result"] == "ready" else EXIT_REJECTED
        record = cycle_adapter.apply(runtime, args.device, args.command, cycle,
                                 expected_plan_sha256=args.expect_plan_sha256)
        emit(record)
        if record.get("result") != "confirmed":
            return EXIT_NOT_CONFIRMED
        if record.get("reason") in execute.BLOCKING_REASONS:
            return EXIT_CONFIRMED_BLOCKED
        # confirmed, but the link or the powered device did not come back within the wait
        return EXIT_NOT_CONFIRMED if record.get("reason") else 0
    if args.command in execute.CYCLE_KINDS:
        exos_poe = plugin_host.xt_layer("plan.exos_poe")
        cycle = exos_poe.request(args.device, args.port, args.reason, args.user_request, args.request_id,
                                 action=args.command, endpoint_impact=args.endpoint_impact)
        if args.preview:
            result = exos_poe.preview(runtime, args.device, cycle, action=args.command)
            emit(result)
            return 0 if result["result"] == "ready" else EXIT_REJECTED
        record = exos_poe.apply(runtime, args.device, cycle, action=args.command,
                                expected_plan_sha256=args.expect_plan_sha256)
        emit(record)
        if record.get("result") != "confirmed":
            return EXIT_NOT_CONFIRMED
        if record.get("reason") in execute.BLOCKING_REASONS:
            return EXIT_CONFIRMED_BLOCKED
        # confirmed, but a powered device did not return to delivering within the wait
        return EXIT_NOT_CONFIRMED if record.get("reason") else 0
    if args.command == "undo" and args.preview:
        result = execute.preview_undo(runtime, args.change_id, args.reason, issue=True, allow_lab=True,
                                      endpoint_impact=args.endpoint_impact)
        emit(result)
        return 0 if result["result"] == "ready" else EXIT_REJECTED
    if args.command == "undo":
        record = execute.undo(runtime, args.change_id, args.reason, expected_plan_sha256=args.expect_plan_sha256,
                              allow_lab=True, endpoint_impact=args.endpoint_impact)
    else:
        record = execute.apply(runtime, args.device, parse_request(_read(args.request)),
                               expected_plan_sha256=args.expect_plan_sha256, allow_lab=True)
    emit(dict(record, lab_measurement=True) if record.get("profile_measurement") else record)
    if record.get("result") == "restarting":
        return 0
    if record.get("result") != "confirmed":
        return EXIT_NOT_CONFIRMED
    return EXIT_CONFIRMED_BLOCKED if record.get("reason") in execute.BLOCKING_REASONS else 0


def _approval_parser(commands) -> None:
    from netops_admin import approval

    approve = commands.add_parser(
        "approve", help="person on the Admin host: approve one stored MCP preview; its apply may then run once within "
                        "%d s (the preview_id is in the approval block of the preview answer)" % approval.APPLY_SECONDS)
    approve.add_argument("--config", required=True, type=Path)
    approve.add_argument("preview_id", nargs="?", help="preview_id of the preview answer")
    approve.add_argument("--list", action="store_true", help="list the stored previews that are not expired")
    approve.add_argument("--reason", help="optional note of the person; only its length is audited")
    mode = commands.add_parser(
        "approval-mode", help="operator: show or set whether an MCP apply needs a preview approved with admin approve "
                              "(enforce, the default) or only its plan_sha256 as in 1.0.21 (off); a change is audited")
    mode.add_argument("--config", required=True, type=Path)
    mode.add_argument("mode", nargs="?", choices=approval.MODES)
    mode.add_argument("--reason", help="why the mode changes (required with a mode)")


def _approval(args) -> int:
    from netops_admin import approval
    from netops_admin.audit import AuditLog
    from netops_admin.config import load_config
    from netops_admin.state import Store

    config = load_config(args.config)
    store, audit = Store(config.state_dir), AuditLog(config.audit_file)
    if args.command == "approval-mode":
        if args.mode is None:
            if args.reason is not None:
                raise Rejected(["--reason is given with a mode: enforce or off"])
            _emit(approval.mode(store))
        else:
            _emit(approval.set_mode(store, audit, args.mode, args.reason))
        return 0
    if args.list == (args.preview_id is not None):
        raise Rejected(["name one preview ID, or --list"])
    if args.list:
        if args.reason is not None:
            raise Rejected(["--reason is given with a preview ID"])
        unreadable = []
        previews = approval.listing(store, unreadable)
        _emit({"result": "ready", "mode": approval.mode(store)["mode"], "previews": previews,
               **approval.unreadable_guide(unreadable)})
        return 0
    _emit(dict(approval.approve(store, audit, args.preview_id, args.reason), result="approved"))
    return 0


def _changeset_parser(commands) -> None:
    """netops-admin changeset: registered only with the changeset implementation."""
    group = commands.add_parser("changeset", help="preview, apply, inspect or return a changeset of 2 to 8 profile "
                                "requests on different devices; not atomic: the first step that is not confirmed "
                                "stops it and the applied steps stay until changeset undo")
    actions = group.add_subparsers(dest="changeset_command", required=True)
    preview = actions.add_parser("preview", help="run the planning checks of every step without any change and print "
                                 "changeset_sha256")
    preview.add_argument("file", type=Path, help="JSON {changeset_id, reason, user_request, steps[]}, at most 64 KiB")
    run = actions.add_parser("apply", help="apply the approved changeset step by step")
    run.add_argument("file", type=Path)
    run.add_argument("--expect-changeset-sha256", required=True, help="changeset_sha256 of the approved preview")
    look = actions.add_parser("status", help="show the record of a changeset")
    look.add_argument("changeset_id")
    look.add_argument("--steps", action="store_true", help="also show each step with its operation")
    back = actions.add_parser("undo", help="return the applied steps in the opposite order, each as an undo")
    back.add_argument("changeset_id")
    back.add_argument("--reason", required=True)
    mode = back.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preview", action="store_true", help="run the planning checks of the return and print "
                      "changeset_undo_sha256, without any change")
    mode.add_argument("--expect-changeset-undo-sha256", help="changeset_undo_sha256 of the approved undo preview")
    back.add_argument("--interrupted", action="store_true", help="with --preview: settle a changeset whose process "
                      "ended while it ran (refused while that process still holds the changeset)")
    actions.add_parser("list", help="list the changesets of the state directory")
    for parser_ in actions.choices.values():
        parser_.add_argument("--config", required=True, type=Path)


def _changeset(args, *, require_export=True) -> int:
    from netops_admin import execute
    from netops_admin.config import load_config

    if getattr(args, "interrupted", False) and not args.preview:
        raise Rejected(["--interrupted is an option of changeset undo --preview"],
                       reason_codes=["changeset_input_invalid"])
    implementation = changeset.implementation()
    config = load_config(args.config)
    if args.changeset_command in ("status", "list"):
        runtime = execute.Runtime(config, None)
    else:
        runtime = build_runtime(config) if require_export else build_runtime(config, require_export=False)
    if args.changeset_command == "apply" or args.changeset_command == "undo" and not args.preview:
        runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
    with firmware_result() as finish:
        document = implementation.cli.run(runtime, args)
        _emit(finish(document))
    return changeset.exit_code(args.changeset_command, document)


def _fabric_engine_files(args, *, require_export):
    from . import execute
    from .config import load_config
    from .request import fabric_engine_restore_request

    backup_fabric_engine = plugin_host.xt_layer("adapter.backup_fabric_engine")
    fabric_engine_restore = plugin_host.xt_layer("adapter.fabric_engine_restore")
    if args.command == "backup-fabric-engine-inspect":
        _emit(backup_fabric_engine.inspect(args.input))
        return 0
    if args.command == "backup-fabric-engine-unseal":
        _emit(fabric_engine_restore.prepare_startup(args.input, args.output))
        return 0
    config = load_config(args.config)
    device = config.devices.get(args.device)
    if device is None or device.platform != "fabric_engine":
        raise Rejected(["A configured Fabric Engine device is required"])
    runtime = build_runtime(config, require_export=require_export)
    if args.command == "fabric-engine-restore":
        if args.verify:
            if args.restart:
                raise Rejected(["Use recover to verify an Admin restart restore after startup"])
            with runtime.store.lock(device.name), execute._target_lock(device):
                access = runtime.access_factory(device)
                result = fabric_engine_restore.verify_configuration(device, access.credential, args.input, args.candidate)
        else:
            request = fabric_engine_restore_request(device.name, args.candidate, args.reason, args.user_request,
                                                    args.request_id)
            result = execute.fabric_engine_restore(runtime, device, args.input, request, expected_plan=args.confirm,
                                                   console_verified_at=args.console_verified_at, restart=args.restart)
    else:
        with runtime.store.lock(device.name), execute._target_lock(device):
            access = runtime.access_factory(device)
            if args.preview:
                with plugin_host.converting():
                    result = {"result": "ready", **backup_fabric_engine.capture(device, access.credential).metadata()}
            else:
                result = backup_fabric_engine.run(device, access.credential, args.directory, args.keep)
    _emit(result)
    if result["result"] == "refused":
        return EXIT_REJECTED
    return 0 if result["result"] in ("ready", "confirmed", "matched") else EXIT_NOT_CONFIRMED


def main(argv=None, *, require_export=True) -> int:
    # admin_gate: `netops admin` passes the security modes of the instance in the environment (gate.ENVIRONMENT)
    with gate.use(gate.environment_input()):
        return _main(argv, require_export=require_export)


def _main(argv=None, *, require_export=True) -> int:
    parser = argparse.ArgumentParser(
        prog="netops-admin",
        description="Preview and apply a bounded device change with readback. Configuration requests use a return "
                    "mechanism. Operational clear is irreversible and requires an approved live preview.",
    )
    parser.add_argument("--version", action="version", version="netops-admin %s" % __version__)
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="validate a request against a snapshot and print the plan")
    plan.add_argument("--platform", required=True, choices=PLATFORMS)
    plan.add_argument("--snapshot", required=True, type=Path)
    plan.add_argument("--request", required=True, type=Path)
    plan.add_argument("--firmware")
    plan.add_argument("--vdom", help="FortiOS: select one named VDOM from a multi-VDOM snapshot")
    plan.add_argument("--policy", type=Path)
    plan.add_argument("--ports", help="Extreme Switch Engine (EXOS): the ports the switch lists in show ports no-refresh, e.g. 1-12")
    schema_plan = commands.add_parser("schema-plan", help="plan a bounded transaction against a pinned schema and rollback calibration")
    schema_plan.add_argument("--library", required=True, type=Path)
    schema_plan.add_argument("--schema-sha256", required=True)
    schema_plan.add_argument("--calibration", required=True, type=Path)
    schema_plan.add_argument("--calibration-sha256", required=True)
    schema_plan.add_argument("--snapshot", required=True, type=Path)
    schema_plan.add_argument("--operations", required=True, type=Path)
    schema_plan.add_argument("--policy", type=Path)
    schema_verify = commands.add_parser("schema-verify", help="compare a snapshot with a schema transaction prediction")
    schema_verify.add_argument("--library", required=True, type=Path)
    schema_verify.add_argument("--schema-sha256", required=True)
    schema_verify.add_argument("--plan", required=True, type=Path)
    schema_verify.add_argument("--snapshot", required=True, type=Path)
    schema_verify.add_argument("--expect", choices=("after", "before"), default="after")
    check = commands.add_parser("verify", help="compare a snapshot with the prediction of a plan")
    check.add_argument("--plan", required=True, type=Path)
    check.add_argument("--snapshot", required=True, type=Path)
    check.add_argument("--expect", choices=("after", "before"), default="after")
    run = commands.add_parser("apply", help="execute one request on a configured device")
    run.add_argument("--config", required=True, type=Path)
    run.add_argument("--device", required=True)
    run.add_argument("--request", required=True, type=Path)
    run.add_argument("--expect-plan-sha256", help="plan_sha256 of the approved preview; required for every request, "
                     "profile request or schema transaction (without it apply refuses before the device is contacted)")
    look_ahead = commands.add_parser("preview", help="run the planning checks of apply against the device and print the plan, without applying it (a FortiOS sessions clear preview temporarily sets and resets the diagnostic session filter); apply checks the current state again; apply of every request, profile or schema transaction, requires its plan_sha256 as --expect-plan-sha256")
    look_ahead.add_argument("--config", required=True, type=Path)
    look_ahead.add_argument("--device", required=True)
    look_ahead.add_argument("--request", required=True, type=Path)
    ready = commands.add_parser("doctor", help="report whether a configured device is ready for changes, without any change")
    ready.add_argument("--config", required=True, type=Path)
    ready.add_argument("--device", required=True)
    readiness_scope = ready.add_mutually_exclusive_group()
    readiness_scope.add_argument("--local", action="store_true", help="check only local readiness; exit 0 means local readiness only, remote readiness remains unverified")
    readiness_scope.add_argument("--oneshot", action="store_true", help="check readiness for FortiSwitch port bounce and PoE cycle")
    export = commands.add_parser("backup", help="preview or export an encrypted global FortiOS backup")
    export.add_argument("--host", required=True)
    export.add_argument("--port", type=int, default=443)
    export.add_argument("--login", help="FortiOS administrator; omit to use NETOPS_BACKUP_TOKEN")
    export.add_argument("--tls-sha256", required=True, help="SHA-256 of the FortiOS leaf certificate, in hexadecimal")
    export.add_argument("--directory", required=True, type=Path, help="private directory on the backup host")
    export.add_argument("--keep", type=int, default=7, help="number of encrypted backups to keep per target")
    export.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and the credential from the environment")
    export.add_argument("--config", type=Path, help="Admin configuration with --device: when REST status does not report "
                        "the serial number, it is read over SSH from that FortiGate (same model, version and build)")
    export.add_argument("--device", help="inventory FortiGate of --config whose SSH identity proves the serial number")
    export_eos = commands.add_parser("backup-eos", help="preview or export an encrypted Arista EOS running configuration")
    export_eos.add_argument("--host", required=True)
    export_eos.add_argument("--port", type=int, default=22)
    export_eos.add_argument("--login", required=True, help="EOS account with privilege 15")
    export_eos.add_argument("--ssh-host-key", required=True, help="pinned OpenSSH SHA256 host key fingerprint")
    export_eos.add_argument("--directory", required=True, type=Path, help="private directory on the backup host")
    export_eos.add_argument("--keep", type=int, default=7, help="number of encrypted backups to keep per target")
    export_eos.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    export_nxos = commands.add_parser("backup-nxos", help="preview, export or inspect an encrypted Cisco NX-OS backup")
    export_nxos.add_argument("--host", required=True)
    export_nxos.add_argument("--port", type=int, default=22)
    export_nxos.add_argument("--login", required=True, help="NX-OS account with full configuration visibility")
    export_nxos.add_argument("--ssh-host-key", required=True, help="pinned OpenSSH SHA256 host key fingerprint")
    export_nxos.add_argument("--directory", required=True, type=Path, help="private directory outside a Git worktree")
    export_nxos.add_argument("--keep", type=int, default=7, help="number of encrypted backups to keep per target")
    nxos_mode = export_nxos.add_mutually_exclusive_group()
    nxos_mode.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    nxos_mode.add_argument("--status", action="store_true", help="inspect local retention using NETOPS_BACKUP_KEY")
    export_xe = commands.add_parser("backup-xe", help="preview or export an encrypted Cisco IOS XE running configuration")
    export_xe.add_argument("--host", required=True)
    export_xe.add_argument("--port", type=int, default=22)
    export_xe.add_argument("--directory", required=True, type=Path)
    export_xe.add_argument("--login", required=True, help="IOS XE account authorized to read the configuration")
    export_xe.add_argument("--ssh-sha256", required=True, help="pinned OpenSSH SHA256 host key fingerprint")
    export_xe.add_argument("--legacy-ssh", choices=("rsa-sha1", "rsa-sha1-dh14"))
    export_xe.add_argument("--keep", type=int, default=7, help="number of encrypted backups to keep per target")
    export_xe.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    status_xe = commands.add_parser("backup-xe-status", help="authenticate and report the last Cisco IOS XE backup")
    status_xe.add_argument("--host", required=True)
    status_xe.add_argument("--port", type=int, default=22)
    status_xe.add_argument("--directory", required=True, type=Path)
    unseal = commands.add_parser("backup-unseal", help="authenticate and extract an encrypted backup to a private restore file")
    unseal.add_argument("--platform", choices=("fortios", "eos", "nxos", "ios", "xe"), default="fortios")
    unseal.add_argument("--input", required=True, type=Path)
    unseal.add_argument("--output", required=True, type=Path)
    export_ios = commands.add_parser("backup-ios", help="preview or export an encrypted Cisco IOS configuration")
    status_ios = commands.add_parser("backup-ios-status", help="check the last authenticated Cisco IOS backup")
    for command in (export_ios, status_ios):
        command.add_argument("--host", required=True)
        command.add_argument("--port", type=int, default=22)
        command.add_argument("--directory", required=True, type=Path, help="private directory outside a Git worktree")
    export_ios.add_argument("--login", required=True, help="IOS account permitted to show running-config")
    export_ios.add_argument("--ssh-sha256", required=True, help="pinned SSH key fingerprint as SHA256:...")
    export_ios.add_argument("--legacy-ssh", choices=("rsa-sha1", "rsa-sha1-dh14"))
    export_ios.add_argument("--keep", type=int, default=7)
    export_ios.add_argument("--confirm", help="plan_sha256 from the preview. Reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    export_exos = commands.add_parser("backup-exos", help="preview or export an encrypted saved Extreme Switch Engine (EXOS) configuration")
    export_exos.add_argument("--host", required=True)
    export_exos.add_argument("--port", type=int, default=22)
    export_exos.add_argument("--login", required=True)
    export_exos.add_argument("--ssh-sha256", required=True, help="pinned SSH key fingerprint as SHA256:...")
    export_exos.add_argument("--host-key", help="OpenSSH public host key '<type> <base64>' (the host_key of the device "
                             "entry) whose SHA-256 is --ssh-sha256; the key is then not scanned")
    export_exos.add_argument("--legacy-ssh", choices=("rsa-sha1", "rsa-sha1-dh14"))
    export_exos.add_argument("--identity", type=Path, help="private SSH key file; omit to use NETOPS_BACKUP_PASSWORD")
    export_exos.add_argument("--file", required=True, help="existing saved configuration filename, including .cfg")
    export_exos.add_argument("--directory", required=True, type=Path, help="private directory outside a Git worktree")
    export_exos.add_argument("--keep", type=int, default=7)
    export_exos.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY")
    unseal_exos = commands.add_parser("backup-exos-unseal", help="extract an authenticated Extreme Switch Engine (EXOS) backup to a private .cfg file")
    unseal_exos.add_argument("--input", required=True, type=Path)
    unseal_exos.add_argument("--output", required=True, type=Path)
    export_fabric = commands.add_parser("backup-fabric-engine",
                                        help="preview or seal Fabric Engine running and startup configurations")
    export_fabric.add_argument("--config", required=True, type=Path)
    export_fabric.add_argument("--device", required=True)
    export_fabric.add_argument("--directory", type=Path)
    export_fabric.add_argument("--keep", type=int, default=7)
    export_fabric.add_argument("--preview", action="store_true")
    inspect_fabric = commands.add_parser("backup-fabric-engine-inspect", help="inspect a redacted Fabric Engine backup")
    inspect_fabric.add_argument("--input", required=True, type=Path)
    unseal_fabric = commands.add_parser("backup-fabric-engine-unseal", help="extract a plaintext Fabric Engine startup file")
    unseal_fabric.add_argument("--input", required=True, type=Path)
    unseal_fabric.add_argument("--output", required=True, type=Path, help="new .cfg file in a separate private directory")
    restore_fabric = commands.add_parser("fabric-engine-restore", help="preview, activate or verify a Fabric Engine restore")
    restore_fabric.add_argument("--config", required=True, type=Path)
    restore_fabric.add_argument("--device", required=True)
    restore_fabric.add_argument("--input", required=True, type=Path, help="sealed backup")
    restore_fabric.add_argument("--candidate", required=True, help="staged intflash .cfg path")
    restore_fabric.add_argument("--request-id", default="restore-preview")
    restore_fabric.add_argument("--reason", default="Preview Fabric Engine restore")
    restore_fabric.add_argument("--user-request", default="Preview Fabric Engine restore")
    restore_fabric.add_argument("--console-verified-at", help="UTC time when the separate console last responded")
    restore_fabric.add_argument("--restart", action="store_true",
                                help="select the staged startup file and restart the switch, interrupting service")
    restore_mode = restore_fabric.add_mutually_exclusive_group()
    restore_mode.add_argument("--verify", action="store_true")
    restore_mode.add_argument("--confirm", help="approved plan_sha256")
    export_junos = commands.add_parser("backup-junos", help="preview or export an encrypted Junos configuration (optionally saving the rescue configuration)")
    export_junos.add_argument("--host", required=True)
    export_junos.add_argument("--port", type=int, default=22)
    export_junos.add_argument("--login", required=True)
    export_junos.add_argument("--ssh-sha256", required=True, help="pinned SSH key fingerprint as SHA256:...")
    export_junos.add_argument("--directory", required=True, type=Path, help="private directory outside a Git worktree")
    export_junos.add_argument("--keep", type=int, default=7)
    export_junos.add_argument("--rescue", action="store_true", help="also run request system configuration rescue save")
    export_junos.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    unseal_junos = commands.add_parser("backup-junos-unseal", help="extract an authenticated Junos backup to a private .conf file")
    unseal_junos.add_argument("--input", required=True, type=Path)
    unseal_junos.add_argument("--output", required=True, type=Path)
    restore_junos = commands.add_parser("restore-junos", help="preview or restore an encrypted Junos backup with load override and commit confirmed")
    restore_junos.add_argument("--host", required=True)
    restore_junos.add_argument("--port", type=int, default=22)
    restore_junos.add_argument("--login", required=True)
    restore_junos.add_argument("--ssh-sha256", required=True, help="pinned SSH key fingerprint as SHA256:...")
    restore_junos.add_argument("--input", required=True, type=Path, help="sealed Junos backup artifact")
    restore_junos.add_argument("--minutes", type=int, default=10, help="commit confirmed timer (2-60 minutes)")
    restore_junos.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY and NETOPS_BACKUP_PASSWORD")
    maintenance = commands.add_parser("ruckus-maintenance", help="preview or run a Ruckus Unleashed restore, plan an upgrade, or verify the return of every AP")
    maintenance.add_argument("action", choices=("restore", "upgrade", "verify"))
    maintenance.add_argument("--config", required=True, type=Path)
    maintenance.add_argument("--device", required=True)
    maintenance.add_argument("--scope", choices=("all", "failover", "policy"), help="restore: what the backup replaces")
    maintenance.add_argument("--server", help="restore: IPv4 address of the host that serves the backup file")
    maintenance.add_argument("--file", dest="file_name", help="restore: file name of the backup on that host")
    maintenance.add_argument("--backup", type=Path, help="restore: local copy of the served backup file")
    maintenance.add_argument("--current-backup", type=Path, help="backup of the current configuration (web interface)")
    maintenance.add_argument("--image", type=Path, help="upgrade: local firmware image")
    maintenance.add_argument("--target", help="upgrade: target version such as 200.15.6.212.27")
    maintenance.add_argument("--plan", type=Path, help="verify: plan JSON of the preview")
    maintenance.add_argument("--wait", type=int, default=0, help="verify: seconds to wait for the return of every AP")
    maintenance.add_argument("--execute", action="store_true", help="restore only: run the restore (explicit opt-in)")
    maintenance.add_argument("--confirm", help="plan_sha256 of the preview, required with --execute")
    fortios_ops = commands.add_parser("fortios-maintenance", help="plan and verify FortiOS failover, restart and firmware")
    fortios_ops.add_argument("action", choices=fortios_maintenance.ACTIONS)
    fortios_ops.add_argument("--config", type=Path, required=True)
    fortios_ops.add_argument("--device", required=True)
    fortios_ops.add_argument("--request", type=Path, help="maintenance request JSON")
    fortios_ops.add_argument("--execute", action="store_true", help="run the approved action")
    fortios_ops.add_argument("--confirm", help="approved plan_sha256 for --execute or verify")
    fortios_ops.add_argument("--change-id", help="recorded maintenance change for verify")
    restore_fortios = commands.add_parser(
        "fortios-restore", help="preview, run, verify or undo the restore of a protected FortiOS archive on a "
                                "standalone FortiGate of the same model and build (FortiOS restarts)")
    restore_fortios.add_argument("--config", type=Path, required=True)
    restore_fortios.add_argument("--device", required=True)
    restore_source = restore_fortios.add_mutually_exclusive_group()
    restore_source.add_argument("--input", type=Path, help="sealed archive of admin backup; reads NETOPS_BACKUP_KEY")
    restore_source.add_argument("--undo", help="change ID of a confirmed fortios-restore whose pre-image returns")
    restore_source.add_argument("--verify", help="change ID of a sent restore to verify after the restart")
    restore_fortios.add_argument("--expected-serial", help="serial number of the source FortiGate; required for an "
                                 "archive without serial binding (NetOps 1.0.20)")
    restore_fortios.add_argument("--https-host", help="HTTPS address of the FortiGate (default: its inventory address)")
    restore_fortios.add_argument("--https-port", type=int, default=443)
    restore_fortios.add_argument("--tls-sha256", help="SHA-256 of the FortiOS leaf certificate, in hexadecimal")
    restore_fortios.add_argument("--login", help="FortiOS administrator for HTTPS; omit to use NETOPS_BACKUP_TOKEN, "
                                 "else NETOPS_BACKUP_PASSWORD holds its password")
    restore_fortios.add_argument("--directory", type=Path, help="private directory for the sealed pre-image")
    restore_fortios.add_argument("--console-verified-at", help="UTC time YYYY-MM-DDTHH:MM:SSZ when a separate console "
                                 "of the FortiGate was last proven to answer (at most 15 minutes before)")
    restore_fortios.add_argument("--endpoint-impact", help="the device name again: the whole FortiGate restarts")
    restore_fortios.add_argument("--request-id")
    restore_fortios.add_argument("--reason")
    restore_fortios.add_argument("--user-request", help="the request of the person, as written")
    restore_fortios.add_argument("--confirm", help="approved plan_sha256 (apply, or the plan of --verify)")
    enroll = commands.add_parser("enroll", help="operator: test actual on-device rollback before enabling writes")
    enroll.add_argument("--config", required=True, type=Path)
    enroll.add_argument("--device", required=True)
    enrollment_scope = enroll.add_mutually_exclusive_group(required=True)
    enrollment_scope.add_argument("--oneshot", action="store_true",
                                  help="verify FortiSwitch one-shot access without an on-device rollback probe")
    enrollment_scope.add_argument("--fabric-engine", action="store_true",
                                  help="verify Fabric Engine identity and both pinned ACLI roles without changing the device")
    enrollment_scope.add_argument("--linux", action="store_true",
                                  help="Linux: record the account baseline and let a safeguard with an empty change "
                                       "expire (self-test, ends as reverted)")
    enrollment_scope.add_argument("--zoneflex", action="store_true",
                                  help="ZoneFlex standalone: record AP identity and built-in account without writing")
    enrollment_scope.add_argument("--probe", help="unused IPv4 subnet for FortiOS, unused VLAN tag for Extreme Switch Engine (EXOS), "
                        "an unused Ethernet interface for EOS, IOS, IOS XE and NX-OS (its description is set and returned), "
                        "POOL:MEMBER:REAL_SERVER:PORT (an unused member number, created disabled) or "
                        "certificate/GROUP:MEMBER:REPLACEMENT (an existing test certificate group member) for FortiADC")
    look = commands.add_parser("status", help="show the journal record and check for the return of a restarting Junos device")
    look.add_argument("--config", required=True, type=Path)
    look.add_argument("--change-id")
    look.add_argument("--request-id")
    heal = commands.add_parser("recover", help="settle operations left running by an interruption")
    heal.add_argument("--config", required=True, type=Path)
    heal.add_argument("--device", required=True)
    restore_lab = commands.add_parser("restore-lab-measurement-state",
                                      help="rebuild damaged lab measurement state from the local Admin audit")
    restore_lab.add_argument("--config", required=True, type=Path)
    resend = commands.add_parser("notify-retry", help="deliver the notification of a finished operation again")
    resend.add_argument("--config", required=True, type=Path)
    resend.add_argument("--change-id", required=True)
    free = commands.add_parser("unblock", help="administrator: lift the block of a device after investigation")
    free.add_argument("--config", required=True, type=Path)
    free.add_argument("--device", required=True)
    free.add_argument("--reason", required=True)
    back = commands.add_parser("undo", help="person: return a confirmed operation as a new operation behind a safeguard")
    back.add_argument("--config", required=True, type=Path)
    back.add_argument("--change-id", required=True)
    back.add_argument("--reason", required=True)
    back.add_argument("--expect-plan-sha256", help="hash from the approved undo preview when the operation requires it")
    back.add_argument("--endpoint-impact", help="accept the client impact of undoing Ruckus WLAN tuning or roaming")
    back.add_argument("--preview", action="store_true",
                      help="run the planning checks of the undo and print its plan, without any change; the undo checks again")
    cycle = commands.add_parser("poe-cycle", help="Extreme Switch Engine (EXOS), Arista EOS, FortiOS, Junos and Cisco IOS/IOS XE: "
                                                  "power-cycle one PoE port; no undo")
    bounce = commands.add_parser("port-bounce", help="Extreme Switch Engine (EXOS), Arista EOS, FortiOS, Junos, NX-OS and Cisco IOS/IOS XE: bounce one Ethernet port "
                                                     "with a verified down and up sequence; no undo")
    for parser_ in (cycle, bounce):
        parser_.add_argument("--config", required=True, type=Path)
        parser_.add_argument("--device", required=True)
        parser_.add_argument("--port", required=True, help="one port: number or slot:port on Extreme Switch Engine (EXOS), EthernetN on EOS, SERIAL:portN on FortiOS, the full name (GigabitEthernet1/0/5) on IOS")
        parser_.add_argument("--reason", required=True)
        parser_.add_argument("--user-request", required=True, help="the request of the person, as written")
        parser_.add_argument("--request-id", required=True)
        parser_.add_argument("--endpoint-impact", help="name the port again after the person accepted that the device on it (LLDP neighbor, "
                                                       "learned MAC or powered device) loses its link or power; when the preview requires it, "
                                                       "pass it identically with --preview and apply")
        parser_.add_argument("--expect-plan-sha256", help="approved preview hash, required for every bounce and every PoE cycle")
        parser_.add_argument("--preview", action="store_true",
                             help="run the planning checks of the operation and print its plan, without any change; apply checks again")
    for name in LEGACY_MEMBER_COMMANDS:
        retired = commands.add_parser(name, help="retired FortiADC command", description=LEGACY_MEMBER_GUIDE)
        for flag in ("--config", "--device", "--pool", "--member", "--expect-plan-sha256"):
            retired.add_argument(flag, help=argparse.SUPPRESS)
        retired.add_argument("--preview", action="store_true", help=argparse.SUPPRESS)
        if name == "pool-member":
            retired.add_argument("--status", help=argparse.SUPPRESS)
        elif name == "pool-member-add":
            retired.add_argument("--real-server", help=argparse.SUPPRESS)
            retired.add_argument("--service-port", help=argparse.SUPPRESS)
    cert_import = commands.add_parser("certificate-import", help="preview or import a new FortiADC PEM certificate from private files")
    cert_import.add_argument("--config", type=Path, required=True)
    cert_import.add_argument("--device", required=True)
    cert_import.add_argument("--name", required=True)
    cert_import.add_argument("--certificate", type=Path, required=True)
    cert_import.add_argument("--key", type=Path, required=True)
    cert_import.add_argument("--confirm", help="approved plan_sha256 from the import preview")
    restore_exos = commands.add_parser("exos-restore", help="preview or select a verified saved Extreme Switch Engine (EXOS) "
                                       "configuration as the boot configuration, optionally with a restart")
    restore_exos.add_argument("--config", type=Path, required=True)
    restore_exos.add_argument("--device", required=True)
    restore_exos.add_argument("--file", required=True, help="saved configuration file on the switch, NAME.cfg")
    restore_exos.add_argument("--backup", type=Path, help="sealed backup-exos artifact the saved file must equal; "
                              "reads NETOPS_BACKUP_KEY")
    restore_exos.add_argument("--restart", action="store_true", help="restart the switch into the selected file")
    restore_exos.add_argument("--console-verified-at", help="UTC time YYYY-MM-DDTHH:MM:SSZ when a separate console of "
                              "the switch was last proven to answer; required with --restart")
    restore_exos.add_argument("--confirm", help="plan_sha256 from the preview")
    maintain_exos = commands.add_parser("exos-maintenance", help="Extreme Switch Engine (EXOS) boot state, image download into the "
                                        "inactive partition, boot image choice and restart")
    maintain_exos.add_argument("--config", type=Path, required=True)
    maintain_exos.add_argument("--device", required=True)
    maintain_exos.add_argument("--action", required=True, choices=("status", "download", "select-image", "restart"))
    maintain_exos.add_argument("--server", help="download: TFTP server name or address")
    maintain_exos.add_argument("--image", help="download: image file name NAME.xos")
    maintain_exos.add_argument("--vr", default="VR-Mgmt", help="download: virtual router of the server path")
    maintain_exos.add_argument("--version", help="download: the version the image installs")
    maintain_exos.add_argument("--partition", choices=("primary", "secondary"), help="select-image: the partition")
    maintain_exos.add_argument("--console-verified-at", help="UTC time YYYY-MM-DDTHH:MM:SSZ when a separate console "
                               "of the switch was last proven to answer; required by select-image and restart")
    maintain_exos.add_argument("--confirm", help="plan_sha256 from the preview")
    _approval_parser(commands)
    if changeset.implementation() is not None:
        _changeset_parser(commands)
    args = parser.parse_args(argv)
    try:
        if args.command in LEGACY_MEMBER_COMMANDS:
            raise Rejected(["admin %s is retired. %s" % (args.command, LEGACY_MEMBER_GUIDE)])
        if args.command in ("approve", "approval-mode"):
            return _approval(args)
        if args.command == "restore-lab-measurement-state":
            from netops_admin.audit import AuditLog
            from netops_admin.config import load_config
            from netops_admin.state import Store

            config = load_config(args.config)
            Store(config.state_dir).audit_lab_measurement(AuditLog(config.audit_file), config.lab_measurement,
                                                        restore=True)
            _emit({"result": "confirmed", "active": sorted(config.lab_measurement)})
            return 0
        if args.command in ("backup-fabric-engine", "backup-fabric-engine-inspect", "backup-fabric-engine-unseal",
                            "fabric-engine-restore"):
            if args.command == "backup-fabric-engine" and not args.preview and args.directory is None:
                raise Rejected(["--directory is required when writing a Fabric Engine backup"])
            if args.command == "fabric-engine-restore" and args.confirm and args.request_id == "restore-preview":
                raise Rejected(["--request-id is required to activate a Fabric Engine restore"])
            return _fabric_engine_files(args, require_export=require_export)
        if args.command in ("exos-restore", "exos-maintenance"):
            from netops_admin.config import load_config
            exos_maintenance = plugin_host.xt_layer("adapter.exos_maintenance")
            exos_restore = plugin_host.xt_layer("adapter.exos_restore")
            config = load_config(args.config)
            device = config.devices.get(args.device)
            if device is None:
                raise Rejected(["unknown Admin device"])
            runtime = build_runtime(config, require_export=require_export)
            if args.confirm:
                runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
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
            _emit(result)
            # restarting (not yet verified) and incomplete (a restore whose requested restart was refused) are no
            # success: only a preview, a read and a confirmed write exit 0
            return {"ready": 0, "read": 0, "confirmed": 0, "unknown": EXIT_UNKNOWN,
                    "incomplete": EXIT_NOT_CONFIRMED, "refused": EXIT_REJECTED}.get(result["result"], EXIT_NOT_CONFIRMED)
        if args.command == "certificate-import":
            from netops_admin.fortinet_execution import import_certificate
            from netops_admin.config import load_config
            config = load_config(args.config)
            device = config.devices.get(args.device)
            if device is None:
                raise Rejected(["unknown Admin device"])
            runtime = build_runtime(config, require_export=require_export)
            if args.confirm:
                runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
            result = import_certificate(runtime, device,
                                                 args.name, args.certificate, args.key, args.confirm)
            _emit(result)
            return {"unknown": EXIT_UNKNOWN, "refused": EXIT_REJECTED}.get(result["result"], 0)
        if args.command == "backup":
            from netops_admin import backup
            ssh_identity = device_address = None
            if (args.config is None) != (args.device is None):
                raise Rejected(["--config and --device name the inventory FortiGate together"],
                               reason_codes=["backup_request_invalid"])
            if args.device is not None:
                fortios_restore = plugin_host.exports("fortios_restore")
                from netops_admin.config import load_config

                config = load_config(args.config)
                device = config.devices.get(args.device)
                if device is None or device.platform != "fortios":
                    raise Rejected(["Name a FortiOS device from the Admin inventory"],
                                   reason_codes=["backup_request_invalid"])
                device_address = device.address
                if args.confirm:
                    runtime = build_runtime(config, require_export=require_export)

                    def ssh_identity():
                        return fortios_restore.source_identity(plugin_host.resources("fortios-restore", "fortios", args.device), runtime)
            _emit(backup.run(args.host, args.port, args.login, args.tls_sha256, args.directory, args.keep, args.confirm,
                             device=args.device, device_address=device_address, ssh_identity=ssh_identity))
            return 0
        if args.command == "backup-eos":
            from netops_admin import backup_eos
            _emit(backup_eos.run(args.host, args.port, args.login, args.ssh_host_key, args.directory, args.keep,
                                 args.confirm))
            return 0
        if args.command == "backup-nxos":
            from netops_admin import backup_nxos
            _emit(backup_nxos.run(args.host, args.port, args.login, args.ssh_host_key, args.directory, args.keep,
                                  args.confirm, status=args.status))
            return 0
        if args.command == "backup-xe":
            from netops_admin import backup_xe
            result = backup_xe.run(args.host, args.port, args.login, args.ssh_sha256, args.directory, args.keep,
                                   args.confirm, legacy=args.legacy_ssh)
            _emit(result)
            return 0 if result.get("retention_ok", True) else EXIT_NOT_CONFIRMED
        if args.command == "backup-xe-status":
            from netops_admin import backup_xe
            result = backup_xe.status(args.host, args.port, args.directory)
            _emit(result)
            return 0 if result["result"] == "confirmed" else EXIT_NOT_CONFIRMED
        if args.command == "backup-unseal":
            if args.platform == "eos":
                from netops_admin import backup_eos as backup
            elif args.platform == "xe":
                from netops_admin import backup_xe as backup
            elif args.platform == "nxos":
                from netops_admin import backup_nxos as backup
            elif args.platform == "ios":
                from netops_admin import backup_ios as backup
            else:
                from netops_admin import backup
            _emit(backup.unseal(args.input, args.output))
            return 0
        if args.command == "backup-ios":
            from netops_admin import backup_ios
            result = backup_ios.run(args.host, args.port, args.login, args.ssh_sha256, args.directory,
                                    args.keep, args.confirm, legacy=args.legacy_ssh)
            _emit(result)
            return EXIT_NOT_CONFIRMED if result.get("retention_ok") is False else 0
        if args.command == "backup-ios-status":
            from netops_admin import backup_ios
            result = backup_ios.status(args.host, args.port, args.directory)
            _emit(result)
            return EXIT_NOT_CONFIRMED if result["result"] == "missing" else 0
        if args.command == "backup-exos":
            backup_exos = plugin_host.xt_layer("adapter.backup_exos")
            _emit(backup_exos.run(args.host, args.port, args.login, args.ssh_sha256, args.file, args.directory,
                                  args.keep, args.confirm, identity=args.identity, legacy=args.legacy_ssh,
                                  host_key=args.host_key))
            return 0
        if args.command == "backup-junos":
            from netops_admin import backup_junos
            _emit(backup_junos.run(args.host, args.port, args.login, args.ssh_sha256, args.directory, args.keep,
                                   args.confirm, rescue=args.rescue))
            return 0
        if args.command == "backup-junos-unseal":
            from netops_admin import backup_junos
            _emit(backup_junos.unseal(args.input, args.output))
            return 0
        if args.command == "restore-junos":
            from netops_admin import backup_junos
            result = backup_junos.restore(args.host, args.port, args.login, args.ssh_sha256, args.input, args.minutes,
                                          args.confirm)
            _emit(result)
            return {"ready": 0, "confirmed": 0, "rejected": EXIT_REJECTED, "refused": EXIT_REJECTED,
                    "unknown": EXIT_UNKNOWN, "revert-failed": EXIT_UNKNOWN}.get(result["result"], EXIT_NOT_CONFIRMED)
        if args.command == "fortios-maintenance":
            from netops_admin.config import load_config

            if ((args.execute or args.action == "verify") != bool(args.confirm)
                    or args.execute and args.action in ("status", "verify")
                    or (args.action == "verify") != bool(args.change_id)):
                raise Rejected(["Supply --confirm with --execute or verify, and --change-id for verify"],
                               reason_codes=["fortios_maint_request_invalid"])
            request = _json(args.request, "maintenance request") if args.request else None
            result = run_maintenance(build_runtime(load_config(args.config)), args.device, args.action,
                                             request, expected_plan_sha256=args.confirm, change_id=args.change_id)
            _emit(result)
            return 0 if result["result"] in ("ready", "confirmed", "restarting", "switching") else EXIT_UNKNOWN
        if args.command == "fortios-restore":
            fortios_restore = plugin_host.exports("fortios_restore")
            from netops_admin.config import load_config

            config = load_config(args.config)
            runtime = build_runtime(config, require_export=require_export)
            if args.verify is not None:
                result = plugin_host.plugin_call("fortios-restore", "fortios",
                    fortios_restore.RestoreRequest(runtime, expected_plan_sha256=args.confirm, verify=args.verify), target=args.device)
            else:
                device = config.devices.get(args.device)
                request = {
                    "archive": str(args.input.absolute()) if args.input else None, "undo": args.undo,
                    "expected_serial": args.expected_serial,
                    "https": {"host": args.https_host or (device.address if device else None),
                              "port": args.https_port, "tls_sha256": args.tls_sha256, "login": args.login},
                    "directory": str(args.directory.absolute()) if args.directory else None,
                    "console_verified_at": args.console_verified_at, "endpoint_impact": args.endpoint_impact,
                    "request_id": args.request_id, "reason": args.reason, "user_request": args.user_request}
                if args.confirm:
                    runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
                result = plugin_host.plugin_call("fortios-restore", "fortios",
                    fortios_restore.RestoreRequest(runtime, request, expected_plan_sha256=args.confirm), target=args.device)
            _emit(result)
            # restarting is a sent restore that verify has not confirmed yet; only ready and confirmed exit 0
            return {"ready": 0, "confirmed": 0, "restarting": EXIT_NOT_CONFIRMED, "unknown": EXIT_UNKNOWN,
                    "rejected": EXIT_REJECTED}.get(result["result"], EXIT_NOT_CONFIRMED)
        if args.command == "ruckus-maintenance":
            from netops_admin import family_ruckus
            from netops_admin.access import DeviceAccess
            from netops_admin.config import load_config
            config = load_config(args.config)
            device = config.devices.get(args.device)
            if device is None or device.platform != "ruckus":
                raise Rejected(["device %s is not a Ruckus Unleashed device of the configuration" % args.device])
            audit = None
            if args.execute:
                # the restore runs outside the change engine: its start and outcome go to the Admin audit
                from netops_admin.audit import AuditLog
                audit = AuditLog(config.audit_file)
                audit.check_writable()
            result = family_ruckus.maintenance().run(
                DeviceAccess(device), args.device, args.action, scope=args.scope, server=args.server,
                file_name=args.file_name, backup=args.backup, current_backup=args.current_backup, image=args.image,
                target=args.target, plan=_json(args.plan, "maintenance plan") if args.plan else None,
                execute=args.execute, confirm=args.confirm, wait=args.wait, audit=audit)
            _emit(result)
            return {"ready": 0, "confirmed": 0, "rejected": EXIT_REJECTED, "refused": EXIT_REJECTED}.get(
                result["result"], EXIT_UNKNOWN)
        if args.command == "backup-exos-unseal":
            backup_exos = plugin_host.xt_layer("adapter.backup_exos")
            _emit(backup_exos.unseal(args.input, args.output))
            return 0
        if args.command in ("apply", "status", "recover", "unblock", "notify-retry", "undo", "enroll",
                            "preview", "doctor", "poe-cycle", "port-bounce"):
            with firmware_result() as finish:
                return _operate(args, finish, require_export=require_export)
        if args.command == "changeset":
            return _changeset(args, require_export=require_export)
        if args.command in ("schema-plan", "schema-verify"):
            from netops_core import schema
            schema_plan = plugin_host.exports("schema_plan")
            schema_policy = plugin_host.exports("schema_policy")
            try:
                library = schema.load(args.library, args.schema_sha256)
                text = _read(args.snapshot).decode("utf-8")
            except (ValueError, UnicodeError):
                raise Rejected(["the pinned schema or UTF-8 snapshot cannot be read"]) from None
            if args.command == "schema-plan":
                calibration = plugin_host.ConvertingObject(schema_policy.load(library, args.calibration, args.calibration_sha256), plugin_host.to_role)
                document = schema_plan.build(library, calibration, text, _json(args.operations, "schema operations"),
                                             _policy(args.policy), host=plugin_host.host())
                _emit(document)
                return 0
            result = schema_plan.verify(library, _read_plan(args.plan, "schema plan"), text, args.expect,
                         host=plugin_host.host())
            _emit(result)
            return 0 if result["result"] == "match" else EXIT_MISMATCH
        if args.command == "plan":
            request = parse_request(_read(args.request))
            document = build_plan(args.platform, _read(args.snapshot), request,
                                  firmware=args.firmware, protected=_policy(args.policy), ports=_ports(args.ports),
                                  vdom=args.vdom)
            _emit(document)
            return 0
        # a file has no live session and no secret tags; a FortiOS plan is compared over the
        # public text only (secrets: not-compared)
        result = verify(_read_plan(args.plan, "plan"), _read(args.snapshot), expect=args.expect, offline=True)
        _emit(result)
        return 0 if result["result"] == "match" else EXIT_MISMATCH
    except Rejected as exc:
        _emit({"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes, "reason_details": exc.reason_details})
        return EXIT_REJECTED
