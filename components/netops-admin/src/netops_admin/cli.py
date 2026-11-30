from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from netops_admin import __version__, changeset, ios
from netops_admin.engine import build_plan, verify
from netops_admin.errors import Rejected, shown
from netops_admin.jsontext import loads
from netops_admin.membership import ports as port_list
from netops_admin.profiles import PLATFORMS
from netops_core.inputs import InputError, read_regular
from netops_admin.request import parse_request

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
        return port_list(value)
    except ValueError:
        raise Rejected(["--ports is not a port list"]) from None


def _emit(document) -> None:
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


def _operate(args, *, require_export=True) -> int:
    from netops_admin import execute
    from netops_admin.config import load_config

    config = load_config(args.config)
    if args.command == "status":
        store = execute.Store(config.state_dir)
        change_id = args.change_id
        if change_id is None and args.request_id:
            known = store.request(args.request_id)
            change_id = None if known is None else known["change_id"]
        record = None if change_id is None else store.operation(change_id)
        if record is None:
            raise Rejected(["no operation matches"])
        _emit(execute.refresh_delivery(execute.Runtime(config, None), record))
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
        _emit(report)
        return 0 if report["local_ready" if args.local else "ready"] else EXIT_NOT_READY
    if args.command == "preview":
        result = execute.preview(runtime, args.device, parse_request(_read(args.request)), allow_lab=True)
        _emit(result)
        return 0 if result["result"] == "ready" else EXIT_REJECTED
    if args.command == "enroll":
        from netops_admin import enrollment
        if args.oneshot:
            record = enrollment.run(runtime, args.device, args.probe, oneshot=True)
        else:
            record = enrollment.run(runtime, args.device, args.probe)
        _emit(record)
        return 0 if record.get("enrollment") == "valid" else EXIT_NOT_CONFIRMED
    if args.command == "unblock":
        _emit({"device": args.device, "unblocked": execute.unblock(runtime, args.device, args.reason)})
        return 0
    if args.command == "notify-retry":
        _emit(execute.notify_retry(runtime, args.change_id))
        return 0
    if args.command == "recover":
        settled = execute.recover(runtime, args.device)
        _emit({"device": args.device, "settled": settled})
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
            from netops_admin import exec_fortios as cycle_adapter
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
            _emit(result)
            return 0 if result["result"] == "ready" else EXIT_REJECTED
        record = cycle_adapter.apply(runtime, args.device, args.command, cycle,
                                 expected_plan_sha256=args.expect_plan_sha256)
        _emit(record)
        if record.get("result") != "confirmed":
            return EXIT_NOT_CONFIRMED
        if record.get("reason") in execute.BLOCKING_REASONS:
            return EXIT_CONFIRMED_BLOCKED
        # confirmed, but the link or the powered device did not come back within the wait
        return EXIT_NOT_CONFIRMED if record.get("reason") else 0
    if args.command in execute.CYCLE_KINDS:
        from netops_admin import exos_poe
        cycle = exos_poe.request(args.device, args.port, args.reason, args.user_request, args.request_id,
                                 action=args.command, endpoint_impact=args.endpoint_impact)
        if args.preview:
            result = exos_poe.preview(runtime, args.device, cycle, action=args.command)
            _emit(result)
            return 0 if result["result"] == "ready" else EXIT_REJECTED
        record = exos_poe.apply(runtime, args.device, cycle, action=args.command,
                                expected_plan_sha256=args.expect_plan_sha256)
        _emit(record)
        if record.get("result") != "confirmed":
            return EXIT_NOT_CONFIRMED
        if record.get("reason") in execute.BLOCKING_REASONS:
            return EXIT_CONFIRMED_BLOCKED
        # confirmed, but a powered device did not return to delivering within the wait
        return EXIT_NOT_CONFIRMED if record.get("reason") else 0
    if args.command == "undo" and args.preview:
        result = execute.preview_undo(runtime, args.change_id, args.reason, issue=True, allow_lab=True)
        _emit(result)
        return 0 if result["result"] == "ready" else EXIT_REJECTED
    if args.command == "undo":
        record = execute.undo(runtime, args.change_id, args.reason, expected_plan_sha256=args.expect_plan_sha256,
                              allow_lab=True)
    else:
        record = execute.apply(runtime, args.device, parse_request(_read(args.request)),
                               expected_plan_sha256=args.expect_plan_sha256, allow_lab=True)
    _emit(dict(record, lab_measurement=True) if record.get("profile_measurement") else record)
    if record.get("result") != "confirmed":
        return EXIT_NOT_CONFIRMED
    return EXIT_CONFIRMED_BLOCKED if record.get("reason") in execute.BLOCKING_REASONS else 0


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
    document = implementation.cli.run(runtime, args)
    _emit(document)
    return changeset.exit_code(args.changeset_command, document)


def main(argv=None, *, require_export=True) -> int:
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
    plan.add_argument("--policy", type=Path)
    plan.add_argument("--ports", help="ExtremeXOS: the ports the switch lists in show ports no-refresh, e.g. 1-12")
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
    export_exos = commands.add_parser("backup-exos", help="preview or export an encrypted saved ExtremeXOS configuration")
    export_exos.add_argument("--host", required=True)
    export_exos.add_argument("--port", type=int, default=22)
    export_exos.add_argument("--login", required=True)
    export_exos.add_argument("--ssh-sha256", required=True, help="pinned SSH key fingerprint as SHA256:...")
    export_exos.add_argument("--legacy-ssh", choices=("rsa-sha1", "rsa-sha1-dh14"))
    export_exos.add_argument("--identity", type=Path, help="private SSH key file; omit to use NETOPS_BACKUP_PASSWORD")
    export_exos.add_argument("--file", required=True, help="existing saved configuration filename, including .cfg")
    export_exos.add_argument("--directory", required=True, type=Path, help="private directory outside a Git worktree")
    export_exos.add_argument("--keep", type=int, default=7)
    export_exos.add_argument("--confirm", help="plan_sha256 from the preview; reads NETOPS_BACKUP_KEY")
    unseal_exos = commands.add_parser("backup-exos-unseal", help="extract an authenticated ExtremeXOS backup to a private .cfg file")
    unseal_exos.add_argument("--input", required=True, type=Path)
    unseal_exos.add_argument("--output", required=True, type=Path)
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
    enroll = commands.add_parser("enroll", help="operator: test actual on-device rollback before enabling writes")
    enroll.add_argument("--config", required=True, type=Path)
    enroll.add_argument("--device", required=True)
    enrollment_scope = enroll.add_mutually_exclusive_group(required=True)
    enrollment_scope.add_argument("--oneshot", action="store_true",
                                  help="verify FortiSwitch one-shot access without an on-device rollback probe")
    enrollment_scope.add_argument("--probe", help="unused IPv4 subnet for FortiOS, unused VLAN tag for EXOS, "
                        "an unused Ethernet interface for EOS, IOS, IOS XE and NX-OS (its description is set and returned), "
                        "POOL:MEMBER:REAL_SERVER:PORT (an unused member number, created disabled) or "
                        "certificate/GROUP:MEMBER:REPLACEMENT (an existing test certificate group member) for FortiADC")
    look = commands.add_parser("status", help="show the journal record of an operation")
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
    back.add_argument("--expect-plan-sha256", help="hash from the approved undo preview, required for a profile batch")
    back.add_argument("--preview", action="store_true",
                      help="run the planning checks of the undo and print its plan, without any change; the undo checks again")
    cycle = commands.add_parser("poe-cycle", help="ExtremeXOS, Arista EOS, FortiOS, Junos and Cisco IOS/IOS XE: "
                                                  "power-cycle one PoE port; no undo")
    bounce = commands.add_parser("port-bounce", help="ExtremeXOS, Arista EOS, FortiOS, Junos, NX-OS and Cisco IOS/IOS XE: bounce one Ethernet port "
                                                     "with a verified down and up sequence; no undo")
    for parser_ in (cycle, bounce):
        parser_.add_argument("--config", required=True, type=Path)
        parser_.add_argument("--device", required=True)
        parser_.add_argument("--port", required=True, help="one port: number or slot:port on EXOS, EthernetN on EOS, SERIAL:portN on FortiOS, the full name (GigabitEthernet1/0/5) on IOS")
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
    if changeset.implementation() is not None:
        _changeset_parser(commands)
    args = parser.parse_args(argv)
    try:
        if args.command in LEGACY_MEMBER_COMMANDS:
            raise Rejected(["admin %s is retired. %s" % (args.command, LEGACY_MEMBER_GUIDE)])
        if args.command == "restore-lab-measurement-state":
            from netops_admin.audit import AuditLog
            from netops_admin.config import load_config
            from netops_admin.state import Store

            config = load_config(args.config)
            Store(config.state_dir).audit_lab_measurement(AuditLog(config.audit_file), config.lab_measurement,
                                                        restore=True)
            _emit({"result": "confirmed", "active": sorted(config.lab_measurement)})
            return 0
        if args.command == "certificate-import":
            from netops_admin import fortiadc_certificate_import
            from netops_admin.config import load_config
            config = load_config(args.config)
            device = config.devices.get(args.device)
            if device is None:
                raise Rejected(["unknown Admin device"])
            runtime = build_runtime(config, require_export=require_export)
            if args.confirm:
                runtime.store.audit_lab_measurement(runtime.audit, config.lab_measurement)
            result = fortiadc_certificate_import.import_certificate(runtime, device,
                                                 args.name, args.certificate, args.key, args.confirm)
            _emit(result)
            return EXIT_UNKNOWN if result["result"] == "unknown" else 0
        if args.command == "backup":
            from netops_admin import backup
            _emit(backup.run(args.host, args.port, args.login, args.tls_sha256, args.directory, args.keep, args.confirm))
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
            from netops_admin import backup_exos
            _emit(backup_exos.run(args.host, args.port, args.login, args.ssh_sha256, args.file, args.directory,
                                  args.keep, args.confirm, identity=args.identity, legacy=args.legacy_ssh))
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
            return {"ready": 0, "confirmed": 0, "rejected": EXIT_REJECTED,
                    "unknown": EXIT_UNKNOWN, "revert-failed": EXIT_UNKNOWN}.get(result["result"], EXIT_NOT_CONFIRMED)
        if args.command == "backup-exos-unseal":
            from netops_admin import backup_exos
            _emit(backup_exos.unseal(args.input, args.output))
            return 0
        if args.command in ("apply", "status", "recover", "unblock", "notify-retry", "undo", "enroll",
                            "preview", "doctor", "poe-cycle", "port-bounce"):
            return _operate(args, require_export=require_export)
        if args.command == "changeset":
            return _changeset(args, require_export=require_export)
        if args.command in ("schema-plan", "schema-verify"):
            from netops_core import schema
            from netops_admin import schema_plan, schema_policy
            try:
                library = schema.load(args.library, args.schema_sha256)
                text = _read(args.snapshot).decode("utf-8")
            except (ValueError, UnicodeError):
                raise Rejected(["the pinned schema or UTF-8 snapshot cannot be read"]) from None
            if args.command == "schema-plan":
                calibration = schema_policy.load(library, args.calibration, args.calibration_sha256)
                document = schema_plan.build(library, calibration, text, _json(args.operations, "schema operations"),
                                             _policy(args.policy))
                _emit(document)
                return 0
            result = schema_plan.verify(library, _json(args.plan, "schema plan"), text, args.expect)
            _emit(result)
            return 0 if result["result"] == "match" else EXIT_MISMATCH
        if args.command == "plan":
            request = parse_request(_read(args.request))
            document = build_plan(args.platform, _read(args.snapshot), request,
                                  firmware=args.firmware, protected=_policy(args.policy), ports=_ports(args.ports))
            _emit(document)
            return 0
        # a file has no live session and no secret tags; a FortiOS plan is compared over the
        # public text only (secrets: not-compared) and a FortiOS plan of 1.0.13 is refused (fortios_legacy_plan_offline)
        result = verify(_json(args.plan, "plan"), _read(args.snapshot), expect=args.expect, offline=True)
        _emit(result)
        return 0 if result["result"] == "match" else EXIT_MISMATCH
    except Rejected as exc:
        _emit({"result": "rejected", "reasons": exc.reasons, "reason_codes": exc.reason_codes, "reason_details": exc.reason_details})
        return EXIT_REJECTED
