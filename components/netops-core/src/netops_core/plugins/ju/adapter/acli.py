"""Junos decisions for changesets and the Admin command line."""

from netops_core.changeset import refuse

TRUNK_PLATFORM = "junos"
RESTORE_COMMAND = "restore-junos"


def changeset_model__step_input(body, index):
    if body["op"] == "reboot" or body["table"] == "system-reboot":
        raise refuse("changeset_step_unsupported", "Junos reboot requires a standalone operation", index=index)


def changeset_model__check_trunk_addition(vlans, after, before, plan, port, snapshot_text, *, unrelated):
    new = {vlan["predicted"]["after"]["name"] for vlan in vlans}
    desired = set(after.get("trunk-vlans", "").split())
    if unrelated(new, desired):
        return
    from ..plan import junos

    previous = set(before.get("trunk-vlans", "").split())
    snapshot = junos.load(snapshot_text, plan["firmware"])
    _, owners, unsupported = snapshot.owners(port["table"], port["key"])
    explicit = not unsupported and "members" in owners and all(source.kind == "interface" for source in owners.values())
    return new, desired, previous, explicit


def cli__operate(platform):
    if platform == "junos":
        from . import junos_cycle as cycle_adapter
        return cycle_adapter


def exit_code(command, result, *, rejected, unknown, not_confirmed):
    if command != RESTORE_COMMAND:
        return 0
    return {"ready": 0, "confirmed": 0, "rejected": rejected, "refused": rejected,
            "unknown": unknown, "revert-failed": unknown}.get(result["result"], not_confirmed)


def cli__main(args, *, scan, run_command, open_session, monotonic):
    if args.command == "backup-junos":
        from . import backup_junos
        return backup_junos.run(args.host, args.port, args.login, args.ssh_sha256, args.directory, args.keep,
                                args.confirm, rescue=args.rescue, scan=scan, run_command=run_command)
    if args.command == "backup-junos-unseal":
        from . import backup_junos
        return backup_junos.unseal(args.input, args.output)
    if args.command == RESTORE_COMMAND:
        from . import backup_junos
        return backup_junos.restore(args.host, args.port, args.login, args.ssh_sha256, args.input, args.minutes,
                                    args.confirm, scan=scan, run_command=run_command, open_session=open_session,
                                    monotonic=monotonic)
