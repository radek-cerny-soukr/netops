"""EOS decisions for changesets and the Admin command line."""

TRUNK_PLATFORM = "eos"


def changeset_model__check_trunk_addition(new_ids, after, before, *, vlan_numbers, unrelated):
    new = {int(vid) for vid in new_ids}
    requested = after.get("allowed-vlans", "all" if after.get("mode") == "trunk" else "none")
    desired = vlan_numbers(requested)
    if unrelated(new, desired):
        return
    allowed = before.get("allowed-vlans", "all")
    explicit = allowed not in ("all", "none") and requested != "all"
    previous = vlan_numbers(allowed)
    return new, desired, previous, explicit


def cli__operate():
    from . import eos_cycle as cycle_adapter
    return cycle_adapter


def cli__main(args):
    if args.command == "backup-eos":
        from . import backup_eos
        return backup_eos.run(args.host, args.port, args.login, args.ssh_host_key, args.directory, args.keep,
                              args.confirm)
    if args.command == "backup-unseal" and args.platform == "eos":
        from . import backup_eos as backup
        return backup.unseal(args.input, args.output)
