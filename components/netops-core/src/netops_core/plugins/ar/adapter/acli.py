"""EOS decisions for changesets and the Admin command line."""

from netops_core.changeset import check_trunk_addition as changeset_model__check_trunk_addition

TRUNK_PLATFORM = "eos"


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
