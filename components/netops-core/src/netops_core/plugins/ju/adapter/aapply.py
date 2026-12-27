"""Junos decisions at the individual steps of the Admin apply and change."""

from . import family_junos_apply, family_junos_change


def execute_apply__opt_in(device, request):
    return family_junos_apply.undo_needs_opt_in(device.platform, request.table)


def execute_apply__action(device, request):
    return family_junos_apply.restart_action(device, request)


def execute_apply__apply(plan):
    from . import aback

    return family_junos_apply.action_kind(plan, failover_kind=aback.execute_values__JUNOS_FAILOVER_KIND)


def execute_change__execute(step, *args, started_batch_steps=None):
    match step, args:
        case "commits_batch", (adapter, plan):
            return family_junos_change.commits_batch(adapter, plan)
        case "install_steps", (atomic_batch,):
            return family_junos_change.install_steps(atomic_batch)
        case "candidate_discarded", (atomic_batch, record):
            return family_junos_change.candidate_discarded(atomic_batch, record, started_batch_steps=started_batch_steps)
        case "restarted_timer", (atomic_batch, adapter, access, record):
            return family_junos_change.restarted_timer(atomic_batch, adapter, access, record)
        case "verifies_step", (atomic_batch, record, index):
            return family_junos_change.verifies_step(atomic_batch, record, index)
        case "refuses_foreign_commit", (adapter,):
            return family_junos_change.refuses_foreign_commit(adapter)
    raise ValueError(step)
