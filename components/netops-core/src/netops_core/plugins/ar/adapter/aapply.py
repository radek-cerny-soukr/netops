"""EOS decisions at the individual steps of the Admin apply and change."""

from . import family_eos_apply, family_eos_change


def execute_apply__action(device, request, action, *, save_kinds=None):
    if save_kinds is not None:
        return family_eos_apply.saves_startup(save_kinds, device.platform, request)
    return family_eos_apply.individual_action(device.platform, request, action)


def execute_apply__apply(step, *args, baseline_document=None, eos_1_0_15_baseline=None):
    match step, args:
        case "individual_kind", (device, plan):
            return family_eos_apply.individual_kind(device.platform, plan)
        case "keeps_baseline", (device,):
            return family_eos_apply.keeps_baseline(device, baseline_document=baseline_document,
                                                   eos_1_0_15_baseline=eos_1_0_15_baseline)
        case "runs", (individual_kind,):
            return family_eos_apply.runs(individual_kind)
    raise ValueError(step)


def execute_change__check_account_read(adapter, plan):
    return family_eos_change.polls_readback(adapter, plan)


def execute_change__execute(step, *args, check_returned=None):
    match step, args:
        case "changes_in_session", (adapter, plan):
            return family_eos_change.changes_in_session(adapter, plan)
        case "session_returned", (staged, adapter, access, record, plan, spec):
            return family_eos_change.session_returned(staged, adapter, access, record, plan, spec,
                                                       check_returned=check_returned)
    raise ValueError(step)
