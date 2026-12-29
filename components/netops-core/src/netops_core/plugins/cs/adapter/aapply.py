"""Cisco decisions at the individual steps of the Admin apply and change.

The shared order stays in the Admin. Each function answers one place of it and imports its sibling when called, so
execute_values can read the constants below when it is imported."""

# The values of family_cisco_dispatch, repeated because reading them there would load the planning modules.
execute_values__EXPIRY_ONLY_REASONS = ("temporary SPAN session verified",)
execute_values__SAVE_PREVIEW_REQUIRED = {"nxos": "nxos_save_preview_required",
                                         "ios": "ios_save_preview_required", "iosxe": "ios_save_preview_required"}


def execute_adapters___adapters():
    from . import family_cisco_dispatch

    return family_cisco_dispatch.adapters()


def execute_adapters___adapter(platform, table):
    from . import family_cisco_dispatch

    return family_cisco_dispatch.vlan_adapter(platform, table)


def execute_adapters___other_clear_kinds(step):
    """NX-OS and IOS have their own places in the order of the kinds."""
    from . import family_cisco_dispatch

    match step:
        case "nxos":
            return family_cisco_dispatch.nxos_clear_kinds()
        case "ios":
            return family_cisco_dispatch.ios_clear_kinds()
    raise ValueError(step)


def execute_adapters___save_kinds():
    from . import family_cisco_dispatch

    return family_cisco_dispatch.save_kinds()


def execute_adapters___irreversible_kinds():
    from . import family_cisco_dispatch

    return family_cisco_dispatch.irreversible_kinds()


def execute_apply__apply(step, *args):
    from . import family_cisco_apply

    match step, args:
        case "require_port_preview", (runtime, device_name, request, expected_plan):
            return family_cisco_apply.require_port_preview(runtime, device_name, request, expected_plan)
        case "reject_user_update", (platform, request):
            return family_cisco_apply.reject_user_update(platform, request)
    raise ValueError(step)


def execute_apply___action(step, *args):
    from . import family_cisco_apply

    match step, args:
        case "exec_action", (platform, request, action):
            return family_cisco_apply.exec_action(platform, request, action)
        case "wireless_client", (platform, request):
            return family_cisco_apply.wireless_client(platform, request)
        case "own_clear", (device, request):
            return family_cisco_apply.own_clear(device, request)
        case "clear_takes_impact", (platform,):
            return family_cisco_apply.clear_takes_impact(platform)
        case "clear_help", ():
            return family_cisco_apply.CLEAR_HELP
        case "cycle_action", (platform, request, action, owner):
            return family_cisco_apply.cycle_action(platform, request, action, owner)
    raise ValueError(step)


def execute_apply___apply(step, *args, irreversible=None):
    """The steps run_checkpoint and run_ios_save return None when the operation belongs to another step."""
    from . import family_cisco_apply

    match step, args:
        case "refuse_upgrade", (request,):
            return family_cisco_apply.refuse_upgrade(request)
        case "is_checkpoint", (plan,):
            return family_cisco_apply.is_checkpoint(plan)
        case "is_snmp_user", (platform, plan):
            return family_cisco_apply.is_snmp_user(platform, plan)
        case "checkpoint_kind", ():
            return family_cisco_apply.checkpoint_kind()
        case "journal_fields", (platform, before_text, plan):
            return family_cisco_apply.journal_fields(platform, before_text, plan, irreversible=irreversible)
        case "run_checkpoint", (plan, runtime, access, record, device, request, adapter):
            if family_cisco_apply.is_checkpoint(plan):
                from . import family_cisco_clear

                return family_cisco_clear._execute_cisco_checkpoint(runtime, access, record, device, request, adapter)
            return None
        case "run_ios_save", (adapter, runtime, access, record):
            if family_cisco_apply.saves_ios(adapter):
                from . import family_cisco_clear

                return family_cisco_clear._execute_ios_save(runtime, access, record)
            return None
        case "execute_user", (runtime, adapter, access, record, plan, device):
            return family_cisco_apply.execute_user(runtime, adapter, access, record, plan, device)
    raise ValueError(step)


def execute_change___check_account_read(runtime, access, plan, device, due):
    """The observed link in a tuple, None when the plan does not wait for a link."""
    from . import family_cisco_change

    if family_cisco_change.waits_for_link(device, plan):
        return (family_cisco_change.observe_link(runtime, access, plan, device, due),)
    return None


def execute_change___execute(step, *args):
    from . import family_cisco_change

    match step, args:
        case "changes_identity", (plan,):
            return family_cisco_change.changes_identity(plan)
        case "bounce_refusal", (adapter, record, access, device, plan):
            return family_cisco_change.bounce_refusal(adapter, record, access, device, plan)
        case "cycles", ():
            # runs_cycle and run_cycle of the module, asked in the order of the families
            return family_cisco_change
        case "identity_recheck_failure", (cisco_identity_change, runtime, adapter, access, device, record, plan):
            return family_cisco_change.identity_recheck_failure(cisco_identity_change, runtime, adapter, access, device,
                                                                record, plan)
        case "recheck_before_write", (adapter, access, device, plan):
            return family_cisco_change.recheck_before_write(adapter, access, device, plan)
        case "write_spec", (cisco_identity_change, access, spec, plan):
            return family_cisco_change.write_spec(cisco_identity_change, access, spec, plan)
        case "require_accepted", (cisco_identity_change, accepted, plan):
            return family_cisco_change.require_accepted(cisco_identity_change, accepted, plan)
        case "new_login", (cisco_identity_change, runtime, access, device, plan, spec, text, due):
            return family_cisco_change.new_login(cisco_identity_change, runtime, access, device, plan, spec, text, due)
        case "accounts_after", (cisco_identity_change, runtime, adapter, access, device, record, plan, after_text):
            # NotImplemented leaves the reading of the accounts to the shared check
            return (family_cisco_change.accounts_after(runtime, adapter, access, device, record, plan, after_text)
                    if cisco_identity_change else NotImplemented)
        case "journals_accounts", (cisco_identity_change, record, accounts):
            return family_cisco_change.journals_accounts(cisco_identity_change, record, accounts)
        case "left_to_safeguard", (plan,):
            return family_cisco_change.left_to_safeguard(plan)
        case "require_identity", (cisco_identity_change, runtime, adapter, access, device, record, plan, text, when):
            return family_cisco_change.require_identity(cisco_identity_change, runtime, adapter, access, device, record,
                                                        plan, text, when)
        case "return_unproven", (cisco_identity_change,):
            # the state before a change of the login alone does not prove its return
            return cisco_identity_change
    raise ValueError(step)


def execute_clear___execute_save(platform):
    """The module with the steps of the NX-OS save, None for another platform."""
    if platform == "nxos":
        from . import family_cisco_clear

        return family_cisco_clear
    return None


def execute_clear___execute_clear():
    from . import family_cisco_clear

    return family_cisco_clear


def execute_journal___finish(runtime, record, result):
    from . import family_cisco_dispatch

    return family_cisco_dispatch.finalize_accounts(runtime, record, result)
