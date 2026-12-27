"""EOS contributions to the Admin platform lists and stored plan checks."""

from netops_core.api import Rejected, STATE_UNREADABLE


def engine__impact_platforms():
    return "eos"


def engine__batch_platforms():
    return "eos"


def engine__batch_rollback():
    return {"eos": "timed EOS configuration session commit timer"}


def engine_read__read_plan(plan):
    """Run each check only at its position in the shared reader."""
    from ..adapter import family_eos_stored

    def invalid_startup_save():
        return family_eos_stored.invalid_startup_save(plan)

    def needs_switch_save_check(cisco_save_platforms):
        return (plan["op"] == "save"
                and plan["platform"] not in (*family_eos_stored.SAVE_PLATFORMS, *cisco_save_platforms))

    def check_acl_attachment():
        if "acl_attachment_links" in plan and not family_eos_stored.valid_acl_attachment(plan):
            raise Rejected(["plan holds invalid EOS ACL attachment state"], reason_codes=[STATE_UNREADABLE])

    return invalid_startup_save, needs_switch_save_check, check_acl_attachment
