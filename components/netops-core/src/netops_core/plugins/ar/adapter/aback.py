"""EOS decisions at the save and account checks of an Admin undo."""

from netops_core.api import Rejected

from . import family_eos_undo


def execute_undo__undo_request(value, *, save_kinds=None, account_password=None, account_field=None):
    if save_kinds is not None:
        record = value
        if record is not None and record.get("kind") in (*family_eos_undo.SAVE_KINDS, *save_kinds()):
            from . import eos_save

            raise Rejected([eos_save.NO_UNDO], reason_codes=["undo_not_applicable"])
        return

    plan = value
    return ((account_password(plan) or family_eos_undo.account_password(plan, account_field=account_field))
            and plan["op"] != "create")
