"""EOS part of the Admin dispatch: the adapter and the kinds of the operations.

The shared parts call these functions at the place of each condition. The operation modules are imported on use."""

from __future__ import annotations

from functools import cache

# a save keeps the reason code it had before every apply required the approved preview
SAVE_PREVIEW_REQUIRED = {"eos": "eos_save_preview_required"}


def adapters():
    from netops_admin import exec_eos

    return {"eos": exec_eos}


def clear_kinds():
    from netops_admin import eos_clear

    return {"eos": eos_clear.KIND}


def save_kinds():
    from netops_admin import eos_save

    return {"eos": eos_save.KIND}


@cache
def _eos_individual_kinds():
    from netops_admin import eos_maintenance, eos_snmp_user

    return {**eos_maintenance.KINDS, eos_snmp_user.TABLE: eos_snmp_user.KIND}
