"""Restore accepted findings without carrying over any runs or capture history."""
from netops_core import transfer_import

from . import suppressions
from .store import Store, StoreError, _checked_moment, _checked_text


def restore(path, baseline):
    with Store(path) as store:
        transfer_import.restore_baseline(store, baseline, check_text=_checked_text, check_moment=_checked_moment,
                                         store_error=StoreError)


def restore_profile(directory, profile, tenant, write_private):
    transfer_import.restore_profile(directory, profile, tenant, restore=restore, write_private=write_private,
                                    suppressions=suppressions)
