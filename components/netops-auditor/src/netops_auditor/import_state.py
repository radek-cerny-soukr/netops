"""Restore accepted findings without carrying over any runs or capture history."""
from netops_core import platforms, transfer_import

from . import suppressions
from .store import Store, StoreError, _checked_moment, _checked_text


def platform(value):
    """The canonical ID of an imported inventory target: an OS ID or an alias of the one platforms table, mapped as
    the inventory loader reads it (voss -> fabric_engine); None outside the table."""
    try:
        return platforms.normalize(value)
    except platforms.PlatformError:
        return None


def catalog(value):
    """The canonical ID of the imported Auditor catalogue: a catalogue key of the table gives its public Auditor ID
    (fabric-engine -> fabric_engine), an OS ID or alias is mapped like a target; None outside the table."""
    if isinstance(value, str) and value in platforms.AUDITOR_IDS:
        return platforms.AUDITOR_IDS[value]
    return platform(value)


def restore(path, baseline):
    with Store(path) as store:
        transfer_import.restore_baseline(store, baseline, check_text=_checked_text, check_moment=_checked_moment,
                                         store_error=StoreError)


def restore_profile(directory, profile, tenant, write_private):
    transfer_import.restore_profile(directory, profile, tenant, restore=restore, write_private=write_private,
                                    suppressions=suppressions)
