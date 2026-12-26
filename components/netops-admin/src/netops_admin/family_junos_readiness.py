"""What Junos adds to the shared steps of the doctor; the role asks here as it asks the plugin of another family."""
from __future__ import annotations

from netops_admin import junos_clear


def clear_versions(platform):
    """The tested versions of the scoped clear."""
    return {"clear": junos_clear.FIRMWARE}
