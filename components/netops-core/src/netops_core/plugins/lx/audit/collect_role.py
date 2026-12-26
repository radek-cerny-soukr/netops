"""Linux in the snapshot collection of the Auditor: the options of the shared SSH channel and the reads over it.

The Auditor's collector (netops_auditor.collect) opens the channel and asks these functions through the registry.
"""
from __future__ import annotations

from . import linux_collect

PLATFORM_LINUX = "linux"
# The platforms with a delegated read; the collector checks the pinned key and the credential itself.
DELEGATED = (PLATFORM_LINUX,)


def channel_options(request) -> dict:
    """The enrolled host key replaces the key scan; `before_open` runs before the connection."""
    return dict(host_key=request.host_key, before_open=request.before_open)


def collect_channel(device, inventory_platform, steps, source, login, clock, execute) -> tuple:
    return linux_collect._collect_linux(device, inventory_platform, steps, source, login, clock, execute,
                                        PLATFORM_LINUX)
