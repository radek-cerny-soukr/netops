"""The Admin's one link to the Linux family: the shared Admin modules name no Linux module themselves.

The functions import on their first call, as the family's modules import the shared ones."""

from __future__ import annotations


def operations():
    """The module with the family's apply, preview, undo, undo_request, recover, enroll and doctor, and the KIND of its
    journal records."""
    from netops_admin import plugin_host

    return plugin_host.lx_layer("adapter.linux_admin")


def network():
    """The module with public_command, the public form of a stored reload command."""
    from netops_admin import plugin_host

    return plugin_host.lx_layer("plan.linux_network")
