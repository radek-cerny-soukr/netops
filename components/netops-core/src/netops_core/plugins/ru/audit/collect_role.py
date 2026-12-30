"""Ruckus in the snapshot collection of the Auditor: a stored snapshot, the delegated target and the SSH read.

The Auditor's collector (netops_auditor.collect) asks these functions through the registry. A refusal is an
api.CollectError (the Auditor converts it).
"""
from __future__ import annotations

import types
from dataclasses import replace

from netops_core import transport_rest as rest
from netops_core.api import CollectError
from netops_core.platforms import device_identity
from netops_core.ssh_collection import EMPTY_SHA256

from . import l1_ruckus
from ..identity.ruckus_zoneflex import PLATFORM as ZONEFLEX_PLATFORM

PUBLIC_KEY_PLATFORMS = frozenset({"ruckus"})


def normalized(text, failed) -> str:
    """The snapshot file as its parser writes it. `failed(digest, size)` is the channel event of the refusal, which
    says nothing about the content of the file."""
    try:
        return l1_ruckus.parse(text).text()
    except l1_ruckus.ParseError as error:
        raise CollectError(str(error), failed(EMPTY_SHA256, 0)) from None


def delegated_target(platform, record, section, credential, channel_ssh, plugin_call):
    """Whether a delegated read may use the target; the refusal names the conditions of this family."""
    allowed_profiles = (None,) if record.platform == ZONEFLEX_PLATFORM else (None, "rsa-sha1")
    if (section.channel != channel_ssh or not record.host_key or record.legacy_ssh not in allowed_profiles
            or getattr(credential, "kind", None) != "password"):
        raise CollectError("Ruckus delegation requires pinned SSH, a supported SSH profile and an enrolled password")
    return True


def collect_ssh(platform, device, request, services) -> tuple:
    """Read an Unleashed or a ZoneFlex access point (by the inventory platform) and add its identity."""
    rest.checked_credential(request.credential)
    inventory_platform = request.inventory_platform or "ruckus_unleashed"
    target = types.SimpleNamespace(platform=inventory_platform, address=request.address, port=request.port,
                                   legacy_ssh=request.legacy_ssh, host_key_fingerprint=request.host_key_fingerprint,
                                   host_key=request.host_key)
    if inventory_platform == ZONEFLEX_PLATFORM:
        from .ruckus_zoneflex_collect import collect_zoneflex as adapter
    else:
        from .ruckus_collect import collect_unleashed as adapter
    snapshot, events = adapter(device, target, request.credential, rest.checked_timeout(request.timeout),
                               rest.checked_budget(request.max_response_bytes), rest.clock(request.now),
                               request.before_open, inventory_platform, platform)
    tree = snapshot.metadata.tree if snapshot.metadata else None
    fields = tree.section("identity") if tree is not None else None
    if not fields or not fields.get("version") or not fields.get("model"):
        return snapshot, events
    os = ZONEFLEX_PLATFORM if inventory_platform == ZONEFLEX_PLATFORM else "ruckus_unleashed"
    identity = device_identity(os, fields["version"], fields["model"])
    return replace(snapshot, metadata=replace(snapshot.metadata, identity=identity)), events
