"""Extreme in the snapshot collection of the Auditor: the SSH reads of Fabric Engine and Switch Engine (EXOS) and the
statement split of an EXOS dump.

The Auditor's collector (netops_auditor.collect) asks these functions through the registry and passes its host
services. A refusal is an api.CollectError (the Auditor converts it).
"""
from __future__ import annotations

import types

from netops_core import ssh_collection, transport_rest as rest

from . import exos_collect
from ..identity import fabric_engine

PLATFORM_EXOS = "exos"
PLATFORM_FABRIC_ENGINE = "fabric-engine"
PUBLIC_KEY_PLATFORMS = frozenset({PLATFORM_FABRIC_ENGINE})
# The platforms with a delegated read; the collector checks the pinned key and the credential itself.
DELEGATED = (PLATFORM_FABRIC_ENGINE,)


def collect_ssh(platform, device, request, services) -> tuple:
    """Run the read plan of the platform. `services` gives the host of the Auditor (netops_core.host.AuditorHost)."""
    if platform == PLATFORM_FABRIC_ENGINE:
        from .fabric_engine_collect import collect_fabric_engine

        rest.checked_credential(request.credential)
        target = types.SimpleNamespace(
            platform=fabric_engine.PLATFORM, address=request.address, port=request.port,
            legacy_ssh=request.legacy_ssh, host_key_fingerprint=request.host_key_fingerprint,
            host_key=request.host_key,
        )
        return collect_fabric_engine(device, target, request.credential, rest.checked_timeout(request.timeout),
                                     rest.checked_budget(request.max_response_bytes), rest.clock(request.now),
                                     request.before_open, request.delegated,
                                     request.inventory_platform or fabric_engine.PLATFORM,
                                     services().collect, PLATFORM_FABRIC_ENGINE)
    return ssh_collection.collect_ssh(
        {PLATFORM_EXOS: exos_collect}, device, platform, request.address, request.port, request.credential,
        request.host_key_fingerprint, legacy_ssh=request.legacy_ssh, timeout=request.timeout, run=request.run,
        keyscan=request.keyscan, now=request.now, host_key=request.host_key,
        inventory_platform=request.inventory_platform, max_response_bytes=request.max_response_bytes,
        exos_intent=request.exos_intent,
    )


def statements(text) -> list:
    return exos_collect.statements(text)
