"""The steps of the planned and overview reads of the Helper that only Ruckus Unleashed has.

The Helper asks for a step by its name at a fixed point and hands over its `engine`, whose names are read at each use.
STEPS lists the platforms that each step serves."""

from __future__ import annotations

from . import ssh_ruckus

PLATFORMS = frozenset({"ruckus_unleashed"})
STEPS = {"overview_identity": PLATFORMS, "planned_identity": PLATFORMS}


def overview_identity(engine, auth, read):
    try:
        _verified_identity(engine, auth, read)
    except ssh_ruckus.PrivilegedUserActive as busy:
        raise engine._ProductIdentityError(auth.ssh_platform, None, busy.code) from None


def planned_identity(engine, auth, profile, identity):
    engine._check_planned_source(profile, identity, {}, used=False)
    try:
        _verified_identity(engine, auth, engine.read_from_device)
    except ssh_ruckus.PrivilegedUserActive as busy:
        # The unit was not read and may run again later, like after a timeout; the history offers it as pending.
        raise TimeoutError(str(busy)) from None
    engine._check_planned_source(profile, identity, {})


def _verified_identity(engine, auth, read):
    model, version = ssh_ruckus._read_ruckus_identity(auth, read=read, services=engine._RUCKUS)
    if not (model and version):
        raise engine._ProductIdentityError(auth.ssh_platform, None)
