"""Load only the requested Cisco role."""

from collections.abc import Iterable

from netops_core.api import Capability
from netops_core.domain import Role

from . import SYSTEMS


def capabilities(role: Role, os: str) -> Iterable[Capability]:
    if os not in SYSTEMS:
        raise KeyError(os)
    if role is Role.HELPER:
        from .read.bindings import helper

        return helper(os)
    if role is Role.AUDITOR:
        from .audit.bindings import auditor

        return auditor(os)
    if role is Role.ADMIN:
        from .adapter.bindings import admin

        return admin(os)
    raise ValueError("expected a Role")
