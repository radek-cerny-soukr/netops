"""Role selection for Junos capabilities."""

from collections.abc import Iterable

from netops_core.api import Capability, MissingOperation, OperationContext, PluginResources
from netops_core.domain import Operation, Role


def capabilities(role: Role, os: str) -> Iterable[Capability]:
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


def validate(resources: PluginResources, operation: Operation) -> None:
    """Pure calls may omit services. An attached context must match the selected operation."""
    if not isinstance(resources, PluginResources):
        raise MissingOperation(operation)
    context = resources.services
    if context is None and operation.role is not Role.ADMIN:
        return
    if not isinstance(context, OperationContext) or context.operation != operation:
        raise MissingOperation(operation)
