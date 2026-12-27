"""Junos Helper queries in catalogue order."""

from collections.abc import Iterable
from functools import partial

from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.platforms import MANIFEST

from ..bindings import validate


def _catalogue(os):
    from .query_catalog import junos

    return {"juniper_junos": junos.JUNOS_QUERIES, "juniper_junos_els": junos.ELS_QUERIES}[os]


def _query(operation, entry, resources, request):
    validate(resources, operation)
    if request is None:
        return entry
    if isinstance(request, api.Slots):
        from netops_core.read.query import slot_contract

        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


def _disclosure(operation, resources, request):
    validate(resources, operation)
    if not isinstance(request, api.ReadDisclosure):
        raise TypeError("invalid Helper disclosure request")
    from netops_core.disclosure_channels import project_read

    entry = _catalogue(operation.os).get(request.query)
    return project_read(MANIFEST[operation.os].helper, request.query, entry.visibility if entry else None, request.text)


def helper(os: str) -> Iterable[api.Capability]:
    role = Role.HELPER
    yield api.Capability(role, api.CapabilityKind.DISCLOSURE, "disclosure",
                         handler=partial(_disclosure, Operation(role, os, "disclosure")))
    for name, entry in _catalogue(os).items():
        yield api.Capability(role, api.CapabilityKind.QUERY, name, slots=tuple(entry.slots),
                             handler=partial(_query, Operation(role, os, name), entry))
