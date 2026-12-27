"""EOS read queries in catalogue order."""

from collections.abc import Iterable
from functools import partial

from netops_core import api
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.read.query import slot_contract

from .. import OS


def _query(entry, resources, request):
    if request is None:
        return entry
    if isinstance(request, api.Slots):
        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


def _disclosure(profile, resources, request):
    if not isinstance(request, api.ReadDisclosure):
        raise TypeError("invalid Helper disclosure request")
    from netops_core.disclosure_channels import project_read
    from .query_catalog.arista import QUERIES

    entry = QUERIES.get(request.query)
    return project_read(profile, request.query, entry.visibility if entry else None, request.text)


def helper(os: str) -> Iterable[api.Capability]:
    if os != OS:
        raise KeyError(os)
    yield api.Capability(Role.HELPER, api.CapabilityKind.DISCLOSURE, "disclosure",
                         handler=partial(_disclosure, MANIFEST[os].helper))
    from .query_catalog.arista import QUERIES

    for name, entry in QUERIES.items():
        yield api.Capability(Role.HELPER, api.CapabilityKind.QUERY, name,
                             slots=tuple(entry.slots), handler=partial(_query, entry))
