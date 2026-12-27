"""Helper declarations in query catalogue order for Linux."""

from functools import partial

from netops_core import api
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.read.query import slot_contract


def _catalogue():
    from .query_catalog import catalog_linux

    return catalog_linux.QUERIES


def _query(name, resources, request):
    entry = _catalogue()[name]
    if request is None:
        return entry
    if isinstance(request, api.Slots):
        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


def _disclosure(profile, resources, request):
    from netops_core.disclosure_channels import project_read

    # get() keeps the internal identity key "version" out, as the catalogue publishes only its own names.
    entry = _catalogue().get(request.query)
    return project_read(profile, request.query, entry.visibility if entry else None, request.text)


def helper(os):
    """The Helper capabilities: `disclosure`, then the queries of the catalogue."""
    yield Capability(Role.HELPER, Kind.DISCLOSURE, "disclosure", handler=partial(_disclosure, MANIFEST[os].helper))
    for name, query in _catalogue().items():
        yield Capability(Role.HELPER, Kind.QUERY, name, slots=tuple(query.slots), handler=partial(_query, name))
