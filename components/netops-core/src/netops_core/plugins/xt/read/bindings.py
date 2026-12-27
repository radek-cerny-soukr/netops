"""Helper declarations in query catalogue order for Switch Engine (EXOS) and Fabric Engine (VOSS)."""

from functools import partial

from netops_core import api
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.read.query import slot_contract

# The operating systems of the read layer (canonical OS names).
SYSTEMS = ("exos", "fabric_engine")


def _catalogue(os):
    """The query catalogue of the OS (a literal import on first use)."""
    if os == "exos":
        from .query_catalog import extreme as catalogue
    elif os == "fabric_engine":
        from .query_catalog import catalog_fabric_engine as catalogue
    else:
        raise KeyError(os)
    return catalogue.QUERIES


def _query(os, name, resources, request):
    entry = _catalogue(os)[name]
    if request is None:
        return entry
    if isinstance(request, api.Slots):
        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


def _disclosure(os, resources, request):
    from netops_core.disclosure_channels import project_read

    entry = _catalogue(os).get(request.query)
    return project_read(MANIFEST[os].helper, request.query, entry.visibility if entry else None, request.text)


def helper(os):
    """The Helper capabilities of one OS of the read layer: `disclosure`, then the queries of its catalogue."""
    yield Capability(Role.HELPER, Kind.DISCLOSURE, "disclosure", handler=partial(_disclosure, os))
    for name, query in _catalogue(os).items():
        yield Capability(Role.HELPER, Kind.QUERY, name, slots=tuple(query.slots), handler=partial(_query, os, name))
