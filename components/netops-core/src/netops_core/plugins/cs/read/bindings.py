"""Cisco query definitions and strict projection in catalogue order."""

from collections.abc import Iterable
from functools import partial

from netops_core import api
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.read.query import handle_query as _query

from .hpage import query_catalog__READ_QUERIES


def _catalogue(profile):
    from .query_catalog import cisco

    return getattr(cisco, query_catalog__READ_QUERIES[profile])


def _disclosure(profile, resources, request):
    if not isinstance(request, api.ReadDisclosure):
        raise TypeError("invalid Helper disclosure request")
    from netops_core.disclosure_channels import project_read

    entry = _catalogue(profile).get(request.query)
    return project_read(profile, request.query, entry.visibility if entry else None, request.text)


def helper(os: str) -> Iterable[api.Capability]:
    profile = MANIFEST[os].helper
    yield api.Capability(Role.HELPER, api.CapabilityKind.DISCLOSURE, "disclosure",
                         handler=partial(_disclosure, profile))
    for name, entry in _catalogue(profile).items():
        yield api.Capability(Role.HELPER, api.CapabilityKind.QUERY, name,
                             slots=tuple(entry.slots), handler=partial(_query, entry))
