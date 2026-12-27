"""Helper declarations in query catalogue order for Ruckus Unleashed and ZoneFlex.

A query handler returns its catalogue entry (no request) or its slots, and parses a read with the parser bound to the
query: `ParseUnleashed` on Unleashed, `ParseZoneFlex` on ZoneFlex. A query without a parser stops the declaration.
"""

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

from netops_core import api
from netops_core.api import Capability, CapabilityKind as Kind
from netops_core.domain import Role
from netops_core.platforms import MANIFEST
from netops_core.read.query import slot_contract


@dataclass(frozen=True, slots=True, repr=False)
class ParseUnleashed:
    text: str


@dataclass(frozen=True, slots=True, repr=False)
class ParseZoneFlex:
    """The caller supplies the bounded read service and keeps the parser's issue list. `system_info` takes the
    identity from the resources, the other queries take the MAC spelling from the Helper host."""

    issues: list[str]
    read: Callable[[str], str | None]


def _catalogue(os):
    """The query catalogue of the OS (a literal import on first use)."""
    if os == "ruckus_unleashed":
        from .query_catalog import catalog_ruckus as catalogue
    elif os == "ruckus_zoneflex":
        from .query_catalog import catalog_ruckus_zoneflex as catalogue
    else:
        raise KeyError(os)
    return catalogue.QUERIES


def _parser(os, name):
    """The parser of one query as a function of the resources and the parse request of its OS."""
    if os == "ruckus_unleashed":
        from . import wifi_parse_ruckus as reads

        if name == "system_info":
            return lambda resources, request: reads.ruckus_identity(request.text)
        if callable(reads.RUCKUS_PARSERS.get(name)):
            return lambda resources, request: reads.summarize_ruckus(name, request.text)
    else:
        from . import zoneflex_reads as reads

        if name == "system_info":
            return lambda resources, request: reads.system_info(resources.device, request.read, request.issues)
        parse, command = reads.PARSERS.get(name), _catalogue(os)[name].command
        if callable(parse):
            return lambda resources, request: parse(command, request.read, request.issues, host=resources.services.host)
    raise ValueError(f"missing query implementation for {os}/{name}")


def _query(os, name, parse, resources, request):
    entry = _catalogue(os)[name]
    if request is None:
        return entry
    if isinstance(request, ParseUnleashed if os == "ruckus_unleashed" else ParseZoneFlex):
        return parse(resources, request)
    if isinstance(request, api.Slots):
        return slot_contract(entry)
    raise TypeError("invalid Helper query request")


def _disclosure(os, resources, request):
    from netops_core.disclosure_channels import project_read

    entry = _catalogue(os).get(request.query)
    return project_read(MANIFEST[os].helper, request.query, None if entry is None else entry.visibility, request.text)


def helper(os):
    """The Helper capabilities of one OS: `disclosure`, then the queries of its catalogue."""
    yield Capability(Role.HELPER, Kind.DISCLOSURE, "disclosure", handler=partial(_disclosure, os))
    for name, query in _catalogue(os).items():
        yield Capability(Role.HELPER, Kind.QUERY, name, slots=tuple(query.slots),
                         handler=partial(_query, os, name, _parser(os, name)))
