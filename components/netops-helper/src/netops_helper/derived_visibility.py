"""Strict views of the probes and derived Helper tools.

The projection (the allowlist by the class of each read, the masking of the derived tools) is the Core's
(``netops_core.disclosure.derived_strict``). The role keeps what depends on its state: the collection of the reads of
one call (``collecting``, ``record*``, ``known``), the disclosure mode of the target and the visibility class of a
catalogue query. The names the Helper writes when the device names none are the plugin's (``DEFAULT_IDENTIFIERS``).

For ``triage_*`` and ``network_overview``, the tool computes its result from the standard text of the device reads it makes; the verdict, the findings
and every other diagnosis are computed from the standard text as in the standard mode. In the strict mode the
result is then projected by the class of the read each value comes from:

* every device text of the call is collected while the tool runs (``collecting``): each catalogue read with the
  visibility class of its query (``record``), a configuration read with the class ``config``, a table read by the
  classes of its source queries (``record_table``) and, as a fail-closed net, every text the standard redaction
  cleans (``record_redacted``) without a class. The caller's own values (the arguments of the call and the
  parameters of its reads) are known to the caller (``known``);
* a ``facts`` read is visible as its standard text; a read of another class is visible as its strict view (the
  allowlist grammar for ``config``, the log grammar for ``log``, markers for ``opaque``); a text without a class
  is not visible;
* the device text a piece of evidence quotes (``untrusted_device_output`` next to the ``query`` of its read, also
  a read result inside a derived result) is shown by the class of that read: a ``facts`` read keeps it, a ``log``
  read shows it by the log grammar of the platform, a read of any other class, or a query the call did not read,
  shows the opaque line marker. A quote without a query keeps only a line of a ``facts`` read of the call;
* every other string of the result is projected one line at a time by an allowlist: a line stays when it occurs
  in a visible text as whole tokens, or when each of its words is a whole token of a visible text (not a part of
  one) and the line neither occurs in nor holds a line of a text that is not visible (a name the Helper composed
  of visible values; a version or build number and its ``v`` or ``build`` prefix the device prints count apart).
  Otherwise it becomes the opaque line marker, or the projected line of a whole record line of a log read
  (header kept, body by the log grammar);
* text the Helper writes itself (message templates, the vantage of a triage, enumerations and the names of its
  reads) is the value of a field of ``PRODUCT_TEXT_FIELDS``, directly or as an item of its list: there a line
  stays unless it occurs in or holds a line of a text that is not visible, so the diagnosis reads the same in
  both modes. The rule is not inherited by a mapping below such a field: its values (an identity or a version the
  device reported) are projected by their own fields; only the string values of a mapping of
  ``PRODUCT_MAPPINGS`` (the data scope of each read) are text the Helper wrote;
* structured fields stay: numbers, booleans and nulls, the keys of the result and the identifier values of the
  fields of ``DIAGNOSIS_FIELDS`` (verdict, finding and rule identifiers, read states and queries, normalized
  states). The identifier value of a field of ``IDENTIFIER_FIELDS`` (interfaces, addresses, prefixes, VLANs,
  VRFs, VDOMs, virtual servers) stays only when it is a whole token of a visible text, or when it is the name the
  Helper writes when the device names none (``DEFAULT_IDENTIFIERS``); its format alone does not keep it. Only
  text that no visible text shows is replaced, so the diagnosis is the same in both modes.

A refusal the tool raises (its message becomes the error response) is projected as text the Helper wrote: a quoted
fragment or line of a text that is not visible becomes the marker.

A result whose strings all stay is the standard result. The strict result names ``strict_layer`` and
``strict_coverage`` (``facts`` when nothing was replaced, ``log`` when only log record bodies were, otherwise
``opaque``). In the standard mode the result is the standard result.

For the probes and other derived tools:

The structured fields these tools return are typed values of the Helper parsers and REST field lists (addresses,
ports, states, counters, names); they stay in the strict view. Free text a device wrote and a Helper text that
quotes it become a marker:

* the probes (``dns_probe``, ``tcp_probe``, ``icmp_probe``, ``tls_probe``, ``sftp_stat``, ``ftp_list``) and the
  REST reads (``firewall_policy_hits``, ``fortiswitch_overview``, ``wifi_clients``, ``wifi_aps_live``,
  ``wifi_rogue``) keep the standard result (coverage ``facts``); the error of ``ftp_list`` that carries the reply
  of the FTP server keeps only its exception type;
* ``snmp_get`` and ``snmp_walk``: every returned value is the opaque line marker, the OIDs stay (coverage
  ``opaque``);
* ``wifi_triage``: the message and the user of a log event become the log body marker, the last failure an access
  point reports and a WLAN description the opaque line marker, and a finding, hypothesis or detail text that
  quotes one of them (also the hypothesis on the last failure of the access point) is replaced as a whole;
* ``vpc_compare``: the local and peer values of the consistency parameters (an ``opaque`` query) become the
  opaque line marker; the parameter names, the vPC table (a ``facts`` query) and the comparison stay;
* ``locate_endpoint``, ``topology`` and ``client_inventory``: the correlated records stay; when a catalogue query
  the result cites is not a ``facts`` query of its platform, free text fields (``FREE_TEXT``, such as interface
  descriptions) become the opaque line marker.

Verdicts, states, counts and comparisons are computed from the standard reads and are the same in both modes.
A strict view in which a value was replaced reports coverage ``opaque`` (``log`` when only log bodies were
replaced), otherwise ``facts``. In the standard mode every tool returns its standard result unchanged.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from functools import cache
from typing import Any, Callable, Iterable, Iterator, Mapping

from netops_core.disclosure import derived_strict as strict
from netops_core.disclosure.derived_strict import (  # noqa: F401  (the public names of this module)
    _IDENTIFIER, DIAGNOSIS_FIELDS, EVENT_BODY, FREE_TEXT, FTP_REPLY_ERRORS, IDENTIFIER_FIELDS, IDENTITY_FIELDS,
    PRODUCT_MAPPINGS, PRODUCT_TEXT_FIELDS, QUOTE, QUOTED_LINE_MIN, QUOTED_MIN, QUOTING, QUOTING_IDS, SHORT_IDENTIFIER,
    STRUCTURED_FIELDS, Index as _Index, Masker as _Masker, Source, error_text, is_identifier as _identifier,
    project_text, project_value as _project, strings_of as _strings,
)
from netops_core.disclosure_strict.projection import Projection

from . import disclosure, read_visibility, strict_tools
from .query_catalog.model import VISIBILITY_CLASSES
from netops_core.read.policy import normalize_platform

FACTS, CONFIG, LOG, OPAQUE = VISIBILITY_CLASSES
_SOURCES: ContextVar[list[Source] | None] = ContextVar("netops_helper_derived_sources", default=None)


@cache
def _defaults() -> dict[str, str]:
    """The names the Helper writes itself when the device names none: the generic ones of the Core and those of a
    FortiOS device (the single VDOM ``root``), which the plugin names."""
    from . import plugin_host
    return {**strict.DEFAULT_IDENTIFIERS, **plugin_host.capability("default_identifiers", "fortinet")}


def __getattr__(name: str) -> Any:
    if name == "DEFAULT_IDENTIFIERS":
        return _defaults()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@contextmanager
def collecting() -> Iterator[list[Source]]:
    """Collect the device texts of the reads made in this context."""
    sources: list[Source] = []
    token = _SOURCES.set(sources)
    try:
        yield sources
    finally:
        _SOURCES.reset(token)


def active() -> bool:
    return _SOURCES.get() is not None


def strict_view(platform: str, kind: str | None, text: str, query: str | None = None) -> Projection | None:
    """The strict view of a read text by its class; None for facts (the standard text) and for a text without a
    class (nothing of it is visible)."""
    return strict.strict_view(platform, kind, text, query, visibility=read_visibility.visibility)


def record(profile: str | None, query: str | None, text: Any, *, kind: str | None = "",
           parameters: Any = None) -> None:
    """Collect the standard text of one read of the call: by the class of its catalogue query, or by ``kind``
    (a recipe or configuration read). A read whose query has no valid class is collected without a class."""
    sources = _SOURCES.get()
    if sources is None:
        return
    if isinstance(parameters, dict):
        known(parameters.values())
    source = strict.read_source(profile, query, text, kind=kind, visibility=read_visibility.visibility)
    if source is not None:
        sources.append(source)


def record_values(profile: str | None, query: str | None, value: Any, *, kind: str | None = "") -> None:
    """Collect the strings of a structured read result (a parsed table or document) as the text of its read."""
    record(profile, query, strict.values_text(value), kind=kind)


def record_table(profile: str, result: Any, query: str | None = None) -> Any:
    """Collect a table read (``switch_read`` or a normalized query) by the class of its source queries: visible when
    every source is a ``facts`` query. Returns the result."""
    if not active() or not isinstance(result, dict):
        return result
    record_values(profile, query, result, kind=strict.table_kind(profile, result, query,
                                                                 visibility=read_visibility.visibility))
    return result


def record_redacted(text: Any) -> None:
    """Collect a text cleaned by the standard redaction. Its read is not known, so it is not visible unless a read
    of the call collected the same text with a visible class."""
    sources = _SOURCES.get()
    source = strict.redacted_source(text)
    if sources is not None and source is not None:
        sources.append(source)


def known(values: Iterable[Any]) -> None:
    """Collect values the caller supplied (arguments, read parameters): they are visible."""
    sources = _SOURCES.get()
    if sources is not None:
        sources.extend(strict.known_sources(values))


def project(result: Any, sources: list[Source]) -> tuple[Any, str]:
    """The strict view of a derived result and its coverage."""
    return strict.project(result, sources, _defaults())


def strict_fields(coverage: str) -> dict[str, str]:
    return strict.coverage_fields(coverage)


def call(target: str, function: Callable[..., Any], *arguments: Any, **keywords: Any) -> Any:
    """Run a derived tool for one target in its effective disclosure mode."""
    if disclosure.mode(target) != disclosure.STRICT:
        return function(*arguments, **keywords)
    with collecting() as sources:
        known((target, *arguments, *keywords.values()))
        try:
            result = function(*arguments, **keywords)
        except ValueError as error:
            # The server turns the message into the error response of the tool.
            message = error_text(str(error), sources)
            if message != str(error):
                raise ValueError(message) from None
            raise
    if not isinstance(result, dict):
        return result
    return strict.strict_result(result, sources, _defaults())


def _target_strict(target: str) -> bool:
    return disclosure.mode(target) == disclosure.STRICT


def facts(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """A probe or REST read: the standard result is the strict view."""
    return strict.facts(result) if _target_strict(target) else result


def ftp_list(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``ftp_list``: the listing stays; an error that carries the FTP server reply keeps its exception type."""
    return strict.ftp_list(result) if _target_strict(target) else result


def snmp(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``snmp_get`` and ``snmp_walk``: the value of every OID is the opaque line marker."""
    return strict.snmp(result) if _target_strict(target) else result


def wifi_triage(target: str, result: dict[str, Any]) -> dict[str, Any]:
    """``wifi_triage``: log event bodies, access point failure text and WLAN descriptions are replaced."""
    return strict.wifi_triage(result) if _target_strict(target) else result


def vpc_compare(targets: list[str], result: dict[str, Any]) -> dict[str, Any]:
    """``vpc_compare``: the values of the opaque consistency parameters are replaced, the comparison stays."""
    return strict.vpc_compare(result) if strict_tools.strict({"targets": targets}) else result


def source_classes(result: Mapping[str, Any]) -> set[str | None]:
    """The class of every catalogue query the result cites (``{"query": ...}``), by the platform of the enclosing
    read (``profile`` or ``platform``) or of the topology node it names; None for a query without a known class."""
    return strict.source_classes(result, visibility=read_visibility.visibility, normalize=normalize_platform)


def located(arguments: Mapping[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """``locate_endpoint``, ``topology`` and ``client_inventory``: free text fields of a result that cites a source
    other than a ``facts`` query are replaced."""
    if not strict_tools.strict(arguments):
        return result
    return strict.located(result, visibility=read_visibility.visibility, normalize=normalize_platform)
