"""Markers of the strict disclosure layer and the placeholders of the standard redaction.

The marker families of the platforms (the 1.0.17 tables below) plug into the marker registry of the Core
module ``netops_core.disclosure.strict_markers``; the placeholders, the class markers and the registry logic
live there and are re-exported here.

The strict layer reuses the marker strings of the 1.0.17 allowlist redactors exactly, so a stored 1.0.17
record (redaction version 1) already holds the strict form of its hidden lines and passes unchanged.  The
standard redaction leaves placeholders (``<REDACTED>``, ``[REDACTED]``, ``<PRIVATE-KEY-REDACTED>`` ...); a
line that consists of nothing but a placeholder is already hidden, a line that holds one among other text is
hidden whole by the projection (a 1.0.17 allowlist hid a line with a secret whole).
"""

from __future__ import annotations

from functools import cached_property
from threading import Lock
from types import SimpleNamespace

from netops_core import registry
from netops_core.api import Family
from netops_core.disclosure.strict_markers import (  # noqa: F401  (re-exported)
    CLASS_MARKERS, EXTRA_PLACEHOLDERS, LOG_BODY, OPAQUE_LINE, PLACEHOLDERS, REDACTED_FIELD, UNNAMED_SECTION, WITHHELD,
    MarkerRegistry, contains_placeholder, is_placeholder_line, withheld_line,
)
from netops_core.platforms import MANIFEST, PLATFORMS

# Exact marker strings of the 1.0.17 allowlist redactors, per marker family.  The values must stay byte-equal
# to the released strings: stored version 1 records carry them.
EOS_MARKER = "<UNVERIFIED:arista-eos-opaque-line>"
EXOS_MARKER = "<UNVERIFIED:exos-opaque-line>"
JUNOS_MARKER = "<UNVERIFIED:juniper-junos-opaque-line>"
FORTI_UNCLASSIFIED = "<UNVERIFIED:unclassified-field>"
FORTI_UNSUPPORTED = "<UNVERIFIED:unsupported-format>"
RUCKUS_WITHHELD = WITHHELD
RUCKUS_UNNAMED_SECTION = UNNAMED_SECTION
FABRIC_REDACTED = REDACTED_FIELD


class _Layers:
    """Resolve declarations individually, including before a role has started."""

    @cached_property
    def arista(self):
        return registry.layer(Family.ARISTA, "disclosure.marker_rules")

    @cached_property
    def juniper(self):
        return registry.layer(Family.JUNIPER, "disclosure.marker_rules")

    @cached_property
    def fortinet(self):
        return registry.layer(Family.FORTINET, "disclosure.marker_rules")

    @cached_property
    def ruckus(self):
        return registry.layer(Family.RUCKUS, "disclosure.marker_rules")

    @cached_property
    def cisco(self):
        return registry.layer(Family.CISCO, "disclosure.kmask")


_layers = _Layers()


def _tables(cs, FORTI_EDIT=None):
    MARKERS_1_0_17 = {
        **(cs.MARKERS_1_0_17 if cs else {}),
        "arista-eos": (EOS_MARKER,),
        "exos": (EXOS_MARKER,),
        "juniper-junos": (JUNOS_MARKER,),
        "forti": (FORTI_UNCLASSIFIED, FORTI_UNSUPPORTED, FORTI_EDIT),
        "ruckus-unleashed": (RUCKUS_WITHHELD,),
        "fabric-engine": (FABRIC_REDACTED,),
    }

    # The markers of the read visibility classes (OPAQUE_LINE, LOG_BODY) have no 1.0.17 counterpart.

    FAMILIES = {
        **(cs.FAMILIES if cs else {}),
        "arista_eos": "arista-eos",
        "exos": "exos",
        "juniper_junos": "juniper-junos",
        "juniper_junos_els": "juniper-junos",
        "fortios": "forti",
        "fortiadc": "forti",
        "ruckus_unleashed": "ruckus-unleashed",
        "fabric_engine": "fabric-engine",
    }
    if not set(FAMILIES) <= set(PLATFORMS) or set(FAMILIES.values()) != set(MARKERS_1_0_17):
        raise RuntimeError("a marker family names an unknown platform or has no markers")

    # The marker that replaces one whole hidden line.  Platforms whose 1.0.17 allowlist had no line marker (Forti
    # hides values, Ruckus withholds sections, Fabric Engine projects records) and platforms without an allowlist
    # use the opaque line marker.
    _LINE_MARKERS = {
        **(cs._LINE_MARKERS if cs else {}),
        "arista-eos": EOS_MARKER,
        "exos": EXOS_MARKER,
        "juniper-junos": JUNOS_MARKER,
    }

    if cs is None:
        # The isolated registry gets this entry from the same layer as the edit marker.
        MARKERS_1_0_17.pop("forti")
    return SimpleNamespace(MARKERS_1_0_17=MARKERS_1_0_17, FAMILIES=FAMILIES, _LINE_MARKERS=_LINE_MARKERS,
                           _INDENTED={}, _V1_LINES={})


_local = _current = _tables(None)
_owners = {key: MANIFEST[platform].vendor for platform, key in _local.FAMILIES.items()}


class _LocalTable(dict):
    """Serve individual local entries during isolated imports, e.g. Forti's own registry.

    Enumeration (including JSON for the layer id) needs all families.
    The complete registry then uses ordinary dictionaries for all subsequent reads.
    """

    def __init__(self, field, local):
        super().__init__(local)
        self.field = field

    def _all(self):
        return getattr(_complete().REGISTRY, self.field)

    def _lookup(self, key):
        # Only Cisco supplies platform and marker names outside the static schema.
        owner = _owners.get(key)
        if owner is None:
            return getattr(_layers.cisco, self.field, {})
        return getattr(getattr(_layers, owner, None), self.field, {})

    def __missing__(self, key):
        return self._lookup(key)[key]

    def get(self, key, default=None):
        if super().__contains__(key):
            return self[key]
        return self._lookup(key).get(key, default)

    def __contains__(self, key):
        return super().__contains__(key) or key in self._lookup(key)

    def __iter__(self):
        return iter(self._all())

    def __len__(self):
        return len(self._all())

    def items(self):
        return self._all().items()

    def keys(self):
        return self._all().keys()

    def values(self):
        return self._all().values()


class _Registry(MarkerRegistry):
    """Keep global statement prefixes lazy until a value is actually projected."""

    def __init__(self):
        self.families = _LocalTable("families", _local.FAMILIES)
        self.line_markers = _LocalTable("line_markers", _local._LINE_MARKERS)
        self.family_markers = _LocalTable("family_markers", _local.MARKERS_1_0_17)
        self.indented = _LocalTable("indented", {})
        self.v1_lines = _LocalTable("v1_lines", {})
        self.diff_prefixes = _LocalTable("diff_prefixes", {})

    @cached_property
    def value_prefixes(self):
        return _layers.fortinet.VALUE_PREFIXES


REGISTRY = _Registry()
_publish = Lock()


def _complete():
    global _current
    if _current is not _local:
        return _current

    cs = _layers.cisco
    tables = _tables(cs, _layers.fortinet.EDIT)
    tables.IOS_MARKER = cs.IOS_MARKER
    tables.NXOS_MARKER = cs.NXOS_MARKER
    tables._INDENTED = {**cs._INDENTED, **_layers.arista.indented}
    tables._V1_LINES = {
        **cs._V1_LINES,
        **_layers.arista.v1_lines,
        **_layers.juniper.v1_lines,
        **_layers.fortinet.v1_lines,
        **_layers.ruckus.v1_lines,
    }
    tables.REGISTRY = MarkerRegistry(
        tables.MARKERS_1_0_17, tables.FAMILIES, line_markers=tables._LINE_MARKERS, indented=tables._INDENTED,
        v1_lines=tables._V1_LINES, diff_prefixes=_layers.juniper.diff_prefixes,
        value_prefixes=_layers.fortinet.VALUE_PREFIXES,
    )
    # Never hold the lock across plugin imports. Concurrent first readers must
    # all see the same tables, including callers already holding REGISTRY.
    with _publish:
        if _current is _local:
            vars(REGISTRY).update(vars(tables.REGISTRY))
            _current = tables
        return _current


_legacy = SimpleNamespace(FORTI_EDIT=lambda: _layers.fortinet.EDIT)


def __getattr__(name):
    if name in vars(_current) or name in ("IOS_MARKER", "NXOS_MARKER"):
        return getattr(_complete(), name)
    if name in vars(_legacy):
        return getattr(_legacy, name)()
    raise AttributeError(name)


def family(platform: str) -> str | None:
    """The marker family of a platform; None for a platform without a 1.0.17 allowlist."""
    return REGISTRY.family(platform)


def markers(platform: str) -> tuple[str, ...]:
    """Every marker string the strict layer may emit for the platform: its 1.0.17 markers and the class markers."""
    return REGISTRY.markers(platform)


def line_marker(platform: str) -> str:
    """The marker that replaces a whole hidden line of the platform."""
    return REGISTRY.line_marker(platform)


def marker_line(platform: str, source: str) -> str:
    """The line that replaces the hidden source line: the line marker, after one space where the 1.0.17
    projection of the platform marked an indented line so."""
    return REGISTRY.marker_line(platform, source)


def marker_lines(platform: str) -> tuple[str, ...]:
    """Every whole line a grammar may emit for a hidden line of the platform."""
    return REGISTRY.marker_lines(platform)


def is_v1_marker_line(platform: str, line: str) -> bool:
    """True when the line is a marker line of the 1.0.17 allowlist of the platform or a class marker line."""
    return REGISTRY.is_v1_marker_line(platform, line)


def is_hidden_line(platform: str, line: str) -> bool:
    """True when the line already carries no device content: a marker line or a placeholder line."""
    return REGISTRY.is_hidden_line(platform, line)


def value_markers(platform: str) -> tuple[str, ...]:
    """The marker strings that may stand for a hidden value inside a line of the platform."""
    return REGISTRY.value_markers(platform)
