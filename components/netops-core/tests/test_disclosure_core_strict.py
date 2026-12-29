"""The Core strict disclosure module (netops_core.disclosure): the common core of the strict projection.

The engine, the marker registry, the subset check and the generic log grammar live in Core and name no
operating system; the product layer (netops_core.disclosure_strict) plugs its grammars and its 1.0.17 marker
families into them.  These tests check the boundary, the parity of the registry with the marker logic of 1.0.23,
the subset strict ⊆ standard on the Core engine alone and that a synthetic secret never leaves it."""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest

from disclosure_modules import (CLASS_MODULES, CORE_MODULES, GRAMMAR_MODULES, OUTPUT_MODULES, STRICT_MODULES,
                                VIEW_MODULES)
from netops_core import secret_classes
from netops_core.disclosure import strict_log, strict_markers, strict_projection, strict_subset
from netops_core.disclosure.strict_markers import CLASS_ONLY, LOG_BODY, OPAQUE_LINE, MarkerRegistry
from netops_core.disclosure.strict_projection import Layer, Refusal, hide, keep, record, values, withhold
from netops_core.disclosure.strict_subset import SubsetError, assert_projection, assert_subset, subset_violations
from netops_core.disclosure_strict import markers as product_markers
from netops_core.disclosure_strict import projection as product_projection
from netops_core.disclosure_strict import subset as product_subset
from netops_core.disclosure_strict.grammars import log_common
from netops_core.platforms import PLATFORMS

PACKAGE = Path(strict_projection.__file__).resolve().parent
# The only Core modules outside the package the common core may use.
CORE_IMPORTS = {"netops_core.secret_classes"}
BASE_LAYER = "strict-allowlist-1:04f5b008d20a"  # the 1.0.23 layer id of the product registry without grammars
SECRET = "NetopsSynthetic-7Qv2-Kx9"  # a synthetic secret value, never a real one


# -- boundary ---------------------------------------------------------------------------------------------------


def _imports(path: Path, *, members=False):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            if members:
                for alias in node.names:
                    yield node.lineno, node.level, f"{node.module}.{alias.name}"
            else:
                yield node.lineno, node.level, node.module or ""
        elif isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) in (
                "__import__", "import_module"):
            yield node.lineno, -1, "<dynamic>"


def test_every_disclosure_module_has_an_import_policy():
    local = {name for name, folder in GRAMMAR_MODULES.items() if PACKAGE.parent / folder == PACKAGE}
    declared = set(CORE_MODULES).union(CLASS_MODULES, OUTPUT_MODULES, VIEW_MODULES, local)
    assert {path.stem for path in PACKAGE.glob("*.py")} == declared
    assert sorted(path.stem for path in PACKAGE.glob("strict_*.py")) == sorted(STRICT_MODULES)
    assert not [path for path in PACKAGE.iterdir() if path.is_dir() and path.name != "__pycache__"]

    # The Cisco wrapper may only import the common syntax alongside the standard library.
    path = PACKAGE.parent / GRAMMAR_MODULES["secret_syntax_cisco"] / "secret_syntax_cisco.py"
    shared = "netops_core.disclosure.secret_syntax_indented"
    assert [(level, name) for _, level, name in _imports(path, members=True)
            if level or name.split(".")[0] not in sys.stdlib_module_names] == [
        (0, shared), (0, shared + ".REDACTED"), (0, shared + ".Masker")]
    from netops_core.disclosure import secret_syntax_indented
    from netops_core.plugins.cs.disclosure import secret_syntax_cisco

    assert secret_syntax_cisco._shared is secret_syntax_indented


@pytest.mark.parametrize("module", [
    pytest.param(name, id="secret_syntax_cisco" if name == "secret_syntax_indented" else name)
    for name in GRAMMAR_MODULES if name != "secret_syntax_cisco"
])
def test_the_dialect_rules_import_only_the_standard_library(module):
    problems = [f"{module}.py:{line} imports {name or '.'}"
                for line, level, name in _imports(PACKAGE.parent / GRAMMAR_MODULES[module] / (module + ".py"))
                if level != 0 or name.split(".")[0] not in sys.stdlib_module_names]
    assert problems == []


@pytest.mark.parametrize("module", CORE_MODULES)
def test_the_common_core_imports_only_the_standard_library_and_core_contracts(module):
    problems = []
    for line, level, name in _imports(PACKAGE / (module + ".py")):
        if level > 0:
            ok = level == 1 and (name == "" or name in CORE_MODULES)
        elif level < 0:
            ok = False
        else:
            top = name.split(".")[0]
            ok = (top in sys.stdlib_module_names or name in CORE_IMPORTS
                  or name.startswith("netops_core.disclosure.") or name == "netops_core.disclosure")
        if not ok:
            problems.append(f"{module}.py:{line} imports {name or '.'}")
    assert problems == []


def test_the_common_core_names_no_operating_system():
    platforms = set(PLATFORMS) | set(product_markers.FAMILIES.values())
    family_markers = {marker for items in product_markers.MARKERS_1_0_17.values() for marker in items}
    family_markers -= {strict_markers.WITHHELD, strict_markers.REDACTED_FIELD}  # the generic decision markers
    for module in CORE_MODULES:
        tree = ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))
        literals = {node.value for node in ast.walk(tree)
                    if isinstance(node, ast.Constant) and isinstance(node.value, str)}
        assert not literals & platforms, module
        assert not [marker for marker in family_markers if any(marker in text for text in literals)], module


def test_the_core_engine_needs_an_explicit_marker_registry():
    with pytest.raises(TypeError):
        Layer(())
    with pytest.raises(TypeError):
        Layer((), markers=product_markers.MARKERS_1_0_17)
    with pytest.raises(TypeError):
        subset_violations("a\n", "a\n", [], platform="x", markers=None)
    with pytest.raises(TypeError):
        assert_projection("x", "config", "a\n", layer=None)
    with pytest.raises(ValueError):
        MarkerRegistry({}, {"x": "missing-family"})


# -- the product layer runs on the Core engine -----------------------------------------------------------------


def test_the_product_layer_reexports_the_core_engine():
    assert isinstance(product_projection.default_layer(), Layer)
    assert product_projection.default_layer().markers is product_markers.REGISTRY
    for name in ("Decision", "Refusal", "Grammar", "Projection", "Provenance", "split_lines", "keep", "hide",
                 "values", "withhold", "record", "drop", "COVERAGES", "LAYER_SCHEMA", "RECORD_VERBS"):
        assert getattr(product_projection, name) is getattr(strict_projection, name), name
    assert product_subset.SubsetError is SubsetError
    assert log_common.LogGrammar is strict_log.LogGrammar
    for name in ("OPAQUE_LINE", "LOG_BODY", "CLASS_MARKERS", "PLACEHOLDERS", "contains_placeholder",
                 "is_placeholder_line", "withheld_line"):
        assert getattr(product_markers, name) is getattr(strict_markers, name), name
    assert product_markers.REGISTRY.family_markers is product_markers.MARKERS_1_0_17


def test_the_layer_id_is_the_1_0_23_id():
    assert strict_projection.layer_id({}, product_markers.REGISTRY) == BASE_LAYER
    assert product_projection.layer_id({}) == BASE_LAYER
    assert product_projection.Layer(()).strict_layer == BASE_LAYER
    assert strict_projection.layer_id({}, CLASS_ONLY) != BASE_LAYER


# The marker logic of 1.0.23 (netops_core/disclosure_strict/markers.py), verbatim over the product tables.
_PLACEHOLDER_1_0_23 = re.compile("|".join(map(re.escape, tuple(secret_classes.PLACEHOLDER_STARTS)
                                              + ("<PRIVATE-KEY-REDACTED>", "NETOPS_REDACTED", "********"))))
_PLACEHOLDER_LINE_1_0_23 = re.compile(
    r'[ \t]*"?(?:\[REDACTED\]|<REDACTED(?::credential#[0-9]{1,6})?>|<redacted-secret>'
    r'|ENC <(?:REDACTED|redacted-secret)>|<PRIVATE-KEY-REDACTED>|NETOPS_REDACTED|\*{8})"?[ \t]*')


class Markers1023:
    MARKERS = product_markers.MARKERS_1_0_17
    FAMILIES = product_markers.FAMILIES
    LINE = product_markers._LINE_MARKERS
    INDENTED = product_markers._INDENTED
    V1 = product_markers._V1_LINES
    CLASS = (OPAQUE_LINE, LOG_BODY)

    def family(self, platform):
        return self.FAMILIES.get(platform)

    def markers(self, platform):
        name = self.family(platform)
        own = self.MARKERS[name] if name else ()
        line = self.line_marker(platform)
        return tuple(dict.fromkeys(own + ((line,) if line not in own else ()) + self.CLASS))

    def line_marker(self, platform):
        return self.LINE.get(self.family(platform) or "", OPAQUE_LINE)

    def marker_line(self, platform, source):
        marker = self.line_marker(platform)
        return " " + marker if source.startswith(self.INDENTED.get(self.family(platform) or "", ())) else marker

    def marker_lines(self, platform):
        marker = self.line_marker(platform)
        name = self.family(platform) or ""
        lines = [marker, *self.CLASS]
        if name in self.INDENTED:
            lines.append(" " + marker)
        if name == "juniper-junos":
            lines += ["+ " + marker, "- " + marker]
        return tuple(lines)

    def is_v1_marker_line(self, platform, line):
        if line == self.line_marker(platform) or line in self.CLASS:
            return True
        return any(re.fullmatch(pattern, line) for pattern in self.V1.get(self.family(platform) or "", ()))

    def is_hidden_line(self, platform, line):
        return self.is_v1_marker_line(platform, line) or _PLACEHOLDER_LINE_1_0_23.fullmatch(line) is not None

    def value_markers(self, platform):
        own = tuple(marker.removeprefix("edit ") for marker in self.MARKERS.get(self.family(platform) or "", ())
                    if marker not in ("[section withheld]",))
        return tuple(dict.fromkeys(own + (self.line_marker(platform),) + self.CLASS))


def _sample_lines():
    every = sorted({marker for items in product_markers.MARKERS_1_0_17.values() for marker in items}
                   | {OPAQUE_LINE, LOG_BODY})
    lines = ["", "x", " x", "\tx", "  x", "hostname edge-1", "[section withheld] NTP", "[section withheld]",
             "<REDACTED>", "  [REDACTED]", '"<REDACTED:credential#12>"', "ENC <REDACTED>", "********", "*******",
             "NETOPS_REDACTED", "<PRIVATE-KEY-REDACTED>", "<redacted-secret>", "a <REDACTED> b",
             "username x secret <vault-secret:admin>", "edit <UNVERIFIED:unclassified-field>",
             "    set a <UNVERIFIED:unsupported-format>", "\tset b <UNVERIFIED:unclassified-field>",
             "set a b <UNVERIFIED:unclassified-field>"]
    for marker in every:
        lines += [marker, " " + marker, "  " + marker, "+ " + marker, "- " + marker, marker + " x"]
    return lines


@pytest.mark.parametrize("platform", sorted(set(PLATFORMS) | {"other", ""}))
def test_the_registry_of_the_product_answers_like_1_0_23(platform):
    old, new = Markers1023(), product_markers.REGISTRY
    for name in ("family", "markers", "line_marker", "marker_lines", "value_markers"):
        assert getattr(new, name)(platform) == getattr(old, name)(platform), name
        assert getattr(product_markers, name)(platform) == getattr(old, name)(platform), name
    for line in _sample_lines():
        for name in ("marker_line", "is_v1_marker_line", "is_hidden_line"):
            assert getattr(new, name)(platform, line) == getattr(old, name)(platform, line), (name, line)
            assert getattr(product_markers, name)(platform, line) == getattr(old, name)(platform, line), (name, line)
        assert strict_markers.contains_placeholder(line) == (_PLACEHOLDER_1_0_23.search(line) is not None), line
        assert strict_markers.is_placeholder_line(line) == (_PLACEHOLDER_LINE_1_0_23.fullmatch(line) is not None)


def test_the_registry_reads_its_tables_by_reference(monkeypatch):
    base = strict_projection.layer_id({}, product_markers.REGISTRY)
    monkeypatch.setitem(product_markers.REGISTRY.family_markers, "exos", ("<UNVERIFIED:other>",))
    assert strict_projection.layer_id({}, product_markers.REGISTRY) != base
    assert "<UNVERIFIED:other>" in product_markers.REGISTRY.markers("exos")


# -- the Core engine alone: a test family and test grammars ----------------------------------------------------


FAMILY = MarkerRegistry(
    {"test-family": ("<UNVERIFIED:test-line>", "<UNVERIFIED:test-field>", "edit <UNVERIFIED:test-field>")},
    {"test_os": "test-family"},
    line_markers={"test-family": "<UNVERIFIED:test-line>"}, indented={"test-family": (" ",)},
    v1_lines={"test-family": (r"[ \t]*edit <UNVERIFIED:test-field>",)}, diff_prefixes={"test-family": ("+ ",)},
    value_prefixes=("edit ",),
)


class Scripted:
    """Returns the decisions a test hands it; ``build`` may compute them from the lines."""

    kinds = frozenset({"config"})

    def __init__(self, name="scripted", build=None, platforms=("test_os",), tables=None):
        self.name = name
        self.platforms = platforms
        self.build = build
        self.tables = tables or {}

    def decide(self, lines, kind, meta):
        return self.build(lines)


class Public:
    """Keeps lines that start with a public word, hides the rest, masks the value of ``set`` fields."""

    name = "public"
    platforms = ("test_os",)
    kinds = frozenset({"config"})
    tables = {"public": ("hostname", "interface", "end"), "fields": ("alias",)}

    def decide(self, lines, kind, meta):
        out = []
        for number, line in enumerate(lines):
            words = line.split()
            match = re.fullmatch(r"(\s*set )(\S+) (.+)", line)
            if match and match.group(2) not in self.tables["fields"]:
                out.append(values(number, match.group(1) + match.group(2) + " <UNVERIFIED:test-field>"))
            elif match or (words and words[0] in self.tables["public"]):
                out.append(keep(number))
            else:
                out.append(hide(number))
        return out


STANDARD = (
    "hostname edge-1\n"
    "interface port1\n"
    " description <REDACTED> uplink\n"
    "    set alias office\n"
    "    set psksecret <REDACTED>\n"
    "snmp community <REDACTED>\n"
    "<REDACTED>\n"
    "end\n"
)


def test_the_core_engine_projects_a_subset_without_any_platform_module():
    layer = Layer((Public(),), markers=FAMILY)
    result = assert_projection("test_os", "config", STANDARD, layer=layer)
    assert result.text.splitlines() == [
        "hostname edge-1", "interface port1", " <UNVERIFIED:test-line>", "    set alias office",
        "    set psksecret <UNVERIFIED:test-field>", "<UNVERIFIED:test-line>", "<REDACTED>", "end",
    ]
    assert [item.kind for item in result.provenance] == ["same", "same", "marker", "same", "values", "marker",
                                                         "marker", "same"]
    assert result.coverage == "allowlist" and result.refused is None and result.strict_layer == layer.strict_layer


def test_a_platform_without_a_grammar_is_hidden_line_by_line():
    layer = Layer((Public(),), markers=FAMILY)
    result = layer.project("other_os", "config", "a\n<REDACTED>\r\nb")
    assert result.text == OPAQUE_LINE + "\n<REDACTED>\r\n" + OPAQUE_LINE
    assert result.coverage == "none"
    assert_subset("a\n<REDACTED>\r\nb", result.text, result, platform="other_os", markers=FAMILY)
    assert Layer((), markers=CLASS_ONLY).project("test_os", "config", "a\n").text == OPAQUE_LINE + "\n"


def test_the_generic_log_grammar_runs_on_the_core_engine():
    header = r"(?P<stamp>[0-9:]{8}) " + strict_log.TAG + r" (?P<body>.*)"
    bodies = {"LINK-UPDOWN": r"Interface " + strict_log.IF + r", changed state to (?:up|down)"}
    grammar = strict_log.LogGrammar("test-log", ("test_os",), header, bodies)
    layer = Layer((grammar,), markers=FAMILY)
    text = ("10:00:00 %LINK-3-UPDOWN: Interface Gi0/1, changed state to up\n"
            f"10:00:01 %SYS-5-CONFIG: configured by admin password {SECRET}\n"
            "continuation line\n\n")
    result = assert_projection("test_os", "log", text, layer=layer)
    assert result.text.splitlines() == [
        "10:00:00 %LINK-3-UPDOWN: Interface Gi0/1, changed state to up", "10:00:01 %SYS-5-CONFIG: " + LOG_BODY,
        LOG_BODY, "",
    ]
    assert result.coverage == "log" and SECRET not in result.text


# -- a synthetic secret never leaves the Core engine -----------------------------------------------------------


def _leaks(result):
    return SECRET in result.text or SECRET in repr(result)


@pytest.mark.parametrize(("name", "build"), [
    # a values line that is not a masked form of its source: the grammar adds the secret
    ("added-value", lambda lines: [values(0, "    set psksecret " + SECRET)]),
    # a kept line that holds a placeholder: the secret beside it is hidden whole
    ("kept-placeholder", lambda lines: [keep(0)]),
    # a hide decision with a marker line that is not a marker of the family
    ("own-marker", lambda lines: [hide(0, marker=SECRET)]),
    # a withheld section whose name is not the header
    ("withheld-name", lambda lines: [withhold(0, 1, SECRET)]),
    # a record decision over a source that is no record
    ("record", lambda lines: [record(0, 1, json.dumps({"command": "x", "secret": SECRET}))]),
    # a grammar that raises with the secret in its message
    ("error", lambda lines: (_ for _ in ()).throw(ValueError(SECRET))),
    # a refusal: the reason is the grammar's, the lines become markers
    ("refusal", lambda lines: Refusal("frame-missing")),
    # a decision list with a gap
    ("gap", lambda lines: [keep(1)]),
])
def test_a_synthetic_secret_never_leaves_the_engine(name, build):
    standard = f"    set psksecret <REDACTED> {SECRET}\n"
    if name == "withheld-name":
        standard = f"{SECRET}-section:\n"
    layer = Layer((Scripted(build=build),), markers=FAMILY)
    result = layer.project("test_os", "config", standard)
    if name == "withheld-name":
        # the header holds the secret of this test only as text of the standard: the contract still refuses
        # a name that is not the header, so the output is the line marker
        assert result.refused == "grammar-contract" and result.text == "<UNVERIFIED:test-line>\n"
        return
    assert not _leaks(result), name
    assert result.text in ("<UNVERIFIED:test-line>\n", " <UNVERIFIED:test-line>\n")
    assert_subset(standard, result.text, result, platform="test_os", markers=FAMILY)
    expected = {"error": "grammar-error", "refusal": "frame-missing", "kept-placeholder": None}
    assert result.refused == expected.get(name, "grammar-contract")


def test_the_subset_check_reports_a_strict_line_that_shows_a_hidden_secret():
    standard = "hostname edge-1\n    set psksecret <REDACTED>\n"
    leaked = f"hostname edge-1\n    set psksecret {SECRET}\n"
    provenance = [strict_projection.Provenance("same", (0, 1), "r"),
                  strict_projection.Provenance("values", (1, 2), "r")]
    problems = subset_violations(standard, leaked, provenance, platform="test_os", markers=FAMILY)
    assert problems and all(SECRET not in problem for problem in problems)
    with pytest.raises(SubsetError):
        assert_subset(standard, leaked, provenance, platform="test_os", markers=FAMILY)
    same = [strict_projection.Provenance("same", (0, 1), "r"), strict_projection.Provenance("same", (1, 2), "r")]
    assert subset_violations(standard, leaked, same, platform="test_os", markers=FAMILY)


@pytest.mark.parametrize("platform", sorted(set(PLATFORMS) | {"other"}))
def test_the_product_layer_hides_a_synthetic_secret_beside_a_placeholder(platform):
    """Through the product layer: a line of the standard text that holds a placeholder never shows the rest of the
    line verbatim when the grammar keeps it, and the strict view stays a subset of the standard."""
    layer = product_projection.default_layer()
    standard = f"snmp-server community <REDACTED> {SECRET}\n"
    for kind in ("config", "log"):
        result = layer.project(platform, kind, standard)
        assert SECRET not in result.text, (platform, kind)
        product_subset.assert_subset(standard, result.text, result, platform=platform,
                                     verbs=strict_subset._verbs(layer, platform, None),
                                     unparsed_lines=result.unparsed_lines)
        strict_subset.assert_subset(standard, result.text, result, platform=platform, markers=layer.markers,
                                    unparsed_lines=result.unparsed_lines,
                                    verbs=strict_subset._verbs(layer, platform, None))
