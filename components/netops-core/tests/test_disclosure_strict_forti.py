"""Strict disclosure for FortiOS and FortiADC (disclosure_strict/grammars/forti.py).

The port check runs the grammar over the standard text of real captures and compares every line with the frozen
output of the released 1.0.17 over the same capture (fixtures/disclosure-strict/forti, PROVENANCE.md): a line
1.0.17 showed stays visible and a value 1.0.17 hid stays hidden.  The only differences allowed are the lines
whose standard text holds a placeholder (hidden, as the standard is stricter there) and the two deviations of
the current field policies: ``802.1-tlvs``/``802.3-tlvs`` are visible and ``activation-code`` stays masked.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import re
from pathlib import Path

import pytest

from netops_core.disclosure_strict import Layer, markers, project, strict_layer
from netops_core.disclosure_strict import projection as projection_module
from netops_core.disclosure_strict.grammars import forti
from netops_core.disclosure_strict.tables.forti import TABLES

FIXTURES = Path(__file__).with_name("fixtures") / "disclosure-strict" / "forti"
MANIFEST_1_0_17 = json.loads((FIXTURES / "manifest-1.0.17.json").read_text(encoding="utf-8"))
MANIFEST_STANDARD = json.loads((FIXTURES / "manifest-standard.json").read_text(encoding="utf-8"))
RELEASED = [entry for entry in MANIFEST_1_0_17["outputs"] if "file" in entry]
STANDARD = {entry["name"]: entry for entry in MANIFEST_STANDARD["outputs"] if "file" in entry}
UNCLASSIFIED = markers.FORTI_UNCLASSIFIED
UNSUPPORTED = markers.FORTI_UNSUPPORTED
TLV_FIELDS = ("802.1-tlvs", "802.3-tlvs")
_CREDENTIAL = re.compile(r"(?:ENC )?<REDACTED:credential#[0-9]+>")
_VALUE_MARKER = re.compile(re.escape(UNCLASSIFIED) + "|" + re.escape(UNSUPPORTED))
_LINE_VALUE = re.compile(r"([ \t]*(?:set [^ \t]+|edit|config rule iotd) )(.+)")
_FIELD = re.compile(r"[ \t]*set ([^ \t]+) ")


def _read(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _case(entry):
    meta = {"firmware": entry["firmware"]}
    return entry["platform"], entry["kind"], meta, _read(STANDARD[entry["name"]]["file"]), _read(entry["file"])


def _hidden(line: str) -> bool:
    return markers.contains_placeholder(line) or _VALUE_MARKER.search(line) is not None


def _normal(line: str) -> str:
    return _CREDENTIAL.sub("<REDACTED:credential#>", line)


def _whole_value_hidden(strict: str, released: str) -> bool:
    """True when strict is the line of released with its whole value (or name) a marker or placeholder."""
    found = _LINE_VALUE.fullmatch(strict)
    if found is None or not released.startswith(found.group(1)) or len(released) == len(found.group(1)):
        return False
    words = found.group(2).split(" ")
    if len(words) > 1 and words[0] == "ENC":
        words = words[1:]
    return all(_VALUE_MARKER.fullmatch(word) or markers.is_placeholder_line(word) for word in words)


def port_check(released: str, standard: str, strict: str) -> Counter:
    """Line by line: visible in 1.0.17 stays visible, hidden stays hidden; the allowed exceptions are counted."""
    released_lines, standard_lines, strict_lines = (text.split("\n") for text in (released, standard, strict))
    assert len(released_lines) == len(standard_lines) == len(strict_lines)
    found, violations = Counter(), []
    for number, (old, std, new) in enumerate(zip(released_lines, standard_lines, strict_lines)):
        named = _FIELD.match(old) or _FIELD.match(new)
        field = named.group(1) if named else None
        if not _hidden(old):
            if new == old:
                found["visible"] += 1
            elif field == "activation-code" and _whole_value_hidden(new, old):
                found["activation-code"] += 1
            elif markers.contains_placeholder(std) and (new == std or _whole_value_hidden(new, old)):
                found["standard-placeholder"] += 1
            else:
                violations.append((number + 1, "shown by 1.0.17, not by strict", old, new))
        elif _normal(new) == _normal(old) or (_hidden(new) and _whole_value_hidden(new, old)):
            found["hidden"] += 1
        elif field in TLV_FIELDS and new == std and not _hidden(std):
            found["lldp-tlvs"] += 1
        else:
            violations.append((number + 1, "hidden by 1.0.17, shown by strict", old, new))
    assert not violations, violations[:20]
    return found


def assert_subset(standard: str, result, platform: str) -> None:
    """Plan section 4 point 1 for the value grammar: one output line per source line in order, each the same
    line, a marker or placeholder line, or the source line with parts replaced by markers."""
    sources, out = standard.split("\n"), result.text.split("\n")
    assert result.refused is None and result.coverage == "allowlist" and not result.dropped
    assert [item.source for item in result.provenance] == [(number, number + 1) for number in range(len(out) - 1)]
    assert len(sources) == len(out)
    allowed = markers.value_markers(platform)
    splitter = re.compile("|".join(map(re.escape, sorted(allowed, key=len, reverse=True))))
    for line, item in zip(out, result.provenance):
        source = sources[item.source[0]]
        assert item.kind in ("same", "marker", "values"), item
        if item.kind == "same":
            assert line == source
        elif item.kind == "marker":
            assert (line == source and markers.is_hidden_line(platform, line)) or line in markers.marker_lines(platform)
        else:
            fragments = splitter.split(line)
            assert len(fragments) >= 2 and source.startswith(fragments[0]) and source.endswith(fragments[-1])
            position = len(fragments[0])
            for fragment in fragments[1:-1]:
                position = source.index(fragment, position) + len(fragment)
            assert len(source) - len(fragments[-1]) >= position


def test_the_port_check_finds_a_shown_value():
    for name, kind in (("fortiadc-7.6.7-live", "config"), ("fortios-7.6.8-synthetic", "config"),
                       ("fortios-7.6.8-60f", "backup")):
        entry = next(item for item in RELEASED if item["name"] == name and item["kind"] == kind)
        _, _, _, standard, released = _case(entry)
        shown = _standard_hidden_values(standard) if name.startswith("fortiadc") else standard
        with pytest.raises(AssertionError, match="hidden by 1.0.17, shown by strict"):
            port_check(released, standard, shown)


def test_golden_files_match_their_manifests():
    assert MANIFEST_1_0_17["release"] == "1.0.17" and MANIFEST_STANDARD["release"] == "standard"
    for entry in [*RELEASED, *STANDARD.values()]:
        assert hashlib.sha256(_read(entry["file"]).encode()).hexdigest() == entry["sha256"], entry["file"]
    assert {entry["name"] for entry in RELEASED} == set(STANDARD)


@pytest.mark.parametrize("entry", RELEASED, ids=lambda entry: entry["name"] + "." + entry["kind"])
def test_port_check_against_1_0_17(entry):
    platform, kind, meta, standard, released = _case(entry)
    result = project(platform, kind, standard, meta)
    assert_subset(standard, result, platform)
    found = port_check(released, standard, result.text)
    assert set(found) <= {"visible", "hidden", "standard-placeholder", "lldp-tlvs", "activation-code"}


def test_live_fortiadc_export_hides_the_87_values_1_0_17_hid():
    entry = next(item for item in RELEASED if item["name"] == "fortiadc-7.6.7-live")
    platform, kind, meta, standard, released = _case(entry)
    released_hidden = {number for number, line in enumerate(released.split("\n")) if UNCLASSIFIED in line}
    assert len(released_hidden) == 87
    # The export with the hidden values replaced by distinct values: the grammar itself hides them again.
    values_text = _standard_hidden_values(standard)
    assert values_text.count("fixture-hidden-") == 87
    result = project(platform, kind, values_text, meta)
    assert_subset(values_text, result, platform)
    strict_lines = result.text.split("\n")
    shown = {number for number, line in enumerate(strict_lines) if UNCLASSIFIED in line}
    assert released_hidden <= shown and "fixture-hidden-" not in result.text
    # The one more: a description whose URL credentials the standard masks inside the text.
    extra = shown - released_hidden
    assert len(extra) == 1 and all(markers.contains_placeholder(values_text.split("\n")[number]) for number in extra)
    found = port_check(released, values_text, result.text)
    assert found["hidden"] == entry["redacted_count"] == 87 + 5 and found["standard-placeholder"] == 1
    assert {item.reason for item in result.hidden if item.kind == "values"} == {"values"}
    # Over the export itself the same lines are hidden.
    assert project(platform, kind, standard, meta).text == result.text


def test_lldp_tlvs_are_visible_and_activation_code_stays_masked():
    entry = next(item for item in RELEASED if item["name"] == "fortios-7.6.8-synthetic" and item["kind"] == "config")
    platform, kind, meta, standard, released = _case(entry)
    result = project(platform, kind, standard, meta)
    lines = result.text.split("\n")
    assert "    set 802.1-tlvs port-vlan-id" in lines and "    set 802.3-tlvs max-frame-size power-negotiation" in lines
    assert "    set 802.1-tlvs " + UNCLASSIFIED in released.split("\n")
    assert "StrictE6ActivationSyntheticQv" in released and "StrictE6ActivationSyntheticQv" not in result.text
    assert [line for line in lines if "activation-code" in line] == [
        "    set activation-code <REDACTED:credential#3>", '    set activation-code ""']
    found = port_check(released, standard, result.text)
    assert found["lldp-tlvs"] == 2 and found["activation-code"] == 1


def test_synthetic_capture_values_by_rule():
    entry = next(item for item in RELEASED if item["name"] == "fortios-7.6.8-synthetic" and item["kind"] == "config")
    platform, kind, meta, standard, _ = _case(entry)
    lines = project(platform, kind, standard, meta).text.split("\n")
    for expected in (
            "    set strict-e6-unlisted-field " + UNCLASSIFIED,   # not a field of the policy
            "    set password ENC <REDACTED:credential#2>",       # a placeholder of a secret field stays
            "    set http-body " + UNSUPPORTED,                   # a free format
            "    set value branch-7",                             # one public HTTP header
            "    set value " + UNCLASSIFIED,                       # a credential header masked inside the value
            "    set value <REDACTED:credential#5>",               # a header value without a name
            '    set script "config system global\\n    set admintimeout 30\\nend\\n"',  # a verified script
            "    set script " + UNCLASSIFIED,                      # a script with a masked secret inside
            "    set script " + UNSUPPORTED,                       # a script with an unlisted field
            '    set script ""',
            '    set script "get system status\\n"',               # an operational command 1.0.17 published
            "    set command " + UNSUPPORTED,
            "config rule iotd e6-iotd",
            "edit <REDACTED:credential#7>",                        # a known secret of the target
            "edit " + UNCLASSIFIED,                                # a section without public names
            "    set server-address " + UNCLASSIFIED,
            "    set api-key <REDACTED:credential#9>"):
        assert expected in lines, expected
    assert lines.count("    set script " + UNSUPPORTED) == 2   # unlisted field; execute is no operational read


def test_backup_hides_free_form_labels():
    entry = next(item for item in RELEASED if item["name"] == "fortios-7.6.8-synthetic" and item["kind"] == "backup")
    platform, kind, meta, standard, released = _case(entry)
    for request_kind, request_meta in ((kind, meta), ("config", {**meta, "origin": "backup"})):
        lines = project(platform, request_kind, standard, request_meta).text.split("\n")
        for field in ("alias", "description", "contact-info", "location", "comments"):
            assert "    set " + field + " " + UNCLASSIFIED in lines, field
        assert '    set comment "file server"' not in lines
    read = project(platform, "config", standard, meta).text.split("\n")
    assert '    set alias "lab label strict-e6"' in read and '    set comment "file server"' in read
    sixty = next(item for item in RELEASED if item["name"] == "fortios-7.6.8-60f" and item["kind"] == "backup")
    platform, kind, meta, standard, released = _case(sixty)
    found = port_check(released, standard, project(platform, kind, standard, meta).text)
    assert found["hidden"] == sixty["redacted_count"] == 309


@pytest.mark.parametrize("entry", RELEASED, ids=lambda entry: entry["name"] + "." + entry["kind"])
def test_projection_is_idempotent(entry):
    platform, kind, meta, standard, _ = _case(entry)
    once = project(platform, kind, standard, meta)
    twice = project(platform, kind, once.text, meta)
    assert twice.text == once.text and twice.refused is None


@pytest.mark.parametrize("entry", [entry for entry in RELEASED if entry["name"] != "fortios-7.6.8-synthetic"],
                         ids=lambda entry: entry["name"] + "." + entry["kind"])
def test_a_stored_1_0_17_record_passes_unchanged(entry):
    platform, kind, meta, _, released = _case(entry)
    assert project(platform, kind, released, meta).text == released


def test_a_stored_1_0_17_record_hides_only_what_the_current_rules_add():
    entry = next(item for item in RELEASED if item["name"] == "fortios-7.6.8-synthetic" and item["kind"] == "config")
    platform, kind, meta, _, released = _case(entry)
    projected = project(platform, kind, released, meta).text
    changed = [(old, new) for old, new in zip(released.split("\n"), projected.split("\n")) if old != new]
    # The activation code was public in 1.0.17; a value with a placeholder inside is hidden whole.
    assert [new for _, new in changed] == ["    set activation-code " + UNCLASSIFIED, "    set value " + UNCLASSIFIED,
                                           "    set script " + UNCLASSIFIED]


def _standard_hidden_values(text: str) -> str:
    """The standard text of the live FortiADC export with each hidden value a distinct value (make_golden.py)."""
    counter = iter(range(1, 1 << 20))
    pattern = re.compile(r"(?m)^((?:    set [^ \n]+|edit) )(?:" + re.escape(UNCLASSIFIED) + "|"
                         + re.escape(json.dumps(UNCLASSIFIED)) + ")$")
    return pattern.sub(lambda match: match.group(1) + "fixture-hidden-%d" % next(counter), text)


@pytest.mark.parametrize(("firmware", "version"), [
    (("FortiGate-60F", "7.6.8", "3744"), "7.6.8"),
    (("FortiGate-80F", "8.0.2", "0251"), "8.0.2"),
    (("FortiGate-60F", "7.6.8", "9999"), "7.6.8"),
    (("FortiGate-60F", "7.6.9", "3800"), "7.6.8"),
    (("FortiGate-80F", "8.0.3", "0253"), "8.0.2"),
    (("FortiWiFi-60F", "7.4.4", "2662"), "7.6.8"),
    (("FortiGate-60F", "7.8.0", "4000"), "7.6.8"),
    (("FortiGate-60F", "9.0.0", "1000"), "8.0.2"),
])
def test_fortios_policy_selection_follows_1_0_17(firmware, version):
    assert forti.fortios_policy_version(firmware) == version


def _only_in(version: str, other: str):
    policies = TABLES["fortios"]["policies"]
    others = {(tuple(path), field) for path, field in policies[other]["fields"]}
    return next((tuple(path), field) for path, field in policies[version]["fields"]
                if (tuple(path), field) not in others and len(path) == 1)


def test_policy_follows_the_firmware():
    path, field = _only_in("8.0.2", "7.6.8")
    text = "config " + path[0] + "\n    set " + field + " fixture-1\nend\n"
    visible, hidden = "    set " + field + " fixture-1", "    set " + field + " " + UNCLASSIFIED
    shown = project("fortios", "config", text, {"firmware": ["FortiGate-80F", "8.0.2", "0251"]}).text.split("\n")
    assert visible in shown
    meta = {"firmware": {"model": "FortiGate-60F", "version": "7.6.8", "build": "3744"}}
    assert hidden in project("fortios", "config", text, meta).text.split("\n")


@pytest.mark.parametrize(("platform", "firmware"), [
    ("fortios", ["FortiADC-KVM", "7.6.7", "0676"]),
    ("fortios", ["FortiGate-60F", "7.6", "3744"]),
    ("fortios", ["FortiGate-60F", "7.6.8"]),
    ("fortios", "FortiGate-60F 7.6.8 3744"),
    ("fortiadc", ["FortiGate-60F", "7.6.8", "3744"]),
    ("fortiadc", ["FortiADC-KVM", "7.6.7"]),
    ("fortiadc", ["FortiADC-KVM", "7.6.7", 676]),
    ("fortiadc", "FortiADC-KVM 7.6.7 0676"),
    ("fortiadc", None),
    ("fortios", None),
])
def test_a_firmware_of_another_product_or_malformed_refuses(platform, firmware):
    result = project(platform, "config", "config system global\n    set hostname fw\nend\n", {"firmware": firmware})
    assert result.refused == forti.REFUSED_FIRMWARE and "fw" not in result.text


@pytest.mark.parametrize("platform", ["fortios", "fortiadc"])
def test_a_missing_firmware_refuses(platform):
    result = project(platform, "config", "config system global\n    set hostname fw\nend\n", {})
    assert result.refused == forti.REFUSED_FIRMWARE and "fw" not in result.text


@pytest.mark.parametrize(("text", "reason"), [
    ("config system global\n    set hostname fw\n", forti.REFUSED_INCOMPLETE),
    ("config system global\nnext\nend\n", forti.REFUSED_SYNTAX),
    ("    set hostname fw\n", forti.REFUSED_SYNTAX),
    ("config system global\n    set hostname fw\nexecute reboot\nend\n", forti.REFUSED_SYNTAX),
    ("config system <REDACTED>\nend\n", forti.REFUSED_SYNTAX),
])
def test_text_outside_the_configuration_syntax_refuses(text, reason):
    result = project("fortios", "config", text, {"firmware": ["FortiGate-60F", "7.6.8", "3744"]})
    assert result.refused == reason
    assert set(result.text.splitlines()) == {markers.OPAQUE_LINE}
    assert project("fortios", "config", result.text, {}).text == result.text


def test_the_default_layer_registers_both_forti_grammars():
    layer = projection_module.default_layer()
    assert {"fortios", "fortiadc"} <= set(layer.grammars)
    assert strict_layer() == layer.strict_layer != Layer().strict_layer
    assert all(layer.grammars[platform].tables["policy"] is TABLES[platform] for platform in ("fortios", "fortiadc"))
    result = project("fortiadc", "log", "config system global\nend\n")
    assert result.coverage == "none"


def test_an_edit_name_outside_the_public_sections_and_unknown_headers_are_hidden():
    text = ('#config-version=FGT60F-7.6.8-FW-build3744:opmode=0\n#private-note=lab\nconfig llm server\n'
            'edit "e6-assistant"\nnext\nend\n')
    result = project("fortios", "config", text, {"firmware": ["FortiGate-60F", "7.6.8", "3744"]})
    assert result.text.split("\n") == ["#config-version=FGT60F-7.6.8-FW-build3744:opmode=0", markers.OPAQUE_LINE,
                                       "config llm server", "edit " + UNCLASSIFIED, "next", "end", ""]
