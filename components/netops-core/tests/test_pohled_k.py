"""Pinned tests of the m-pohled modules: ``disclosure.derived_strict``, ``disclosure.config_strict``,
``disclosure.device_logs``, ``config_limits`` and ``plugins.ft.disclosure.logs``.

The expectations are stored values computed by the 1.0.23 Helper functions (``fixtures/pohled_pins.json``); the test
does not import a role and does not recompute them.
Only the ``strict_layer`` id in them is the current one; it changes with the generated tables.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import pohled_cases as cases  # noqa: E402
from netops_core import config_limits, disclosure_strict  # noqa: E402
from netops_core.disclosure_strict import markers  # noqa: E402
from netops_core.disclosure import config_strict, derived_strict, device_logs  # noqa: E402
from netops_core.plugins.ft.disclosure import identifiers as ft_identifiers  # noqa: E402
from netops_core.tools import strip_page_metadata  # noqa: E402
from netops_core.plugins.ft.disclosure import logs as ft_logs  # noqa: E402

PINS = json.loads((Path(__file__).parent / "fixtures" / "pohled_pins.json").read_text(encoding="utf-8"))
TABLE = PINS["table"]
PLATFORMS = PINS["normalize"]


def _visibility(profile, query):
    return TABLE.get(profile, {}).get("by_query", {}).get(query)


def _normalize(value):
    if value in PLATFORMS:
        return PLATFORMS[value]
    raise ValueError("unsupported platform")


def _value_redactor(line):
    """A value redactor of known secrets like the log redaction of the Helper: every occurrence of a secret value
    becomes ``<REDACTED>``; the text around it and a marker already in it stay (``test_the_value_redactor_...``)."""
    return line.replace(cases.FT_SECRET, "<REDACTED>")


def _ft_strip_log_output(tool, result):
    """The Fortinet branch of the role's ``strip_log_output``, composed of the Core and plugin functions: the plugin
    classifies the read, the redactor masks the output, the core takes the output text out of the structured result
    and out of every JSON text item (and puts the redacted text back with ``restore``)."""
    structured = result.get("structuredContent")
    output = structured.get("untrusted_device_output") if isinstance(structured, dict) else None
    if not isinstance(output, str):
        return result, None
    if tool == "ssh_read":
        if not device_logs.is_log_query(ft_logs.LOG_QUERIES, structured.get("platform"), structured.get("query")):
            return result, None
    elif not ft_logs.is_log_recipe(structured.get("recipe")):
        return result, None
    return strip_page_metadata(result, {"untrusted_device_output": _value_redactor(output)},
                               match={"untrusted_device_output": output})


class Core:
    """Adapter of the Core functions to the cases."""

    visibility = staticmethod(_visibility)

    @staticmethod
    def strict_view(profile, kind, text, query):
        return derived_strict.strict_view(profile, kind, text, query, visibility=_visibility)

    @staticmethod
    def read_source(profile, query, text, kind):
        return derived_strict.read_source(profile, query, text, kind=kind, visibility=_visibility)

    @staticmethod
    def known_sources(values):
        return derived_strict.known_sources(values)

    @staticmethod
    def redacted_sources(texts):
        return [item for item in map(derived_strict.redacted_source, texts) if item is not None]

    @staticmethod
    def project(result, sources):
        return list(derived_strict.project(result, sources, ft_identifiers.DEFAULT_IDENTIFIERS))

    error_text = staticmethod(derived_strict.error_text)

    @staticmethod
    def strict_result(result, sources):
        return derived_strict.strict_result(result, sources, ft_identifiers.DEFAULT_IDENTIFIERS)

    values_text = staticmethod(derived_strict.values_text)

    @staticmethod
    def table_kind(profile, result, query):
        return derived_strict.table_kind(profile, result, query, visibility=_visibility)

    facts = staticmethod(derived_strict.facts)
    ftp_list = staticmethod(derived_strict.ftp_list)
    snmp = staticmethod(derived_strict.snmp)
    wifi_triage = staticmethod(derived_strict.wifi_triage)
    vpc_compare = staticmethod(derived_strict.vpc_compare)

    @staticmethod
    def located(result):
        return derived_strict.located(result, visibility=_visibility, normalize=_normalize)

    @staticmethod
    def source_classes(result):
        return derived_strict.source_classes(result, visibility=_visibility, normalize=_normalize)

    @staticmethod
    def profile_of(value):
        return derived_strict.profile_of(value, _normalize)

    @staticmethod
    def limits(value):
        try:
            item = config_limits.ConfigurationLimits.from_mapping(value)
        except ValueError as error:
            return {"error": str(error)}
        return {"dict": item.as_dict(), "identity": list(item.identity())}

    coverage = staticmethod(config_strict.coverage)
    project_config = staticmethod(config_strict.project)
    backup_view = staticmethod(config_strict.backup_view)

    device_counts = staticmethod(config_strict.device_counts)
    whole_text = staticmethod(config_strict.whole_text)

    @staticmethod
    def strip_unparsed(result):
        structured = result["structuredContent"]
        stripped, restore = device_logs.strip_unparsed_lines(result, structured, "log_history", _value_redactor)
        restored = None
        if restore is not None:
            restored = restore(json.loads(json.dumps(stripped)))
        return {"stripped": stripped, "restored": restored, "restore": restore is not None}

    @staticmethod
    def ft_strip_log(tool, result):
        stripped, restore = _ft_strip_log_output(tool, result)
        restored = restore(json.loads(json.dumps(stripped))) if restore is not None else None
        return {"stripped": stripped, "restored": restored, "restore": restore is not None}

    @staticmethod
    def is_log_query(platform, query):
        return device_logs.is_log_query(PINS["log_queries"], platform, query)

    is_log_recipe = staticmethod(ft_logs.is_log_recipe)

    @staticmethod
    def ft_log_queries():
        return {key: sorted(value) for key, value in ft_logs.LOG_QUERIES.items()}


def test_every_output_equals_the_pinned_1_0_23_value():
    produced = cases.evaluate(Core, TABLE, PLATFORMS)
    assert sorted(produced) == sorted(PINS["outputs"])
    for key in produced:
        assert produced[key] == PINS["outputs"][key], key


@pytest.mark.parametrize("key", ["project", "error_text", "strict_result", "located", "wifi_triage", "vpc_compare",
                                 "ftp_list", "snmp", "strip_unparsed", "project_config", "limits"])
def test_the_pins_cover_the_success_and_the_refusal_branches(key):
    values = PINS["outputs"][key]
    assert values, key
    if key == "limits":
        assert any("error" in item for item in values) and any("dict" in item for item in values)
    if key == "ftp_list":
        assert any("strict_coverage" in item and item["strict_coverage"] == "opaque" for item in values
                   if isinstance(item, dict))
        assert any(isinstance(item, dict) and item.get("strict_coverage") == "facts" for item in values)
    if key == "project":
        coverages = {value[1] for value in values.values()}
        assert {"facts", "opaque"} <= coverages


def test_the_pinned_coverage_values_show_a_log_only_replacement():
    assert "log" in {value[1] for value in PINS["outputs"]["project"].values()}


def test_failed_log_read_hides_both_the_quote_and_the_derived_message(monkeypatch):
    query = TABLE["cisco_ios"]["log"]
    line = cases.LOG_TEXT.splitlines()[0]

    fail_projection = Mock(side_effect=ValueError("log grammar unavailable"))
    monkeypatch.setattr(derived_strict, "project_log", fail_projection)
    source = Core.read_source("cisco_ios", query, line, "")
    fail_projection.assert_called_once_with("cisco_ios", line)
    assert source == derived_strict.Source("cisco_ios", None, line, "", query=query)
    result = {"query": query, "untrusted_device_output": line, "message": "Observed: " + line}
    assert derived_strict.project(result, [source]) == (
        {"query": query, "untrusted_device_output": markers.OPAQUE_LINE, "message": markers.OPAQUE_LINE}, "opaque")


def test_failed_projection_of_an_unseen_log_line_preserves_the_visible_line(monkeypatch):
    query = TABLE["cisco_ios"]["log"]
    visible = cases.LOG_TEXT.splitlines()[0]
    source = Core.read_source("cisco_ios", query, visible, "")
    unseen = "Dec 15 10:00:09: %LINK-3-UPDOWN: unseen device text"
    fail_projection = Mock(side_effect=ValueError("log grammar unavailable"))
    monkeypatch.setattr(derived_strict, "project_log", fail_projection)
    result = {"query": query, "untrusted_device_output": visible + "\n" + unseen + "\n"}
    assert derived_strict.project(result, [source]) == (
        {"query": query, "untrusted_device_output": visible + "\n" + markers.OPAQUE_LINE + "\n"}, "opaque")
    fail_projection.assert_called_once_with("cisco_ios", unseen)


def test_the_new_modules_import_only_the_standard_library_and_core():
    paths = [Path(derived_strict.__file__), Path(config_strict.__file__), Path(device_logs.__file__),
             Path(config_limits.__file__), Path(ft_logs.__file__)]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level:
                names.append(node.module or "")
        outside = [name for name in names if name.split(".")[0] not in sys.stdlib_module_names
                   and name.split(".")[0] != "netops_core"]
        assert outside == [], path.name
        assert not any(name.split(".")[0] in ("netops_helper", "netops_auditor", "netops_admin") for name in names)
    assert "plugins" not in Path(derived_strict.__file__).read_text(encoding="utf-8").replace("plugins.ft", "")


def test_the_strict_layer_is_the_one_of_the_disclosure_strict_package():
    assert derived_strict.coverage_fields("facts")["strict_layer"] == disclosure_strict.strict_layer()


# ---- B1: a short hidden identifier quoted by a Helper text (independent of the pins)
def _short_user_view():
    result = {"events": [{"message": "client joined", "user": "bob"}],
              "findings": [{"id": "F1", "text": "user bob had a problem"},
                           {"id": "F2", "text": "the bobcat and Bobby are fine", "detail": "(bob)"},
                           {"id": "F3", "text": "port 7 is up", "fact": "7 clients"}]}
    return result, derived_strict.wifi_triage(result)


def test_a_short_hidden_user_name_is_hidden_in_the_finding_that_quotes_it():
    result, view = _short_user_view()
    assert view["events"][0]["user"] != "bob"
    assert view["findings"][0]["text"] == markers.OPAQUE_LINE
    assert view["findings"][1]["detail"] == markers.OPAQUE_LINE
    assert "bob" not in json.dumps([view["events"], view["findings"][0], view["findings"][1]["detail"]])
    assert view["strict_coverage"] == "opaque"


def test_the_same_characters_inside_another_word_do_not_hide_the_text():
    result, view = _short_user_view()
    assert view["findings"][1]["text"] == "the bobcat and Bobby are fine"
    assert view["findings"][2] == result["findings"][2]


@pytest.mark.parametrize("value", ["7", "1.2", "--", "a"])
def test_a_short_value_that_is_not_an_identifier_is_not_looked_for(value):
    result = {"events": [{"message": "m", "user": value}], "findings": [{"id": "F1", "text": f"is {value} here"}]}
    assert derived_strict.wifi_triage(result)["findings"][0]["text"] == f"is {value} here"


# B1 rest: a numeric user name (a room number of a guest WiFi) is an identifier of the user field only
@pytest.mark.parametrize("user", ["204", "35"])
def test_a_short_numeric_user_name_is_hidden_in_the_finding_that_quotes_it(user):
    result = {"events": [{"message": "client joined", "user": user}],
              "findings": [{"id": "F2", "text": f"user {user} had a problem", "detail": f"({user})"},
                           {"id": "F3", "text": f"port {user}0 and {user}5 are fine", "fact": f"x{user}"}]}
    view = derived_strict.wifi_triage(result)
    assert view["events"][0]["user"] != user
    assert view["findings"][0]["text"] == markers.OPAQUE_LINE
    assert view["findings"][0]["detail"] == markers.OPAQUE_LINE
    assert view["findings"][1] == result["findings"][1]
    assert user not in json.dumps([view["events"], view["findings"][0]])
    assert view["strict_coverage"] == "opaque"


def test_the_same_number_from_another_field_stays_readable_in_a_text():
    result = {"events": [{"message": "204", "user": "bob"}],
              "findings": [{"id": "F2", "text": "vlan 204 has 204 clients", "detail": "counter 204"}]}
    view = derived_strict.wifi_triage(result)
    assert view["events"][0]["message"] != "204"
    assert view["findings"][0] == result["findings"][0]


def test_a_value_of_four_characters_or_more_is_still_looked_for_as_a_part_of_the_text():
    result = {"events": [{"message": "m", "user": "carl"}], "findings": [{"id": "F1", "text": "the carlsberg user"}]}
    assert derived_strict.wifi_triage(result)["findings"][0]["text"] == markers.OPAQUE_LINE


# ---- N1: the default VDOM comes from the Fortinet plugin as a parameter of the generic projection
def _vdom_result():
    return {"ok": True, "vdom": "root", "current_vdom": "root", "virtual_server": "root", "vrf": "default",
            "other": {"vdom": "vdom-a", "current_vdom": "vdom-a"}}


def test_the_default_vdom_is_a_plugin_default_not_a_fact_of_the_generic_projection():
    assert ft_identifiers.DEFAULT_IDENTIFIERS == {"vdom": "root", "current_vdom": "root"}
    assert "root" not in derived_strict.DEFAULT_IDENTIFIERS.values()
    plain, _ = derived_strict.project(_vdom_result(), [])
    assert plain["vdom"] == plain["current_vdom"] == markers.OPAQUE_LINE and plain["vrf"] == "default"
    assert plain["virtual_server"] == markers.OPAQUE_LINE
    kept, _ = derived_strict.project(_vdom_result(), [], ft_identifiers.DEFAULT_IDENTIFIERS)
    assert kept["vdom"] == kept["current_vdom"] == "root" and kept["vrf"] == "default"
    # only the field the default names keeps the value, and any other VDOM name needs a visible source
    assert kept["virtual_server"] == markers.OPAQUE_LINE
    assert kept["other"] == {"vdom": markers.OPAQUE_LINE, "current_vdom": markers.OPAQUE_LINE}
    shown = derived_strict.make_source("fortinet", "facts", "vdom-a is up", None)
    both, _ = derived_strict.project(_vdom_result(), [shown], ft_identifiers.DEFAULT_IDENTIFIERS)
    assert both["other"] == {"vdom": "vdom-a", "current_vdom": "vdom-a"} and both["vdom"] == "root"


# ---- N2: the composed Fortinet branch of the log processing (classification, page metadata, redaction)
FT_CASES = cases.ft_log_results()
FT_LOGS = ("ssh_wifi_events", "ssh_adc_log_files", "diag_logs", "diag_adc_recipe")


@pytest.mark.parametrize("name", FT_LOGS)
def test_a_fortinet_log_read_is_redacted_and_keeps_the_text_around_the_secret(name):
    tool, result = FT_CASES[name]
    stripped, restore = _ft_strip_log_output(tool, result)
    assert restore is not None
    text = result["structuredContent"]["untrusted_device_output"]
    # while the generic redaction runs, neither representation carries the output text
    assert "untrusted_device_output" not in stripped["structuredContent"]
    assert "untrusted_device_output" not in stripped["content"][0]["text"]
    assert result["structuredContent"]["untrusted_device_output"] == text  # the input is not changed
    restored = restore(json.loads(json.dumps(stripped)))
    structured = restored["structuredContent"]
    document = json.loads(restored["content"][0]["text"])
    assert document == structured
    for representation in (structured["untrusted_device_output"], document["untrusted_device_output"]):
        assert cases.FT_SECRET not in representation
        assert representation == text.replace(cases.FT_SECRET, "<REDACTED>")
    assert "<REDACTED>" in structured["untrusted_device_output"]
    assert {key: value for key, value in structured.items() if key != "untrusted_device_output"} == {
        key: value for key, value in result["structuredContent"].items() if key != "untrusted_device_output"}


def test_the_text_around_the_secret_of_a_fortinet_log_is_the_non_secret_part_of_the_output():
    tool, result = FT_CASES["ssh_wifi_events"]
    stripped, restore = _ft_strip_log_output(tool, result)
    output = restore(json.loads(json.dumps(stripped)))["structuredContent"]["untrusted_device_output"]
    assert output.splitlines()[0] == ('date=2026-12-15 time=10:00:00 logid=0104043573 msg="client joined" user=alice '
                                      'psk=<REDACTED> ssid=guest')
    assert output.splitlines()[1] == result["structuredContent"]["untrusted_device_output"].splitlines()[1]


@pytest.mark.parametrize("name", ("ssh_not_a_log", "ssh_other_platform", "diag_not_a_log", "no_output",
                                  "no_structured"))
def test_a_read_that_is_not_a_fortinet_log_is_left_to_the_generic_redaction(name):
    tool, result = FT_CASES[name]
    assert _ft_strip_log_output(tool, result) == (result, None)


# ---- N3: a faithful value redactor, not a pinned return value
def test_the_value_redactor_is_the_one_of_the_1_0_23_log_redaction_on_every_pinned_text():
    assert PINS["redact"]
    for text, redacted in PINS["redact"].items():
        assert _value_redactor(text) == redacted, text
    assert set(cases.FT_OUTPUTS.values()) <= set(PINS["redact"])


def test_the_unparsed_lines_are_redacted_by_the_value_redactor_in_both_representations():
    result = cases.log_results()["structured_and_text"]
    structured = result["structuredContent"]
    stripped, restore = device_logs.strip_unparsed_lines(result, structured, "log_history", _value_redactor)
    # taken out of the result the generic redaction sees, in the structured and in the JSON text form
    assert stripped["structuredContent"]["log_history"]["unparsed_lines_text"] == []
    assert json.loads(stripped["content"][0]["text"])["log_history"]["unparsed_lines_text"] == []
    restored = restore(json.loads(json.dumps(stripped)))
    expected = ["line with <REDACTED> inside", "plain line", "second <REDACTED>"]
    assert restored["structuredContent"]["log_history"]["unparsed_lines_text"] == expected
    document = json.loads(restored["content"][0]["text"])
    assert document["log_history"]["unparsed_lines_text"] == expected
    assert cases.FT_SECRET not in json.dumps(restored)
    assert document["log_history"]["count"] == 3 and document["untrusted_device_output"] == "text"
    assert structured["log_history"]["unparsed_lines_text"] == cases.UNPARSED_LINES  # the input is not changed
