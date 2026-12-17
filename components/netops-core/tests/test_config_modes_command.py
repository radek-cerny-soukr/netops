"""config/modes_command.py against values pinned from the Gateway originals of 1.0.23 (modes.py); the originals
are not imported. Inputs: modes_command_cases.py, outputs: modes_command_expected.json."""
import json
from pathlib import Path
from unittest import mock

import pytest

import modes_command_cases as cases
from netops_core import security_modes
from netops_core.config import modes_command

PINS = json.loads((Path(__file__).with_name("modes_command_expected.json")).read_text())


def _args(argv):
    args, error = cases.parse(argv)
    assert error is None
    return args


def test_constants_and_help():
    assert modes_command.HELP == PINS["constants"]["HELP"]
    assert modes_command.INVENTORY_LIMIT == PINS["constants"]["INVENTORY_LIMIT"] == 16 * 1024 * 1024
    for path, text in PINS["help"].items():
        assert cases.help_text(*([path] if path else [])) == text


@pytest.mark.parametrize("index", range(len(cases.PARSE_ARGV)))
def test_arguments_and_usage_errors(index):
    assert cases.arguments_result(cases.PARSE_ARGV[index]) == PINS["arguments"][index]


def test_arguments_cover_success_and_every_refusal():
    kinds = [("args" in item) for item in PINS["arguments"]]
    assert kinds.count(True) >= 5 and kinds.count(False) >= 8


@pytest.mark.parametrize("index", range(len(cases.SET_ARGV)))
def test_set_request(index):
    with mock.patch.object(modes_command.modes, "now_text", lambda: cases.NOW):
        assert cases.request_result("set", cases.SET_ARGV[index]) == PINS["set"][index]


@pytest.mark.parametrize("index", range(len(cases.ACCEPT_ARGV)))
def test_accept_request(index):
    with mock.patch.object(modes_command.modes, "now_text", lambda: cases.NOW):
        assert cases.request_result("accept", cases.ACCEPT_ARGV[index]) == PINS["accept"][index]


def test_requests_cover_changes_and_refusals():
    results = [item for pin in PINS["set"] + PINS["accept"] for item in (pin if isinstance(pin, list) else [pin])]
    assert any("document" in item for item in results) and any("error" in item for item in results)


@pytest.mark.parametrize("index", range(len(cases.INVENTORY_DOCS)))
def test_merge_inventory(index):
    found = modes_command.merge_inventory(*cases.INVENTORY_DOCS[index])
    expected = PINS["inventory"][index]
    assert (None if found is None else {k: list(v) for k, v in found.items()}) == expected


@pytest.mark.parametrize("index", range(len(cases.SHOW_CASES)))
def test_show_report(index):
    config_index, inventory_index, record_index = cases.SHOW_CASES[index]
    config = security_modes.Config(**cases.CONFIGS[config_index])
    inventory = modes_command.merge_inventory(*cases.INVENTORY_DOCS[inventory_index])
    report = modes_command.show_report(config, cases.RECORDS[record_index], inventory, Path("/state/gateway"))
    assert modes_command.report_text(report) + "\n" == PINS["show"][index]


def test_change_text():
    assert modes_command.change_text(None) + "\n" == PINS["main"][0]
    assert modes_command.change_text(cases.RECORD) + "\n" == PINS["main"][1]
