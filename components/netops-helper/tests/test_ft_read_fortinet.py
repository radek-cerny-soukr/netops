"""FortiOS read parity against Helper and its real FortiExtender captures (see PROVENANCE.md)."""

from pathlib import Path

import pytest

from netops_core.plugins.ft.read import fortiextender as fex
from netops_core.plugins.ft.read.query_catalog.fortinet import QUERIES
from support.ft_catalogue import check_catalogue
from netops_helper.read_policy import FORTIOS_EXTENDER_SERIAL
from netops_helper import plugin_host


def redact_operational_credentials(text):
    return plugin_host.plugin_call("redact_operational_credentials", "fortios", {"text": text})



CAPTURES = Path(__file__).parent / "fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3"


def test_catalogue_including_sequences_and_slot_contracts():
    check_catalogue("fortinet", QUERIES)
    assert fex.FORTIOS_EXTENDER_SERIAL.pattern == FORTIOS_EXTENDER_SERIAL.pattern
    assert fex.FORTIOS_EXTENDER_SERIAL.flags == FORTIOS_EXTENDER_SERIAL.flags


@pytest.mark.parametrize("text", ["", "config extension-controller extender\nend\n"])
def test_empty_list(text):
    assert QUERIES[fex.EXTENDER_LIST_QUERY].empty_allowed
    assert fex.fortiextender_list(text) == {"status": "ok", "complete": True, "serials": []}


def test_only_serials_survive_the_two_unit_configuration():
    text = (CAPTURES / "extender-list.out").read_text()
    assert "set login-password ENC " in text
    assert fex.fortiextender_list(text) == {
        "status": "ok", "complete": True, "serials": ["FXE11FTQ00000001", "FXE11FTQ00000002"],
    }
    for line in range(1, len(text.splitlines())):
        partial = "\n".join(text.splitlines()[:line])
        result = fex.fortiextender_list(partial)
        assert result == plugin_host.plugin_call(fex.EXTENDER_LIST_QUERY, "fortios", dict(output=partial))
        assert not result["complete"]


@pytest.mark.parametrize("unit", [1, 2])
def test_unit_responses(unit):
    serial = f"FXE11FTQ{unit:08d}"
    firmware = (CAPTURES / f"sys-info-unit{unit}.out").read_text()
    modem = (CAPTURES / f"modem-status-unit{unit}-modem1.out").read_text()
    for parser, query, text, argument in (
        (fex.fortiextender_firmware, fex.EXTENDER_FIRMWARE_QUERY, firmware, serial),
        (fex.fortiextender_modem_status, fex.EXTENDER_MODEM_QUERY, modem, "1"),
    ):
        for body in (text, text[:len(text) // 2]):
            assert parser(body, argument, redact_operational_credentials=redact_operational_credentials) == (
                plugin_host.plugin_call(query, "fortios", dict(output=body, serial=serial, requested=argument)))


@pytest.mark.parametrize("name", [
    "modem-status-modem2-single-modem", "modem-status-no-session", "modem-status-serial-only", "sys-info-no-session",
])
def test_refusal_explanations(name):
    text = (CAPTURES / f"{name}.out").read_text()
    assert fex.refusal_hint(text) is not None
    assert fex.refusal_hint("") is None
