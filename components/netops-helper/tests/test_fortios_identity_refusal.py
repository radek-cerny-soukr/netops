"""A FortiOS account that may not run the identity command gets that diagnosis; the read stays refused.

The device answer is the measured refusal of the lab FortiGate-60F 7.6.8 (multi-VDOM verification capture
`context-197.json`): its answer to a command the admin profile does not permit, used here as the answer to
`get system status` of a profile without `cli-get` (derived). The refusal regressions replay it
through the real terminal parser with a stand-in for the SSH client.
"""
import json
from pathlib import Path

import pytest

from conftest import FORTIADC_STATUS, _fortinet_wire, _target
from netops_helper import engine
from netops_core.plugins.ft.read import wifi_rest
from support.wifi_plugin import patch_get
from test_network_overview import setup  # noqa: F401 (pytest fixture)
from test_network_overview_fortinet import controller, read

CONTEXT = json.loads((Path(__file__).parent / "fixtures/real/fortinet/fortigate60f_7.6.8_multivdom/context-197.json")
                     .read_text())
REFUSAL = CONTEXT["197-33-diag-noconfig"].split("$ config vdom\n", 1)[1].rsplit("\n\nFortiGate-60F", 1)[0] + "\n"
MISMATCH = ("The live device did not identify itself as the selected product ({}); no query output was returned")


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setattr(engine, "record", lambda *a, **k: None)


def device(monkeypatch, answer):
    sent = []

    def read(auth, platform, command, **options):
        sent.append(command)
        return 0, answer
    monkeypatch.setattr(engine, "read_from_device", read)
    return sent


def test_refused_fortios_identity_names_the_refused_command(wire):
    assert REFUSAL == "8462: Unknown action 0\nCommand fail. Return code -1\n"
    _fortinet_wire(wire, {"get system status": REFUSAL}, prompt="FortiGate-60F $ ")
    result = engine.ssh_read(_target("fortinet", "system_status"), "fortinet", "system_status", {}, 0, 16_000)
    assert result["ok"] is False and result["error_code"] == "product_identity"
    assert result.get("reason") == "identity_refused", result
    assert "refused the identity command `get system status`" in result["error"]
    assert "cli-get enable" in result["error"]
    assert "Unknown action" not in json.dumps(result) and "untrusted_device_output" not in result
    assert wire["transcript"].read_text().splitlines() == ["get system status"]


def test_refused_identity_stops_overview_cli_and_https(setup, wire, monkeypatch):
    _fortinet_wire(wire, {"get system status": REFUSAL}, prompt="FortiGate-60F $ ")
    gets = []
    patch_get(monkeypatch, lambda *args, **kwargs: gets.append(args))
    setup.configure(controller(), extra_credentials={
        "controller-monitor": {"kind": "api-token", "value": "synthetic-monitor-material"},
    })

    page = setup.call({})["structuredContent"]
    row, = page["devices"]
    assert wire["transcript"].read_text().splitlines() == ["get system status"]
    assert gets == []
    assert read(row, "system_status")["status"] == "failed"
    assert {"field": "version", "reason": "permission_denied", "read_id": "system_status"} in row["missing"]
    remaining = [answer for answer in row["reads"] if answer["id"] != "system_status"]
    assert remaining and all(answer["status"] == "not_run" for answer in remaining)
    assert {item["reason"] for item in row["missing"] if item.get("read_id") not in (None, "system_status")} == {
        "identity_unverified"}
    assert page["status"] == row["status"] == "partial"
    assert row["version"] is None and "Unknown action" not in json.dumps(row)


def test_other_product_keeps_the_mismatch_diagnosis(monkeypatch):
    sent = device(monkeypatch, FORTIADC_STATUS)
    result = engine.ssh_read(_target("fortinet", "system_status"), "fortinet", "system_status", {}, 0, 16_000)
    assert result["ok"] is False and result["error_code"] == "product_identity"
    assert "reason" not in result
    assert result["error"] == MISMATCH.format("fortios")
    assert sent == ["get system status"]


def test_fortiadc_refusal_keeps_its_documented_contract(monkeypatch):
    """docs/fortiadc-f1-contract.md (F1-WIRE-FAIL): fixed text and keys, no reason."""
    device(monkeypatch, REFUSAL)
    result = engine.ssh_read(_target("fortiadc", "system_status"), "fortiadc", "system_status", {}, 0, 16_000)
    assert result["ok"] is False and result["error_code"] == "product_identity"
    assert "reason" not in result
    assert result["error"] == MISMATCH.format("fortiadc")
