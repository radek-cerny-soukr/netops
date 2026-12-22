"""An X440-G2 on EXOS 33.7 may omit the requested row from Port Configuration."""

import pytest

from fake_exos import FakeExos, fixture
from test_exos_port_admin_poe import poe_runtime

from netops_admin import plugin_host

exos_poe = plugin_host.xt_layer("plan.exos_poe")


PORT = "3"
CONFIG_QUERY = f"show ports {PORT} configuration no-refresh"
SUMMARY_QUERY = f"show ports {PORT} no-refresh"
WITH_DISPLAY = "x440__33-7-p-summary-with-display.out"
NO_DISPLAY = "x440__33-7-p-summary-no-display.out"


class PortSummaryExos(FakeExos):
    def __init__(self, summary):
        super().__init__()
        self.summary = summary
        self.state_reads = []

    def answer(self, command):
        if command == CONFIG_QUERY:
            self.state_reads.append(command)
            return fixture("x440__33-7-p-cfg-missing-row.out")
        if command == SUMMARY_QUERY:
            self.state_reads.append(command)
            return self.summary
        return super().answer(command)

    def check_query(self, command):
        if command == SUMMARY_QUERY:
            return self.answer(command)
        return super().check_query(command)


def bounce_preview(tmp_path, device):
    request = exos_poe.request("sw", PORT, "lab port bounce", "bounce port 3", "port-summary-bounce",
                               action=exos_poe.BOUNCE, endpoint_impact=PORT)
    return exos_poe.preview(poe_runtime(tmp_path, device), "sw", request, action=exos_poe.BOUNCE)


@pytest.mark.parametrize(("summary_fixture", "link"), [(WITH_DISPLAY, "active"), (NO_DISPLAY, "ready")])
def test_bounce_preview_uses_port_summary_for_missing_configuration_row(tmp_path, summary_fixture, link):
    device = PortSummaryExos(fixture(summary_fixture))
    result = bounce_preview(tmp_path, device)
    assert result["result"] == "ready", result
    assert result["port_impact"]["link"] == link
    assert device.state_reads == [CONFIG_QUERY, SUMMARY_QUERY]
    assert not device.applied_blocks


def test_bounce_preview_refuses_unrecognised_port_summary(tmp_path):
    summary = fixture(WITH_DISPLAY).replace("Ruckus-AP", "E A 100 F").replace("E     A", "E     d")
    device = PortSummaryExos(summary)
    result = bounce_preview(tmp_path, device)
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_usage_unreadable"], result
    assert device.state_reads == [CONFIG_QUERY, SUMMARY_QUERY]
    assert not device.applied_blocks


def test_bounce_readback_uses_port_summary_with_check_account():
    device = PortSummaryExos(fixture(NO_DISPLAY).replace("E     R", "D     R"))
    assert exos_poe._action_state(device, exos_poe.BOUNCE, PORT) == {"admin": "disabled", "link": "down"}
    assert device.state_reads == [CONFIG_QUERY, SUMMARY_QUERY]
