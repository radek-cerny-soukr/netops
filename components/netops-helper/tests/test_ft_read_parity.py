"""Compare the FortiOS plugin with Helper using the family's existing captures and derived refusals."""

from datetime import date
import json
from pathlib import Path

import pytest

from netops_core.plugins.ft.read import fortios_bgp_paths, fortios_ipv6, fortios_vdom
from netops_helper import plugin_host
from netops_helper import tables
from netops_helper.overview import fortinet, model
from overview_pins import check_pin
from test_network_overview_fortinet import MULTIVDOM, QUERIES, SWITCHES, capture, documents

REAL = Path(__file__).parent / "fixtures/real/fortinet"


def test_overview_identity():
    scope = model.Scope("fortinet", QUERIES, {"managed_switches": SWITCHES})
    specs = fortinet.plan(scope)
    assert model.with_identity(scope, specs) == specs


def test_overview_detail_limit(monkeypatch):
    monkeypatch.setattr(model, "MAX_DETAILS", 1)
    scope = model.Scope("fortinet", QUERIES, {"managed_switches": SWITCHES})
    status = fortinet.plan(scope)[0]
    reads = {status.id: model.ReadResult(status, "ok", text=capture("system_status", "80f_ha_primary"))}
    actual = fortinet.assemble(scope, reads)
    assert len(actual.fields["managed"]) == 1
    assert model.missing("managed", "output_limit", omitted_count=1) in actual.missing


@pytest.mark.parametrize("https", [True, False])
@pytest.mark.parametrize("refused", [False, True])
def test_overview(monkeypatch, https, refused):
    dates = []
    classify = model.expiry_state

    def classify_at_release(value):
        dates.append(value)
        return classify(value, today=date(2026, 12, 15))

    monkeypatch.setattr(model, "expiry_state", classify_at_release)
    scope = model.Scope("fortinet", QUERIES + ("switch_mclag_icl", "switch_trunk_status"),
                        {"managed_switches": SWITCHES[:1], "interfaces": ("wan1",),
                         "managed_switch_trunks": ("icl",)}, https_enrolled=https)
    specs = fortinet.plan(scope)
    check_pin(f"fortinet-plan-{https}", specs)
    assert specs[-1].parameters == {"managed_switch": SWITCHES[0], "mclag_trunk": "icl"}
    scenarios = dict(system_status="80f_ha_primary", performance="80f", system_interfaces="80f",
                     interface_list="80f", ha_status="80f_active_passive", hardware_sensors="80f_psu1_absent",
                     autoupdate_versions="80f", interface_details="80f_wan1", managed_switch_port_stats="switch1_full")
    monitors = documents()
    reads = {}
    for spec in specs:
        if not refused and spec.query in scenarios:
            result = model.ReadResult(spec, "ok", text=capture(spec.query, scenarios[spec.query]))
        elif not refused and spec.query in monitors:
            result = model.ReadResult(spec, "ok", document=monitors[spec.query])
        else:
            result = model.ReadResult(spec, "refused", reason="permission_denied")
        reads[spec.id] = result
    actual = fortinet.assemble(scope, reads)
    assert isinstance(actual, model.DeviceFacts)
    assert bool(dates) is not refused
    if not refused:
        # Measured live after the release that wrote the pins.
        actual.fields["firmware_support"]["tested_versions"].remove("FortiGate-80F 8.0.3 build0253")
    check_pin(f"fortinet-facts-{https}-{refused}", actual)


@pytest.mark.parametrize("family,prefix", [(4, "192.0.2.0/24"), (6, "2001:db8:1::/64")])
def test_bgp(family, prefix):
    body = (REAL / f"fortios_7.6.8_operational/bgp_prefix{family}_documented.txt").read_text()
    for text, status in [(body, "ok"), ("unknown\n" + body, "unparsed"), ("% Network not in table", "empty")]:
        result = fortios_bgp_paths.summarize(text, prefix)
        assert result == plugin_host.plugin_call("bgp_paths", "fortinet", dict(output=text, prefix=prefix))
        assert result["status"] == status


def test_ipv6():
    body = (REAL / "fortigate60f_7.6.8_ipv6_addresses/addresses.txt").read_text()
    expected = json.loads((REAL / "fortigate60f_7.6.8_ipv6_addresses/expected.json").read_text())
    for text, rows in zip((body, body + "\nunknown", ""), expected, strict=True):
        result = fortios_ipv6.addresses("ip_interface_v6", text, tables=tables)
        # A pair (rows, unknown lines), stored as a JSON list: list() keeps both members whole.
        assert isinstance(result, tuple) and len(result) == 2
        assert list(result) == rows


def test_vdom():
    status = MULTIVDOM["197-21-A-noctx-status-one-vdom"].split("# get system status\n", 1)[1]
    found = fortios_vdom.scope(status)
    assert found == plugin_host.plugin_call("vdom.scope", "fortinet", dict(status=status))
    inventory = {"diagnostic_vdoms": (found["vdom"],)}
    assert fortios_vdom.require(found, inventory) == plugin_host.plugin_call(
        "vdom.require", "fortinet", dict(found=found, inventory=inventory))
    refused = plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())
    assert refused is fortios_vdom.VdomRefused
    # The refusals as production reaches them (overview/runner.py, triage_health.vdom_scope): plugin_call of the
    # registered operation with the request of the caller, against the plugin function called directly.
    cases = [("scope", dict(status="")), ("scope", dict(status=status + status)),
             ("require", dict(found=found, inventory={}, status=status)),
             ("require", dict(found=found, inventory={"diagnostic_vdoms": ("other",)}, status=status)),
             ("require", dict(found=None, inventory=inventory, status=status))]
    codes = set()
    for operation, request in cases:
        with pytest.raises(refused) as expected:
            plugin_host.plugin_call("vdom." + operation, "fortinet", dict(request))
        with pytest.raises(fortios_vdom.VdomRefused) as actual:
            getattr(fortios_vdom, operation)(**request)
        assert (actual.value.code, actual.value.scope, str(actual.value)) == (
            expected.value.code, expected.value.scope, str(expected.value))
        codes.add((operation, expected.value.code))
    assert codes == {("scope", "vdom_unverified"), ("require", "vdom_scope_required"),
                     ("require", "vdom_not_found"), ("require", "vdom_unverified")}
