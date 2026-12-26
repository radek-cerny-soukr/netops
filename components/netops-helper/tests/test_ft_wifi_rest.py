"""Parity of the FortiOS plugin with the Helper's measured Wi-Fi REST fixtures."""
from netops_helper.engine import _wifi_services
from datetime import datetime
import json

import pytest

from netops_core.api import PluginResources
from netops_core.plugins.ft.identity.firmware_fortinet import observe_fortios_api
from netops_core.plugins.ft.read import wifi_rest as ft
from netops_helper import inventory, proxy_sanitize, wifi_common, wifi_parse
from netops_core.plugins.ft.read import fortigate_tables
from test_wifi_rest import auth, fixture, transport


@pytest.fixture
def resources():
    ft.rest_rate.rates.clear()
    target = auth()
    services = ft.Services(
        auth=target, checked_rest_port=inventory.checked_rest_port,
        checked_tls_ca=inventory._checked_tls_ca, unique_object=inventory.unique_object,
        sanitize_object=proxy_sanitize.sanitize_object, observe_fortios_api=observe_fortios_api,
        phy_band=wifi_common.phy_band, policy_hits=lambda rows: fortigate_tables.policy_hits(rows, RestError=ft.RestError),
        event_record=wifi_parse.event_record, undated_event=wifi_parse.UndatedEvent,
    )
    return PluginResources(target.alias, services=services)


query, parser = ft.CAPABILITIES


def test_query_and_selector(resources, transport):
    assert ft.MONITOR + "client" in ft.PATHS
    assert query.slots == parser.slots == ()
    mac = "00:00:5e:00:53:81"
    path = ft.wireless_log_path(mac)
    assert ft._log_mac(path) == mac
    _, connection, response = transport
    document = fixture("wireless_log")
    token = resources.services.auth.fortios_rest_token
    document["echo"] = token
    response.read1.side_effect = [json.dumps(document).encode(), b""]
    result = query.handler(resources, dict(path=path, addresses=("127.0.0.1",)))
    assert token not in json.dumps(result)
    assert result == proxy_sanitize.sanitize_object(document, (token, resources.services.auth.secret))
    assert connection.request.call_args.args == ("GET", path)
    assert connection.request.call_args.kwargs["headers"]["Accept"] == "application/json"


@pytest.mark.parametrize("method,path", [
    ("POST", ft.MONITOR + "client"),
    ("GET", ft.MONITOR + "client?filter=anything"),
    ("GET", ft.wireless_log_path("00:00:5e:00:53:81") + "&rows=1"),
])
def test_refusal_before_io(resources, transport, method, path):
    with pytest.raises(ValueError) as before:
        ft.get(_wifi_services(resources.services.auth), path, method=method)
    with pytest.raises(ValueError) as after:
        query.handler(resources, dict(path=path, method=method))
    assert after.value.args == before.value.args
    transport[1].request.assert_not_called()


@pytest.mark.parametrize("name,path", [
    ("monitor_wifi_client", ft.MONITOR + "client"),
    ("monitor_wifi_managed_ap", ft.MONITOR + "managed_ap"),
    ("monitor_wifi_ap_status", ft.MONITOR + "ap_status"),
    ("monitor_wifi_rogue_ap", ft.MONITOR + "rogue_ap"),
    ("monitor_wifi_interfering_ap", ft.MONITOR + "interfering_ap"),
    ("device_query", ft.DEVICES),
    ("wireless_log", ft.WIRELESS_LOG),
])
def test_measured_response(resources, monkeypatch, name, path):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=tz)

    monkeypatch.setattr(ft, "datetime", FixedClock)
    document = fixture(name)
    if name == "monitor_wifi_client":
        document["results"].append({"mac": "invalid"})
    request = dict(path=path, document=document, include_vlan=True)
    assert parser.handler(resources, request) == ft.parse_counted(**request, services=_wifi_services(None))
    assert ft.parse(path, document, services=resources.services) == ft.parse(path, document, services=_wifi_services(None))
    document["vdom"] = "other"
    with pytest.raises(ft.RestError) as before:
        ft.parse_counted(**request, services=_wifi_services(None))
    with pytest.raises(ft.RestError) as after:
        parser.handler(resources, request)
    assert (after.value.code, after.value.args) == (before.value.code, before.value.args)


@pytest.mark.parametrize("path", [ft.POLICY_HITS, ft.SWITCH_STATUS, ft.SWITCH_HEALTH])
def test_incomplete_counters_and_switch_rows(resources, path):
    # Minimal derived envelopes with missing fields.
    document = dict(status="success", http_method="GET", vdom="root", path="firewall",
                    name="policy", results=[{"policyid": 1}] if path == ft.POLICY_HITS else
                    [{"serial": "SW1", "status": "online"}])
    assert parser.handler(resources, dict(path=path, document=document)) == ft.parse_counted(path, document, services=_wifi_services(None))


def test_pin_mismatch_prevents_request(resources, transport):
    peer, connection, _ = transport
    peer.getpeercert.return_value = b"unexpected certificate"
    with pytest.raises(ft.RestError) as error:
        query.handler(resources, dict(path=ft.DEVICES, addresses=("127.0.0.1",)))
    assert error.value.code == "tls_pin_mismatch"
    connection.request.assert_not_called()


def test_duplicate_keys_rejected(resources, transport):
    transport[2].read1.side_effect = [b'{"results":[],"results":[]}', b""]
    with pytest.raises(ft.RestError) as error:
        query.handler(resources, dict(path=ft.DEVICES, addresses=("127.0.0.1",)))
    assert error.value.code == "invalid_json"


@pytest.mark.parametrize("plugin_first", [False, True])
def test_shared_target_window_across_transports(resources, transport, monkeypatch, plugin_first):
    from dataclasses import replace
    import time

    now = 100.0
    monkeypatch.setattr(time, "monotonic", lambda: now)
    target = replace(resources.services.auth, fortios_rest_rate_limit={"requests": 2, "window_seconds": 60})
    services = replace(resources.services, auth=target)
    path = ft.MONITOR + "client"
    options = dict(addresses=("127.0.0.1",))
    reads = [(lambda: ft.get(_wifi_services(target), path, **options), ft.RestError),
             (lambda: ft.get(services, path, **options), ft.RestError)]
    if plugin_first:
        reads.reverse()
    (_, connection, response) = transport
    response.read1.side_effect = [json.dumps(fixture("monitor_wifi_client")).encode(), b""] * 3
    reads[0][0]()
    reads[1][0]()
    with pytest.raises(reads[1][1]) as caught:
        reads[1][0]()
    assert caught.value.code == "rate_limited" and connection.request.call_count == 2
    now += 60
    reads[1][0]()
    assert connection.request.call_count == 3


@pytest.mark.parametrize("failure, code", [
    (ft.ssl.SSLCertVerificationError, "tls_verification_failed"),
    (ft.ssl.SSLError, "tls_error"),
    (TimeoutError, "timeout"),
    (OSError, "transport_error"),
])
def test_plugin_handshake_failure_keeps_code_and_closes_peer(resources, transport, failure, code):
    peer, connection, _ = transport
    peer.do_handshake.side_effect = failure
    with pytest.raises(ft.RestError) as caught:
        ft.get(resources.services, ft.DEVICES, addresses=("127.0.0.1",))
    assert caught.value.code == code
    connection.request.assert_not_called()
    peer.close.assert_called_once()


def test_plugin_rejects_nonfinite_response(resources, transport):
    transport[2].read1.side_effect = [b'{"results":[NaN]}', b""]
    with pytest.raises(ft.RestError) as caught:
        ft.get(resources.services, ft.DEVICES, addresses=("127.0.0.1",))
    assert caught.value.code == "invalid_response"
