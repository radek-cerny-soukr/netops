import asyncio
from pathlib import Path

import pytest

from netops import worker
from netops_helper import engine, proxy, server
from test_fabric_engine_public import HOST_KEY, PIN, Wire, fabric_engine_ssh
from test_proxy_contracts import _device, _egress, _inventory, _write


@pytest.fixture
def public(tmp_path, monkeypatch):
    private = tmp_path / "helper"
    private.mkdir()
    _write(private / "vault.json", {"version": 2, "credentials": {
        "device-a-account": {"kind": "password", "login": "observer", "value": "fixture-password"},
    }}, 0o600)
    path = tmp_path / "inventory.json"
    monkeypatch.setattr(worker, "STATE", tmp_path)
    monkeypatch.setattr(proxy, "INVENTORY", path)
    monkeypatch.setattr(engine, "record", lambda *args, **kwargs: None)
    bridge = worker.HelperBridge()

    def enroll(device):
        _write(path, _inventory(device))

    def ask(tool, **arguments):
        response = asyncio.run(bridge.call(server.mcp, tool, arguments))
        return response.get("structuredContent", response)

    return enroll, ask


@pytest.mark.parametrize("ssh_platform", ["fortios", "fortinet"])
def test_fortios_platform_names_through_public_tools(public, monkeypatch, ssh_platform):
    enroll, ask = public
    enroll(_device({
        "account_role": "read-only", "ssh_platform": ssh_platform,
        "enabled_queries": ["system_status"], "fortios_output_standard_verified": True,
        "egress": {**_egress(), "tcp_ports": [22]},
    }))
    fixture = Path(__file__).parent / "fixtures/real/fortinet/fortigate80f_8.0.3_build0253/status.txt"

    def transport(auth, platform, command, **kwargs):
        assert platform == "fortinet"
        assert command == "get system status"
        return 0, fixture.read_text()

    monkeypatch.setattr(engine, "read_from_device", transport)

    catalogue = ask("read_query_catalog", platform="fortinet", query_prefix="system_status")
    assert set(catalogue["queries"]) == {"fortinet"}
    assert ask("read_query_catalog", platform="fortios", query_prefix="system_status") == catalogue
    for platform in ("fortios", "fortinet"):
        result = ask("ssh_read", target="device-a", platform=platform, query="system_status")
        assert result.get("ok"), result
        assert result["platform"] == "fortinet"
    assert ask("target_scope", target="device-a")["ssh_platform"] == "fortinet"


@pytest.mark.parametrize("alias", ["voss", "vsp", "extreme_fabric_engine", "fabric engine"])
def test_fabric_engine_platform_names_through_public_tools(public, monkeypatch, alias):
    enroll, ask = public
    device = _device({
        "account_role": "read-only", "ssh_platform": alias, "enabled_queries": ["version"],
        "egress": {**_egress(), "tcp_ports": [22]},
    }, "fabric_engine")
    enroll(dict(device, host_key=HOST_KEY, host_key_fingerprint=PIN))
    monkeypatch.setattr(fabric_engine_ssh, "open_session", Wire())

    catalogue = ask("read_query_catalog", platform="fabric_engine", query_prefix="version")
    assert set(catalogue["queries"]) == {"fabric_engine"}
    assert ask("read_query_catalog", platform=alias, query_prefix="version") == catalogue
    result = ask("ssh_read", target="device-a", platform=alias, query="version")
    assert result.get("ok"), result
    assert result["platform"] == "fabric_engine"
    assert ask("target_scope", target="device-a")["ssh_platform"] == "fabric_engine"
