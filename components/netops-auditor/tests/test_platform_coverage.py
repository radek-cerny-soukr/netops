import asyncio
import hashlib
import json

import pytest

from netops_auditor import engine, query
from netops_auditor.state import coverage
from netops_auditor.store import Store

pytest.importorskip("fastmcp")
from fastmcp import Client
from fastmcp.exceptions import ToolError
from netops_auditor import mcp_server


def version(key):
    return f"{key}:1:{hashlib.sha256(key.encode()).hexdigest()}"


def test_mixed_tenant_mcp_serializer_reads_only_committed_run_coverage(tmp_path, monkeypatch):
    store = tmp_path / "audit.sqlite"
    tenant = "example"
    statuses = {"exos.mgmt.telnet-enabled": {"status": "evaluated", "reason": "", "required": True}}
    with Store(store) as db:
        db.record_run(tenant, "switch", "a" * 64, "test", version("exos"), (), rule_status=statuses)
        db.record_run(tenant, "firewall", "b" * 64, "test", version("fortios"), ())
        db.record_run(tenant, "legacy", "c" * 64, "test", "fortios:4:old", ())
        db.record_run("other", "unrelated", "d" * 64, "test", version("exos"), ())
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(store), mcp_server.TENANT_VARIABLE: tenant,
                          mcp_server.CATALOG_VARIABLE: "fortios"})

    async def request():
        async with Client(mcp_server.mcp) as client:
            tools = await client.list_tools()
            listed = {tool.name: tool.input_schema for tool in tools}
            assert set(listed) == set(mcp_server.TOOL_NAMES)
            for name in ("audit_status", "list_rules", "rule_detail", "findings_summary"):
                assert "platform" in listed[name]["properties"]
            result = await client.call_tool("audit_status", {"platform": "exos"})
            return json.loads(result.content[0].text)
    result = asyncio.run(request())
    assert [item["device"] for item in result["devices"]] == ["switch"]
    measured = result["devices"][0]["coverage"]
    assert measured["counts"] == {"evaluated": 1, "not_evaluated": 0, "unsupported": 0}
    assert measured["outcomes"] == {"pass": 1, "fail": 0, "not_evaluated": 0, "not_applicable": 0}
    assert measured["rule_outcomes"] == {"exos.mgmt.telnet-enabled": "pass"}
    assert measured["score"] == 100
    unfiltered = mcp_server.audit_status()
    assert next(item for item in unfiltered["devices"] if item["device"] == "legacy")["coverage"]["counts"] is None
    with pytest.raises(ToolError, match="catalog holds no rule"):
        mcp_server.findings_summary(device="switch", rule_id="exos.mgmt.telnet-enabled")
    assert mcp_server.findings_summary(platform="exos", rule_id="exos.mgmt.telnet-enabled")["returned"] == 0
    with pytest.raises(ToolError) as error:
        mcp_server.list_rules(platform="AuditU0CanaryValue")
    assert "AuditU0CanaryValue" not in str(error.value)


def test_marker_and_verified_prefix_for_new_platforms():
    assert not coverage([{"rule_id": "cisco-ios.snapshot.incomplete"}])["complete"]
    assert coverage([{"rule_id": "unspecified.snapshot.incomplete"}])["complete"]
    assert engine.run_platform(version("arista-eos") + ":" + "c" * 64) == "arista-eos"
    assert engine.run_platform("fortios:1:not-a-digest") is None


@pytest.mark.parametrize("alias,version", [
    ("cisco_ios", "15.9"), ("cisco_xe", "17.18"),
    ("juniper_junos", "26.2R1.7"), ("juniper_junos_els", "26.2R1.7"),
])
def test_shared_catalog_keeps_the_verified_snapshot_identity(alias, version):
    from netops_core import platforms as core
    from netops_auditor import platforms
    from test_multiplatform_collect import Transport, _primary, payload

    sample = "juniper_junos_els" if alias == "juniper_junos" else alias
    transport = Transport(_primary(alias), payload(sample))
    snapshot, events = transport.collect(alias)
    assert snapshot.metadata.complete
    assert snapshot.platform == core.MANIFEST[alias].auditor
    assert snapshot.metadata.identity == core.device_identity(alias, version)
    assert len(transport.commands) == len(events)
    assert platforms.AuditContext(snapshot=snapshot.metadata, live=True).identity == snapshot.metadata.identity


def test_file_does_not_inherit_the_last_live_model(tmp_path):
    from netops_core import firmware_warnings
    from netops_auditor import collect, platforms

    path = tmp_path / "input.txt"
    path.write_text("version 15.9\n!\nend\n")
    with firmware_warnings.firmware_result():
        firmware_warnings.observe("switch", "cisco_xe", "17.18.2", "test-model")
        snapshot, event = collect.collect_file("switch", "cisco-ios", str(path), "reader")
        assert snapshot.channel == collect.CHANNEL_FILE and snapshot.metadata is None
        assert platforms.AuditContext(snapshot=snapshot.metadata, live=False).identity is None


def test_only_the_reviewed_inventory_spellings_reach_each_audit_catalog():
    from netops_core import platforms as core
    from netops_auditor import platforms

    expected = (
        ("arista-eos", ("arista_eos",)), ("cisco-ios", ("cisco_ios", "cisco_xe")),
        ("cisco-nxos", ("cisco_nxos",)), ("exos", ()), ("fabric-engine", ("fabric_engine", "voss")),
        ("fortiadc", ()), ("fortios", ()), ("fortiswitch", ()),
        ("juniper-junos", ("juniper_junos", "juniper_junos_els")), ("linux", ()),
        ("ruckus", ("ruckus_unleashed", "ruckus_zoneflex")),
    )
    assert tuple(core.AUDITOR_CATALOGS.items()) == expected
    assert tuple((name, item.aliases) for name, item in platforms.PLATFORMS.items()) == expected
    for alias in ("voss", "ruckus_unleashed", "ruckus_zoneflex", "fortiswitch"):
        assert platforms.catalog_key(alias) == core.MANIFEST[core.normalize(alias)].auditor
    for alias in ("fortinet", "extreme_exos", "vsp", "iosxe", "Ruckus"):
        assert platforms.catalog_key(alias) is None
