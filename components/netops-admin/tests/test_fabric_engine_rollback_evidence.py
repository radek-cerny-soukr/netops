"""A Fabric Engine preview names the way back (rollback_evidence of the profile) beside its plan, like every platform.

Each preview is made by the product through the MCP tool of a simulated device. The text stays outside the plan: the
approval hash, the journal and the stored plan do not contain it.
"""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

pytest.importorskip("fastmcp")

from netops_admin import enrollment, mcp_server  # noqa: E402
from netops_admin.profiles import PLATFORMS, fabric_engine_domains, load_profiles  # noqa: E402

import test_approval_listing as listing  # noqa: E402
import test_fabric_engine_mcp_workflows as single  # noqa: E402
import test_ruckus_wireless_wlans as ruckus  # noqa: E402
import test_zoneflex_admin as zf  # noqa: E402
from fake_ruckus import FakeRuckus  # noqa: E402
from test_admin_approval import enforced, pair_enforced  # noqa: E402,F401
from test_approval_listing import listed  # noqa: E402,F401
from test_fabric_engine_mcp_workflows import admin  # noqa: E402,F401
from test_fabric_engine_pair import mcp_pair_lab  # noqa: E402
from test_fabric_engine_profiles import adjacency_result, management_reply  # noqa: E402
from test_plan_required_every_table import CASES  # noqa: E402
from test_zoneflex_admin import zoneflex  # noqa: E402,F401

fabric = single.fabric_engine_fabric
OOB = "show mgmt interface oob"
ENVELOPE = {"approval", "strict_layer"}  # what the MCP server adds to every answer
PAIRS = {"virtual-ist": "create", "smlt": "smlt"}  # table -> the mode of the simulated pair


def evidence(table):
    return load_profiles()[("fabric_engine", table)].rollback_evidence


def request_of(table, op, key, changes, **fields):
    return dict(single.vlan_body(), table=table, op=op, key=key, changes=changes, **fields)


def vlan(wire, _monkeypatch):
    wire.running = single.fixture("running-derived")
    wire.configure_profile = lambda command: single.configure_vlan(wire, command)
    return single.vlan_body()


def system_name(wire, _monkeypatch):
    wire.running = wire.startup = b'config terminal\nprompt "existing-name"\nend\n'
    wire.profile_reads["show sys-info | include SysName"] = b"SysName : existing-name\n"
    return request_of("system-name", "update", "global", {"name": "example-name"})


def isis_rows(wire):
    wire.running = wire.startup = (b"config terminal\nrouter isis\nexit\nrouter isis enable\n"
                                   b"mgmt oob\nip address 192.0.2.1/24\nenable\nexit\nend\n")
    wire.profile_reads.update({fabric.ISIS_ADJACENCY_QUERY: adjacency_result().stdout, OOB: management_reply(OOB).stdout})


def isis(wire, _monkeypatch):
    isis_rows(wire)
    return request_of("isis", "update", "global", {"configured": "no"}, endpoint_impact="global")


def spbm(wire, _monkeypatch):
    isis_rows(wire)
    wire.profile_reads[fabric.SPBM_QUERY] = (single.PROFILE_FIXTURES / "spbm-instance.txt").read_bytes().replace(
        b"a.00.01  enable", b"a.00.01  disable")
    return request_of("spbm", "update", "global", {"lsdb-trap": "yes"}, endpoint_impact="global")


def local_account(wire, monkeypatch):
    wire.running = wire.startup
    wire.profile_reads[single.fe.account_query(single.ACCOUNT)] = b"Username does not exist.\n"
    wire.profile_reads["show boot config flags"] = single.fixture("boot-flags")
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_ACCOUNT_PASSWORD", "Example-Test-Only")
    return request_of("local-account", "create", single.ACCOUNT, {"role": "ro"})


def snmpv3_user(wire, monkeypatch):
    wire.running = wire.startup
    present = (single.PROFILE_FIXTURES / "snmp-users.txt").read_bytes()
    wire.profile_reads[single.SNMP_USER_QUERY] = b"\n".join(
        line for line in present.split(b"\n") if not line.startswith(b"exampleusm")).replace(b"2 out of 2", b"1 out of 1")
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_SNMP_AUTH_PASSWORD", "Example-Test-Auth")
    monkeypatch.setenv("NETOPS_FABRIC_ENGINE_SNMP_PRIV_PASSWORD", "Example-Test-Priv")
    return request_of("snmpv3-user", "create", "exampleusm", {"security-level": "authPriv"})


SINGLE = {"vlan": vlan, "system-name": system_name, "isis": isis, "spbm": spbm, "local-account": local_account,
          "snmpv3-user": snmpv3_user}


def prepared(admin, monkeypatch, table):  # noqa: F811
    """(runtime, request) of one change of the table on an enrolled simulated switch."""
    context, wire, _ = admin
    device = context.config.devices["example"]
    context.config.devices["example"] = replace(
        device, fabric_engine_isolated=(*device.fabric_engine_isolated, ("system-name", "global")))
    body = SINGLE[table](wire, monkeypatch)
    enrollment.run(context, "example", None, fabric_engine=True)
    return context, body


def check(answer, table):
    """The text of the profile is beside the plan and in no part of the plan."""
    text = answer["rollback_evidence"]
    assert text == evidence(table)
    assert text not in json.dumps(answer["plan"]) and "rollback_evidence" not in json.dumps(answer["plan"])
    assert set(answer) - ENVELOPE == {"result", "plan", "plan_sha256", "rollback_evidence"}
    assert answer["plan_sha256"] == answer["plan"]["plan_sha256"]
    for plan in answer["plan"].get("peers", [answer["plan"]]):
        # a profile that promises the delayed reset is planned with it
        assert "delayed reset" not in text or plan["timer_minutes"]


def test_every_table_that_fabric_engine_admin_changes_has_a_case():
    live = {table for domain in fabric_engine_domains() for table, ops in domain.ADMIN_LIVE_OPERATIONS.items() if ops}
    assert live == set(SINGLE) | set(PAIRS)


@pytest.mark.parametrize("table", SINGLE)
def test_the_preview_and_the_listing_name_the_way_back_of_the_profile(admin, listed, monkeypatch, table):  # noqa: F811
    context, body = prepared(admin, monkeypatch, table)
    answer, summary = listed(context, "admin_preview", body)
    check(answer, table)
    assert summary["rollback_evidence"] == evidence(table)


def test_the_undo_preview_names_the_way_back_and_the_journal_keeps_the_plan_only(admin, monkeypatch):  # noqa: F811
    context, body = prepared(admin, monkeypatch, "vlan")
    preview = mcp_server.admin_preview(**body)
    applied = mcp_server.admin_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    save = mcp_server.admin_preview(**single.save_body())
    assert mcp_server.admin_apply(**single.save_body(), expected_plan_sha256=save["plan_sha256"])["result"] == "confirmed"
    inverse = mcp_server.admin_undo_preview(applied["change_id"], "Restore baseline")
    check(inverse, "vlan")
    undone = mcp_server.admin_undo(applied["change_id"], "Restore baseline", inverse["plan_sha256"])
    assert undone["result"] == "confirmed", undone
    for change, answer in ((applied, preview), (undone, inverse)):
        record = context.store.operation(change["change_id"])
        assert record["plan"] == json.loads(json.dumps(answer["plan"]))
        assert evidence("vlan") not in json.dumps(record)


@pytest.mark.parametrize("table", PAIRS)
def test_the_preview_of_a_pair_and_of_its_undo_names_the_way_back(tmp_path, monkeypatch, table):
    _lab, context, body, names = mcp_pair_lab(tmp_path, monkeypatch, PAIRS[table])
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    check(preview, table)
    applied = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    for name in names:
        save = single.save_body(device=name, request_id="save-" + name)
        planned = mcp_server.admin_preview(**save)
        assert mcp_server.admin_apply(**save, expected_plan_sha256=planned["plan_sha256"])["result"] == "confirmed"
    inverse = mcp_server.admin_undo_preview(applied["change_id"], "Restore the pair", body["key"])
    check(inverse, table)
    undone = mcp_server.admin_undo(applied["change_id"], "Restore the pair", inverse["plan_sha256"], body["key"])
    assert undone["result"] == "confirmed", undone
    for change, answer in ((applied, preview), (undone, inverse)):
        record = context.store.operation(change["change_id"])
        assert record["plan"] == json.loads(json.dumps(answer["plan"]))
        assert evidence(table) not in json.dumps(record)


@pytest.mark.parametrize("table", PAIRS)
def test_the_text_of_a_pair_describes_the_return_that_its_plan_has(tmp_path, monkeypatch, table):
    _lab, context, body, names = mcp_pair_lab(tmp_path, monkeypatch, PAIRS[table])
    preview = mcp_server.admin_fabric_engine_pair_preview(**body)
    text = preview["rollback_evidence"]
    assert "delayed reset guards both peers" in text and "inverse commands" in text
    peers = preview["plan"]["peers"]
    assert [peer["device"] for peer in peers] == list(names)
    assert all(peer["timer_minutes"] and peer["inverse"] for peer in peers)
    applied = mcp_server.admin_fabric_engine_pair_apply(**body, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", applied
    # both resets are scheduled before the first write and canceled after the readback of both peers
    phases = [(step["step"].removeprefix("fabric_engine_pair_"), step.get("detail"))
              for step in context.store.operation(applied["change_id"])["steps"]]
    first_write = min(phases.index(("applying", name)) for name in names)
    first_cancel = min(phases.index(("canceling", name)) for name in names)
    assert all(phases.index(("armed", name)) < first_write for name in names)
    assert all(phases.index(("strict_verified", name)) < first_cancel for name in names)


@pytest.mark.parametrize("limit", [None, 100])
def test_the_listing_of_a_pair_names_the_way_back(pair_enforced, listed, monkeypatch, limit):  # noqa: F811
    _lab, context, body, _names = pair_enforced
    if limit is not None:
        monkeypatch.setattr(listing.approval, "MAX_SUMMARY_BYTES", limit)
    answer, summary = listed(context, "admin_fabric_engine_pair_preview", body)
    check(answer, "virtual-ist")
    assert summary.get("truncated", False) is (limit is not None)
    assert summary["rollback_evidence"] == evidence("virtual-ist")


def test_a_save_keeps_its_text_inside_the_plan(admin, listed):  # noqa: F811
    context, _wire = listing.fabric_runtime(admin)
    answer, summary = listed(context, "admin_preview", single.save_body())
    assert set(answer) - ENVELOPE == {"result", "plan", "plan_sha256"}
    assert summary["rollback_evidence"] == answer["plan"]["rollback_evidence"] == single.fabric_engine_save.NO_UNDO


# every platform of the registry -----------------------------------------------------------------------------------

FLAT = {{"ios-interface": "ios", "iosxe-interface": "iosxe"}.get(name, name.split("-")[0]): name for name in CASES}
ELSEWHERE = {"linux"}  # test_linux_rollback_evidence.py previews every Linux table


def platform_case(platform, tmp_path, monkeypatch, request):
    if platform in FLAT:
        _device, context, name, item = CASES[FLAT[platform]](tmp_path, monkeypatch)
        return context, listing.request_body(name, item)
    if platform == "ruckus":
        return ruckus.make_runtime(tmp_path, FakeRuckus()), listing.request_body("ap", ruckus.request())
    if platform == "ruckus_zoneflex":
        context, _ap, _clock = zf.enrolled(request.getfixturevalue("zoneflex"))
        return context, listing.request_body("ap", zf.request())
    assert platform == "fabric_engine", "a new platform needs a case here"
    return prepared(request.getfixturevalue("admin"), monkeypatch, "vlan")


@pytest.mark.parametrize("platform", sorted(set(PLATFORMS) - ELSEWHERE))
def test_the_preview_of_every_platform_names_the_way_back(tmp_path, monkeypatch, request, listed, platform):  # noqa: F811
    context, body = platform_case(platform, tmp_path, monkeypatch, request)
    assert context.config.devices[body["device"]].platform == platform
    answer, summary = listed(context, "admin_preview", body)
    assert isinstance(answer["rollback_evidence"], str) and answer["rollback_evidence"]
    assert summary["rollback_evidence"] == answer["rollback_evidence"]
