"""firewall address6, firewall addrgrp6 and router static6 through the real Admin path.

The shipped profiles and the shipped registration (fortios_tab_ipv6.TABLES) drive execute (preview, apply, undo,
recover) -> exec_fortios -> the production access.DeviceAccess (held OpenSSH sessions, the Fortinet dialog) -> the
OpenSSH test client (fortinet_ssh_fixture) -> the simulated device (fake_fortios_a3, the layout the check account read
on FortiGate-60F 7.6.8, fixtures/fortios_a3). The parser, the Snapshot, the planning, rest_digest, rest_inverse, the
safeguard rendering, the journal and the audit are real; only the device and the clock are simulated.
"""
from __future__ import annotations

from netops_core import api as plugin_api
import json
import re
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from fake_fortios_a3 import ADDRESS6, GROUP6, ROUTE6, WAN1_GATEWAY, FakeFortiOSA3, FakeFortiOSA3Webhook
from fortinet_ssh_fixture import BLOB, PUBLIC_KEY, Counter, install_clients
from test_execute import make_runtime
from test_fortios_tables_registry import Wired, approved, ask, undone

from netops_admin import plugin_host
from netops_admin import access, engine, execute, profiles
from netops_core.plugins.ft.plan import fortios, fortios_tab_ipv6, fortios_tables
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from netops_admin.request import group_members_text
from netops_core import hostkey

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_a3"
PREFIX = {"ip6": "2001:db8:a3::/64", "comment": "netops A3 test"}
BLACKHOLE = {"dst": "2001:db8:a3::/48", "blackhole": "enable", "status": "disable", "comment": "netops A3 test"}


@pytest.fixture(autouse=True)
def shipped_registry():
    fortios_tables.reset()
    yield
    fortios_tables.reset()


@pytest.fixture
def runtime_for(monkeypatch, watch_export_status, tmp_path_factory):
    """runtime_for(tmp_path, device): the Admin runtime of the A1-R registry tests (production access.DeviceAccess
    over the OpenSSH test client of fortinet_ssh_fixture, router static6 opted in, wan1 protected, the device and the
    check address as IPv4 literals) with room for the changes of one scenario."""
    def wire(tmp_path, device, protected=None):
        tmp_path.mkdir(parents=True, exist_ok=True)
        device.uuids = Counter(next(device.uuids))
        if hasattr(device, "keys"):
            device.keys = Counter(next(device.keys))
        device.interfaces = list(dict.fromkeys([*device.interfaces, "host01"]))
        runtime = make_runtime(tmp_path, device, opt_in=(ROUTE6,) if protected is None else (),
                               protected={"system interface": ["wan1"]} if protected is None else protected)
        key = {"host_key": PUBLIC_KEY} if hasattr(runtime.config.devices["lab"], "host_key") else {}
        configured = replace(runtime.config.devices["lab"], host_key_fingerprint=hostkey.fingerprint_of(BLOB),
                             check_address="198.51.100.15", **key)
        export = tmp_path / "export.json"
        export.write_text(json.dumps({"updated_at": time.time(), "pending": 0}))
        watch_export_status(export)
        limits = dict(runtime.config.limits, changes_per_device_per_hour=64, changes_per_day=128,
                      rejections_per_hour=128)
        runtime.config = replace(runtime.config, devices={"lab": configured}, export_status_file=str(export),
                                 limits=limits)
        runtime.notifier = lambda _: "sent"
        from enrollment_helpers import certify
        certify(runtime, device, "lab")
        runtime.access_factory = access.DeviceAccess
        vault = {alias: SimpleNamespace(login=credential.login, kind="password", use=lambda: "fixture-password")
                 for alias, credential in (("rw", device.credential), ("ro", device.check_credential))}
        monkeypatch.setattr(access.vault, "load", lambda *_args, **_kw: SimpleNamespace(credential=vault.__getitem__))
        lab_ = Wired(tmp_path)
        lab_.store(device)
        (tmp_path / "platform").write_text("fortios")
        runtime.sleep = lab_.advance
        runtime.lab = lab_
        install_clients(tmp_path, monkeypatch, tmp_path_factory.getbasetemp() / "fortinet-ssh-pycache")
        return runtime

    return wire


def lab(webhook=False):
    return FakeFortiOSA3Webhook() if webhook else FakeFortiOSA3()


def show(device, table, key=None):
    return "\n".join(device.table_lines(table, key)) + "\n"


def recreated(runtime, record, before):
    """Undo of a delete: the object comes back with its state; FortiOS gives it a new uuid (inverse_identity_changes)."""
    preview = execute.preview_undo(runtime, record["change_id"], "Restore the A3 baseline", issue=True)
    assert preview["result"] == "ready", preview
    restored = execute.undo(runtime, record["change_id"], "Restore the A3 baseline", preview["plan_sha256"])
    assert restored["result"] == "confirmed", restored
    current = runtime.lab.device
    assert engine.verify(record["plan"], current.snapshot().encode(), expect="before")["result"] == "match"
    def without_uuid(text):
        return re.sub(r"set uuid [0-9a-f-]+", "set uuid -", text)
    assert without_uuid(current.snapshot()) == without_uuid(before) and current.snapshot() != before
    assert not current.stitches and not current.actions and not current.triggers
    return restored


def written(runtime):
    return len(runtime.lab.device.applied_blocks)


def refused(runtime, request_, code=None):
    before = written(runtime)
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected", preview
    if code is not None:
        assert code in preview["reason_codes"], preview
    assert written(runtime) == before
    return preview


# ------------------------------------------------------------------------------------------- registration and profiles

def test_the_a3_tables_are_registered_with_their_profiles():
    assert set(fortios_tab_ipv6.TABLES) == {ADDRESS6, GROUP6, ROUTE6}
    assert {ADDRESS6, GROUP6, ROUTE6} <= set(fortios_tables.all_tables())
    assert {ADDRESS6, GROUP6} <= set(fortios_tables.impact_tables()) and ROUTE6 not in fortios_tables.impact_tables()
    loaded = profiles.load_profiles()
    for table in (ADDRESS6, GROUP6, ROUTE6):
        profile = loaded[("fortios", table)]
        assert profile.versions == ("7.6.8 build3744",) and profile.exact_versions and profile.provisional
        assert not profile.isolated_update
        assert fortios_tables.hooks(table).preview_code == "fortios_object_preview_required"
        # no operation is verified with the webhook safeguard: every change is refused on 8.0.1+
        assert fortios.webhook_refusal(profile, "8.0.2 build0251", "create") is not None
        assert fortios.webhook_refusal(profile, "7.6.8 build3744", "create") is None
    assert fortios.rest_path(ADDRESS6) == "firewall/address6" and fortios.rest_key(GROUP6) == "name"
    assert loaded[("fortios", ADDRESS6)].protected_keys == ("all", "none")


def test_the_simulator_shows_the_tables_as_the_lab_device():
    device = lab()
    for name, table in (("show-firewall-address6.txt", ADDRESS6), ("show-router-static6.txt", ROUTE6),
                        ("show-firewall-addrgrp6.txt", GROUP6)):
        captured = fortios.parse_snapshot((FIXTURES / name).read_text())
        simulated = fortios.parse_snapshot(show(device, table))
        assert sorted(captured.section(table).entries) == sorted(simulated.section(table).entries), name
        for key, entry in captured.section(table).entries.items():
            assert set(entry.attrs) == set(simulated.section(table).entries[key].attrs), (name, key)


def test_the_simulator_shows_created_objects_as_the_lab_device(runtime_for, tmp_path):
    """The objects the live run created through Admin on the FortiGate-60F 7.6.8 (show of the check account, uuid
    values replaced in the fixtures) and the same creates on the simulator print the same lines."""
    runtime = runtime_for(tmp_path, lab())
    approved(runtime, ask(ADDRESS6, "netops-a3-net", "create", PREFIX))
    approved(runtime, ask(ADDRESS6, "netops-a3-net2", "create",
                          {"type": "iprange", "start-ip": "2001:db8:a3::10", "end-ip": "2001:db8:a3::20"}))
    approved(runtime, ask(GROUP6, "netops-a3-grp", "create", {"member": ["netops-a3-net"]}))
    device = runtime.lab.device
    for table, key, name in ((ADDRESS6, "netops-a3-net", "show-firewall-address6-created.txt"),
                             (ADDRESS6, "netops-a3-net2", "show-firewall-address6-iprange.txt"),
                             (GROUP6, "netops-a3-grp", "show-firewall-addrgrp6-created.txt")):
        def without_uuid(text):
            return re.sub(r"set uuid [0-9a-f-]+", "set uuid -", text)
        assert without_uuid(show(device, table, key)) == without_uuid((FIXTURES / name).read_text()), name
    # the full configuration shows exclude disable (fixed in the profile) and no other managed attribute
    full = fortios.parse_snapshot((FIXTURES / "show-full-configuration-firewall-addrgrp6-created.txt").read_text())
    entry = full.section(GROUP6).entries["netops-a3-grp"]
    assert entry.value("exclude") == profiles.load_profiles()[("fortios", GROUP6)].fixed["exclude"]


# ------------------------------------------------------------------------------------------- the live scenario

def test_address6_group6_and_blackhole_route_are_applied_read_back_and_undone(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    address, before_address = approved(runtime, ask(ADDRESS6, "netops-a3-net", "create", PREFIX))
    assert runtime.lab.device.tables[ADDRESS6].objects["netops-a3-net"]["attrs"]["ip6"] == "2001:db8:a3::/64"
    group, before_group = approved(runtime, ask(GROUP6, "netops-a3-grp", "create", {"member": ["netops-a3-net"]}))
    route, before_route = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    shown = show(runtime.lab.device, ROUTE6, "63")
    assert "set device" not in shown and "set gateway" not in shown and "set blackhole enable" in shown
    # the shape the check account read on the FortiGate-60F 7.6.8 after the same create (set vrf 0 included)
    assert shown == (FIXTURES / "show-router-static6-blackhole.txt").read_text()
    updated, before_update = approved(runtime, ask(ADDRESS6, "netops-a3-net", "update", {"comment": "netops A3 two"}))
    undone(runtime, updated, before_update)
    undone(runtime, route, before_route)
    undone(runtime, group, before_group)
    undone(runtime, address, before_address)
    assert "netops-a3-net" not in runtime.lab.device.tables[ADDRESS6].objects


def test_address6_range_and_fqdn_are_created_and_undone(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    rng, before = approved(runtime, ask(ADDRESS6, "netops-a3-range", "create",
                                        {"type": "iprange", "start-ip": "2001:db8:a3::10", "end-ip": "2001:db8:a3::20"}))
    assert rng["plan"]["commands"][2].strip() == "set type iprange"
    undone(runtime, rng, before)
    fqdn, before = approved(runtime, ask(ADDRESS6, "netops-a3-fqdn", "create",
                                         {"type": "fqdn", "fqdn": "a3.example.invalid"}))
    undone(runtime, fqdn, before)


def test_group_update_and_delete_with_undo(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    approved(runtime, ask(ADDRESS6, "netops-a3-a", "create", {"ip6": "2001:db8:a3:a::/64"}))
    approved(runtime, ask(ADDRESS6, "netops-a3-b", "create", {"ip6": "2001:db8:a3:b::/64"}))
    approved(runtime, ask(GROUP6, "netops-a3-grp", "create", {"member": ["netops-a3-a"]}))
    grown, before = approved(runtime, ask(GROUP6, "netops-a3-grp", "update", {"member": ["netops-a3-a", "netops-a3-b"]}))
    undone(runtime, grown, before)
    deleted, before = approved(runtime, ask(GROUP6, "netops-a3-grp", "delete", {}))
    assert "netops-a3-grp" not in runtime.lab.device.tables[GROUP6].objects
    recreated(runtime, deleted, before)
    assert runtime.lab.device.tables[GROUP6].objects["netops-a3-grp"]["attrs"]["member"] == "netops-a3-a"


def test_route_update_and_delete_with_undo(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    changed, before = approved(runtime, ask(ROUTE6, "63", "update", {"distance": 20, "comment": "netops A3 two"}))
    undone(runtime, changed, before)
    deleted, before = approved(runtime, ask(ROUTE6, "63", "delete", {}))
    undone(runtime, deleted, before)
    assert "63" in runtime.lab.device.tables[ROUTE6].objects


# ------------------------------------------------------------------------------------------- apply needs the preview

@pytest.mark.parametrize(("table", "key", "changes"), [
    (ADDRESS6, "netops-a3-net", PREFIX),
    (GROUP6, "netops-a3-grp", {"member": ["all"]}),
    (ROUTE6, "63", BLACKHOLE),
])
def test_apply_without_the_approved_preview_is_refused(runtime_for, tmp_path, table, key, changes):
    runtime = runtime_for(tmp_path, lab())
    before = runtime.lab.device.snapshot()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", ask(table, key, "create", changes))
    assert caught.value.reason_codes == ["fortios_object_preview_required"]
    assert written(runtime) == 0 and runtime.lab.device.snapshot() == before


# ------------------------------------------------------------------------------------------- policy use and references

def group_in_policy(device, status="enable"):
    device.tables[ADDRESS6].objects["netops-a3-a"] = {"attrs": {"uuid": device._uuid(), "ip6": "2001:db8:a3:a::/64"},
                                                     "children": {}}
    device.tables[ADDRESS6].objects["netops-a3-b"] = {"attrs": {"uuid": device._uuid(), "ip6": "2001:db8:a3:b::/64"},
                                                     "children": {}}
    device.tables[GROUP6].objects["netops-a3-grp"] = {"attrs": {"uuid": device._uuid(), "member": '"netops-a3-a"'},
                                                      "children": {}}
    device.policies["63"] = {"name": "netops-a3", "srcintf": "port1", "dstintf": "port2", "srcaddr6": "netops-a3-grp",
                             "dstaddr6": "all", "schedule": "always", "service": "ALL"}
    if status != "enable":
        device.policies["63"]["status"] = status
    return device


def test_an_object_of_an_active_policy_changes_only_with_endpoint_impact(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, group_in_policy(lab()))
    for table, key, changes in ((GROUP6, "netops-a3-grp", {"member": ["netops-a3-a", "netops-a3-b"]}),
                                (ADDRESS6, "netops-a3-a", {"ip6": "2001:db8:a3:c::/64"})):
        refused(runtime, ask(table, key, "update", changes), "fortios_policy_impact_required")
        record, before = approved(runtime, ask(table, key, "update", changes, endpoint_impact=key))
        assert record["plan"]["endpoint_impact"] == key
        undone(runtime, record, before)
    # a comment changes no traffic
    approved(runtime, ask(GROUP6, "netops-a3-grp", "update", {"comment": "netops A3"}))


def test_an_object_of_a_disabled_policy_changes_without_endpoint_impact(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, group_in_policy(lab(), status="disable"))
    record, before = approved(runtime, ask(ADDRESS6, "netops-a3-a", "update", {"ip6": "2001:db8:a3:c::/64"}))
    undone(runtime, record, before)


def test_an_object_of_a_protected_policy_is_never_changed(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, group_in_policy(lab()))
    device = replace(runtime.config.devices["lab"], protected={"system interface": ["wan1"], "firewall policy": ["63"]})
    runtime.config = replace(runtime.config, devices={"lab": device})
    preview = refused(runtime, ask(ADDRESS6, "netops-a3-a", "update", {"ip6": "2001:db8:a3:c::/64"},
                                   endpoint_impact="netops-a3-a"))
    assert "protected firewall policies 63" in " ".join(preview["reasons"])


def test_a_referenced_object_is_not_deleted(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, group_in_policy(lab(), status="disable"))
    refused(runtime, ask(ADDRESS6, "netops-a3-a", "delete", {}), "fortios_object_referenced")
    refused(runtime, ask(GROUP6, "netops-a3-grp", "delete", {}), "fortios_object_referenced")


@pytest.mark.parametrize(("table", "key", "changes", "reason"), [
    (ADDRESS6, "netops-a3-x", {"type": "iprange", "start-ip": "2001:db8::20", "end-ip": "2001:db8::10"},
     "start-ip must be less than or equal to end-ip"),
    (ADDRESS6, "netops-a3-x", {"type": "iprange", "start-ip": "2001:db8::10"}, "needs end-ip"),
    (ADDRESS6, "netops-a3-x", {"type": "fqdn", "fqdn": "a3.example.invalid", "ip6": "2001:db8::/64"},
     "does not take ip6"),
    (ADDRESS6, "netops-a3-x", {"comment": "no prefix"}, "needs ip6"),
    (GROUP6, "netops-a3-x", {"member": ["missing-object"]}, "names a member"),
    (GROUP6, "netops-a3-x", {"member": ["netops-a3-x"]}, "include itself"),
])
def test_invalid_objects_are_refused_before_any_write(runtime_for, tmp_path, table, key, changes, reason):
    runtime = runtime_for(tmp_path, lab())
    preview = refused(runtime, ask(table, key, "create", changes))
    assert reason in " ".join(preview["reasons"]), preview


def test_a_group_cycle_through_another_group_is_refused(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, group_in_policy(lab(), status="disable"))
    approved(runtime, ask(GROUP6, "netops-a3-outer", "create", {"member": ["netops-a3-grp"]}))
    preview = refused(runtime, ask(GROUP6, "netops-a3-grp", "update", {"member": ["netops-a3-outer"]}))
    assert "include itself" in " ".join(preview["reasons"])


def test_the_protected_keys_of_address6_are_refused(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    refused(runtime, ask(ADDRESS6, "none", "update", {"comment": "x"}))
    refused(runtime, ask(ADDRESS6, "all", "delete", {}))


# ------------------------------------------------------------------------------------------- router static6

@pytest.mark.parametrize(("key", "changes", "impact"), [
    ("64", {**BLACKHOLE, "dst": "::/0"}, False),
    ("64", {**BLACKHOLE, "dst": "::/0"}, True),
    ("64", {"dst": "2001:db8:a3::/48", "device": "wan1", "gateway": WAN1_GATEWAY}, False),
    ("64", {"dst": "2001:db8:1::/48", "device": "port1"}, False),
    ("64", {**BLACKHOLE, "device": "port1"}, False),
    ("64", {"dst": "2001:db8:a3::/48", "status": "disable"}, False),
    ("64", {"dst": "2001:db8:a3::/48", "device": "missing0"}, False),
])
def test_route6_rules_refuse_before_any_write(runtime_for, tmp_path, key, changes, impact):
    runtime = runtime_for(tmp_path, lab())
    refused(runtime, ask(ROUTE6, key, "create", changes, **({"endpoint_impact": key} if impact else {})),
            None if impact else "fortios_route6_protected")


def test_the_default_route_through_the_management_path_stays_protected_itself(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    refused(runtime, ask(ROUTE6, "1", "update", {"comment": "x"}), "fortios_route6_protected")
    refused(runtime, ask(ROUTE6, "1", "delete", {}))  # also: show omits dst ::/0, the inverse could not recreate it
    # and it does not refuse the other routes, which all overlap ::/0 (the rule of router static)
    record, before = approved(runtime, ask(ROUTE6, "63", "create", {"dst": "2001:db8:a3::/48", "device": "port1",
                                                                   "status": "disable"}))
    undone(runtime, record, before)


def test_a_route_through_a_protected_interface_other_than_default_refuses_overlaps(runtime_for, tmp_path):
    device = lab()
    device.tables[ROUTE6].objects["2"] = {"attrs": {"dst": "2001:db8:a3::/56", "device": "wan1",
                                                    "gateway": WAN1_GATEWAY}, "children": {}}
    runtime = runtime_for(tmp_path, device)
    refused(runtime, ask(ROUTE6, "63", "create", BLACKHOLE), "fortios_route6_protected")


def test_a_route_with_a_dns_or_ipv6_management_address_is_refused_in_preview_apply_and_undo(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    record, _before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    configured = runtime.config.devices["lab"]
    for check_address in ("fw-check.example.invalid", "2001:db8::15"):
        runtime.config = replace(runtime.config, devices={"lab": replace(configured, check_address=check_address)})
        refused(runtime, ask(ROUTE6, "64", "create", BLACKHOLE), "fortios_route6_protected")
        preview = execute.preview_undo(runtime, record["change_id"], "Restore the A3 baseline", issue=True)
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_route6_protected"], preview
    runtime.config = replace(runtime.config, devices={"lab": configured})


# ------------------------------------------------------------------------------------------- failures and safeguard

def test_a_line_the_device_refuses_is_change_failed_and_returned(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    request_ = ask(ADDRESS6, "netops-a3-net", "create", PREFIX)
    preview = execute.preview(runtime, "lab", request_)
    # the device refuses the set of the prefix inside edit (Command fail -651); Admin aborts the edit
    (tmp_path / "refuse-line").write_text("set ip6 2001:db8:a3::/64")
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record["steps"]
    assert "change_failed" in [step["step"] for step in record["steps"]]
    assert "netops-a3-net" not in runtime.lab.device.tables[ADDRESS6].objects
    assert not runtime.lab.device.stitches


def test_a_different_readback_is_a_mismatch_and_the_safeguard_returns_the_change(runtime_for, tmp_path):
    device = lab()
    device.check_after_write = {'show firewall address6 "netops-a3-net"':
                                'config firewall address6\n    edit "netops-a3-net"\n        set ip6 2001:db8:a4::/64\n'
                                '    next\nend\n'}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(ADDRESS6, "netops-a3-net", "create", PREFIX)
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record
    assert "netops-a3-net" not in runtime.lab.device.tables[ADDRESS6].objects


def test_an_incomplete_readback_is_not_confirmed(runtime_for, tmp_path, monkeypatch):
    # The cut answer never ends in a prompt, so the reads of it wait out the query limit of the access (about a
    # minute in all with the production limit); a shorter limit takes the same timeout and return path.
    monkeypatch.setattr(access, "QUERY_TIMEOUT_SECONDS", 5.0)
    device = lab()
    device.check_after_write = {'show router static6 "63"': "config router static6\n    edit 63\n        set dst 2001:"}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(ROUTE6, "63", "create", BLACKHOLE)
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record
    assert "63" not in runtime.lab.device.tables[ROUTE6].objects


def test_a_blackhole_route_in_another_vrf_is_a_mismatch(runtime_for, tmp_path):
    # FortiOS 7.6.8 shows a blackhole route with "set vrf 0" (profile fixed); any other VRF is outside the profile
    device = lab()
    shown = (FIXTURES / "show-router-static6-blackhole.txt").read_text()
    device.check_after_write = {'show router static6 "63"': shown.replace("set vrf 0", "set vrf 5")}
    runtime = runtime_for(tmp_path, device)
    request_ = ask(ROUTE6, "63", "create", BLACKHOLE)
    preview = execute.preview(runtime, "lab", request_)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record["steps"]
    assert "63" not in runtime.lab.device.tables[ROUTE6].objects


def test_a_lost_check_account_after_the_write_lets_the_safeguard_return_the_change(runtime_for, tmp_path):
    device = lab()
    runtime = runtime_for(tmp_path, device)
    request_ = ask(GROUP6, "netops-a3-grp", "create", {"member": ["all"]})
    preview = execute.preview(runtime, "lab", request_)
    current = runtime.lab.device
    current.check_after_write = {'show firewall addrgrp6 "netops-a3-grp"': "Command fail. Return code -37\n"}
    runtime.lab.store(current)
    record = execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted", record
    assert "netops-a3-grp" not in runtime.lab.device.tables[GROUP6].objects


class Interrupted(BaseException):
    pass


def test_an_interrupted_apply_is_settled_by_admin_recover(runtime_for, tmp_path, monkeypatch):
    runtime = runtime_for(tmp_path, lab())
    request_ = ask(ROUTE6, "63", "create", BLACKHOLE)
    preview = execute.preview(runtime, "lab", request_)
    adapter = execute._adapter("fortios")
    observe = adapter.observe

    def interrupt_after_write(handle, plan):
        if runtime.store.running("lab"):
            raise Interrupted()
        return observe(handle, plan)

    with monkeypatch.context() as patch:
        patch.setattr(adapter, "observe", interrupt_after_write)
        with pytest.raises(Interrupted):
            execute.apply(runtime, "lab", request_, expected_plan_sha256=preview["plan_sha256"])
    assert "63" in runtime.lab.device.tables[ROUTE6].objects
    settled, = execute.recover(runtime, "lab")
    assert settled["result"] == "reverted", settled["steps"]
    assert "63" not in runtime.lab.device.tables[ROUTE6].objects


# ------------------------------------------------------------------------------------------- FortiOS 8.0.2

@pytest.mark.parametrize(("table", "key", "op", "changes"), [
    (ADDRESS6, "netops-a3-net", "create", PREFIX),
    (ADDRESS6, "none", "update", {"comment": "x"}),
    (GROUP6, "netops-a3-grp", "create", {"member": ["all"]}),
    (ROUTE6, "63", "create", BLACKHOLE),
])
def test_8_0_2_refuses_every_a3_change_before_any_write(runtime_for, tmp_path, table, key, op, changes):
    runtime = runtime_for(tmp_path, lab(webhook=True))
    request_ = ask(table, key, op, changes)
    preview = execute.preview(runtime, "lab", request_)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["safeguard_no_rest_inverse"], preview
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", request_, expected_plan_sha256="0" * 64)
    assert caught.value.reason_codes == ["safeguard_no_rest_inverse"]
    device = runtime.lab.device
    assert device.applied_blocks == [] and not device.api_users and not device.webhooks


def test_an_untested_build_is_planned_with_the_untested_status():
    loaded = profiles.load_profiles()
    for table in (ADDRESS6, GROUP6, ROUTE6):
        support = profiles.firmware_support(loaded[("fortios", table)], "7.6.9 build3800")
        assert support["status"] == "untested", support


def test_the_stored_plan_verifies_the_device_after_the_write(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    record, before = approved(runtime, ask(ADDRESS6, "netops-a3-net", "create", PREFIX))
    assert engine.verify(record["plan"], before.encode(), expect="before")["result"] == "match"
    assert json.dumps(record).count("2001:db8:a3::/64") >= 1


# --------------------------------------------------------------------- IPv6 default prefix and nested references

DEFAULT_PREFIX = "netops-a3r2-any"


def fixture_object(name, table, key):
    """The attributes of one object of a captured show (FortiGate-60F 7.6.8, fixtures/fortios_a3/PROVENANCE.md)."""
    entry = fortios.parse_snapshot((FIXTURES / name).read_text()).section(table).entries[key]
    return {attribute: entry.value(attribute) for attribute in entry.attrs}


ALL_IPV6 = "at ::/0 (all IPv6 addresses)"


def at_default_prefix(device):
    """The object the check account read on the FortiGate-60F 7.6.8 after it was saved at ::/0 (interactive
    confirmation, outside Admin): show prints its uuid and comment only (no type, no ip6)."""
    shown = fixture_object("show-firewall-address6-default-prefix.txt", ADDRESS6, DEFAULT_PREFIX)
    assert set(shown) == {"uuid", "comment"}
    device.tables[ADDRESS6].objects[DEFAULT_PREFIX] = {"attrs": shown, "children": {}}
    assert show(device, ADDRESS6, DEFAULT_PREFIX) == (FIXTURES / "show-firewall-address6-default-prefix.txt").read_text()
    full = fortios.parse_snapshot((FIXTURES / "show-full-configuration-firewall-address6-default-prefix.txt")
                                  .read_text()).section(ADDRESS6).entries[DEFAULT_PREFIX]
    assert (full.value("type"), full.value("ip6")) == ("ipprefix", "::/0")
    return device


def test_a_create_naming_ip6_at_the_default_keeps_it_up_to_the_hook_and_is_refused(runtime_for, tmp_path):
    """Review finding 1: a create naming ip6 ::/0 keeps the value up to the hook (the predicted state omits it as
    show does). FortiOS 7.6.8 answers next of such an entry with "The IPv6 address is set to ::/0 which means all IPv6
    addresses." and no prompt (live run of this task), so the create is refused before any write."""
    runtime = runtime_for(tmp_path, lab())
    for changes in ({"ip6": "::/0", "comment": "netops A3 r2 test"}, {"type": "ipprefix", "ip6": "0::0/0"}):
        preview = refused(runtime, ask(ADDRESS6, DEFAULT_PREFIX, "create", changes))
        assert ALL_IPV6 in " ".join(preview["reasons"]) and "needs ip6" not in " ".join(preview["reasons"]), preview
    # no ip6 at all is still a missing prefix
    preview = refused(runtime, ask(ADDRESS6, DEFAULT_PREFIX, "create", {"comment": "netops A3 r2 test"}))
    assert "needs ip6" in " ".join(preview["reasons"]), preview


def test_the_delete_of_an_address6_at_the_default_prefix_is_refused_by_its_undo_plan(runtime_for, tmp_path):
    """Review finding 1: the stored state of the captured object (uuid and comment only) is restored with type
    ipprefix and ip6 ::/0 named; the A2 check of the undo plan finds that recreation cannot be written and refuses the
    delete before any write (a delete that could not be undone)."""
    runtime = runtime_for(tmp_path, at_default_prefix(lab()))
    preview = refused(runtime, ask(ADDRESS6, DEFAULT_PREFIX, "delete", {}))
    reasons = " ".join(preview["reasons"])
    assert "undo cannot be planned" in reasons and ALL_IPV6 in reasons, preview
    assert DEFAULT_PREFIX in runtime.lab.device.tables[ADDRESS6].objects


@pytest.mark.parametrize("changes", [{"comment": "netops A3 r2 two"}, {"ip6": "2001:db8:a3:8::/64"}])
def test_an_update_of_an_address6_at_the_default_prefix_is_refused(runtime_for, tmp_path, changes):
    """A comment change leaves the object at ::/0 (FortiOS asks again on next); a new prefix cannot be undone (its
    undo returns the object to ::/0): both are refused before any write."""
    runtime = runtime_for(tmp_path, at_default_prefix(lab()))
    preview = refused(runtime, ask(ADDRESS6, DEFAULT_PREFIX, "update", changes))
    assert ALL_IPV6 in " ".join(preview["reasons"]), preview


def test_an_update_to_the_default_prefix_is_refused(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    approved(runtime, ask(ADDRESS6, "netops-a3-net", "create", PREFIX))
    preview = refused(runtime, ask(ADDRESS6, "netops-a3-net", "update", {"ip6": "::/0"}))
    assert ALL_IPV6 in " ".join(preview["reasons"]), preview


def test_an_fqdn_without_a_restorable_value_is_not_deleted(runtime_for, tmp_path):
    """The A2 check of the undo plan refuses a delete whose recreation cannot be planned (an FQDN has no default)."""
    device = lab()
    device.tables[ADDRESS6].objects["netops-a3r2-fqdn"] = {"attrs": {"uuid": device._uuid(), "type": "fqdn"},
                                                          "children": {}}
    runtime = runtime_for(tmp_path, device)
    preview = refused(runtime, ask(ADDRESS6, "netops-a3r2-fqdn", "delete", {}))
    assert "undo cannot be planned" in " ".join(preview["reasons"]), preview


def local_in(device, name, *, status="disable", intf="host01", attribute="srcaddr", extra=()):
    """Adapt the captured 7.6.8 rule while keeping the token boundaries of names with spaces."""
    lines = (FIXTURES / "show-firewall-local-in-policy6.txt").read_text().splitlines()
    fields = {"intf": f'"{intf}"' if intf is not None else None,
              "status": status, "srcaddr": '"all"', "dstaddr": '"all"', attribute: group_members_text([name])}
    lines = [line for line in lines if not any(line.startswith(f"        set {field} ") for field in fields)]
    lines[3:3] = [f"        set {field} {value}" for field, value in fields.items() if value is not None]
    lines[-2:-2] = extra
    device.snapshot_extra = lines
    return device


def management_group(device, nested=False):
    """spravci-v6 is a member of sprava-v6 (directly, or through the nested group sprava-v6-inner)."""
    device.tables[ADDRESS6].objects["spravci-v6"] = {"attrs": {"uuid": device._uuid(), "ip6": "2001:db8:a3:5::/64"},
                                                    "children": {}}
    device.tables[ADDRESS6].objects["jini-v6"] = {"attrs": {"uuid": device._uuid(), "ip6": "2001:db8:a3:6::/64"},
                                                 "children": {}}
    if nested:
        device.tables[GROUP6].objects["sprava-v6-inner"] = {"attrs": {"uuid": device._uuid(),
                                                                      "member": '"spravci-v6"'}, "children": {}}
    device.tables[GROUP6].objects["sprava-v6"] = {
        "attrs": {"uuid": device._uuid(), "member": '"sprava-v6-inner"' if nested else '"spravci-v6"'},
        "children": {}}
    return device


def nested_local_in(device):
    device.tables[GROUP6].objects["sprava v6 outer"] = {
        "attrs": {"uuid": device._uuid(), "member": '"sprava-v6"'}, "children": {}}
    return device


LOCAL_IN_UPDATES = ((ADDRESS6, "spravci-v6", {"ip6": "2001:db8:a3:7::/64"}),
                    (GROUP6, "sprava-v6-inner", {"member": ["spravci-v6", "jini-v6"]}))
PROTECTED_LOCAL_IN = "fortios_local_in_protected"
UNSUPPORTED_LOCAL_IN = "fortios_local_in_unsupported"
IMPACT_REQUIRED = "fortios_policy_impact_required"


@pytest.mark.parametrize("table,key,changes", LOCAL_IN_UPDATES)
@pytest.mark.parametrize("status", [None, "disable", "enable"])
def test_local_in_policy6_apply_and_undo_follow_three_groups_and_quoted_names(runtime_for, tmp_path,
                                                                             table, key, changes, status):
    device = nested_local_in(management_group(lab(), nested=True))
    runtime = runtime_for(tmp_path, local_in(device, "SPRAVA V6 OUTER", status=status, attribute="dstaddr"))
    if status != "disable":
        request = ask(table, key, "update", changes)
        refused(runtime, request, IMPACT_REQUIRED)
        writes = written(runtime)
        with pytest.raises(Rejected) as caught:
            execute.apply(runtime, "lab", request, expected_plan_sha256="0" * 64)
        assert caught.value.reason_codes == [IMPACT_REQUIRED] and written(runtime) == writes
    impact = {"endpoint_impact": key} if status != "disable" else {}
    record, before = approved(runtime, ask(table, key, "update", changes, **impact))
    assert record["plan"].get("endpoint_impact") == impact.get("endpoint_impact")
    restored = undone(runtime, record, before)
    assert restored["plan"].get("endpoint_impact") == impact.get("endpoint_impact")


def local_in_protected_interfaces(device):
    device.snapshot_extra.extend((
        'config system interface', '    edit "wan1.66"', '        set interface "wan1"', '    next', 'end',
        'config system zone', '    edit "management zone"', '        set interface "wan1.66"', '    next', 'end',
        'config system sdwan', '    config members', '        edit 1', '            set interface "wan1.66"',
        '            set zone "management-sdwan"', '        next', '    end', 'end',
    ))
    return device


PROTECTED_KEYS = ("system interface", "interface")


@pytest.mark.parametrize("protected_key", PROTECTED_KEYS)
@pytest.mark.parametrize("intf", ["wan1", "wan1.66", "management zone", "management-sdwan", "any", None])
def test_local_in_policy6_protects_the_management_path_on_apply_and_undo(runtime_for, tmp_path, intf, protected_key):
    """The management path comes from both inventory keys the other FortiOS checks read (protected "system
    interface" and "interface"), with VLANs, zones and SD-WAN zones built on it."""
    device = management_group(lab(), nested=True)
    runtime = runtime_for(tmp_path, device, protected={protected_key: ["wan1"]})
    table, key, changes = LOCAL_IN_UPDATES[0]
    first, _before = approved(runtime, ask(table, key, "update", changes, endpoint_impact=key))
    runtime.lab.store(local_in_protected_interfaces(local_in(runtime.lab.device, "sprava-v6", intf=intf, status=None)))
    refused(runtime, ask(table, key, "update", {"ip6": "2001:db8:a3:8::/64"}, endpoint_impact=key), PROTECTED_LOCAL_IN)
    assert_local_in_undo_refused(runtime, first, PROTECTED_LOCAL_IN)


@pytest.mark.parametrize("protected_key", PROTECTED_KEYS)
@pytest.mark.parametrize("status", [None, "disable"])
@pytest.mark.parametrize("intf", ["wan1", "wan1.66", "management zone", "management-sdwan"])
def test_the_local_in_hook_reads_every_protected_interface_key(protected_key, status, intf):
    """The hook itself (no execute path): the same rule is refused whichever inventory key protects wan1, on apply
    and on undo, enabled or disabled, with and without endpoint_impact."""
    device = local_in_protected_interfaces(local_in(management_group(lab()), "sprava-v6", intf=intf, status=status))
    snapshot = fortios.Snapshot(device.snapshot(), requests=plugin_host.host().request)
    for impact in (None, "spravci-v6"):
        for undo in (False, True):
            with pytest.raises(plugin_api.Rejected) as caught:
                fortios_tab_ipv6.local_in6_use(snapshot, "spravci-v6", {"spravci-v6", "sprava-v6"},
                                               {protected_key: ["wan1"]}, impact, undo)
            assert caught.value.reason_codes == [PROTECTED_LOCAL_IN]


@pytest.mark.parametrize("protected", [{}, {"interface": ["port-missing"]}, {"system interface": ["port-missing"]}])
@pytest.mark.parametrize("status", [None, "disable"])
def test_local_in_policy6_without_a_proven_management_path_fails_closed(runtime_for, tmp_path, protected, status):
    """No protected interface (or only names the snapshot does not hold): protected_exposure would refuse only any, so
    a rule on the real management interface would pass. A rule that uses the object is refused instead, enabled or
    disabled, with endpoint_impact, through preview and through the hook itself; an unrelated rule does not block."""
    device = local_in(management_group(lab()), "sprava-v6", intf="host01", status=status)
    runtime = runtime_for(tmp_path, device, protected=protected)
    table, key, changes = LOCAL_IN_UPDATES[0]
    preview = refused(runtime, ask(table, key, "update", changes, endpoint_impact=key), PROTECTED_LOCAL_IN)
    assert "management path is unproven" in " ".join(preview["reasons"]), preview
    snapshot = fortios.Snapshot(runtime.lab.device.snapshot(), requests=plugin_host.host().request)
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios_tab_ipv6.local_in6_use(snapshot, key, {key, "sprava-v6"}, protected, key, True)
    assert caught.value.reason_codes == [PROTECTED_LOCAL_IN]
    fortios_tab_ipv6.local_in6_use(snapshot, "jini-v6", {"jini-v6"}, protected, None)


def assert_local_in_undo_refused(runtime, original, code):
    before, writes = runtime.lab.device.snapshot(), written(runtime)
    preview = execute.preview_undo(runtime, original["change_id"], "Restore the AF1 baseline", issue=True)
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview
    with pytest.raises(Rejected) as caught:
        execute.undo(runtime, original["change_id"], "Restore the AF1 baseline")
    assert caught.value.reason_codes == [code]
    assert runtime.lab.device.snapshot() == before and written(runtime) == writes


@pytest.mark.parametrize("table,key,changes", LOCAL_IN_UPDATES)
@pytest.mark.parametrize("status,intf,extra,code", [
    ("disable", "wan1", (), PROTECTED_LOCAL_IN),
    ("disable", "host01", ('        set srcaddr-negate enable',), UNSUPPORTED_LOCAL_IN),
    ("unknown", "host01", (), UNSUPPORTED_LOCAL_IN),
    ("disable", "host01", ('        append srcaddr "all"',), fortios_redact.SECRET_UNREDACTED),
    ("disable", "host01", ('        set srcaddr "all"',), UNSUPPORTED_LOCAL_IN),
])
def test_local_in_policy6_rechecks_new_rule_before_undo(runtime_for, tmp_path, table, key, changes,
                                                       status, intf, extra, code):
    device = nested_local_in(management_group(lab(), nested=True))
    runtime = runtime_for(tmp_path, device)
    first, _before = approved(runtime, ask(table, key, "update", changes))
    runtime.lab.store(local_in(runtime.lab.device, "sprava v6 outer", status=status, intf=intf, extra=extra))
    assert_local_in_undo_refused(runtime, first, code)
    original = {"ip6": "2001:db8:a3:5::/64"} if table == ADDRESS6 else {"member": ["spravci-v6"]}
    refused(runtime, ask(table, key, "update", original), code)


@pytest.mark.parametrize("table,key,changes", LOCAL_IN_UPDATES)
@pytest.mark.parametrize("status", [None, "enable"])
def test_undo_after_a_local_in_policy6_rule_was_enabled_needs_no_new_impact(runtime_for, tmp_path,
                                                                           table, key, changes, status):
    """Like the firewall policy check, undo takes the impact of the plan: a change applied without endpoint_impact
    over a disabled rule is undone after the rule was enabled (checks 1-4 still run over the live rule); a new update
    of the object still needs endpoint_impact."""
    device = nested_local_in(management_group(lab(), nested=True))
    runtime = runtime_for(tmp_path, local_in(device, "sprava v6 outer", status="disable"))
    original = show(runtime.lab.device, table, key)
    record, _before = approved(runtime, ask(table, key, "update", changes))
    assert record["plan"].get("endpoint_impact") is None
    runtime.lab.store(local_in(runtime.lab.device, "sprava v6 outer", status=status))
    preview = execute.preview_undo(runtime, record["change_id"], "Restore the AF1 baseline", issue=True)
    assert preview["result"] == "ready", preview
    restored = execute.undo(runtime, record["change_id"], "Restore the AF1 baseline", preview["plan_sha256"])
    assert restored["result"] == "confirmed", restored
    # the object is back (verify expect=before also compares the rest of the configuration, which holds the
    # rule enabled after apply on purpose)
    assert show(runtime.lab.device, table, key) == original
    refused(runtime, ask(table, key, "update", changes), IMPACT_REQUIRED)
    snapshot = fortios.Snapshot(runtime.lab.device.snapshot(), requests=plugin_host.host().request)
    names = {key} | fortios.containing_groups(snapshot.entries(GROUP6), key)
    fortios_tab_ipv6.local_in6_use(snapshot, key, names, {"interface": ["wan1"]}, None, True)
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios_tab_ipv6.local_in6_use(snapshot, key, names, {"interface": ["wan1"]}, None)
    assert caught.value.reason_codes == [IMPACT_REQUIRED]


def test_local_in_policy6_keeps_comment_updates_and_the_reference_delete_guard(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, local_in(management_group(lab()), "sprava-v6", intf="any"))
    refused(runtime, ask(GROUP6, "sprava-v6", "delete", {}), "fortios_object_referenced")
    record, before = approved(runtime, ask(ADDRESS6, "spravci-v6", "update", {"comment": "netops AF1"}))
    undone(runtime, record, before)


def test_a_group_outside_any_local_in_policy6_still_changes(runtime_for, tmp_path):
    """A supported rule without a reference to the object does not require an impact acknowledgment."""
    runtime = runtime_for(tmp_path, local_in(management_group(lab()), "all", intf="any"))
    record, before = approved(runtime, ask(ADDRESS6, "spravci-v6", "update", {"ip6": "2001:db8:a3:7::/64"}))
    undone(runtime, record, before)


def test_local_in_policy6_keeps_foreign_references_blocked(runtime_for, tmp_path):
    device = local_in(management_group(lab()), "sprava-v6")
    device.snapshot_extra.extend(('config firewall vipgrp6', '    edit "another-group"',
                                  '        set member "sprava-v6"', '    next', 'end'))
    runtime = runtime_for(tmp_path, device)
    preview = refused(runtime, ask(ADDRESS6, "spravci-v6", "update", {"ip6": "2001:db8:a3:7::/64"}))
    assert "firewall vipgrp6 / another-group: member" in " ".join(preview["reasons"]), preview


def _quoted_header(lines):
    lines[0] = 'config "firewall local-in-policy6"'


def _repeated_block(lines):
    lines.extend(('config firewall local-in-policy6', '    edit 64', '        set srcaddr "all"', '    next', 'end'))


def _unset(lines):
    lines[-2:-2] = ['        unset comments']


def _nested(lines):
    lines[-2:-2] = ['        config srcaddr', '        end']


def _missing_end(lines):
    del lines[-1]


@pytest.mark.parametrize(("malform", "code"), [
    (_quoted_header, fortios_redact.SECRET_UNREDACTED),
    (_repeated_block, UNSUPPORTED_LOCAL_IN),
    (_unset, UNSUPPORTED_LOCAL_IN),
    (_nested, fortios_redact.UNKNOWN_TABLE),
])
def test_local_in_policy6_refuses_a_malformed_table(runtime_for, tmp_path, malform, code):
    """The configuration boundary and the local-in rule parser reject malformed blocks before writing."""
    device = local_in(management_group(lab()), "spravci-v6")
    malform(device.snapshot_extra)
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    refused(runtime, ask(table, key, "update", changes, endpoint_impact=key), code)


def test_a_local_in_policy6_table_without_its_end_is_refused_before_the_hook(runtime_for, tmp_path):
    """A missing end leaves the snapshot cut off: loading the snapshot refuses it before any table hook runs."""
    device = local_in(management_group(lab()), "spravci-v6")
    _missing_end(device.snapshot_extra)
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    preview = refused(runtime, ask(table, key, "update", changes, endpoint_impact=key))
    assert "snapshot is cut off" in " ".join(preview["reasons"]), preview


def test_ipv6_address_update_accepts_omitted_tables_in_a_real_show():
    full_show = Path(__file__).resolve().parents[3] / "tests" / "v1" / "fixtures" / "fortios_60f_7_6_8_show.conf"
    snapshot = full_show.read_text()
    assert "\nconfig firewall local-in-policy6\n" not in snapshot
    assert "\nconfig firewall addrgrp6\n" not in snapshot
    # The fixture anonymizer replaced the firmware header suffix with "fixture".
    version = "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=fixture\n"
    snapshot = version + snapshot.partition("\n")[2]
    # Add the test object from a separate narrow capture of the same firmware.
    address = (FIXTURES / "show-firewall-address6-created.txt").read_text().splitlines(keepends=True)
    header = "config firewall address6\n"
    assert address[0] == header and address[-1].strip() == "end"
    snapshot = snapshot.replace(header, header + "".join(address[1:-1]), 1)
    req = ask(ADDRESS6, "netops-a3-net", "update", {"ip6": "2001:db8:a3:1::/64"})

    plan = engine.build_plan("fortios", snapshot.encode(), req)
    assert plan["predicted"]["after"]["ip6"] == "2001:db8:a3:1::/64"

    with pytest.raises(Rejected, match="snapshot is cut off"):
        engine.build_plan("fortios", snapshot.strip().removesuffix("end").encode(), req)
    with pytest.raises(Rejected, match="could not be read unambiguously"):
        engine.build_plan("fortios", (snapshot.rstrip() + "\n--More--\n").encode(), req)


def test_the_snapshot_gives_its_logical_lines():
    """The local-in hook reads the block structure through the public Snapshot method, not the private text."""
    text = lab().snapshot()
    assert list(fortios.Snapshot(text, requests=plugin_host.host().request).logical_lines()) == list(fortios.l1_fortios.logical_lines(text))


# ------------------------------------------------------------------------------------------- A2 compatibility

@pytest.mark.parametrize("table", [ADDRESS6, GROUP6])
def test_undo_of_a_create_verifies_the_uuid_read_back(runtime_for, tmp_path, table):
    """address6/addrgrp6 print a uuid: the undo of a create deletes only the object with the uuid the check account
    read after the create; the same name and attributes with a new uuid are refused before any write."""
    runtime = runtime_for(tmp_path, lab())
    key, changes = (("netops-a3-net", PREFIX) if table == ADDRESS6 else ("netops-a3-grp", {"member": ["all"]}))
    created, _before = approved(runtime, ask(table, key, "create", changes))
    device = runtime.lab.device
    assert created["fortios_object_uuid"] == device.tables[table].objects[key]["attrs"]["uuid"]
    device.tables[table].objects[key]["attrs"]["uuid"] = device._uuid()
    runtime.lab.store(device)
    before, written_before = runtime.lab.device.snapshot(), written(runtime)
    preview = execute.preview_undo(runtime, created["change_id"], "Restore the A3 baseline")
    assert preview["result"] == "rejected" and "identity" in " ".join(preview["reasons"]), preview
    with pytest.raises(Rejected, match="identity") as caught:
        execute.undo(runtime, created["change_id"], "Restore the A3 baseline")
    assert (preview["reason_codes"], caught.value.reason_codes) == (
        ["undo_identity_mismatch"], ["undo_identity_mismatch"],
    )
    assert runtime.lab.device.snapshot() == before and written(runtime) == written_before


@pytest.mark.parametrize("table", [ADDRESS6, GROUP6])
def test_undo_of_a_create_journaled_without_its_uuid_is_refused_before_any_write(runtime_for, tmp_path, table):
    """The default case without a UUID: a create whose journal record holds no fortios_object_uuid (a record from
    before the identity binding) has no proof that the object of the same name is the created one. Preview and undo
    refuse it with the identity code, nothing is written, the original record stays confirmed and the object stays."""
    runtime = runtime_for(tmp_path, lab())
    key, changes = (("netops-a3-net", PREFIX) if table == ADDRESS6 else ("netops-a3-grp", {"member": ["all"]}))
    created, _before = approved(runtime, ask(table, key, "create", changes))
    stored = runtime.store.operation(created["change_id"])
    del stored["fortios_object_uuid"]
    runtime.store.save(stored)
    before, written_before = runtime.lab.device.snapshot(), written(runtime)
    preview = execute.preview_undo(runtime, created["change_id"], "Restore the A3 baseline")
    assert preview["result"] == "rejected", preview
    assert "the original operation has no verified object identity" in preview["reasons"], preview
    assert preview["reason_codes"] == ["undo_identity_mismatch"], preview
    with pytest.raises(Rejected) as caught:
        execute.undo(runtime, created["change_id"], "Restore the A3 baseline")
    assert caught.value.reason_codes == ["undo_identity_mismatch"]
    assert runtime.lab.device.snapshot() == before and written(runtime) == written_before
    kept = runtime.store.operation(created["change_id"])
    assert (kept["status"], kept["result"]) == ("finished", "confirmed") and key in show(runtime.lab.device, table)


def test_router_static6_undo_compares_key_and_attributes(runtime_for, tmp_path):
    """router static6 has no uuid: an unchanged route under the key of the create is undone; a route changed under
    the same key is refused before any write."""
    runtime = runtime_for(tmp_path, lab())
    created, before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    assert "fortios_object_uuid" not in created
    undone(runtime, created, before)
    created, _before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    device = runtime.lab.device
    device.tables[ROUTE6].objects["63"]["attrs"]["distance"] = "20"
    runtime.lab.store(device)
    current, written_before = runtime.lab.device.snapshot(), written(runtime)
    preview = execute.preview_undo(runtime, created["change_id"], "Restore the A3 baseline")
    assert preview["result"] == "rejected", preview
    assert runtime.lab.device.snapshot() == current and written(runtime) == written_before


def test_a_route6_whose_recreation_cannot_be_planned_is_not_deleted(runtime_for, tmp_path):
    """Before any write the opposite operation is planned with the defaults show omits: a route at dst ::/0 (omitted
    by show) cannot be recreated, its delete is refused."""
    device = lab()
    device.tables[ROUTE6].objects["5"] = {"attrs": {"device": "port1", "status": "disable"}, "children": {}}
    runtime = runtime_for(tmp_path, device)
    refused(runtime, ask(ROUTE6, "5", "delete", {}))


# ------------------------------------------------------------------------------------------- names with a space

SPACED_ADDRESS6 = "show-firewall-address6-spaced-names.txt"
SPACED_GROUP6 = "show-firewall-addrgrp6-spaced-names.txt"
SPACED_POLICY = "show-firewall-policy-spaced-names.txt"
SPACED_POLICY_ID = "5107"


def spaced_lab(status="disable"):
    """The simulated FortiGate-60F with the objects of the live capture of names with a space (address6
    "netops a3s a", group "netops a3s g" holding it, group netops-a3s-h holding that group) and the policy of the
    capture that matches netops-a3s-h in srcaddr6. The simulator prints a policy list value word by word, so its
    dstaddr6 is all, and it knows the interfaces of its policy 7 only; the captured dstaddr6 with a space is read from
    the capture itself
    (test_the_captured_policy_names_an_address_with_a_space_as_one_token)."""
    device = lab()
    for name, table in ((SPACED_ADDRESS6, ADDRESS6), (SPACED_GROUP6, GROUP6)):
        captured = fortios.parse_snapshot((FIXTURES / name).read_text())
        for key, entry in captured.section(table).entries.items():
            attrs = {attr: group_members_text(value.values) if attr == "member" else value.value()
                     for attr, value in entry.attrs.items()}
            device.tables[table].objects[key] = {"attrs": attrs, "children": {}}
    policy = fortios.parse_snapshot((FIXTURES / SPACED_POLICY).read_text()).section(fortios.POLICY_TABLE)
    attrs = {attr: value.value() for attr, value in policy.entries[SPACED_POLICY_ID].attrs.items()}
    # the interfaces of the simulated lab policy 7 (the auditor gate resolves the interfaces of an active policy)
    device.policies[SPACED_POLICY_ID] = dict(attrs, status=status, srcintf="port1", dstintf="wan1", dstaddr6="all")
    return device


def test_the_simulator_shows_names_with_a_space_as_the_lab_device():
    device = spaced_lab()
    assert show(device, ADDRESS6) == (FIXTURES / SPACED_ADDRESS6).read_text()
    assert show(device, GROUP6) == (FIXTURES / SPACED_GROUP6).read_text()
    full = fortios.parse_snapshot(
        (FIXTURES / "show-full-configuration-firewall-addrgrp6-spaced-names.txt").read_text())
    assert full.section(GROUP6).entries["netops a3s g"].values("member") == ("netops a3s a", "netops-a3s-b")


def test_the_captured_policy_names_an_address_with_a_space_as_one_token():
    header = "#config-version=FGT60F-7.6.8-FW-build3744-260420:opmode=1:vdom=0:user=x\n"
    snapshot = fortios.Snapshot(header + "".join((FIXTURES / name).read_text()
                                                 for name in (SPACED_ADDRESS6, SPACED_GROUP6, SPACED_POLICY)),
                   requests=plugin_host.host().request)
    assert fortios.policy_use(snapshot, {"netops a3s a"}, ("srcaddr6", "dstaddr6"), {}) == ([], [])
    assert fortios.policy_use(snapshot, {"netops a3s a"}, ("srcaddr6", "dstaddr6"),
                              {fortios.POLICY_TABLE: [SPACED_POLICY_ID]}) == ([SPACED_POLICY_ID], [])
    # a word of the name alone matches nothing
    assert fortios.policy_use(snapshot, {"netops"}, ("srcaddr6", "dstaddr6"), {}) == ([], [])
    assert fortios.containing_groups(snapshot.entries(GROUP6), "netops-a3s-b") == {"netops a3s g", "netops-a3s-h"}
    assert snapshot.references(ADDRESS6, "netops a3s a") == [
        "firewall addrgrp6 / netops a3s g: member", "firewall policy / %s: dstaddr6" % SPACED_POLICY_ID]


def test_a_member_change_through_groups_with_a_space_reaches_the_policy_that_uses_them(runtime_for, tmp_path):
    """netops-a3s-b is a member of "netops a3s g", which netops-a3s-h holds, which the policy matches in srcaddr6:
    the disabled policy lets the change pass and the undo return it, an active one asks for endpoint_impact, a
    protected one refuses it before any write."""
    changes = {"ip6": "2001:db8:5a1:2::/64"}
    runtime = runtime_for(tmp_path, spaced_lab())
    record, before = approved(runtime, ask(ADDRESS6, "netops-a3s-b", "update", changes))
    undone(runtime, record, before)
    runtime = runtime_for(tmp_path / "active", spaced_lab(status="enable"))
    preview = refused(runtime, ask(ADDRESS6, "netops-a3s-b", "update", changes), "fortios_policy_impact_required")
    assert SPACED_POLICY_ID in " ".join(preview["reasons"]), preview
    record, before = approved(runtime, ask(ADDRESS6, "netops-a3s-b", "update", changes,
                                           endpoint_impact="netops-a3s-b"))
    undone(runtime, record, before)
    runtime = runtime_for(tmp_path / "protected", spaced_lab())
    lab_device = runtime.config.devices["lab"]
    runtime.config = replace(runtime.config, devices={"lab": replace(lab_device, protected={
        **lab_device.protected, fortios.POLICY_TABLE: [SPACED_POLICY_ID]})})
    preview = refused(runtime, ask(ADDRESS6, "netops-a3s-b", "update", changes))
    assert "protected firewall policies %s" % SPACED_POLICY_ID in " ".join(preview["reasons"]), preview


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_ipv6_group_with_a_member_name_containing_spaces_can_be_changed_and_undone(runtime_for, tmp_path, operation):
    runtime = runtime_for(tmp_path, spaced_lab())
    if operation == "create":
        key = "netops-a3s-new"
        changes = {"member": ["netops a3s a", "netops-a3s-b"]}
    else:
        key = "netops-a3s-detached"
        approved(runtime, ask(GROUP6, key, "create", {"member": ["netops a3s a", "netops-a3s-b"]}))
        changes = {"member": ["netops-a3s-b"]} if operation == "update" else {}
    record, before = approved(runtime, ask(GROUP6, key, operation, changes))
    if operation == "delete":
        recreated(runtime, record, before)
    else:
        undone(runtime, record, before)


def test_an_address_held_through_groups_with_a_space_is_not_deleted(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, spaced_lab())
    preview = refused(runtime, ask(ADDRESS6, "netops-a3s-b", "delete", {}), "fortios_object_referenced")
    assert "netops-a3s-b" in " ".join(preview["reasons"]), preview

@pytest.mark.parametrize("name", ["show-firewall-addrgrp6-member-space.txt",
                                  "show-full-configuration-firewall-addrgrp6-member-space.txt"])
def test_ipv6_group_member_names_with_a_space_are_read_like_ipv4(name):
    # FortiOS 8.0.2 quotes each addrgrp6 member; a member name with a space is one member, as for firewall addrgrp
    text = (FIXTURES / name).read_text(encoding="utf-8")
    expected = '"netops net6 a" netops-net6-b'
    # derived: the header of a whole configuration, which the single show answer does not carry
    header = "#config-version=FGT80F-8.0.2-FW-build0251-260928:opmode=1:vdom=0:user=netops-rw\n"
    snapshot = fortios.load(header + text, "8.0.2 build0251", requests=plugin_host.host().request)
    state, unsupported = snapshot.entry_state(snapshot.entries(GROUP6)["netops-grp6-space"], lists=("member",))
    assert unsupported == [] and state["member"] == expected
    ipv4 = fortios.load(header + text.replace("addrgrp6", "addrgrp"), "8.0.2 build0251",
               requests=plugin_host.host().request)
    v4 = ipv4.entry_state(ipv4.entries(fortios.GROUP_TABLE)["netops-grp6-space"], lists=("member",))
    assert v4 == (state, unsupported)
    assert fortios.shown_object(text, GROUP6, "netops-grp6-space", requests=plugin_host.host().request)["member"] == expected
    profile = profiles.load_profiles()[("fortios", GROUP6)]
    assert engine.normalize(profile, {"member": expected}) == ({"member": expected}, [])
    # derived: the two members as the address6 objects they were created as, so the members resolve one by one
    members = ("config firewall address6\n    edit \"netops net6 a\"\n        set ip6 2001:db8:a3:24::/64\n    next\n"
               "    edit \"netops-net6-b\"\n        set ip6 2001:db8:a3:25::/64\n    next\nend\n")
    snapshot = fortios.load(header + members + text, "8.0.2 build0251", requests=plugin_host.host().request)
    state = {"member": expected}
    assert fortios_tab_ipv6.addrgrp6_prechecks(
        snapshot, profile, "update", "netops-grp6-space", state, state, {}, None, False) == []


# ------------------------------------------------------------------------------------------- router static6: variants

SDWAN = ["config system sdwan", "    set status enable", "    config zone", '        edit "virtual-wan-link"',
         "        next", "    end", "    config members", "        edit 1", '            set interface "wan1"',
         '            set zone "virtual-wan-link"', "        next", "    end", "end"]


@pytest.mark.parametrize(("changes", "code"), [
    ({"dst": "::/0", "device": "port1", "gateway": "2001:db8:a3::1"}, "fortios_route6_protected"),  # another device
    ({"dst": "0::/0", "device": "port1", "gateway": "2001:db8:a3::1"}, "fortios_route6_protected"),  # other spelling
    ({"device": "port1", "gateway": "2001:db8:a3::1"}, None),  # dst omitted: the request validation needs dst
])
def test_a_new_ipv6_default_route_in_any_spelling_is_refused(runtime_for, tmp_path, changes, code):
    preview = refused(runtime_for(tmp_path, lab()), ask(ROUTE6, "64", "create", changes), code)
    assert code is not None or preview["reasons"] == ["create needs dst"], preview


def test_an_ipv6_route_moved_to_the_default_destination_is_refused(runtime_for, tmp_path):
    runtime = runtime_for(tmp_path, lab())
    record, _before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    refused(runtime, ask(ROUTE6, "63", "update", {"dst": "::/0"}), "fortios_route6_protected")


def test_an_ipv6_default_route_through_another_device_is_never_changed(runtime_for, tmp_path):
    device = lab()
    device.tables[ROUTE6].objects["2"] = {"attrs": {"gateway": "2001:db8:a3::1", "device": "port1", "distance": "50"},
                                          "children": {}}
    runtime = runtime_for(tmp_path, device)
    refused(runtime, ask(ROUTE6, "2", "update", {"comment": "x"}), "fortios_route6_protected")
    refused(runtime, ask(ROUTE6, "2", "update", {"status": "disable"}), "fortios_route6_protected")
    # the second default route does not refuse the other routes either
    record, before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    undone(runtime, record, before)


def test_an_ipv6_route_into_an_extra_prefix_of_the_protected_interface_is_refused(runtime_for, tmp_path):
    device = lab()
    device.wan1_extra = ("2001:db8:a3e::1/64",)
    runtime = runtime_for(tmp_path, device)
    refused(runtime, ask(ROUTE6, "64", "create", dict(BLACKHOLE, dst="2001:db8:a3e::/48")), "fortios_route6_protected")
    record, before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    undone(runtime, record, before)


def test_an_ipv6_route_through_a_vlan_on_the_protected_interface_is_refused(runtime_for, tmp_path):
    device = lab()
    device.interface_lines = {"wan1v30": ['set vdom "root"', 'set interface "wan1"', "set vlanid 30"]}
    runtime = runtime_for(tmp_path, device)
    preview = refused(runtime, ask(ROUTE6, "64", "create", {"dst": "2001:db8:a7::/48", "device": "wan1v30"}),
                      "fortios_route6_protected")
    assert "leaves through wan1v30 on the management path" in " ".join(preview["reasons"]), preview


def test_an_ipv6_route_to_a_named_address_through_the_management_path_refuses_overlaps(runtime_for, tmp_path):
    """A route through wan1 whose destination is a firewall address6 (dstaddr,
    dst omitted) is no default route (fortios_tab_ipv6.route6_prechecks): its destination is the prefix of that address,
    so a more specific route into it is refused and a route beside it is planned. A destination Admin cannot resolve
    (an unknown name, an address6 that is no prefix) refuses every route change (fail-closed)."""
    device = lab()
    # FortiOS takes an address as the destination of a static route only with allow-routing enable
    device.tables[ADDRESS6].objects["netops-a3-mgmt6"] = {
        "attrs": {"uuid": "00000000-0000-4000-8000-00005e005310", "ip6": "2001:db8:a8::/48", "allow-routing": "enable"},
        "children": {}}
    device.tables[ROUTE6].objects["4"] = {"attrs": {"gateway": WAN1_GATEWAY, "device": "wan1",
                                                    "dstaddr": "netops-a3-mgmt6"}, "children": {}}
    runtime = runtime_for(tmp_path, device)
    preview = refused(runtime, ask(ROUTE6, "64", "create", dict(BLACKHOLE, dst="2001:db8:a8:1::/64")),
                      "fortios_route6_protected")
    assert ("the IPv6 destination 2001:db8:a8:1::/64 overlaps a route through a protected interface"
            in preview["reasons"]), preview
    record, before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    undone(runtime, record, before)
    for name, attrs in (("netops-a3-unknown6", None),
                        ("netops-a3-range6", {"uuid": "00000000-0000-4000-8000-00005e005311", "type": "iprange",
                                              "start-ip": "2001:db8:a9::1", "end-ip": "2001:db8:a9::9",
                                              "allow-routing": "enable"})):
        current = runtime.lab.device
        if attrs is not None:
            current.tables[ADDRESS6].objects[name] = {"attrs": attrs, "children": {}}
        current.tables[ROUTE6].objects["5"] = {"attrs": {"gateway": WAN1_GATEWAY, "device": "wan1", "dstaddr": name},
                                               "children": {}}
        runtime.lab.store(current)
        preview = refused(runtime, ask(ROUTE6, "63", "create", BLACKHOLE), "fortios_route6_protected")
        assert ("IPv6 route 5 leaves through the management path to a destination Admin cannot resolve"
                in preview["reasons"]), preview


def test_an_ipv6_route_through_an_sdwan_zone_of_the_management_path_refuses_overlaps(runtime_for, tmp_path):
    device = lab()
    device.snapshot_extra = list(SDWAN)
    device.tables[ROUTE6].objects["3"] = {"attrs": {"dst": "2001:db8:a5::/48", "sdwan-zone": "virtual-wan-link"},
                                          "children": {}}
    runtime = runtime_for(tmp_path, device)
    refused(runtime, ask(ROUTE6, "64", "create", dict(BLACKHOLE, dst="2001:db8:a5:1::/64")), "fortios_route6_protected")
    record, before = approved(runtime, ask(ROUTE6, "63", "create", BLACKHOLE))
    undone(runtime, record, before)


@pytest.mark.parametrize("op", ["update", "delete"])
def test_af16_unknown_local_in_attribute_is_refused_even_without_visible_reference(runtime_for, tmp_path, op):
    device = local_in(management_group(lab()), "all", intf="any",
                      extra=('        set srcaddr-negate enable',))
    device.tables[GROUP6].objects.clear()
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    refused(runtime, ask(table, key, op, changes if op == "update" else {}), UNSUPPORTED_LOCAL_IN)


@pytest.mark.parametrize("zone_config", [
    ('config system zone', '    edit "host01"', '    next', 'end'),
    ('config system sdwan', '    config zone', '        edit "host01"', '        next', '    end', 'end'),
])
def test_af16_local_in_zone_requires_readable_members(runtime_for, tmp_path, zone_config):
    device = local_in(management_group(lab()), "sprava-v6", intf="host01")
    device.snapshot_extra.extend(zone_config)
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    refused(runtime, ask(table, key, "update", changes), PROTECTED_LOCAL_IN)


@pytest.mark.parametrize("table_name", ["firewall local-in-policy6", GROUP6])
def test_omitted_empty_reference_table_allows_apply_and_undo(runtime_for, tmp_path, table_name):
    device = management_group(lab())
    device.show_local_in6 = table_name != "firewall local-in-policy6"
    if table_name == GROUP6:
        local_in(device, "all")
        device.tables[GROUP6].objects.clear()
        device.tables[GROUP6].print_empty = False
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    record, before = approved(runtime, ask(table, key, "update", changes))
    undone(runtime, record, before)


def test_af16_malformed_intermediate_group_is_refused(runtime_for, tmp_path):
    device = local_in(management_group(lab(), nested=True), "sprava-v6", intf="wan1")
    device.tables[GROUP6].objects["sprava-v6-inner"]["attrs"]["member "] = '"jini-v6"'
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    refused(runtime, ask(table, key, "update", changes), UNSUPPORTED_LOCAL_IN)



def test_af16_local_in_reference_survives_a_group_cycle_and_escaped_quote(runtime_for, tmp_path):
    device = management_group(lab(), nested=True)
    outer = 'sprava "v6"'
    inner = device.tables[GROUP6].objects["sprava-v6-inner"]["attrs"]
    inner["member"] = group_members_text(["spravci-v6", outer])
    device.tables[GROUP6].objects[outer] = {
        "attrs": {"uuid": device._uuid(), "member": group_members_text(["sprava-v6"])}, "children": {}
    }
    runtime = runtime_for(tmp_path, local_in(device, outer, intf="wan1", attribute="dstaddr"))
    table, key, changes = LOCAL_IN_UPDATES[0]
    refused(runtime, ask(table, key, "update", changes, endpoint_impact=key), PROTECTED_LOCAL_IN)


@pytest.mark.parametrize("reverse", [False, True])
def test_af16_local_in_checks_every_policy_and_rechecks_after_preview(runtime_for, tmp_path, reverse):
    device = local_in(management_group(lab()), "sprava-v6", status="enable")
    runtime = runtime_for(tmp_path, device)
    table, key, changes = LOCAL_IN_UPDATES[0]
    req = ask(table, key, "update", changes, endpoint_impact=key)
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    lines = device.snapshot_extra
    benign = lines[1:-1]
    protected = [line.replace('"host01"', '"wan1"') for line in benign]
    protected[0] = "    edit 9999"
    lines[1:-1] = protected + benign if reverse else benign + protected
    runtime.lab.store(device)
    before = written(runtime)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == [PROTECTED_LOCAL_IN]
    assert written(runtime) == before
