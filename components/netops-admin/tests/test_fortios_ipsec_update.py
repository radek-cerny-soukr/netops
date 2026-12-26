"""FortiOS IPsec update: the proposals, PFS and DH groups of an existing IPv4 Phase 2 selector, and the proposals and DH
groups of a Phase 1 gateway without Phase 2, with the timed safeguard of each build.

Every operation runs the real path: execute (preview, apply, undo) -> engine -> the production access.DeviceAccess
over the OpenSSH test client (fortinet_ssh_fixture) -> the simulated device (fake_fortios_ipsec, seeded with the
objects captured on FortiGate-60F 7.6.9 build3752; on FortiOS 8.0.3 build0253 the webhook safeguard returns a change
with a REST PUT of the earlier values, which the simulator applies like the device: only the attributes of the body).
"""
from __future__ import annotations

from netops_core import api as plugin_api
from netops_admin import plugin_host
import json
from dataclasses import replace

import pytest
from fake_fortios_ipsec import (GATEWAY, PHASE1, PHASE2, SELECTOR, FakeFortiOSIPsec, FakeFortiOSIPsecWebhook,
                                captured, fixture)
from test_af34_secrets import keyed_enrollment, vault_for
from test_execute import request, steps
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import access, execute
from netops_core.plugins.ft.plan import fortios
from netops_admin.errors import Rejected

SHOW_SELECTOR = 'show %s "%s"' % (PHASE2, SELECTOR)
SHOW_GATEWAY = 'show %s "%s"' % (PHASE1, GATEWAY)
NUMBERS = iter(range(1, 10000))


def ask(table, key, op, changes, **extra):
    return request(table=table, key=key, op=op, changes=changes, request_id="ipsec-update-%04d" % next(NUMBERS),
                   reason="IPsec update test", user_request="the operator asked for it", **extra)


def selector(changes, **extra):
    extra.setdefault("endpoint_impact", SELECTOR)
    if extra["endpoint_impact"] is None:
        del extra["endpoint_impact"]
    return ask(PHASE2, SELECTOR, "update", changes, **extra)


@pytest.fixture
def ipsec_lab(runtime_for, tmp_path, monkeypatch):  # noqa: F811
    def make(device, protected=None, path=None, entries=None):
        runtime = runtime_for(path or tmp_path, device)
        current = runtime.config.devices["lab"]
        runtime.config = replace(runtime.config, devices={"lab": replace(
            current, opt_in=(*current.opt_in, PHASE2), protected=protected or current.protected)})
        runtime.vault = dict(entries or {})
        vault_for(monkeypatch, device, runtime.vault)
        made = []

        def factory(configured):
            item = access.DeviceAccess(configured)
            made.append(item)
            return item

        runtime.access_factory = execute._keyed(factory, runtime.store)
        runtime.accesses = made
        keyed_enrollment(runtime)
        return runtime
    return make


def attrs(runtime, table=PHASE2, key=SELECTOR):
    """The attributes of the object as show prints them (FortiOS omits a value at its default)."""
    device = runtime.lab.device
    defaults = device.tables[table].defaults
    return {name: value for name, value in device.tables[table].objects[key]["attrs"].items()
            if defaults.get(name) != value}


def approve(runtime, req):
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "ready", preview
    with pytest.raises(Rejected):
        execute.apply(runtime, "lab", req)
    return preview, execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])


def undone(runtime, record):
    back = execute.preview_undo(runtime, record["change_id"], "return the selector", issue=True)
    assert back["result"] == "ready", back
    return back, execute.undo(runtime, record["change_id"], "return the selector", back["plan_sha256"])


def body(lines):
    return [line.strip() for line in lines if line.strip().startswith(("set ", "unset "))]


def stored(tmp_path):
    return "".join(path.read_text(errors="replace") for path in sorted(tmp_path.rglob("*"))
                   if path.is_file() and path.name != "device")


# ------------------------------------------------------------------------------------------- FortiOS 7.6.9


def test_update_of_proposals_and_dh_groups_keeps_parent_and_subnets_and_returns_by_undo(ipsec_lab):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed())
    before = attrs(runtime)
    preview, record = approve(runtime, selector({"proposal": "aes256-sha256 aes128-sha256", "dhgrp": "14 21"}))
    assert body(preview["commands"]) == ["set proposal aes256-sha256 aes128-sha256", "set dhgrp 14 21"]
    assert body(record["plan"]["inverse"]) == ["set proposal aes256-sha256", "set dhgrp 14"]
    assert record["result"] == "confirmed", steps(record)
    after = attrs(runtime)
    assert (after["proposal"], after["dhgrp"]) == ("aes256-sha256 aes128-sha256", "14 21")
    assert {name: after[name] for name in ("phase1name", "src-subnet", "dst-subnet", "auto-negotiate")} == \
        {name: before[name] for name in ("phase1name", "src-subnet", "dst-subnet", "auto-negotiate")}
    # the IPsec update has live Admin evidence on FortiGate-60F 7.6.9 build3752 and FortiGate-VM 8.0.3 build0253
    # (live_admin_builds.operation_versions)
    assert record["plan"]["firmware_support"]["status"] == "tested"
    assert record["plan"]["firmware_support"]["tested_versions"] == ["7.6.9 build3752", "8.0.3 build0253"]
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert attrs(runtime) == before and not runtime.lab.device.stitches


@pytest.mark.parametrize("changes,commands,inverse,shown", [
    # PFS off: the DH groups vanish from show and the inverse writes them back after PFS
    ({"pfs": "disable"}, ["set pfs disable"], ["set pfs enable", "set dhgrp 14"], {"pfs": "disable"}),
    # PFS stays on, the DH groups change
    ({"dhgrp": "21"}, ["set dhgrp 21"], ["set dhgrp 14"], {"dhgrp": "21"}),
    # proposals and PFS off together
    ({"proposal": "aes128-sha256", "pfs": "disable"}, ["set pfs disable", "set proposal aes128-sha256"],
     ["set pfs enable", "set proposal aes256-sha256", "set dhgrp 14"], {"pfs": "disable", "proposal": "aes128-sha256"}),
])
def test_pfs_and_dh_transitions_replay_with_their_inverse(ipsec_lab, changes, commands, inverse, shown):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed())
    before = attrs(runtime)
    preview, record = approve(runtime, selector(changes))
    assert body(preview["commands"]) == commands and body(record["plan"]["inverse"]) == inverse
    assert record["result"] == "confirmed", steps(record)
    text = runtime.lab.device.check_query(SHOW_SELECTOR)
    for name, value in shown.items():
        assert "set %s %s" % (name, value) in text
    if shown.get("pfs") == "disable":
        assert "set dhgrp" not in text
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert attrs(runtime) == before


def test_enabling_pfs_needs_the_dh_groups_and_dh_groups_need_pfs(ipsec_lab):
    device = FakeFortiOSIPsec().seed()
    device.tables[PHASE2].objects[SELECTOR]["attrs"].update(pfs="disable")
    runtime = ipsec_lab(device)
    for changes in ({"pfs": "enable"}, {"dhgrp": "21"}, {"dhgrp": None}):
        refused = execute.preview(runtime, "lab", selector(changes))
        assert refused["result"] == "rejected" and refused["reason_codes"] == ["fortios_ipsec_target_invalid"], refused
    preview, record = approve(runtime, selector({"pfs": "enable", "dhgrp": "21"}))
    assert body(preview["commands"]) == ["set pfs enable", "set dhgrp 21"]
    assert body(record["plan"]["inverse"]) == ["set pfs disable"]
    assert record["result"] == "confirmed", steps(record)
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert "set dhgrp" not in runtime.lab.device.check_query(SHOW_SELECTOR)


@pytest.mark.parametrize("changes,extra,code", [
    ({"dhgrp": "21"}, {"endpoint_impact": None}, "fortios_ipsec_impact_required"),
    pytest.param({"src-subnet": "192.0.2.0 255.255.255.0"}, {}, "attribute_unsupported",
                 id="changes1-extra1-unspecified_refusal"),
    pytest.param({"phase1name": "host02"}, {}, "attribute_unsupported",
                 id="changes2-extra2-unspecified_refusal"),
    pytest.param({"auto-negotiate": "disable"}, {}, "attribute_unsupported",
                 id="changes3-extra3-unspecified_refusal"),
])
def test_only_proposals_pfs_and_dh_groups_change_with_the_impact_named(ipsec_lab, changes, extra, code):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed())
    refused = execute.preview(runtime, "lab", selector(changes, **extra))
    assert refused["result"] == "rejected" and refused["reason_codes"] == [code], refused
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("protected", [{"system interface": ["wan1"], "interface": [SELECTOR]},
                                       {"system interface": ["wan1", GATEWAY]}])
def test_a_protected_selector_or_tunnel_interface_is_refused(ipsec_lab, protected):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed(), protected=protected)
    refused = execute.preview(runtime, "lab", selector({"dhgrp": "21"}))
    assert refused["reason_codes"] == ["fortios_ipsec_protected"], refused


def test_a_missing_selector_and_a_foreign_selector_shape_are_refused(ipsec_lab, tmp_path):
    device = FakeFortiOSIPsec().seed()
    missing = execute.preview(ipsec_lab(device, path=tmp_path / "missing"), "lab", ask(PHASE2, "netops-absent", "update", {"dhgrp": "21"},
                                                            endpoint_impact="netops-absent"))
    assert missing["result"] == "rejected", missing
    # a selector of the 8.0.3 capture holds addke1, which the IPv4 selector profile does not manage
    device.tables[PHASE2].objects[SELECTOR]["attrs"]["addke1"] = captured(
        "phase2-show-8.0.3.txt", PHASE2, "host03")["addke1"]
    runtime = ipsec_lab(device, path=tmp_path / "foreign")
    foreign = execute.preview(runtime, "lab", selector({"dhgrp": "21"}))
    assert foreign["result"] == "rejected" and "addke1" in " ".join(foreign["reasons"]), foreign


def test_a_selector_changed_after_the_preview_is_refused_before_any_write(ipsec_lab):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed())
    req = selector({"dhgrp": "21"})
    preview = execute.preview(runtime, "lab", req)
    device = runtime.lab.device
    device.tables[PHASE2].objects[SELECTOR]["attrs"]["proposal"] = "aes128-sha256"
    runtime.lab.store(device)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == ["plan_changed"]
    assert attrs(runtime)["proposal"] == "aes128-sha256" and not runtime.lab.device.stitches


@pytest.mark.parametrize("webhook", [False, True])
def test_a_selector_changed_after_the_safeguard_is_not_written_over(ipsec_lab, webhook):
    device = (FakeFortiOSIPsecWebhook if webhook else FakeFortiOSIPsec)().seed()
    device.foreign_change = {"proposal": "aes128-sha256"}
    runtime = ipsec_lab(device)
    _preview, record = approve(runtime, selector({"dhgrp": "21"}))
    assert record["result"] == "rejected" and record["reason_codes"] == ["plan_changed"], record
    assert "change_not_written" in steps(record) and "change_start" not in steps(record)
    current = attrs(runtime)
    assert (current["proposal"], current["dhgrp"]) == ("aes128-sha256", "14")
    leftovers = [*runtime.lab.device.stitches, *getattr(runtime.lab.device, "api_users", {})]
    assert not leftovers
    if webhook:
        assert "safeguard_token_revoked" in steps(record)


def test_an_unreadable_clock_after_the_removal_leaves_a_refused_selector_update_unknown(ipsec_lab, monkeypatch):
    # nothing is written when the selector changed; the clock is read only after the verified removal of the
    # unused safeguard, and when it cannot be read the timed inverse may have fired before the removal
    from netops_admin import plugin_host
    exec_fortios = plugin_host.native("admin.exec_fortios")
    batch = plugin_host.native("admin.batch")
    device = FakeFortiOSIPsec().seed()
    device.foreign_change = {"proposal": "aes128-sha256"}
    runtime = ipsec_lab(device)
    stopping = []
    stop, clock = batch.stop_ipsec_before_write, exec_fortios.clock

    def stop_before_write(*args, **kwargs):
        stopping.append(True)
        return stop(*args, **kwargs)

    def unreadable_after_the_stop(connection):
        if stopping:
            raise OSError("synthetic unreadable clock")
        return clock(connection)

    monkeypatch.setattr(batch, "stop_ipsec_before_write", stop_before_write)
    monkeypatch.setattr(exec_fortios, "clock", unreadable_after_the_stop)
    _preview, record = approve(runtime, selector({"dhgrp": "21"}))
    assert stopping and record["result"] == "unknown", steps(record)
    assert record["reason"] == "the timed inverse may have run before the safeguard was removed", record
    assert "safeguard_removed" in steps(record) and "change_start" not in steps(record)
    current = attrs(runtime)
    assert (current["proposal"], current["dhgrp"]) == ("aes128-sha256", "14") and not runtime.lab.device.stitches


def test_an_unverifiable_readback_returns_the_selector_at_expiry(ipsec_lab):
    device = FakeFortiOSIPsec().seed()
    device.check_after_write[SHOW_SELECTOR] = "Command fail. Return code -1\n"
    runtime = ipsec_lab(device)
    before = attrs(runtime)
    _preview, record = approve(runtime, selector({"proposal": "aes128-sha256"}))
    assert record["result"] in ("reverted", "unknown"), steps(record)
    assert attrs(runtime) == before and not runtime.lab.device.stitches


# ------------------------------------------------------------------------------------------- FortiOS 8.0.3 webhook


def installed_request(device):
    """The REST request of the webhook action the device held (method, path, body) while the safeguard existed."""
    blocks = [block for block in device.applied_blocks if block and block[0] == "config system automation-action"
              and "set action-type webhook" in [line.strip() for line in block]]
    lines = [line.strip() for line in blocks[-1]]
    method = next(line.split()[2] for line in lines if line.startswith("set method "))
    uri = next(line.split(" ", 2)[2].strip('"') for line in lines if line.startswith("set uri "))
    raw = next((line.split(" ", 2)[2] for line in lines if line.startswith("set http-body ")), '""')
    text = json.loads(raw)
    return method, uri.split("/", 1)[1], json.loads(text) if text else None


def test_phase2_update_on_8_0_3_installs_a_rest_put_of_the_earlier_values_and_revokes_the_token(ipsec_lab, tmp_path):
    runtime = ipsec_lab(FakeFortiOSIPsecWebhook().seed())
    before = attrs(runtime)
    preview, record = approve(runtime, selector({"proposal": "aes256-sha256 aes128-sha256", "pfs": "disable"}))
    assert record["result"] == "confirmed", steps(record)
    # measured live on FortiGate-VM 8.0.3 build0253 (G2.5 live N6): tested on the measured builds
    assert record["plan"]["firmware_support"]["status"] == "tested"
    assert record["plan"]["firmware_support"]["tested_versions"] == ["7.6.9 build3752", "8.0.3 build0253"]
    device = runtime.lab.device
    assert installed_request(device) == ("put", "api/v2/cmdb/vpn.ipsec/phase2-interface/host01",
                                         {"dhgrp": "14", "pfs": "enable", "proposal": "aes256-sha256"})
    names = steps(record)
    assert names.index("safeguard_log_access_verified") < names.index("safeguard_install")
    assert names.index("safeguard_token_revoked") > names.index("change_applied")
    assert not device.api_users and not device.accprofiles and not device.webhooks and device.calls == []
    assert "set vpngrp read-write" in [line.strip() for block in device.applied_blocks for line in block]
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert installed_request(runtime.lab.device)[2] == {"pfs": "disable", "proposal": "aes256-sha256 aes128-sha256"}
    assert attrs(runtime) == before
    text = stored(tmp_path) + json.dumps([preview, record, returned], default=repr)
    assert runtime.lab.device.issued and not any(token in text for token in runtime.lab.device.issued)


def test_firing_on_8_0_3_returns_the_selector_by_rest_put(ipsec_lab, timed_return):
    device = FakeFortiOSIPsecWebhook().seed()
    device.check_after_write[SHOW_SELECTOR] = device.check_query(SHOW_SELECTOR)  # the check account sees no change
    runtime = ipsec_lab(device)
    before = attrs(runtime)
    _preview, record = approve(runtime, selector({"dhgrp": "21"}))
    assert record["result"] == "reverted", steps(record)
    current = runtime.lab.device
    assert current.calls == [("put", "api/v2/cmdb/vpn.ipsec/phase2-interface/host01", 200)]
    assert current.rest_bodies == [{"dhgrp": "14"}] and attrs(runtime) == before
    assert "safeguard_token_revoked" in steps(record) and not current.api_users


def test_a_selector_without_dh_groups_has_no_rest_inverse_on_8_0_3_but_on_7_6_9(ipsec_lab, tmp_path):
    for kind, expected in ((FakeFortiOSIPsecWebhook, "rejected"), (FakeFortiOSIPsec, "ready")):
        device = kind().seed()
        del device.tables[PHASE2].objects[SELECTOR]["attrs"]["dhgrp"]
        preview = execute.preview(ipsec_lab(device, path=tmp_path / expected), "lab", selector({"dhgrp": "21"}))
        assert preview["result"] == expected, preview
        if expected == "rejected":
            assert preview["reason_codes"] == ["safeguard_no_rest_inverse"]


def test_an_enabled_log_export_refuses_the_rest_safeguard_before_any_write(ipsec_lab, tmp_path):
    device = FakeFortiOSIPsecWebhook().seed()
    device.snapshot_extra = fixture("log-fortianalyzer-8.0.3.txt").splitlines()
    runtime = ipsec_lab(device, path=tmp_path / "webhook")
    req = selector({"dhgrp": "21"})
    preview = execute.preview(runtime, "lab", req)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_safeguard_log_exposed"], preview
    assert "log fortianalyzer setting" in " ".join(preview["reasons"])
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "lab", req, expected_plan_sha256="0" * 64)
    assert caught.value.reason_codes == ["fortios_safeguard_log_exposed"]
    current = runtime.lab.device
    assert not current.api_users and not current.webhooks and attrs(runtime)["dhgrp"] == "14"
    # the cli-script safeguard of 7.6 has no token: the same export does not refuse it
    device = FakeFortiOSIPsec().seed()
    device.snapshot_extra = fixture("log-fortianalyzer-8.0.3.txt").splitlines()
    assert execute.preview(ipsec_lab(device, path=tmp_path / "cli"), "lab", selector({"dhgrp": "21"}))["result"] == "ready"


def test_the_log_readers_of_the_8_0_3_capture_are_named():
    header = "#config-version=FGT80F-8.0.3-FW-build0253-251125:opmode=0:vdom=0:user=ai-login\n"
    text = header + fixture("log-readers-8.0.3.txt") + fixture("log-syslogd-8.0.3.txt")
    reasons = fortios.safeguard_log_exposure(fortios.Snapshot(text, requests=plugin_host.host().request))
    named = sorted(reason.split()[1] if reason.startswith("administrator") else reason.split()[3]
                   for reason in reasons)
    assert named == sorted(["netops-ro", "netops-test-ro", "netops-test-rw", "netops-test-ro-sa",
                            "netops-test-api-ro", "demo-delta-ban"]), reasons
    assert not any(name in " ".join(reasons) for name in ('"admin"', "ai-login", "netops-test-sa", "user01"))
    assert fortios.safeguard_log_exposure(fortios.Snapshot(header + fixture("log-fortianalyzer-8.0.3.txt"),
                                              requests=plugin_host.host().request)) == [
        "log fortianalyzer setting sends the event log off the device (status enable)"]


def gateway_device(webhook):
    device = (FakeFortiOSIPsecWebhook if webhook else FakeFortiOSIPsec)().seed()
    del device.tables[PHASE2].objects[SELECTOR]  # a gateway without Phase 2, as the live measurement uses
    return device


@pytest.mark.parametrize("webhook", [False, True])
def test_phase1_update_of_proposals_and_dh_keeps_the_psk_and_returns_by_undo(ipsec_lab, tmp_path, webhook):
    runtime = ipsec_lab(gateway_device(webhook))
    before = attrs(runtime, PHASE1, GATEWAY)
    req = ask(PHASE1, GATEWAY, "update", {"proposal": "aes256-sha256 aes128-sha256", "dhgrp": "14 21"})
    preview, record = approve(runtime, req)
    assert body(preview["commands"]) == ["set proposal aes256-sha256 aes128-sha256", "set dhgrp 14 21"]
    assert record["result"] == "confirmed", steps(record)
    # tested on the measured builds 7.6.9 build3752 and 8.0.3 build0253 (live_admin_builds.operation_versions)
    assert record["plan"]["firmware_support"]["status"] == "tested"
    after = attrs(runtime, PHASE1, GATEWAY)
    assert after["psksecret"] == before["psksecret"] and after["proposal"] == "aes256-sha256 aes128-sha256"
    if webhook:
        assert installed_request(runtime.lab.device) == (
            "put", "api/v2/cmdb/vpn.ipsec/phase1-interface/host01", {"dhgrp": "14", "proposal": "aes256-sha256"})
        assert "safeguard_token_revoked" in steps(record)
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert attrs(runtime, PHASE1, GATEWAY) == before
    assert "psksecret" not in json.dumps([record["plan"]["commands"], record["plan"]["inverse"]])


def test_firing_on_8_0_3_returns_the_gateway_and_keeps_its_psk(ipsec_lab, timed_return):
    device = gateway_device(True)
    device.check_after_write[SHOW_GATEWAY] = device.check_query(SHOW_GATEWAY)  # the check account sees no change
    runtime = ipsec_lab(device)
    before = attrs(runtime, PHASE1, GATEWAY)
    _preview, record = approve(runtime, ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert record["result"] == "reverted", steps(record)
    current = runtime.lab.device
    assert current.calls == [("put", "api/v2/cmdb/vpn.ipsec/phase1-interface/host01", 200)]
    assert current.rest_bodies == [{"dhgrp": "14"}] and attrs(runtime, PHASE1, GATEWAY) == before


def test_a_failed_change_on_8_0_3_is_returned_at_once_and_keeps_the_psk(ipsec_lab):
    device = gateway_device(True)
    device.check_after_write[SHOW_GATEWAY] = device.check_query(SHOW_GATEWAY)  # the check account sees no change
    runtime = ipsec_lab(device)
    before = attrs(runtime, PHASE1, GATEWAY)
    _preview, record = approve(runtime, ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert record["result"] == "reverted" and "revert_now_done" in steps(record), steps(record)
    assert runtime.lab.device.calls == [] and attrs(runtime, PHASE1, GATEWAY) == before


def test_phase1_create_stays_refused_and_a_referenced_gateway_is_not_updated_on_8_0_3(ipsec_lab):
    runtime = ipsec_lab(FakeFortiOSIPsecWebhook().seed(), entries={"VPN_PSK": "fixture-psk-create-value"})
    create = execute.preview(runtime, "lab", ask(PHASE1, "netops-new", "create", {
        "interface": "port2", "ike-version": "2", "remote-gw": "203.0.113.10", "proposal": "aes256-sha256",
        "dhgrp": "14", "psksecret-ref": "VPN_PSK"}))
    assert create["result"] == "rejected" and create["reason_codes"] == ["safeguard_no_rest_inverse"], create
    referenced = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert referenced["result"] == "rejected" and "reference" in " ".join(referenced["reasons"]), referenced
    assert not runtime.lab.device.applied_blocks


# ------------------------------------------------------------------------------------------- r2: review findings


@pytest.mark.parametrize("webhook", [False, True])
@pytest.mark.parametrize("changes", [{"comments": "port-desc-09"}, {"comments": None},
                                     {"dhgrp": "21", "comments": "port-desc-09"}])
def test_phase1_update_refuses_comments_and_every_attribute_but_proposals_and_dh(ipsec_lab, webhook, changes):
    runtime = ipsec_lab(gateway_device(webhook))
    refused = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", changes))
    assert refused["result"] == "rejected" and "comments" in " ".join(refused["reasons"]), refused
    # a specific code, not unspecified_refusal (live 8.0.3 build0253, G2.5 live N2)
    assert refused["reason_codes"] == ["fortios_ipsec_target_invalid"], refused
    assert not runtime.lab.device.applied_blocks and not runtime.lab.device.stitches


@pytest.mark.parametrize("webhook", [False, True])
def test_phase1_update_with_endpoint_impact_is_refused_with_a_specific_code(ipsec_lab, webhook):
    # an unreferenced gateway carries no traffic: endpoint_impact belongs to the Phase 2 selector only
    # (live 8.0.3 build0253 returned unspecified_refusal, G2.5 live N5)
    runtime = ipsec_lab(gateway_device(webhook))
    refused = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "14 21"},
                                                  endpoint_impact=GATEWAY))
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["fortios_ipsec_target_invalid"], refused
    assert "endpoint_impact" in " ".join(refused["reasons"]), refused
    assert not runtime.lab.device.applied_blocks and not runtime.lab.device.stitches
    accepted = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "14 21"}))
    assert accepted["result"] == "ready", accepted


def test_the_undo_of_a_phase1_comments_update_is_refused_too(ipsec_lab, monkeypatch):
    from netops_admin import plugin_host

    fortios_tab_vpn = plugin_host.native("admin.fortios_tab_vpn")
    runtime = ipsec_lab(gateway_device(False))
    # a record of a comments update written before the attributes were narrowed (the undo is built from the record)
    with monkeypatch.context() as earlier:
        earlier.setattr(fortios_tab_vpn, "UPDATE_ATTRIBUTES", frozenset({"proposal", "dhgrp", "comments"}))
        _preview, record = approve(runtime, ask(PHASE1, GATEWAY, "update", {"comments": "port-desc-09"}))
    assert record["result"] == "confirmed", steps(record)
    back = execute.preview_undo(runtime, record["change_id"], "return the gateway", issue=True)
    assert back["result"] == "rejected" and "comments" in " ".join(back["reasons"]), back
    assert back["reason_codes"] == ["fortios_ipsec_target_invalid"], back
    assert attrs(runtime, PHASE1, GATEWAY)["comments"] == "port-desc-09"


def test_the_phase1_render_and_its_rest_inverse_carry_only_proposals_and_dh():
    from netops_admin import profiles
    from netops_core.plugins.ft.plan import fortios_tab_vpn, fortios_tables

    profile = profiles.load_profiles()[("fortios", PHASE1)]
    render = fortios_tables.hooks(PHASE1).render
    for assign, remove in (({"comments": "port-desc-09"}, []), ({}, ["comments"]),
                           ({"proposal": "aes256-sha256", "interface": "port2"}, [])):
        with pytest.raises(plugin_api.Rejected):
            render(profile, "update", GATEWAY, assign, remove)
    inverse = render(profile, "update", GATEWAY, {"dhgrp": "14"}, [])
    assert body(inverse) == ["set dhgrp 14"]
    assert fortios.rest_inverse(profile, "update", GATEWAY, inverse, "192.0.2.1")
    with pytest.raises(plugin_api.Rejected):
        fortios_tab_vpn._prechecks(None, profile, "update", GATEWAY, {"comments": "a", "dhgrp": "14"},
                                   {"comments": "b", "dhgrp": "14"}, {}, None, True)
    # the REST inverse itself refuses a gateway body outside the two option lists
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios.rest_inverse(profile, "update", GATEWAY, ['        set comments "port-desc-01"'], "192.0.2.1")
    assert caught.value.reason_codes == ["safeguard_no_rest_inverse"]


HEADER_803 = "#config-version=FGT80F-8.0.3-FW-build0253-251125:opmode=0:vdom=%s:user=ai-login\n"


def exposure(text, vdom="0"):
    return fortios.safeguard_log_exposure_text(HEADER_803 % vdom + text, requests=plugin_host.host().request)


@pytest.mark.parametrize("section", ["log syslogd override-setting", "log syslogd4 override-setting",
                                     "log fortianalyzer override-setting", "log fortianalyzer3 override-setting",
                                     "log fortianalyzer-cloud override-setting", "log fortiguard override-setting"])
def test_an_export_enabled_in_a_vdom_override_setting_is_named(section):
    enabled = "config %s\n    set override enable\n    set status enable\nend\n" % section
    assert exposure(enabled) == ["%s sends the event log off the device (status enable)" % section]
    assert exposure("config %s\n    set status disable\nend\n" % section) == []


def test_vdom_override_switches_without_their_settings_and_multiple_vdoms_are_refused():
    reasons = exposure("config log setting\n    set faz-override enable\n    set syslog-override enable\nend\n")
    assert len(reasons) == 2 and all("override" in reason for reason in reasons), reasons
    # the override section is shown and disabled: verified
    assert exposure("config log setting\n    set faz-override enable\nend\n"
                    "config log fortianalyzer override-setting\n    set status disable\nend\n") == []
    for vdom in ("1", "3"):
        refused = exposure("config global\nend\nconfig vdom\n    edit root\n    next\nend\n", vdom)
        assert refused and "multiple VDOMs" in refused[0], refused


def test_an_export_set_in_the_vdom_refuses_the_rest_safeguard_before_any_write(ipsec_lab):
    device = FakeFortiOSIPsecWebhook().seed()
    device.snapshot_extra = ["config log syslogd override-setting", "    set override enable",
                             "    set status enable", '    set server "203.0.113.253"', "end"]
    runtime = ipsec_lab(device)
    preview = execute.preview(runtime, "lab", selector({"dhgrp": "21"}))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_safeguard_log_exposed"], preview
    assert "log syslogd override-setting" in " ".join(preview["reasons"])
    assert not runtime.lab.device.api_users and not runtime.lab.device.webhooks


def accounts(profile_lines, account='    edit "reader01"\n        set accprofile "reader"\n    next\n',
             table="system api-user"):
    return ('config system accprofile\n    edit "reader"\n%s    next\nend\nconfig %s\n%send\n'
            % ("".join("        %s\n" % line for line in profile_lines), table, account))


@pytest.mark.parametrize("profile_lines,reader", [
    # Conservatively assume sysgrp read may expose http-headers through show and REST cmdb.
    (["set sysgrp read"], "sysgrp read"),
    (["set sysgrp read-write"], "sysgrp read-write"),
    (["set secfabgrp read"], "secfabgrp read"),
    (["set sysgrp custom", "config sysgrp-permission", "    set cfg read", "end"], "cfg read"),
    (["set sysgrp custom", "config sysgrp-permission", "    set admin read", "end"], "admin read"),
    (["set sysgrp custom", "config sysgrp-permission", "    set newperm read", "end"], "newperm read"),
    (["set sysgrp custom"], "unreadable"),
    (["set sysgrp future-value"], "sysgrp future-value"),
    (["set loggrp read"], "loggrp read"),
])
def test_an_account_that_reads_the_automation_action_or_the_log_is_named(profile_lines, reader):
    reasons = exposure(accounts(profile_lines))
    assert len(reasons) == 1 and "REST API user reader01" in reasons[0] and reader in reasons[0], reasons


def test_accounts_that_read_neither_the_log_nor_the_automation_action_pass():
    for lines in ([], ["set sysgrp none", "set secfabgrp none", "set loggrp none", "set vpngrp read"],
                  ["set sysgrp custom", "config sysgrp-permission", "    set admin none", "    set cfg none",
                   "    set system-execute-ssh enable", "end"]):
        assert exposure(accounts(lines)) == [], lines
    super_admin = '    edit "full01"\n        set accprofile "super_admin"\n    next\n'
    assert exposure(accounts(["set sysgrp read"], super_admin, "system admin")) == []


def test_the_builtin_read_only_profile_and_a_remote_profile_are_refused():
    readonly = '    edit "audit01"\n        set accprofile "super_admin_readonly"\n    next\n'
    remote = ('    edit "radius01"\n        set remote-auth enable\n        set accprofile "super_admin"\n'
              '        set accprofile-override enable\n    next\n')
    for account, words in ((readonly, "access profile unreadable"), (remote, "accprofile-override")):
        reasons = exposure(accounts([], account, "system admin"))
        assert len(reasons) == 1 and words in reasons[0], reasons
    sso = '    edit "sso01"\n        set accprofile "reader"\n    next\n'
    assert "SSO administrator sso01" in exposure(accounts(["set sysgrp read"], sso, "system sso-admin"))[0]


def saml(*lines):
    return "config system saml\n%send\n" % "".join("    %s\n" % line for line in lines)


@pytest.mark.parametrize("lines,refused", [
    # administrator SAML SSO signs in administrators without an sso-admin entry with its default-profile
    (["set status enable", 'set default-profile "reader"'], "default-profile reader"),
    (["set status enable", 'set default-profile "super_admin_readonly"'], "default-profile super_admin_readonly"),
    (["set status enable"], "default-profile - (not shown)"),
    (["set status future-value", 'set default-profile "reader"'], "status future-value"),
    (["set status enable", 'set default-profile "super_admin"'], None),
    (["set status disable", 'set default-profile "reader"'], None),
    ([], None),
])
def test_an_enabled_admin_saml_sso_passes_only_with_the_super_admin_default_profile(lines, refused):
    reasons = exposure(accounts([]) + saml(*lines))
    if refused is None:
        assert reasons == [], reasons
    else:
        assert len(reasons) == 1 and "SAML SSO" in reasons[0] and refused in reasons[0], reasons


def test_an_admin_saml_sso_with_another_default_profile_refuses_the_rest_safeguard_before_any_write(ipsec_lab):
    device = gateway_device(True)
    device.snapshot_extra = saml("set status enable", 'set default-profile "prof_admin"').splitlines()
    runtime = ipsec_lab(device)
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_safeguard_log_exposed"], preview
    assert "default-profile prof_admin" in " ".join(preview["reasons"])
    assert not runtime.lab.device.api_users and not runtime.lab.device.webhooks


def test_a_config_reader_refuses_the_rest_safeguard_before_any_write(ipsec_lab):
    device = gateway_device(True)
    device.snapshot_extra = accounts(["set loggrp none", "set sysgrp read"]).splitlines()
    runtime = ipsec_lab(device)
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortios_safeguard_log_exposed"], preview
    assert "automation action (sysgrp read)" in " ".join(preview["reasons"])


OWN = "netops-g2-sel"  # a selector named apart from its Phase 1 (host01)


def own_selector(changes, **extra):
    extra.setdefault("endpoint_impact", OWN)
    return ask(PHASE2, OWN, "update", changes, **extra)


@pytest.mark.parametrize("protected,code", [
    # the Phase 1 tunnel interface alone protects the selector, whatever the selector is called
    ({"system interface": ["wan1", GATEWAY]}, "fortios_ipsec_protected"),
    ({"system interface": ["wan1"], "interface": [GATEWAY]}, "fortios_ipsec_protected"),
    # the selector alone, under its own name
    ({"system interface": ["wan1"], "interface": [OWN]}, "fortios_ipsec_protected"),
])
def test_the_parent_and_the_selector_are_protected_independently_under_different_names(ipsec_lab, protected, code):
    runtime = ipsec_lab(FakeFortiOSIPsec().seed(OWN), protected=protected)
    refused = execute.preview(runtime, "lab", own_selector({"dhgrp": "21"}))
    assert refused["result"] == "rejected" and refused["reason_codes"] == [code], refused
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("webhook", [False, True])
def test_a_selector_named_apart_from_its_phase1_is_updated_and_returned_by_its_own_name(ipsec_lab, webhook):
    runtime = ipsec_lab((FakeFortiOSIPsecWebhook if webhook else FakeFortiOSIPsec)().seed(OWN))
    before = attrs(runtime, PHASE2, OWN)
    # the impact names the selector, not its Phase 1
    with pytest.raises(Rejected) as wrong:
        execute.preview(runtime, "lab", own_selector({"dhgrp": "21"}, endpoint_impact=GATEWAY))
    assert "endpoint_impact" in wrong.value.reasons[0]
    preview, record = approve(runtime, own_selector({"dhgrp": "21"}))
    assert any('edit "%s"' % OWN in line for line in preview["commands"]), preview["commands"]
    assert record["result"] == "confirmed", steps(record)
    assert attrs(runtime, PHASE2, OWN)["phase1name"] == GATEWAY and attrs(runtime, PHASE2, OWN)["dhgrp"] == "21"
    assert attrs(runtime, PHASE1, GATEWAY)["dhgrp"] == "14"  # the Phase 1 of the same captured values is untouched
    if webhook:
        assert installed_request(runtime.lab.device) == (
            "put", "api/v2/cmdb/vpn.ipsec/phase2-interface/%s" % OWN, {"dhgrp": "14"})
    _back, returned = undone(runtime, record)
    assert returned["result"] == "confirmed", steps(returned)
    assert attrs(runtime, PHASE2, OWN) == before


# ------------------------------------------------------------------------------------------- comments of a selector

# The live acceptance refused an update of a lab selector with comments on FortiOS 8.0.3 build0253 (PROVENANCE.md).
LIVE_REFUSAL = json.loads(fixture("live-phase2-preview-comments-8.0.3.json"))
COMMENT = captured("phase1-show-7.6.9.txt", PHASE1, GATEWAY)["comments"]  # a captured comment (port-desc-01)


def commented(webhook, name=SELECTOR):
    device = (FakeFortiOSIPsecWebhook if webhook else FakeFortiOSIPsec)().seed(name)
    device.tables[PHASE2].objects[name]["attrs"]["comments"] = COMMENT
    return device


@pytest.mark.parametrize("webhook", [False, True])
def test_a_selector_with_comments_is_updated_and_returned_with_its_comments_kept(ipsec_lab, webhook):
    runtime = ipsec_lab(commented(webhook))
    assert 'set comments "%s"' % COMMENT in runtime.lab.device.check_query(SHOW_SELECTOR)
    before = attrs(runtime)
    req = selector({"proposal": "aes256-sha256 aes128-sha256", "dhgrp": "14 21"})
    preview = execute.preview(runtime, "lab", req)
    refusal = LIVE_REFUSAL["reasons"][0].replace("'host01'", repr(SELECTOR))
    assert refusal not in preview.get("reasons", []), preview  # the live refusal before the fix
    assert preview["result"] == "ready", preview
    assert preview["predicted"]["before"]["comments"] == preview["predicted"]["after"]["comments"] == COMMENT
    _preview, record = approve(runtime, req)
    # the commands and the inverse name only the changing attributes, never the comments
    assert body(record["plan"]["commands"]) == ["set proposal aes256-sha256 aes128-sha256", "set dhgrp 14 21"]
    assert body(record["plan"]["inverse"]) == ["set proposal aes256-sha256", "set dhgrp 14"]
    assert record["result"] == "confirmed", steps(record)
    assert attrs(runtime)["comments"] == COMMENT
    if webhook:
        assert installed_request(runtime.lab.device)[2] == {"dhgrp": "14", "proposal": "aes256-sha256"}
    back, returned = undone(runtime, record)
    assert "comments" not in json.dumps([back["commands"], record["plan"]["inverse"]])
    assert returned["result"] == "confirmed", steps(returned)
    assert attrs(runtime) == before and attrs(runtime)["comments"] == COMMENT


def test_the_expiry_return_keeps_the_comments(ipsec_lab, timed_return):
    device = commented(True)
    device.check_after_write[SHOW_SELECTOR] = device.check_query(SHOW_SELECTOR)  # the check account sees no change
    runtime = ipsec_lab(device)
    before = attrs(runtime)
    _preview, record = approve(runtime, selector({"dhgrp": "21"}))
    assert record["result"] == "reverted", steps(record)
    assert runtime.lab.device.rest_bodies == [{"dhgrp": "14"}] and attrs(runtime) == before


@pytest.mark.parametrize("changes", [{"comments": "port-desc-09"}, {"comments": None},
                                     {"dhgrp": "21", "comments": "port-desc-09"}])
def test_a_request_that_names_the_comments_of_a_selector_is_refused(ipsec_lab, changes):
    runtime = ipsec_lab(commented(False))
    refused = execute.preview(runtime, "lab", selector(changes))
    assert refused["result"] == "rejected" and "comments" in " ".join(refused["reasons"]), refused
    assert not runtime.lab.device.applied_blocks and attrs(runtime)["comments"] == COMMENT


def test_a_create_neither_names_nor_copies_comments(ipsec_lab, tmp_path):
    runtime = ipsec_lab(commented(False, OWN), path=tmp_path / "copy")
    create = {"phase1name": GATEWAY, "src-subnet": "198.51.100.2 255.255.255.255",
              "dst-subnet": "203.0.113.2 255.255.255.255"}
    named = execute.preview(runtime, "lab", ask(PHASE2, "netops-g2-new", "create",
                                                {**create, "proposal": "aes256-sha256", "comments": COMMENT},
                                                endpoint_impact="netops-g2-new"))
    assert named["result"] == "rejected" and "comments" in " ".join(named["reasons"]), named
    copied = execute.preview(runtime, "lab", ask(PHASE2, "netops-g2-new", "create", {**create, "copy-from": OWN},
                                                 endpoint_impact="netops-g2-new"))
    assert copied["result"] == "ready", copied
    assert "comments" not in copied["predicted"]["after"] and not any("comments" in line for line in copied["commands"])
