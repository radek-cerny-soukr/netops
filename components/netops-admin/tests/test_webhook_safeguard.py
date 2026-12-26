from __future__ import annotations

from netops_core import api as plugin_api
import json
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fake_fortios import FakeFortiOS
from fake_webhook import FakeFortiOSWebhook
from test_access import Shell, device_access
from test_firewall_policy import apply_approved
from test_execute import make_runtime, request, steps

from netops_admin import access, audit_gate, enrollment, engine, execute, plugin_host, profiles, readiness
from netops_core.plugins.ft.plan import fortios
from netops_admin.fortinet_execution import exec_fortios
from netops_admin.errors import Rejected

BASE = {"srcintf": ["port1"], "dstintf": ["port2"], "srcaddr": ["all"], "dstaddr": ["srv-web"],
        "service": ["HTTP"], "schedule": "always", "action": "accept", "status": "disable"}


class Fake768(FakeFortiOS):
    firmware = ("7.6.8", "3744")


def policy(**fields):
    fields.setdefault("table", "firewall policy")
    fields.setdefault("key", "9001")
    fields.setdefault("op", "create")
    fields.setdefault("changes", dict(BASE))
    return request(**fields)


def runtime(tmp_path, device, **fields):
    fields.setdefault("opt_in", ("firewall policy",))
    fields.setdefault("protected", {"system interface": ["wan1"]})
    return make_runtime(tmp_path, device, **fields)


def rejected(tmp_path, device, req, **fields):
    with pytest.raises(Rejected) as caught:
        apply_approved(runtime(tmp_path, device, **fields), "lab", req)
    return " ".join(caught.value.reasons)


def own_objects(device):
    names = [name for part in ("webhooks", "api_users", "accprofiles") for name in getattr(device, part, {})]
    names += list(device.stitches) + list(device.triggers) + list(device.actions)
    return [name for name in names if name.startswith("netops-sg-")]


def lines(device):
    return [line for block in device.applied_blocks for line in block]


def stored_text(tmp_path):
    return "".join(path.read_text(errors="replace") for path in sorted(tmp_path.rglob("*")) if path.is_file())


def check_failure_after_change(device):
    def hook(fake, block):
        if block[0] == "config firewall policy":
            fake.check_unreadable = True
    device.on_apply = hook


@pytest.mark.parametrize("firmware,expected", [
    ("7.6.8 build3744", False), ("8.0.0 build0167", False), ("8.0.1 build0185", True),
    ("8.0.2 build0251", True), ("8.2.0 build0001", True), (None, False), ("8.0.x", False),
])
def test_mechanism_follows_firmware(firmware, expected):
    assert fortios.webhook_firmware(firmware) is expected


def test_profiles_list_the_webhook_build():
    policy_profile = profiles.find_profile("fortios", "firewall policy", "8.0.2 build0251")
    assert policy_profile.provisional
    assert "webhook" in policy_profile.rollback_evidence
    address = profiles.find_profile("fortios", "firewall address", "8.0.2 build0251")
    assert profiles.firmware_support(address, "8.0.2 build0251")["status"] == "tested"
    # the group is untested on 8.0.2 (a warning); DHCP reservations have a REST inverse (nested path) there
    group = profiles.find_profile("fortios", "firewall addrgrp", "8.0.2 build0251")
    assert profiles.firmware_support(group, "8.0.2 build0251")["status"] == "untested"
    assert fortios.webhook_refusal(group, "8.0.2 build0251") is None
    dhcp = profiles.find_profile("fortios", "system dhcp server/reserved-address", "8.0.2 build0251")
    assert fortios.webhook_refusal(dhcp, "8.0.2 build0251") is None
    assert fortios.webhook_refusal(dhcp, "8.0.0 build0167") is None
    assert profiles.firmware_support(policy_profile, "8.0.1 build0185")["status"] == "untested"


def test_7_6_8_keeps_the_cli_script_safeguard(tmp_path):
    device = Fake768()
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "confirmed"
    sent = lines(device)
    assert "set action-type cli-script" in sent
    assert not any("webhook" in line or "api-user" in line or "accprofile" in line for line in sent)


def test_create_update_undo_are_confirmed_without_leftovers(tmp_path):
    device = FakeFortiOSWebhook()
    rt = runtime(tmp_path, device)
    record = apply_approved(rt, "lab", policy())
    assert record["result"] == "confirmed" and device.policies["9001"]["status"] == "disable"
    sent = lines(device)
    assert "set action-type webhook" in sent and "set action-type cli-script" not in sent
    assert "set method delete" in sent
    assert own_objects(device) == []
    assert device.calls == []
    record = apply_approved(rt, "lab", policy(op="update", changes={"status": "enable"}, endpoint_impact="9001", request_id="req-enable-1"))
    assert record["result"] == "confirmed" and device.policies["9001"]["status"] == "enable"
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed" and device.policies["9001"]["status"] == "disable"
    assert own_objects(device) == [] and len(device.issued) == 3 and device.calls == []


def test_firing_reverts_a_create_with_delete(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    check_failure_after_change(device)
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted"
    assert "9001" not in device.policies
    assert device.calls == [("delete", "api/v2/cmdb/firewall/policy/9001", 200)]
    assert own_objects(device) == []


def test_firing_reverts_an_update_with_put(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    device.policies["1"].update(srcintf="port1", dstintf="port2", srcaddr="all", service="HTTP",
                                schedule="always", action="accept", status="disable")
    check_failure_after_change(device)
    record = apply_approved(runtime(tmp_path, device), "lab",
                           policy(op="update", key="1", changes={"comments": "note", "status": "enable"}, endpoint_impact="1"))
    assert record["result"] == "reverted"
    assert device.calls == [("put", "api/v2/cmdb/firewall/policy/1", 200)]
    assert device.policies["1"]["status"] == "disable" and "comments" not in device.policies["1"]
    assert own_objects(device) == []


def test_inspection_mode_update_and_undo_are_confirmed_on_8_0_2(tmp_path):
    """I35 on 8.0.2: an update of inspection-mode installs the webhook safeguard with the REST inverse of the policy,
    the apply and the undo end confirmed and no safeguard object is left."""
    device = FakeFortiOSWebhook()
    device.policies["1"].update(srcintf="port1", dstintf="port2", srcaddr="all", service="HTTP",
                                schedule="always", action="accept", status="disable")
    rt = runtime(tmp_path, device)
    record = apply_approved(rt, "lab", policy(op="update", key="1", changes={"inspection-mode": "proxy"},
                                              request_id="req-i35-mode-1"))
    assert record["result"] == "confirmed" and device.policies["1"]["inspection-mode"] == "proxy"
    assert "set action-type webhook" in lines(device)
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed" and device.policies["1"].get("inspection-mode", "flow") == "flow"
    assert own_objects(device) == [] and device.calls == []


def test_firing_reverts_an_inspection_mode_update_with_put(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    device.policies["1"].update(srcintf="port1", dstintf="port2", srcaddr="all", service="HTTP",
                                schedule="always", action="accept", status="disable")
    check_failure_after_change(device)
    record = apply_approved(runtime(tmp_path, device), "lab",
                            policy(op="update", key="1", changes={"inspection-mode": "proxy"}))
    assert record["result"] == "reverted"
    assert device.calls == [("put", "api/v2/cmdb/firewall/policy/1", 200)]
    assert device.policies["1"].get("inspection-mode", "flow") == "flow"
    assert own_objects(device) == []


def test_firing_reverts_an_undo_of_create_with_post(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    rt = runtime(tmp_path, device)
    first = apply_approved(rt, "lab", policy())
    assert first["result"] == "confirmed"
    check_failure_after_change(device)
    back = execute.undo(rt, first["change_id"], "investigated")
    assert back["result"] == "reverted"
    assert device.calls == [("post", "api/v2/cmdb/firewall/policy", 200)]
    assert list(device.policies)[-1] == "9001" and device.policies["9001"]["srcintf"] == "port1"
    assert own_objects(device) == []


def test_address_enrollment_probe_style_create_reverts(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    check = lambda fake, block: setattr(fake, "check_unreadable", block[0] == "config firewall address")
    device.on_apply = check
    record = apply_approved(make_runtime(tmp_path, device), "lab", request())
    assert record["result"] == "reverted" and "new-host" not in device.addresses
    assert device.calls == [("delete", "api/v2/cmdb/firewall/address/new-host", 200)]


def test_token_never_reaches_audit_state_record_or_preview(tmp_path):
    device = FakeFortiOSWebhook()
    rt = runtime(tmp_path, device)
    preview = execute.preview(rt, "lab", policy(key="9002", request_id="req-preview-1"))
    confirmed = apply_approved(rt, "lab", policy())
    check_failure_after_change(device)
    reverted = apply_approved(rt, "lab", policy(key="9003", request_id="req-reverted-1"))
    assert confirmed["result"] == "confirmed" and reverted["result"] == "reverted"
    assert len(device.issued) == 2
    texts = [stored_text(tmp_path), json.dumps(preview), json.dumps(confirmed), json.dumps(reverted)]
    for token in device.issued:
        assert all(token not in text for text in texts)
    assert "Bearer" not in stored_text(tmp_path)


def test_the_management_ip_of_an_ha_member_holds_the_device_address(tmp_path):
    """An HA member whose interface takes its address by DHCP shows only its management-ip in the snapshot (measured on
    a FortiGate 80F pair with 8.0.2): that address holds the device address of the webhook safeguard."""
    device = FakeFortiOSWebhook()
    device.interface_lines = {"wan1": ["set mode dhcp", "set management-ip 192.0.2.1 255.255.255.0",
                                       "set allowaccess ping https ssh"]}
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "confirmed" and own_objects(device) == []
    device = FakeFortiOSWebhook()
    device.interface_lines = {"wan1": ["set mode dhcp", "set management-ip 192.0.2.1 255.255.255.0",
                                       "set allowaccess ping ssh"]}
    assert "needs https in allowaccess of interface wan1" in rejected(tmp_path / "no-https", device, policy())


@pytest.mark.parametrize("change,expected", [
    (lambda d, f: f.update(address="fw-lab.example"), "device address as an IPv4 address"),
    (lambda d, f: setattr(d, "interface_lines", {}), "no interface holds that address"),
    (lambda d, f: d.interface_lines.update(port1=["set ip 192.0.2.1 255.255.255.0", "set allowaccess ping ssh"]),
     "needs https in allowaccess of interface port1"),
    (lambda d, f: setattr(d, "credential", SimpleNamespace(login="netops-rw", kind="ssh-key")),
     "needs a password write credential"),
    (lambda d, f: d.api_users.update({"netops-sg-0123456789ab-u": {"trusthost": []}}),
     "a safeguard of an earlier operation is still installed: netops-sg-0123456789ab-u"),
    (lambda d, f: d.accprofiles.update({"netops-sg-0123456789ab-p": {"fwgrp": "read-write"}}),
     "a safeguard of an earlier operation is still installed: netops-sg-0123456789ab-p"),
    (lambda d, f: d.write_admins.update({"netops-rw": "netops-rw-prof"}),
     "needs the write account netops-rw with access profile super_admin on FortiOS 8.0.1 and later"),
    (lambda d, f: d.write_admins.clear(), "cannot find the write account netops-rw in system admin; on FortiOS"
     " 8.0.1 and later it needs access profile super_admin"),
    (lambda d, f: setattr(d, "admin_sport", 70000), "the HTTPS administration port cannot be read"),
])
def test_preflight_refuses_before_any_write(tmp_path, change, expected):
    device = FakeFortiOSWebhook()
    fields = {}
    change(device, fields)
    reasons = rejected(tmp_path, device, policy(), **fields)
    assert expected in reasons
    assert device.applied_blocks == [] and device.issued == [] and "9001" not in device.policies


def test_a_super_admin_write_account_passes_the_execute_check(tmp_path):
    device = FakeFortiOSWebhook()
    device.write_admins = {"netops-rw": "super_admin"}
    assert apply_approved(runtime(tmp_path, device), "lab", policy())["result"] == "confirmed"


def test_doctor_accepts_a_super_admin_write_account(tmp_path):
    device = FakeFortiOSWebhook()
    device.write_admins = {"netops-rw": "super_admin"}
    assert webhook_check(tmp_path, device)["status"] == readiness.OK


def test_a_restricted_write_account_is_refused_by_enrollment_before_any_write(tmp_path):
    device = FakeFortiOSWebhook()
    device.write_admins = {"netops-rw": "netops-rw-prof"}
    rt = make_runtime(tmp_path, device)
    rt.store.clear_enrollment("lab")
    status = tmp_path / "export.json"
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0}))
    rt.config = replace(rt.config, export_status_file=str(status))
    rt.notifier = lambda record: "sent"
    with pytest.raises(Rejected) as caught:
        enrollment.run(rt, "lab", "192.0.2.254/32")
    assert "needs the write account netops-rw with access profile super_admin" in " ".join(caught.value.reasons)
    assert device.applied_blocks == [] and device.issued == []


def test_a_refused_installation_line_reaches_the_operation_steps(tmp_path):
    device = FakeFortiOSWebhook()

    def refuse(fake, block):
        if block[0] == "config system accprofile":
            raise access.AccessError('line 13 (config system accprofile, edit "netops-sg-x-p") was refused by the'
                                     " device: object set operator error, -672 discard the setting", 12)
    device.on_apply = refuse
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    detail = [step["detail"] for step in record["steps"] if step["step"] == "safeguard_not_verified"][0]
    assert record["result"] == "reverted"
    assert detail.startswith("safeguard installation failed (AccessError: line 13 (config system accprofile")
    assert "-672 discard the setting" in detail


def test_a_refused_line_with_the_token_does_not_carry_the_token(tmp_path):
    device = FakeFortiOSWebhook()

    def refuse(fake, block):
        if block[0] == "config system automation-action":
            raise access.AccessError("line 17 (config system automation-action, edit \"netops-sg-x-a\", edit 1) was"
                                     " refused by the device: command parse error before 'Bearer %s'"
                                     % fake.issued[-1], 16)
    device.on_apply = refuse
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    detail = [step["detail"] for step in record["steps"] if step["step"] == "safeguard_not_verified"][0]
    assert record["result"] == "reverted" and len(device.issued) == 1
    assert detail.startswith("safeguard installation failed (AccessError: line 17 (config system automation-action")
    assert "command parse error before 'Bearer <token>'" in detail
    for text in (detail, stored_text(tmp_path), json.dumps(record)):
        assert device.issued[0] not in text


def test_the_installation_reads_the_port_before_it_creates_the_api_user(tmp_path, monkeypatch):
    device = FakeFortiOSWebhook()
    checked = exec_fortios.plan_prechecks
    rt, req = runtime(tmp_path, device), policy()
    preview = execute.preview(rt, "lab", req)

    def port_lost_after_preflight(*args, **kwargs):
        reasons = checked(*args, **kwargs)
        device.admin_sport = 70000
        return reasons
    monkeypatch.setattr(exec_fortios, "plan_prechecks", port_lost_after_preflight)
    record = execute.apply(rt, "lab", req, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "reverted" and "safeguard_not_verified" in steps(record)
    assert device.issued == [] and not any(line.startswith('edit "netops-sg-') for line in lines(device))
    assert "9001" not in device.policies and own_objects(device) == []


def test_preflight_does_not_apply_to_cli_script_firmware(tmp_path):
    device = Fake768()
    record = apply_approved(runtime(tmp_path, device, address="fw-lab.example"), "lab", policy())
    assert record["result"] == "confirmed"


def test_rest_inverse_shapes_and_limits():
    policy_profile = profiles.find_profile("fortios", "firewall policy", "8.0.2 build0251")
    inverse = fortios.render_create(policy_profile, "7", {"srcintf": "port1 port3", "schedule": "always",
                                                          "comments": 'say "hi"'},
                  requests=plugin_host.host().request)
    request_ = fortios.rest_inverse(policy_profile, "delete", "7", inverse, "192.0.2.1")
    assert request_["method"] == "post" and request_["uri"] == "192.0.2.1/api/v2/cmdb/firewall/policy"
    assert json.loads(request_["body"]) == {"policyid": 7, "srcintf": [{"name": "port1"}, {"name": "port3"}],
                                            "schedule": "always", "comments": 'say "hi"'}
    update = fortios.render_update(policy_profile, "7", {"comments": "old"}, ["action", "name"],
                 requests=plugin_host.host().request)
    request_ = fortios.rest_inverse(policy_profile, "update", "7", update, "192.0.2.1")
    assert request_["method"] == "put" and request_["uri"].endswith("/firewall/policy/7")
    assert json.loads(request_["body"]) == {"comments": "old", "action": "deny", "name": ""}
    address = profiles.find_profile("fortios", "firewall address", "8.0.2 build0251")
    request_ = fortios.rest_inverse(address, "create", "a b/c", fortios.render_delete(address, "a b/c"), "192.0.2.1")
    assert request_ == {"method": "delete", "uri": "192.0.2.1/api/v2/cmdb/firewall/address/a%20b%2Fc", "body": ""}
    big = fortios.render_update(policy_profile, "7", {"comments": "x" * 1100}, [],
              requests=plugin_host.host().request)
    with pytest.raises(plugin_api.Rejected) as caught:
        fortios.rest_inverse(policy_profile, "update", "7", big, "192.0.2.1")
    assert "request body limit" in " ".join(caught.value.reasons)
    # a nested table is reached under its parent (paths read with GET on 7.6.8 and 8.0.2)
    dhcp = profiles.load_profiles()[("fortios", "system dhcp server/reserved-address")]
    assert fortios.rest_inverse(dhcp, "create", "3:2", fortios.render_delete(dhcp, "3:2"), "192.0.2.1") == {
        "method": "delete", "uri": "192.0.2.1/api/v2/cmdb/system.dhcp/server/3/reserved-address/2", "body": ""}
    update = fortios.render_update(dhcp, "3:2", {"ip": "192.0.2.50"}, ["description"],
                 requests=plugin_host.host().request)
    assert fortios.rest_inverse(dhcp, "update", "3:2", update, "192.0.2.1") == {
        "method": "put", "uri": "192.0.2.1/api/v2/cmdb/system.dhcp/server/3/reserved-address/2",
        "body": '{"description":"","ip":"192.0.2.50"}'}
    recreate = fortios.render_create(dhcp, "3:2", {"ip": "192.0.2.50", "mac": "00:00:5e:00:53:02"},
                   requests=plugin_host.host().request)
    assert fortios.rest_inverse(dhcp, "delete", "3:2", recreate, "192.0.2.1") == {
        "method": "post", "uri": "192.0.2.1/api/v2/cmdb/system.dhcp/server/3/reserved-address",
        "body": '{"id":2,"ip":"192.0.2.50","mac":"00:00:5e:00:53:02"}'}
    dns = profiles.load_profiles()[("fortios", "system dns-database/dns-entry")]
    assert fortios.rest_inverse(dns, "create", "netops-dhcp-dns.test:4", fortios.render_delete(dns, "netops-dhcp-dns.test:4"),
                                "192.0.2.1")["uri"] == "192.0.2.1/api/v2/cmdb/system/dns-database/netops-dhcp-dns.test/dns-entry/4"
    ttl = fortios.render_update(dns, "netops-dhcp-dns.test:4", {"ttl": "300"}, [],
              requests=plugin_host.host().request)
    assert fortios.rest_inverse(dns, "update", "netops-dhcp-dns.test:4", ttl, "192.0.2.1")["body"] == '{"ttl":300}'


def step_text(step):
    return step if isinstance(step, str) else step[1]


def test_rendered_identity_is_limited():
    text = "\n".join(step_text(step) for step in fortios.render_webhook_identity("0123456789abcdef", "192.0.2.1"))
    assert "set fwgrp read-write" in text and "set ipv4-trusthost 192.0.2.1 255.255.255.255" in text
    assert "vdom" not in text and text.count("read-write") == 1
    assert all("set %s none" % group in text for group in fortios.ACCPROFILE_NONE)


def test_recover_after_interruption_lets_the_webhook_fire_and_revokes(tmp_path):
    device = FakeFortiOSWebhook()
    blocks = []

    def crash(fake, block):
        blocks.append(block)
        if block[0] == "config firewall policy":
            fake._run(block)
            raise KeyboardInterrupt

    device.on_apply = crash
    rt = runtime(tmp_path, device)
    with pytest.raises(KeyboardInterrupt):
        apply_approved(rt, "lab", policy())
    device.on_apply = None
    assert device.api_users and device.webhooks
    settled = execute.recover(rt, "lab")
    assert [item["result"] for item in settled] == ["reverted"]
    assert "9001" not in device.policies and own_objects(device) == []


def test_the_api_user_save_and_delete_answer_the_password_prompt():
    identity = fortios.render_webhook_identity("0123456789abcdef", "192.0.2.1")
    start = identity.index("config system api-user")
    assert identity[start:][-2:] == [("password", "next"), "end"]
    assert sum(isinstance(step, tuple) for step in identity) == 1
    assert fortios.render_webhook_removal("0123456789abcdef", ("user", "profile")) == [
        "config system api-user", ("password", 'delete "netops-sg-0123456789ab-u"'), "end",
        "config system accprofile", 'delete "netops-sg-0123456789ab-p"', "end"]


def test_recover_removes_the_leftover_of_a_safeguard_that_was_not_verified(tmp_path):
    device = FakeFortiOSWebhook()

    def partial(fake, block):
        if any(line.startswith("delete ") for line in block):
            raise access.AccessError("interactive session failed after 1 lines: the session ended", 1)
        if block[0] == "config system accprofile":
            end = block.index("end") + 1
            fake._run(block[:end])
            raise access.AccessError("interactive session failed after %d lines: the session ended" % end, end)

    device.on_apply = partial
    rt = runtime(tmp_path, device)
    record = apply_approved(rt, "lab", policy())
    assert (record["result"], record["reason"]) == ("unknown", "safeguard not verified")
    assert list(device.accprofiles) == ["netops-sg-%s-p" % record["change_id"][:12]]
    assert rt.store.blocked("lab")["change_id"] == record["change_id"]
    device.on_apply = None
    settled = execute.recover(rt, "lab")
    assert [item["change_id"] for item in settled] == [record["change_id"]]
    assert steps(settled[0])[-1] == "safeguard_removed" and settled[0]["result"] == "unknown"
    assert own_objects(device) == [] and "9001" not in device.policies
    assert rt.store.blocked("lab")["change_id"] == record["change_id"]
    assert execute.recover(rt, "lab") == []


def test_recover_with_a_disarmed_stitch_deletes_api_user_and_profile(tmp_path):
    device = FakeFortiOSWebhook()

    def crash(fake, block):
        if block[0] == "config firewall policy":
            fake._run(block)
            fake.stitches.clear()
            raise KeyboardInterrupt

    device.on_apply = crash
    rt = runtime(tmp_path, device)
    with pytest.raises(KeyboardInterrupt):
        apply_approved(rt, "lab", policy())
    device.on_apply = None
    assert device.api_users and device.accprofiles
    settled = execute.recover(rt, "lab")
    assert settled and "safeguard_removed" in steps(settled[0])
    assert device.api_users == {} and device.accprofiles == {} and own_objects(device) == []


def test_firing_not_proven_revokes_the_token_and_keeps_the_stitch(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    device.webhook_broken = True
    check_failure_after_change(device)
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "unknown"
    names = steps(record)
    assert names[-2:] == ["safeguard_kept", "safeguard_token_revoked"]
    assert device.api_users == {} and device.accprofiles == {}
    assert device.stitches and device.triggers and device.webhooks
    assert device.calls == [("delete", "api/v2/cmdb/firewall/policy/9001", 401)]


def test_firing_not_proven_reports_an_unproven_revocation(tmp_path, monkeypatch, timed_return):
    device = FakeFortiOSWebhook()
    device.webhook_broken = True
    check_failure_after_change(device)
    monkeypatch.setattr(plugin_host.native("admin.fortios"), "webhook_absent", lambda *args, **kwargs: False)
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "unknown"
    assert "safeguard_token_revoke_unverified" in steps(record)


@pytest.mark.parametrize("fake", [Fake768, FakeFortiOSWebhook])
def test_undo_of_create_when_another_policy_was_appended(tmp_path, fake):
    device = fake()
    rt = runtime(tmp_path, device)
    first = apply_approved(rt, "lab", policy())
    assert first["result"] == "confirmed"
    device.policies["9002"] = {"uuid": device._uuid(), "srcintf": "port1", "dstintf": "port2", "srcaddr": "all",
                               "dstaddr": "srv-web", "service": "HTTP", "schedule": "always", "status": "disable"}
    if fake is FakeFortiOSWebhook:
        with pytest.raises(Rejected) as caught:
            execute.undo(rt, first["change_id"], "investigated")
        assert caught.value.reason_codes == ["safeguard_no_rest_inverse"]
        assert "9001" in device.policies
    else:
        record = execute.undo(rt, first["change_id"], "investigated")
        assert record["result"] == "confirmed"
        assert list(device.policies) == ["1", "9002"]


def test_tampered_header_is_not_verified_and_everything_is_removed(tmp_path):
    device = FakeFortiOSWebhook()
    device.header_override = "Bearer someone-else"
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted" and "safeguard_not_verified" in steps(record)
    assert "9001" not in device.policies and own_objects(device) == []


def test_missing_api_key_fails_safely(tmp_path):
    device = FakeFortiOSWebhook()
    device.key_answer = "Please enter current administrator password:\nCommand fail. Return code -1\n"
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted" and "safeguard_not_verified" in steps(record)
    assert "9001" not in device.policies and own_objects(device) == []
    assert not any("automation-action" in block[0] for block in device.applied_blocks)


def test_api_key_parsing():
    assert fortios.api_key("x\r\nNew API key: abc123\r\n\r\nNOTE: text\r\n") == "abc123"
    for text in ("", "New API key:\n", "New API key: a\nNew API key: b\n", "token abc123\n"):
        with pytest.raises(plugin_api.Rejected) as caught:
            fortios.api_key(text)
        assert "abc" not in " ".join(caught.value.reasons)


def credential(kind="password"):
    return SimpleNamespace(login="netops-rw", kind=kind, use=lambda: "pw-value")


def test_device_access_answers_the_password_prompt_once():
    shell = Shell([b"fw-lab $ ",
                   b'execute api-user generate-key "netops-sg-x-u"\r\nPlease enter current administrator password:',
                   b"\r\nNew API key: abc123\r\n\r\nNOTE: granted\r\nfw-lab $ "])
    handle = device_access(shell)
    handle.credential = credential()
    answer = handle.generate_api_key('execute api-user generate-key "netops-sg-x-u"', exec_fortios.prompt_spec("fw-lab"))
    assert fortios.api_key(answer) == "abc123"
    assert shell.sent == ['execute api-user generate-key "netops-sg-x-u"', "pw-value"]


def test_device_access_never_sends_the_password_without_the_prompt():
    shell = Shell([b"fw-lab $ ", b"Command fail. Return code -3\r\nfw-lab $ "])
    handle = device_access(shell)
    handle.credential = credential()
    with pytest.raises(access.AccessError):
        handle.generate_api_key('execute api-user generate-key "netops-sg-x-u"', exec_fortios.prompt_spec("fw-lab"))
    assert shell.sent == ['execute api-user generate-key "netops-sg-x-u"']
    handle = device_access(Shell([b"fw-lab $ "]))
    handle.credential = credential("ssh-key")
    with pytest.raises(access.AccessError):
        handle.generate_api_key("execute api-user generate-key x", exec_fortios.prompt_spec("fw-lab"))


@pytest.mark.parametrize("asked,sent", [
    (b'next\r\r\nPlease enter current administrator password: ', ["config system api-user", "next", "pw-value", "end"]),
    (b"next\r\n\r\nfw-lab (api-user) $ ", ["config system api-user", "next", "end"]),
])
def test_device_access_answers_the_password_prompt_of_a_line_only_when_asked(asked, sent):
    answers = [b"fw-lab $ ", b"config system api-user\r\n\r\nfw-lab (api-user) $ ", asked]
    if "pw-value" in sent:
        answers.append(b"\r\n\r\nfw-lab (api-user) $ ")
    shell = Shell(answers + [b"end\r\n\r\nfw-lab $ "])
    handle = device_access(shell)
    handle.credential = credential()
    steps = ["config system api-user", ("password", "next"), "end"]
    assert handle.apply(steps, exec_fortios.prompt_spec("fw-lab")) == 3
    assert shell.sent == sent


class _ScriptedFortinetPty:
    """The Core Fortinet session (its real frame reader and prompt rules) over a pipe that answers each input with the
    bytes captured from FortiOS 8.0.2 build0251 on a FortiGate 80F HA member (2026-11-25)."""

    def __init__(self, prompt, answers):
        import os
        import threading

        from netops_core import session as core_session
        from netops_core.plugins.ft.identity import dialog

        shell = object.__new__(dialog._FortinetSession)
        shell._cancelled = None
        read_end, self._write_end = os.pipe()
        os.set_blocking(read_end, False)
        shell._fd, shell._platform, shell._limits = read_end, "fortios", (30.0, 30.0, 1 << 20, 4)
        shell._command_lock, shell._closed, shell.seen_bytes = threading.Lock(), False, 0
        shell._prompt_pattern = dialog._fortinet_prompt("fortios", b"fw-ha-a")
        match = shell._prompt_pattern.fullmatch(prompt)
        shell._accept_prompt(match)
        shell.host = "192.0.2.1"

        def alive():
            # as the Core session: a closed session takes no command
            if shell._closed:
                raise core_session.SessionError("the session to %s is already closed" % shell.host)

        shell._alive = alive
        shell.close = lambda: setattr(shell, "_closed", True)
        shell._write_input = self._answer
        self.shell, self.answers, self.sent, self.prompt = shell, list(answers), [], prompt

    def _answer(self, data, _deadline):
        import os

        self.sent.append(data)
        if data == b"\n":
            answer = b"\r\n" + self.prompt  # the empty probe line repeats the prompt
        else:
            answer = self.answers.pop(0)
            if answer is None:
                # the device ends the session before it answers this line (the answer is never read)
                os.close(self._write_end)
                return
            self.prompt = answer.rpartition(b"\n")[2] or self.prompt
        os.write(self._write_end, answer)


@pytest.mark.parametrize(("command", "context", "answers", "after"), [
    ("next", "netops-sg-0123456789ab-u",
     [b"next\r\r\nPlease enter current administrator password: ",
      b"\r\n\r\nfw-ha-a(Primary) (api-user) # "], "api-user"),
    ('delete "netops-sg-0123456789ab-u"', "api-user",
     [b'delete "netops-sg-0123456789ab-u"\r\r\nPlease enter current administrator password: ',
      b"\r\n\r\nfw-ha-a(Primary) (api-user) # "], "api-user"),
])
def test_the_password_answer_ends_at_the_prompt_of_the_line_that_asked(command, context, answers, after):
    """Measured live on FortiOS 8.0.2: after the password, the next of a new API user returns to (api-user). The answer
    awaited the prompt of the object it left and timed out, so every webhook safeguard installation ended unknown with
    the API user and its access profile left on the device."""
    pty = _ScriptedFortinetPty(b"fw-ha-a(Primary) (%s) # " % context.encode(), answers)
    handle = SimpleNamespace(credential=SimpleNamespace(use=lambda: "pw-value"))
    reply = access.DeviceAccess._fortinet_password(handle, pty.shell, command, 3.0)
    assert (reply.rc, reply.password, pty.shell.context) == (0, False, after)
    assert pty.sent[:2] == [command.encode() + b"\n", b"pw-value\n"]


def test_schema_prechecks_stay_cli_script():
    from netops_admin.fortinet_execution import exec_schema_fortios
    device = FakeFortiOSWebhook()
    snapshot = device.snapshot()
    plan = {"firmware": "8.0.2 build0251", "table": "firewall policy", "op": "create", "key": "9001", "inverse": []}
    assert exec_schema_fortios.prechecks(device, SimpleNamespace(address="fw.example"), snapshot, None) == []
    assert exec_schema_fortios.plan_prechecks(device, SimpleNamespace(address="fw.example"), plan, snapshot) == []
    assert exec_fortios.prechecks(device, SimpleNamespace(address="fw.example"), snapshot, None) == []
    assert exec_fortios.plan_prechecks(device, SimpleNamespace(address="fw.example"), plan, snapshot) == [
        "the webhook safeguard needs the device address as an IPv4 address, not a host name"]


@pytest.mark.parametrize("fake", [Fake768, FakeFortiOSWebhook])
def test_a_trigger_that_is_not_scheduled_is_not_a_verified_safeguard(tmp_path, fake):
    device = fake()
    device.trigger_type_override = "event-based"
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted" and "safeguard_not_verified" in steps(record)
    assert "9001" not in device.policies and own_objects(device) == []
    assert not any(block[0] == "config firewall policy" for block in device.applied_blocks)


def webhook_check(tmp_path, device, **fields):
    report = readiness.doctor(runtime(tmp_path, device, **fields), "lab")
    [item] = [item for item in report["checks"] if item["check"] == "webhook safeguard"]
    return item


def test_doctor_reports_a_ready_webhook_safeguard(tmp_path):
    device = FakeFortiOSWebhook()
    device.admin_sport = 8443
    item = webhook_check(tmp_path, device)
    assert item["status"] == readiness.OK
    assert "192.0.2.1" in item["detail"] and "8443" in item["detail"] and "port1" in item["detail"]
    assert device.applied_blocks == [] and device.issued == []


def test_doctor_says_the_webhook_is_not_used_on_cli_script_firmware(tmp_path):
    item = webhook_check(tmp_path, Fake768(), address="fw-lab.example")
    assert item["status"] == readiness.OK and "cli-script" in item["detail"]


@pytest.mark.parametrize("change,expected", [
    (lambda d, f: f.update(address="fw-lab.example"), "device address as an IPv4 address"),
    (lambda d, f: setattr(d, "interface_lines", {}), "no interface holds that address"),
    (lambda d, f: d.interface_lines.update(port1=["set ip 192.0.2.1 255.255.255.0", "set allowaccess ping ssh"]),
     "needs https in allowaccess of interface port1"),
    (lambda d, f: setattr(d, "credential", SimpleNamespace(login="netops-rw", kind="ssh-key")),
     "needs a password write credential"),
    (lambda d, f: d.api_users.update({"netops-sg-0123456789ab-u": {"trusthost": []}}),
     "a safeguard of an earlier operation is still installed: netops-sg-0123456789ab-u"),
    (lambda d, f: d.write_admins.update({"netops-rw": "netops-rw-prof"}),
     "needs the write account netops-rw with access profile super_admin on FortiOS 8.0.1 and later"),
    (lambda d, f: d.write_admins.clear(), "cannot find the write account netops-rw in system admin; on FortiOS"
     " 8.0.1 and later it needs access profile super_admin"),
    (lambda d, f: setattr(d, "admin_sport", 70000), "the HTTPS administration port cannot be read"),
])
def test_doctor_names_what_the_webhook_safeguard_lacks(tmp_path, change, expected):
    device = FakeFortiOSWebhook()
    fields = {}
    change(device, fields)
    item = webhook_check(tmp_path, device, **fields)
    assert item["status"] == readiness.REFUSED and expected in item["detail"]
    assert device.applied_blocks == [] and device.issued == []


def test_the_audit_after_a_change_ignores_only_the_own_safeguard(tmp_path):
    device = FakeFortiOSWebhook()
    before = audit_gate.baseline("fortios", device.snapshot(), "lab")
    own, foreign = "netops-sg-aaaaaaaaaaaa-", "netops-sg-bbbbbbbbbbbb-"
    device.api_users.update({own + "u": {"trusthost": []}, foreign + "u": {"trusthost": []}})
    after = device.snapshot()
    assert audit_gate.new_blocking("fortios", before, after, "lab", own=own) == ["fortios.mgmt.netops-safeguard-leftover"]
    device.api_users.pop(foreign + "u")
    assert audit_gate.new_blocking("fortios", before, device.snapshot(), "lab", own=own) == []
    assert audit_gate.new_blocking("fortios", before, device.snapshot(), "lab") == ["fortios.mgmt.netops-safeguard-leftover"]


SERVICE = "firewall service custom"


def service_request(**fields):
    fields.setdefault("table", SERVICE)
    fields.setdefault("key", "TCP-8443")
    fields.setdefault("op", "create")
    fields.setdefault("changes", {"tcp-portrange": "8443"})
    return request(**fields)


def service_runtime(tmp_path, device):
    return runtime(tmp_path, device, opt_in=("firewall policy", SERVICE))


def service_check_failure(device):
    def hook(fake, block):
        if block[0] == "config " + SERVICE:
            fake.check_unreadable = True
    device.on_apply = hook


def test_rest_paths_of_the_earlier_tables_are_unchanged():
    for table in ("firewall policy", "firewall address", "firewall addrgrp"):
        assert fortios.REST_PATHS[table] == table.replace(" ", "/")
    assert fortios.REST_PATHS[SERVICE] == "firewall.service/custom"
    assert set(fortios.REST_PATHS) == set(fortios.REST_KEYS)
    assert fortios.REST_KEYS[SERVICE] == "name"
    addrgrp = profiles.load_profiles()[("fortios", "firewall addrgrp")]
    request_ = fortios.rest_inverse(addrgrp, "create", "grp", fortios.render_delete(addrgrp, "grp"), "192.0.2.1")
    assert request_ == {"method": "delete", "uri": "192.0.2.1/api/v2/cmdb/firewall/addrgrp/grp", "body": ""}


def test_rest_inverse_of_a_service():
    profile = profiles.find_profile("fortios", SERVICE, "8.0.2 build0251")
    request_ = fortios.rest_inverse(profile, "create", "TCP-8443", fortios.render_delete(profile, "TCP-8443"),
                                    "192.0.2.1")
    assert request_ == {"method": "delete", "uri": "192.0.2.1/api/v2/cmdb/firewall.service/custom/TCP-8443",
                        "body": ""}
    update = fortios.render_update(profile, "TCP-8443", {"tcp-portrange": "8443"}, ["comment"],
                 requests=plugin_host.host().request)
    request_ = fortios.rest_inverse(profile, "update", "TCP-8443", update, "192.0.2.1")
    assert request_["method"] == "put" and request_["uri"] == "192.0.2.1/api/v2/cmdb/firewall.service/custom/TCP-8443"
    assert json.loads(request_["body"]) == {"tcp-portrange": "8443", "comment": ""}
    create = fortios.render_create(profile, "a b", {"udp-portrange": "53", "comment": 'say "hi"'},
                 requests=plugin_host.host().request)
    request_ = fortios.rest_inverse(profile, "delete", "a b", create, "192.0.2.1")
    assert request_["method"] == "post" and request_["uri"] == "192.0.2.1/api/v2/cmdb/firewall.service/custom"
    assert json.loads(request_["body"]) == {"name": "a b", "udp-portrange": "53", "comment": 'say "hi"'}


def test_service_create_and_undo_are_confirmed_with_the_webhook(tmp_path):
    device = FakeFortiOSWebhook()
    rt = service_runtime(tmp_path, device)
    record = apply_approved(rt, "lab", service_request())
    assert record["result"] == "confirmed" and device.services["TCP-8443"]["tcp-portrange"] == "8443"
    sent = lines(device)
    assert "set action-type webhook" in sent and "set method delete" in sent
    assert 'set uri "192.0.2.1/api/v2/cmdb/firewall.service/custom/TCP-8443"' in sent
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed" and "TCP-8443" not in device.services
    assert own_objects(device) == [] and device.calls == []


def test_service_firing_reverts_a_create_with_delete(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    service_check_failure(device)
    record = apply_approved(service_runtime(tmp_path, device), "lab", service_request())
    assert record["result"] == "reverted" and "TCP-8443" not in device.services
    assert device.calls == [("delete", "api/v2/cmdb/firewall.service/custom/TCP-8443", 200)]
    assert own_objects(device) == []


def test_service_firing_reverts_an_update_with_put(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    device.services["SRV-A"] = {"uuid": device._uuid(), "tcp-portrange": "8443"}
    service_check_failure(device)
    record = apply_approved(service_runtime(tmp_path, device), "lab",
                           service_request(key="SRV-A", op="update",
                                           changes={"tcp-portrange": "9443", "comment": "moved"}))
    assert record["result"] == "reverted"
    assert device.calls == [("put", "api/v2/cmdb/firewall.service/custom/SRV-A", 200)]
    assert device.services["SRV-A"]["tcp-portrange"] == "8443" and "comment" not in device.services["SRV-A"]
    assert own_objects(device) == []


def test_service_firing_reverts_a_delete_with_post(tmp_path, timed_return):
    device = FakeFortiOSWebhook()
    device.services["SRV-A"] = {"uuid": device._uuid(), "udp-portrange": "5353", "comment": "mdns"}
    service_check_failure(device)
    record = apply_approved(service_runtime(tmp_path, device), "lab",
                           service_request(key="SRV-A", op="delete", changes={}))
    assert record["result"] == "reverted"
    assert device.calls == [("post", "api/v2/cmdb/firewall.service/custom", 200)]
    assert device.services["SRV-A"]["udp-portrange"] == "5353" and device.services["SRV-A"]["comment"] == "mdns"
    assert own_objects(device) == []


@pytest.mark.parametrize(("table", "rest_table", "group"), [
    ("system dns-database/dns-entry", "/api/v2/cmdb/system/dns-database/", "sysgrp"),
    ("vpn ipsec phase2-interface", "/api/v2/cmdb/vpn.ipsec/phase2-interface/", "vpngrp"),
])
def test_webhook_identity_grants_only_the_group_for_the_measured_table(tmp_path, table, rest_table, group):
    from test_fortios_dhcp_dns import FortiOSG20, ZONE, ask
    from test_fortios_firewall_cleanup import FortiOSG26, create

    if table == fortios.DNS_TABLE:
        measured = FortiOSG20()
        change = ask(table, f"{ZONE}:1", "create", {"hostname": "review", "ip": "192.0.2.42"})
    else:
        measured = FortiOSG26()
        change = create()
    snapshot = measured.snapshot().replace("-7.6.8-FW-build3744-", "-8.0.2-FW-build0251-")
    plan = engine.build_plan("fortios", snapshot.encode(), change, protected={"interface": ["wan1"]})
    device = FakeFortiOSWebhook()
    target = runtime(tmp_path, device).config.devices["lab"]
    assert rest_table in exec_fortios._request(plan, target)["uri"]

    change_id = "0123456789abcdef"
    record = {"change_id": change_id, "safeguard": {"fire_at": "2026-11-20 12:00:00"}}
    result = exec_fortios.install_safeguard(device, record, plan, target, exec_fortios.prompt_spec(device.hostname))
    assert result == []
    installed = device.accprofiles[fortios.webhook_names(change_id)["accprofile"]]
    assert {name: value for name, value in installed.items() if value != "none"} == {group: "read-write"}


# the password of the write account in the scripted sessions below (a synthetic value, no device holds it)
SYNTHETIC_PASSWORD = "Synthetic-Secret-77"
SG_USER, SG_PROFILE = "netops-sg-0123456789ab-u", "netops-sg-0123456789ab-p"


def scripted_access(monkeypatch, *ptys, password=SYNTHETIC_PASSWORD):
    """A DeviceAccess of the FortiOS write account whose Fortinet logins open the given scripted sessions in order
    (the Core session with its real frame reader and prompt rules, see _ScriptedFortinetPty)."""
    from contextlib import contextmanager

    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(platform="fortios", name="lab", address="192.0.2.1")
    handle.credential = SimpleNamespace(login="netops-rw", kind="password", use=lambda: password)
    logins = list(ptys)

    @contextmanager
    def fortinet_session(_device, _credential, **_options):
        yield logins.pop(0).shell

    monkeypatch.setattr(access.session, "fortinet_session", fortinet_session)
    return handle, logins


def fragments(value, size=4):
    return {value[index:index + size] for index in range(len(value) - size + 1)}


@pytest.mark.parametrize("key_refused", [False, True])
def test_key_header_sharing_a_password_fragment_keeps_the_webhook_and_secrets_safe(
        tmp_path, monkeypatch, caplog, key_refused):
    password = "W!" + "key:" + "z9?Q"

    class Device(FakeFortiOSWebhook):
        def generate_api_key(self, command, _spec):
            answer = super().generate_api_key(command, _spec)
            if key_refused:
                answer += "Command fail. Return code -1\n"
            pty = _ScriptedFortinetPty(b"fw-ha-a(Primary) # ", [
                command.encode() + b"\r\r\nPlease enter current administrator password: ",
                ("\n" + answer + "Echo: " + password + "\n").replace("\n", "\r\n").encode()
                + b"fw-ha-a(Primary) # ",
            ])
            handle, _ = scripted_access(monkeypatch, pty, password=password)
            try:
                reply = handle.generate_api_key(command, exec_fortios.prompt_spec("fw-ha-a"))
            except access.AccessError as error:
                assert password not in str(error)
                assert self.issued[-1] not in str(error)
                raise
            assert password not in reply and handle.last_answers == ()
            return reply

    device = Device()
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == ("reverted" if key_refused else "confirmed"), steps(record)
    assert ("safeguard_not_verified" in steps(record)) is key_refused
    assert ("9001" in device.policies) is not key_refused
    assert own_objects(device) == []
    assert len(device.issued) == 1
    for output in (json.dumps(record), stored_text(tmp_path), caplog.text):
        assert password not in output and device.issued[0] not in output
        assert not fragments(password).intersection(fragments(output))


def test_an_error_answer_to_the_password_never_carries_the_password_or_a_part_of_it(monkeypatch):
    """Review r2 finding 10: after the password the device is back in the table and its error lines may repeat the
    typed password or a part of it. The answer loses that text where Admin reads it: neither the AccessError (its text
    goes to the journal and the audit as the problem of the installation) nor the answers of the lines hold it."""
    pty = _ScriptedFortinetPty(b"fw-ha-a(Primary) # ", [
        b"config system api-user\r\r\nfw-ha-a(Primary) (api-user) # ",
        b'edit "%s"\r\r\nfw-ha-a(Primary) (%s) # ' % (SG_USER.encode(), SG_USER.encode()),
        b"next\r\r\nPlease enter current administrator password: ",
        b"\r\nnode_check_object fail! for password " + SYNTHETIC_PASSWORD.encode()
        + b"\r\n\r\nvalue parse error before 'Secret-77'\r\nCommand fail. Return code -1\r\n\r\n"
        + b"fw-ha-a(Primary) (api-user) # ",
        b"abort\r\r\nfw-ha-a(Primary) # ",
    ])
    handle, _logins = scripted_access(monkeypatch, pty)
    answered = []
    handle.line_answered = lambda number, answer: answered.append(answer)
    with handle.operation():
        with pytest.raises(access.AccessError) as caught:
            handle.apply(["config system api-user", 'edit "%s"' % SG_USER, ("password", "next"), "end"],
                         exec_fortios.prompt_spec("fw-ha-a"))
    assert [line for line in pty.sent if line != b"\n"][3] == SYNTHETIC_PASSWORD.encode() + b"\n"
    assert "line 3" in str(caught.value) and "was refused by the device" in str(caught.value), str(caught.value)
    assert "<redacted>" in handle.last_answers[2] and "Command fail" in handle.last_answers[2]
    kept = [str(caught.value), *handle.last_answers, *answered]
    assert not [part for text in kept for part in fragments(SYNTHETIC_PASSWORD) if part in text], kept


def test_webhook_key_echo_is_redacted_from_write_answers_and_errors(monkeypatch):
    token = b"x7Y6j2H9w4P8"
    command = b'set value "Bearer ' + token + b'"'
    pty = _ScriptedFortinetPty(b"fw-ha-a(Primary) # ", [
        command + b"\r\r\naccepted\r\nBearer " + token + b"\r\nfw-ha-a(Primary) # ",
        b"next\r\r\nvalue parse error before 'Bearer " + token
        + b"'\r\nCommand fail. Return code -1\r\nfw-ha-a(Primary) # ",
    ])
    handle, _ = scripted_access(monkeypatch, pty)
    answered = []
    handle.line_answered = lambda number, answer: answered.append(answer)
    with pytest.raises(access.AccessError) as caught:
        handle.apply([command.decode(), "next"], exec_fortios.prompt_spec("fw-ha-a"))
    assert len(answered) == 1
    for output in (*handle.last_answers, *answered, str(caught.value)):
        assert "<token>" in output and token.decode() not in output


def test_a_session_lost_while_the_key_is_issued_is_renewed_only_for_the_removal(monkeypatch):
    """Review r2 finding 11: the device issued the key and ended the session before its answer was read. The held
    session stays closed for every command of the operation (a lost write is never continued); the removal of the own
    objects asks for a new login (renew_lost_session) and runs on it."""
    key_request = 'execute api-user generate-key "%s"' % SG_USER
    lost = _ScriptedFortinetPty(b"fw-ha-a(Primary) # ", [
        key_request.encode() + b"\r\r\nPlease enter current administrator password: ", None])
    fresh = _ScriptedFortinetPty(b"fw-ha-a(Primary) # ", [
        b"config system accprofile\r\r\nfw-ha-a(Primary) (accprofile) # ",
        b'delete "%s"\r\r\nfw-ha-a(Primary) (accprofile) # ' % SG_PROFILE.encode(),
        b"end\r\r\nfw-ha-a(Primary) # "])
    handle, logins = scripted_access(monkeypatch, lost, fresh)
    spec = exec_fortios.prompt_spec("fw-ha-a")
    removal = ["config system accprofile", 'delete "%s"' % SG_PROFILE, "end"]
    with handle.operation():
        with pytest.raises(access.AccessError, match="generating the API key"):
            handle.generate_api_key(key_request, spec)
        assert [line for line in lost.sent if line != b"\n"][1] == SYNTHETIC_PASSWORD.encode() + b"\n"
        assert lost.shell._closed and handle.write_session_lost()
        with pytest.raises(access.AccessError):
            handle.apply(removal, spec)
        assert logins == [fresh] and fresh.sent == []
        assert handle.renew_lost_session() is True
        assert handle.apply(removal, spec) == 3
        assert handle.renew_lost_session() is False and not handle.write_session_lost()
    assert [line for line in fresh.sent if line != b"\n"] == [line.encode() + b"\n" for line in removal]


def test_an_installation_interrupted_after_the_key_removes_the_api_user_profile_and_key_on_a_new_session(tmp_path):
    """Review r2 finding 11: the device issued the key and the held session closed before its answer was read. The
    removal of the unverified safeguard logs in again and removes the API user (with its key) and its access profile;
    the policy was never written and the result is reverted, never confirmed."""
    device = FakeFortiOSWebhook()
    device.lose_session_after_key = True
    record = apply_approved(runtime(tmp_path, device), "lab", policy())
    assert record["result"] == "reverted" and "safeguard_not_verified" in steps(record), steps(record)
    assert device.issued and device.renewed == 1 and not device.session_lost
    assert device.api_users == {} and device.accprofiles == {} and own_objects(device) == []
    assert "9001" not in device.policies
    assert not any(block[0] == "config firewall policy" for block in device.applied_blocks)


def test_a_failed_removal_after_the_lost_key_session_is_unknown_blocked_and_names_recover(tmp_path):
    """Review r2 finding 11: when the new login fails as well, the API user, its profile and key may remain: the
    result is unknown (never confirmed), the device is blocked and the journal names the objects and recover, which
    removes them once the device answers again."""
    device = FakeFortiOSWebhook()
    device.lose_session_after_key = True
    device.reconnect_refused = True
    rt = runtime(tmp_path, device)
    record = apply_approved(rt, "lab", policy())
    assert (record["result"], record["reason"]) == ("unknown", "safeguard not verified"), steps(record)
    assert record["device_blocked"] is True and rt.store.blocked("lab") is not None
    names = fortios.webhook_names(record["change_id"])
    [pending] = [step["detail"] for step in record["steps"] if step["step"] == "safeguard_cleanup_pending"]
    assert names["api-user"] in pending and names["accprofile"] in pending and "admin recover" in pending
    assert set(device.api_users) == {names["api-user"]} and set(device.accprofiles) == {names["accprofile"]}
    assert "9001" not in device.policies
    device.session_lost = device.reconnect_refused = False  # the device takes a new login again
    settled = execute.recover(rt, "lab")
    assert settled and "safeguard_removed" in steps(settled[0])
    assert device.api_users == {} and device.accprofiles == {} and own_objects(device) == []
