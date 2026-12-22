"""The rename of a firewall address (update of the attribute name) through plan, apply, readback and undo.

The fake device renames like FortiGate-60F 7.6.8 build3744 as measured on 2026-12-02 (rename "a" to "b" in config
firewall address moves the member of an address group and srcaddr/dstaddr of a policy to the new name in one step and
keeps the uuid; a name an address group holds fails with -163; the name of an existing address asks to overwrite).
The readback runs through the real code (exec_fortios.observe_rename, engine verify over the snapshot text).
"""
from __future__ import annotations

import copy

import pytest
from fake_fortios import DeviceRefused, quoted
from fake_webhook import FakeFortiOSWebhook
from test_execute import make_runtime, request
from test_firewall_service_custom import FakeFortiOS

from netops_admin import plugin_host
from netops_admin import engine, execute, prediction, profiles
from netops_core.plugins.ft.plan import fortios
from netops_admin.errors import Rejected
from approved_apply import approved_apply
from netops_core.plugins.ft.identity import fortios as l1_fortios


class RenamingFortiOS(FakeFortiOS):
    """FortiOS 7.6.8 with address groups and the measured rename."""

    def __init__(self):
        super().__init__()
        self.groups = {"web-group": {"uuid": self._uuid(), "member": "spare-host srv-web"}}
        self.policies["1"]["srcaddr"] = "web-group"
        self.renames = []
        self.reorder_members = False
        self.forget_policy = False

    def snapshot(self):
        self.snapshot_extra = ["config firewall addrgrp"]
        for name, attributes in self.groups.items():
            self.snapshot_extra.append('    edit "%s"' % name)
            for key, value in attributes.items():
                text = value if key == "uuid" else " ".join(quoted(item) for item in value.split())
                self.snapshot_extra.append("        set %s %s" % (key, text))
            self.snapshot_extra.append("    next")
        self.snapshot_extra.append("end")
        return super().snapshot()

    def _rename(self, old, new, accepted):
        if new in self.groups:
            raise DeviceRefused(accepted)  # -163 node_check_object fail
        if new in self.addresses or old not in self.addresses:
            raise DeviceRefused(accepted)  # overwrite prompt / entry not found
        self.renames.append((old, new))
        self.addresses = {new if name == old else name: value for name, value in self.addresses.items()}
        for group in self.groups.values():
            members = [new if item == old else item for item in group["member"].split()]
            group["member"] = " ".join(sorted(members) if self.reorder_members else members)
        for policy in self.policies.values():
            for field in ("srcaddr", "dstaddr"):
                if field in policy and not self.forget_policy:
                    policy[field] = " ".join(new if item == old else item for item in policy[field].split())

    def _run(self, lines, automatic=False):
        done, index = 0, 0
        while index < len(lines):
            block = [line.strip() for line in lines[index:index + 3]]
            if (len(block) == 3 and block[0] == "config firewall address" and block[1].startswith("rename ")
                    and block[2] == "end"):
                tokens = l1_fortios.tokenize(block[1])
                assert len(tokens) == 4 and tokens[2] == "to", block
                if self.fail_at_line is not None and not automatic:
                    raise DeviceRefused(done)
                self._rename(tokens[1], tokens[3], done)
                done, index = done + 3, index + 3
                continue
            end = index + 1
            while end < len(lines) and not (lines[end].strip() == "config firewall address" and end + 1 < len(lines)
                                            and lines[end + 1].strip().startswith("rename ")):
                end += 1
            done += super()._run(lines[index:end], automatic)
            index = end
        return done


def rename(key="srv-web", new="srv-web-new", **fields):
    return request(key=key, op="update", changes={"name": new}, **fields)


def refused(tmp_path, device, req, **runtime_fields):
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device, **runtime_fields), "lab", req)
    return caught.value


def test_rename_is_confirmed_carries_the_references_and_keeps_the_uuid(tmp_path):
    device = RenamingFortiOS()
    uuid = device.addresses["srv-web"]["uuid"]
    rt = make_runtime(tmp_path, device)
    record = approved_apply(rt, "lab", rename())
    assert record["result"] == "confirmed", {name: record.get(name) for name in (
        "reason", "differences", "postcheck_differences", "steps")}
    assert device.renames == [("srv-web", "srv-web-new")]
    assert "srv-web" not in device.addresses and device.addresses["srv-web-new"]["uuid"] == uuid
    assert device.groups["web-group"]["member"] == "spare-host srv-web-new"
    assert device.policies["1"]["dstaddr"] == "srv-web-new"
    plan = record["plan"]
    assert plan["key"] == "srv-web" and plan["op"] == "update"
    assert plan["commands"] == ["config firewall address", '    rename "srv-web" to "srv-web-new"', "end"]
    assert plan["inverse"] == ["config firewall address", '    rename "srv-web-new" to "srv-web"', "end"]
    assert plan["predicted"]["before"] == {"name": "srv-web", "uuid": uuid, "comment": "web",
                                           "subnet": "192.0.2.20 255.255.255.255"}
    assert plan["predicted"]["after"] == dict(plan["predicted"]["before"], name="srv-web-new")
    assert any("firewall addrgrp / web-group: member" in check and "firewall policy / 1: dstaddr" in check
               for check in plan["prechecks"])
    assert plan["firmware_support"]["status"] == "tested"
    assert not device.stitches and not device.triggers and not device.actions
    back = execute.undo(rt, record["change_id"], "investigated")
    assert back["result"] == "confirmed", back
    assert back["plan"]["key"] == "srv-web-new"
    assert back["plan"]["commands"] == plan["inverse"]
    assert device.renames[-1] == ("srv-web-new", "srv-web")
    assert device.addresses["srv-web"]["uuid"] == uuid and "srv-web-new" not in device.addresses
    assert device.groups["web-group"]["member"] == "spare-host srv-web"
    assert device.policies["1"]["dstaddr"] == "srv-web"


def test_the_safeguard_returns_the_old_name_when_the_rename_is_not_confirmed(tmp_path):
    device = RenamingFortiOS()
    device.forget_policy = True  # a device that would leave the policy on the old name: the rest differs
    rt = make_runtime(tmp_path, device)
    record = approved_apply(rt, "lab", rename())
    assert record["result"] != "confirmed"
    assert "configuration outside the planned object changed" in record.get("postcheck_differences", [])
    assert device.renames[-1] == ("srv-web-new", "srv-web")
    assert "srv-web" in device.addresses and "srv-web-new" not in device.addresses


def test_a_reordered_group_member_is_a_difference(tmp_path):
    device = RenamingFortiOS()
    device.groups["web-group"]["member"] = "srv-web spare-host"
    device.reorder_members = True
    record = approved_apply(make_runtime(tmp_path, device), "lab", rename(new="zz-srv"))
    assert record["result"] != "confirmed"
    assert "configuration outside the planned object changed" in record.get("postcheck_differences", [])


@pytest.mark.parametrize("new,fragment", [
    ("web-group", "already used in the configuration"),
    ("spare-host", "already used in the configuration"),
    ("all", "already used in the configuration"),
    ("SRV-WEB", "differs from the current one only in letter case"),
    ("srv-web", "equals the current name"),
    ("netops-enroll-x", "reserved"),
])
def test_a_name_in_use_is_refused_before_any_write(tmp_path, new, fragment):
    device = RenamingFortiOS()
    caught = refused(tmp_path, device, rename(new=new))
    assert fragment in " ".join(caught.reasons)
    assert not device.applied_blocks and not device.renames


def test_a_vip_name_is_refused(tmp_path):
    device = RenamingFortiOS()
    device.snapshot_extra_vip = True
    original = device.snapshot

    def with_vip():
        text = original()
        return text.replace("config firewall policy\n", 'config firewall vip\n    edit "vip-web"\n'
                            '        set extip 192.0.2.50\n        set mappedip "192.0.2.20"\n    next\nend\n'
                            "config firewall policy\n", 1)
    device.snapshot = with_vip
    caught = refused(tmp_path, device, rename(new="vip-web"))
    assert "already used" in " ".join(caught.reasons) and not device.applied_blocks


def test_any_other_reference_refuses_the_rename(tmp_path):
    device = RenamingFortiOS()
    original = device.snapshot
    device.snapshot = lambda: original().replace("config firewall policy\n", (
        "config firewall local-in-policy\n    edit 1\n        set srcaddr \"srv-web\"\n    next\nend\n"
        "config firewall policy\n"), 1)
    caught = refused(tmp_path, device, rename())
    assert "firewall local-in-policy / 1: srcaddr" in " ".join(caught.reasons)
    assert not device.applied_blocks


def test_an_excluded_group_member_refuses_the_rename(tmp_path):
    device = RenamingFortiOS()
    device.groups["web-group"] = {"uuid": device._uuid(), "member": "spare-host", "exclude": "enable",
                                  "exclude-member": "srv-web"}
    caught = refused(tmp_path, device, rename())
    assert "exclude-member" in " ".join(caught.reasons) and not device.applied_blocks


def test_protected_objects_refuse_the_rename(tmp_path):
    device = RenamingFortiOS()
    reasons = " ".join(refused(tmp_path / "p", device, rename(), protected={"firewall policy": ["1"]}).reasons)
    assert "protected firewall policy 1" in reasons
    reasons = " ".join(refused(tmp_path / "g", device, rename(), protected={"firewall addrgrp": ["web-group"]}).reasons)
    assert "protected address group web-group" in reasons
    reasons = " ".join(refused(tmp_path / "a", device, rename(), protected={"firewall address": ["srv-web"]}).reasons)
    assert "is protected" in reasons
    reasons = " ".join(refused(tmp_path / "n", device, rename(new="keep-me"),
                               protected={"firewall address": ["keep-me"]}).reasons)
    assert "the new name 'keep-me' is protected" in reasons
    assert not device.applied_blocks


@pytest.mark.parametrize("op,changes,fragment", [
    ("update", {"name": "x-new", "comment": "c"}, "changes only the name"),
    ("create", {"name": "x-new", "subnet": "192.0.2.9/32"}, "takes no name attribute"),
])
def test_the_name_is_a_request_of_its_own(tmp_path, op, changes, fragment):
    device = RenamingFortiOS()
    key = "srv-web" if op == "update" else "brand-new"
    caught = refused(tmp_path, device, request(key=key, op=op, changes=changes))
    assert fragment in " ".join(caught.reasons) and not device.applied_blocks


def test_a_missing_address_is_refused(tmp_path):
    device = RenamingFortiOS()
    caught = refused(tmp_path, device, rename(key="not-there"))
    assert "does not exist" in " ".join(caught.reasons)


def test_endpoint_impact_is_not_taken_by_a_rename(tmp_path):
    device = RenamingFortiOS()
    caught = refused(tmp_path, device, rename(endpoint_impact="srv-web"))
    assert "endpoint_impact is not supported" in " ".join(caught.reasons)


def test_the_webhook_firmware_refuses_the_rename(tmp_path):
    device = FakeFortiOSWebhook()
    caught = refused(tmp_path, device, rename())
    assert caught.reason_codes == [fortios.NO_REST_INVERSE]
    assert not device.applied_blocks


def test_the_rename_is_untested_on_other_builds(tmp_path):
    device = RenamingFortiOS()
    device.firmware = ("7.6.7", "3704")
    preview = execute.preview(make_runtime(tmp_path, device), "lab", rename())
    assert preview["result"] == "ready", preview
    assert preview["firmware_support"]["status"] == "untested"
    assert preview["firmware_support"]["tested_versions"] == ["7.6.8 build3744"]


def test_apply_without_the_preview_hash_is_refused(tmp_path):
    device = RenamingFortiOS()
    with pytest.raises(Rejected) as caught:
        execute.apply(make_runtime(tmp_path, device), "lab", rename())
    assert caught.value.reason_codes == ["plan_changed"] or "preview" in " ".join(caught.value.reasons)
    assert not device.applied_blocks and not device.renames


def test_a_rename_is_no_batch_step(tmp_path):
    from netops_admin.request import parse_request
    import json
    body = {"device": "lab", "table": "batch", "op": "update", "key": "batch", "reason": "r", "user_request": "u",
            "request_id": "req-batch-rename-1", "changes": [
                {"table": "firewall address", "op": "update", "key": "srv-web", "changes": {"name": "srv-web-new"}},
                {"table": "firewall address", "op": "update", "key": "spare-host", "changes": {"comment": "x"}}]}
    device = RenamingFortiOS()
    with pytest.raises(Rejected) as caught:
        approved_apply(make_runtime(tmp_path, device), "lab", parse_request(json.dumps(body).encode()))
    assert "not a batch step" in " ".join(caught.value.reasons)
    assert not device.applied_blocks


def test_prediction_renames_the_address_and_its_references(tmp_path):
    device = RenamingFortiOS()
    text = device.snapshot()
    plan = engine.build_plan("fortios", device.snapshot().encode(), rename(), protected={})
    predicted = prediction.snapshot_after(text, plan)
    snapshot = fortios.load(predicted, plan["firmware"], requests=plugin_host.host().request)
    assert "srv-web" not in snapshot.entries("firewall address")
    assert snapshot.entries("firewall address")["srv-web-new"].value("uuid") == device.addresses["srv-web"]["uuid"]
    assert snapshot.entries("firewall addrgrp")["web-group"].values("member") == ("spare-host", "srv-web-new")
    assert snapshot.entries("firewall policy")["1"].values("dstaddr") == ("srv-web-new",)
    assert engine.verify(plan, predicted.encode(), "after")["result"] == "match"
    assert engine.verify(plan, text.encode(), "before")["result"] == "match"
    assert engine.verify(plan, text.encode(), "after")["result"] == "mismatch"


def test_a_plan_whose_uuid_differs_is_no_match(tmp_path):
    device = RenamingFortiOS()
    text = device.snapshot()
    plan = engine.build_plan("fortios", device.snapshot().encode(), rename(), protected={})
    predicted = prediction.snapshot_after(text, plan)
    other = predicted.replace(device.addresses["srv-web"]["uuid"], "00000000-0000-4000-8000-999999999999")
    verdict = engine.verify(plan, other.encode(), "after")
    assert verdict["result"] == "mismatch" and any(item.startswith("uuid:") for item in verdict["differences"])
    both = predicted.replace('config firewall address\n', 'config firewall address\n    edit "srv-web"\n'
                             '        set subnet 192.0.2.99 255.255.255.255\n    next\n', 1)
    verdict = engine.verify(plan, both.encode(), "after")
    assert "firewall address srv-web still exists" in verdict["differences"]


def test_the_read_plan_keeps_its_hash(tmp_path):
    device = RenamingFortiOS()
    plan = engine.build_plan("fortios", device.snapshot().encode(), rename(), protected={})
    engine._read_plan(copy.deepcopy(plan))
    changed = copy.deepcopy(plan)
    changed["predicted"]["after"]["name"] = "elsewhere"
    with pytest.raises(Rejected):
        engine._read_plan(changed)


def test_profile_names_the_rename_attribute():
    profile = profiles.find_profile("fortios", "firewall address", "7.6.8 build3744")
    attribute = profile.attributes["name"]
    assert attribute.update and attribute.referenced_update and not attribute.unset
    assert attribute.pattern.pattern == profile.key_pattern.pattern
