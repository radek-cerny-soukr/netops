"""FortiOS vault-backed operation regressions through Admin and a simulated FortiOS SSH session."""
from __future__ import annotations

import json

import pytest
from fake_fortios_af34 import PHASE1, FakeFortiOSAF34
from test_af34_r3 import TargetReply, assert_no_value, recreate, update_dh_groups, versions
from test_af34_secrets import GATEWAY, PHASE1_CHANGES, PSK, ask, created, lab, steps  # noqa: F401 (fixture)
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import execute


class NestedGateway(FakeFortiOSAF34):
    def _settle(self):
        super()._settle()
        for item in self.tables[PHASE1].objects.values():
            item["children"].setdefault("ipv4-exclude-range", {"1": {"start-ip": "192.0.2.10",
                                                                     "end-ip": "192.0.2.20"}})

    def _derived_lines(self, name):
        lines = super()._derived_lines(name)
        return lines[:-1] + ["        config ipv6", "            set ip6-address 2001:db8::1/64",
                             "            config ip6-extra-addr", "                edit 2001:db8::2/64",
                             "                next", "            end", "        end", lines[-1]]


def test_nested_gateway_and_interface_allow_create_update_and_remove(lab):
    runtime = lab(NestedGateway())
    _, original = created(runtime)
    assert original["result"] == "confirmed", (original["reason"], steps(original))
    updated = update_dh_groups(runtime)
    preview = execute.preview_undo(runtime, original["change_id"], "remove", issue=True)
    assert preview["result"] == "ready"
    result = execute.undo(runtime, original["change_id"], "remove", preview["plan_sha256"])

    assert result["result"] == "removed"
    device = runtime.lab.device
    assert GATEWAY not in device.tables[PHASE1].objects and GATEWAY not in device.derived
    assert runtime.store.operation(updated)["result"] == "confirmed"
    assert runtime.store.blocked("lab") is None


class BrokenInterfaceReply(NestedGateway):
    closer = None

    def check_query(self, command):
        answer = super().check_query(command)
        if command == f'show system interface "{GATEWAY}"' and self.closer is not None:
            return answer.replace("        end\n    next", self.closer + "    next", 1)
        return answer


@pytest.mark.parametrize("closer", ["", "        next\n"], ids=["missing-end", "mismatched-closer"])
def test_unbalanced_nested_interface_is_unreadable(lab, closer):
    device = BrokenInterfaceReply()
    device.closer = closer
    runtime = lab(device)

    _, result = created(runtime)

    assert result["result"] == "unknown"
    assert result["reason"] == "readback unavailable after the write: check account object or derived interface"
    assert len(runtime.lab.device.applied_blocks) == 1


class VanishingGateway(FakeFortiOSAF34):
    vanish_on_target_read = False

    def query(self, command):
        if self.vanish_on_target_read and command == f'show {PHASE1} "{GATEWAY}"':
            del self.tables[PHASE1].objects[GATEWAY]
            del self.derived[GATEWAY]
        return super().query(command)


def test_remove_refuses_a_gateway_that_vanishes_on_the_targeted_read(lab):
    runtime = lab(VanishingGateway())
    _, original = created(runtime)
    preview = execute.preview_undo(runtime, original["change_id"], "remove", issue=True)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.vanish_on_target_read = True
    runtime.lab.store(device)

    result = execute.undo(runtime, original["change_id"], "remove", preview["plan_sha256"])

    assert result["result"] == "rejected"
    assert result["reason_codes"] == ["secret_object_changed"]
    assert "change_start" not in steps(result)
    assert len(runtime.lab.device.applied_blocks) == 1
    assert runtime.store.blocked("lab") is None


class WriteAccountEditReply(TargetReply):
    def fault(self, command, answer):
        if command == self.target and self.failure == "changed":
            return "\n".join('        set comments "concurrent comment"' if line.lstrip().startswith("set comments ")
                             else line for line in answer.split("\n"))
        return super().fault(command, answer)


@pytest.mark.parametrize(("fault", "code", "reason"), [
    ("status", "secret_target_read_unreadable", "did not return a complete object"),
    ("ambiguous", "secret_target_read_unreadable", "did not return a complete object"),
    ("changed", "secret_object_changed", "write account sees the object in another state"),
])
def test_edit_refuses_the_second_target_read_by_the_write_account(lab, fault, code, reason):
    runtime = lab(WriteAccountEditReply())
    created(runtime)
    request = ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"})
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"
    device = runtime.lab.device
    device.target = f'show {PHASE1} "{GATEWAY}"'
    device.failure = fault
    runtime.lab.store(device)

    with pytest.raises(execute.Rejected) as exc:
        execute.apply(runtime, "lab", request, expected_plan_sha256=preview["plan_sha256"])

    assert exc.value.reason_codes == [code]
    assert reason in exc.value.reasons[0]
    assert len(runtime.lab.device.applied_blocks) == 1
    assert runtime.store.blocked("lab") is None


@pytest.mark.parametrize("timestamps", ["missing", "tied"])
def test_edit_refuses_when_confirmed_creates_cannot_be_ordered(lab, timestamps):
    runtime = lab()
    first, second = recreate(runtime)
    request = ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"})
    ready = execute.preview(runtime, "lab", request)
    assert ready["result"] == "ready"
    for record in (first, second):
        for field in ("finished_at_epoch", "created_at_epoch", "created_at"):
            if timestamps == "missing":
                record.pop(field)
            else:
                record[field] = first[field]
        runtime.store.save(record)

    refused = execute.preview(runtime, "lab", request)
    with pytest.raises(execute.Rejected) as exc:
        execute.apply(runtime, "lab", request, expected_plan_sha256=ready["plan_sha256"])

    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == exc.value.reason_codes == ["state_unreadable"]
    assert "cannot determine the latest confirmed create" in refused["reasons"][0]
    assert len(runtime.lab.device.applied_blocks) == 2
    assert versions(runtime, first) == [first["change_id"]]
    assert versions(runtime, second) == [second["change_id"]]


@pytest.mark.parametrize("op", ["create", "update"])
def test_literal_vault_value_in_public_comments_is_refused_and_audited(lab, tmp_path, op):
    runtime = lab()
    before = []
    changes = PHASE1_CHANGES if op == "create" else {"dhgrp": "21"}
    # 1.0.21: a gateway update never writes comments; the update carrying the value is refused for the attribute
    # (fortios_ipsec_target_invalid) before any vault value is loaded, and the value stays out of every answer,
    # record and audit event
    code = "secret_ref_unusable" if op == "create" else "fortios_ipsec_target_invalid"
    if op == "update":
        _, record = created(runtime)
        before.append(record["change_id"])
    ready = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, op, changes))
    assert ready["result"] == "ready"
    unsafe = ask(PHASE1, GATEWAY, op, dict(changes, comments="operator text " + PSK))

    refused = execute.preview(runtime, "lab", unsafe)
    with pytest.raises(execute.Rejected) as exc:
        execute.apply(runtime, "lab", unsafe, expected_plan_sha256=ready["plan_sha256"])

    assert_no_value(runtime, tmp_path, refused, exc.value)
    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == exc.value.reason_codes == [code]
    assert ("a vault value would be written outside its secret attribute" in refused["reasons"] if op == "create"
            else "refused: comments" in " ".join(refused["reasons"]))
    events = [json.loads(line) for line in runtime.audit.path.read_text().splitlines()]
    rejections = [{name: value for name, value in event.items() if name != "at"}
                  for event in events if event["event"] == "preview-rejected"]
    # an attribute refusal of the update is not a secret refusal and is not audited as one
    assert rejections == ([{"event": "preview-rejected", "device": "lab", "platform": "fortios",
                            "table": PHASE1, "op": op, "reason_code": code}] if op == "create" else [])
    assert [record["change_id"] for record in runtime.store.records()] == before
    assert len(runtime.lab.device.applied_blocks) == len(before)


def test_update_preview_refuses_a_vault_value_already_in_public_state(lab, tmp_path):
    runtime = lab()
    created(runtime)
    device = runtime.lab.device
    device.tables[PHASE1].objects[GATEWAY]["attrs"]["comments"] = PSK
    runtime.lab.store(device)

    refused = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"dhgrp": "21"}))

    assert_no_value(runtime, tmp_path, refused)
    assert refused["result"] == "rejected"
    assert refused["reason_codes"] == ["secret_ref_unusable"]
    assert len(runtime.lab.device.applied_blocks) == 1
