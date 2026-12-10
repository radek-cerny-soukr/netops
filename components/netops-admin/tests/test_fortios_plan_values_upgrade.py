"""Upgrade from 1.0.18: FortiOS plans of Admin 1.0.18 on a device whose configuration holds a value that 1.0.19 masks.

1.0.19 masks the token in the path of an incoming webhook URL, PagerDuty integration keys in a JSON body and the
FortiToken Mobile activation code (docs/security/secret-classes.md). A FortiOS plan binds the hash of the public text
outside its object (rest_sha256) and the hash of the secret tags of the read (secret_digest); Admin 1.0.18 computed
both over a public text that showed these values. The plan in fixtures/fortios_plan_1_0_18 was written by Admin 1.0.18
itself (make_fixture.py, PROVENANCE.md) for the configuration below, with the predicted configuration after its
change. recover and the undo of a confirmed operation compare the device with such a plan (engine.verify); the undo
preview plans the inverse against it.

Two more plans of Admin 1.0.18 (plan-vdom.json, plan-comment.json): a plan in a VDOM of a multi-VDOM device whose
activation code is inside `config vdom` / `edit root` / `config user fortitoken` and whose webhook is inside
`config global`, and a plan whose own object holds a webhook URL with its token in a published value (the comment of a
firewall address; Admin has no profile for `system automation-action`).
"""
import json
from pathlib import Path

import pytest

from conftest import request_bytes
from netops_admin import engine, execute, fortios_redact, fortios_write_scope
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

FIXTURE = Path(__file__).parent / "fixtures" / "fortios_plan_1_0_18"
KEY = b"k" * 32
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=0:user=netops-test-rw\n"
HOOK_TOKEN = "Pr0bAdmX7qLm2Wv9Nc4Tz8Hd"
ROUTING_KEY = "e93facc04764012d7bfb002500d5d1a6"
ACTIVATION_CODE = "PRB7Q2LM9XC4VN8B"
BEFORE = ("config firewall address\n"
          "    edit \"existing-host\"\n"
          "        set subnet 192.0.2.20 255.255.255.255\n"
          "    next\n"
          "end\n"
          "config system automation-action\n"
          "    edit \"discord-ops\"\n"
          "        set action-type webhook\n"
          "        set protocol https\n"
          "        set uri \"https://discord.com/api/webhooks/1187364520918273645/%s\"\n"
          "    next\n"
          "    edit \"pagerduty\"\n"
          "        set action-type webhook\n"
          "        set protocol https\n"
          "        set uri \"events.example.net/v2/enqueue\"\n"
          "        set http-body \"{\\\"routing_key\\\": \\\"%s\\\", \\\"event_action\\\": \\\"trigger\\\"}\"\n"
          "    next\n"
          "end\n"
          "config user fortitoken\n"
          "    edit \"FTKMOB1234567890\"\n"
          "        set activation-code \"%s\"\n"
          "    next\n"
          "end\n") % (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE)
# the change of the plan: an address object (request_bytes: firewall address create new-host)
REQUEST = {}
# N2: the same values on a multi-VDOM device, in the form of a scoped backup (fortios_write_scope.project): the webhook
# inside config global, the address and the activation code inside config vdom / edit root.
VDOM = "root"
VDOM_HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=1:user=netops-test-rw\n"
VDOM_BEFORE = ("config global\n"
               "config system global\n"
               "    set vdom-mode multi-vdom\n"
               "end\n"
               "config system automation-action\n"
               "    edit \"discord-ops\"\n"
               "        set action-type webhook\n"
               "        set protocol https\n"
               "        set uri \"https://discord.com/api/webhooks/1187364520918273645/%s\"\n"
               "    next\n"
               "end\n"
               "end\n"
               "config vdom\n"
               "edit root\n"
               "config firewall address\n"
               "    edit \"existing-host\"\n"
               "        set subnet 192.0.2.20 255.255.255.255\n"
               "    next\n"
               "end\n"
               "config user fortitoken\n"
               "    edit \"FTKMOB1234567890\"\n"
               "        set activation-code \"%s\"\n"
               "    next\n"
               "end\n"
               "next\n"
               "end\n") % (HOOK_TOKEN, ACTIVATION_CODE)
# N5: the object of the plan holds a webhook URL with its token in its comment; the plan replaces the comment, so its
# undo restores that URL.
COMMENT_TOKEN = "Pr0bAdmC0mm3ntT0k9Xq2Lw7"
COMMENT_URL = "https://discord.com/api/webhooks/1187364520918273646/" + COMMENT_TOKEN
COMMENT_BEFORE = BEFORE.replace("        set subnet 192.0.2.20 255.255.255.255\n",
                                "        set subnet 192.0.2.20 255.255.255.255\n"
                                "        set comment \"%s\"\n" % COMMENT_URL, 1)
COMMENT_REQUEST = {"op": "update", "key": "existing-host", "changes": {"comment": "moved to the ops channel"},
                   "reason": "the webhook moved", "user_request": "replace the comment of existing-host"}

# The journal records of Admin 1.0.18 in record-crash.json and record-unknown.json (make_fixture.py; read by
# test_admin_plan_output_1_0_18.py): an update of the subnet of the address spare-host of FakeFortiOS whose comment holds
# a Discord webhook URL with its token, a PagerDuty JSON body with its routing_key and a FortiToken activation code,
# all of which Admin 1.0.18 published.
RECORD_TOKEN = "Pr0bAdmRec0rdT0k9Xq2Lw7Z"
RECORD_ROUTING_KEY = "4c7d1e0f9a8b7c6d5e4f3a2b1c0d9e8f"
RECORD_CODE = "PRB5RECQ2LM9XC4V"
RECORD_COMMENT = ('ops https://discord.com/api/webhooks/1187364520918273649/%s {"routing_key": "%s"} '
                  'activation-code %s') % (RECORD_TOKEN, RECORD_ROUTING_KEY, RECORD_CODE)
RECORD_KEY = "spare-host"
RECORD_REQUEST = {"op": "update", "key": RECORD_KEY, "changes": {"subnet": "192.0.2.41/32"},
                  "reason": "the spare host moved", "user_request": "move spare-host to 192.0.2.41",
                  "request_id": "req-record-1018-0001"}


def plan_1018(name="plan.json"):
    return json.loads((FIXTURE / name).read_text())


def public(text):
    """A live read of 1.0.19: the public text with the secret digest of the key."""
    return fortios_redact.public_text(text, KEY).encode("utf-8")


def test_the_plan_is_one_of_admin_1_0_18():
    plan = plan_1018()
    assert plan["admin_version"] == "1.0.18" and plan["snapshot_input"] == "redacted-v2"
    assert engine._read_plan(plan)["plan_sha256"] == plan["plan_sha256"]
    # Admin 1.0.18 published the values that 1.0.19 masks
    after = (FIXTURE / "after.conf").read_text()
    assert all(value in after for value in (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE))


def test_recover_and_undo_compare_the_device_with_a_plan_of_1_0_18():
    plan = plan_1018()
    after = (FIXTURE / "after.conf").read_text()
    before, done = public(HEADER + BEFORE), public(after)
    assert all(value not in bytes(done).decode() for value in (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE))
    # recover: the device still in the state before the write, or in the state after it
    verdicts = {"before": engine.verify(plan, before, "before"), "after": engine.verify(plan, done, "after")}
    assert all(verdict["result"] == "match" and verdict["secrets"] == "unchanged" for verdict in verdicts.values()), \
        verdicts
    assert engine.verify(plan, before, "after")["result"] == "mismatch"
    # a changed secret of the device is still a change
    changed = public(after.replace(ACTIVATION_CODE, "PRB0000000000000"))
    assert engine.verify(plan, changed, "after")["secrets"] == "changed"
    changed = public(after.replace(HOOK_TOKEN, "Pr0bAdmOtherTokenValue00"))
    assert engine.verify(plan, changed, "after")["result"] == "mismatch"
    # the undo of the confirmed operation: the inverse planned against the device after the change
    record = {"status": "finished", "result": "confirmed", "plan": plan, "device": plan["device"] or "lab",
              "change_id": "c" * 32, "kind": "change"}
    undo = execute.undo_request(record, "undo after the upgrade")
    request = undo[0] if isinstance(undo, tuple) else undo
    inverse = engine.build_plan("fortios", done, request, undo=True, undo_plan=plan, device=record["device"])
    assert inverse["op"] == "delete" and inverse["predicted"]["after"] is None
    assert engine.verify(inverse, done, "before")["result"] == "match"
    published = json.dumps([verdicts, inverse])
    assert all(value not in published for value in (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE))


def test_a_vdom_plan_of_1_0_18():
    """N2: the activation code inside config vdom / edit root / config user fortitoken and the webhook inside
    config global are masked like those of a device without VDOMs; recover, the undo and its comparison accept the
    plan of 1.0.18."""
    plan = plan_1018("plan-vdom.json")
    assert plan["admin_version"] == "1.0.18" and plan["vdom"] == VDOM
    assert engine._read_plan(plan)["plan_sha256"] == plan["plan_sha256"]
    after = (FIXTURE / "after-vdom.conf").read_text()
    assert after.split("\n")[1] == fortios_write_scope.MARKER + VDOM
    assert all(value in after for value in (HOOK_TOKEN, ACTIVATION_CODE))
    values = (HOOK_TOKEN, ACTIVATION_CODE)
    # the scoped backup itself: the wrappers do not change the classification
    wrapped = fortios_redact.public_text(VDOM_HEADER + VDOM_BEFORE, KEY)
    assert all(value not in wrapped for value in values)
    assert "        set activation-code %s\n" % fortios_redact.PLACEHOLDER in wrapped
    assert wrapped.released is not None and all(value in wrapped.released for value in values)
    # a live read: Admin composes the VDOM view and redacts it (access._vdom_snapshot)
    before = public(fortios_write_scope.project(VDOM_HEADER + VDOM_BEFORE, VDOM))
    done = public(after)
    assert all(value not in bytes(text).decode() for text in (before, done) for value in values)
    verdicts = {"before": engine.verify(plan, before, "before"), "after": engine.verify(plan, done, "after")}
    assert all(verdict["result"] == "match" and verdict["secrets"] == "unchanged" for verdict in verdicts.values()), \
        verdicts
    # the file of the CLI in the scoped form (projected and redacted by verify, no secret digest)
    offline = engine.verify(plan, (VDOM_HEADER + VDOM_BEFORE).encode(), "before", offline=True)
    assert offline["result"] == "match" and offline["secrets"] == "not-compared", offline
    # a changed value is still a change
    assert engine.verify(plan, public(after.replace(ACTIVATION_CODE, "PRB0000000000000")), "after")["secrets"] == \
        "changed"
    assert engine.verify(plan, public(after.replace(HOOK_TOKEN, "Pr0bAdmOtherTokenValue00")), "after")["result"] == \
        "mismatch"
    record = {"status": "finished", "result": "confirmed", "plan": plan, "device": plan["device"] or "lab",
              "change_id": "d" * 32, "kind": "change"}
    undo = execute.undo_request(record, "undo after the upgrade")
    request = undo[0] if isinstance(undo, tuple) else undo
    inverse = engine.build_plan("fortios", done, request, undo=True, undo_plan=plan, device=record["device"],
                                vdom=VDOM)
    assert inverse["op"] == "delete" and inverse["vdom"] == VDOM and inverse["predicted"]["after"] is None
    assert inverse["commands"][:2] == ["config vdom", 'edit "%s"' % VDOM]
    assert engine.verify(inverse, done, "before")["result"] == "match"
    published = json.dumps([verdicts, offline, inverse, str(wrapped)])
    assert all(value not in published for value in values)


def test_the_undo_of_a_plan_of_1_0_18_whose_object_holds_a_webhook_token():
    """N5: Admin 1.0.18 published the webhook URL in the comment of the object it changed, so its plan records that
    URL as the state before the change, and the undo restores it. Recover compares the device with the plan; the undo
    preview of 1.0.19 refuses to plan a value that it masks (fortios_redacted_in_plan) and names only the attribute."""
    plan = plan_1018("plan-comment.json")
    assert plan["admin_version"] == "1.0.18" and plan["op"] == "update" and plan["key"] == "existing-host"
    assert plan["predicted"]["before"]["comment"] == COMMENT_URL
    after = (FIXTURE / "after-comment.conf").read_text()
    assert COMMENT_TOKEN not in after and HOOK_TOKEN in after
    before, done = public(HEADER + COMMENT_BEFORE), public(after)
    assert COMMENT_TOKEN not in bytes(before).decode()
    verdicts = {"before": engine.verify(plan, before, "before"), "after": engine.verify(plan, done, "after")}
    assert all(verdict["result"] == "match" and verdict["secrets"] == "unchanged" for verdict in verdicts.values()), \
        verdicts
    record = {"status": "finished", "result": "confirmed", "plan": plan, "device": plan["device"] or "lab",
              "change_id": "e" * 32, "kind": "change"}
    undo = execute.undo_request(record, "undo after the upgrade")
    request = undo[0] if isinstance(undo, tuple) else undo
    assert request.changes == {"comment": COMMENT_URL}
    with pytest.raises(Rejected) as refused:
        engine.build_plan("fortios", done, request, undo=True, undo_plan=plan, device=record["device"])
    assert refused.value.reason_codes == [fortios_redact.REDACTED_IN_PLAN]
    assert "comment" in str(refused.value)
    published = json.dumps([verdicts, refused.value.reasons, refused.value.reason_codes, refused.value.reason_details,
                            str(refused.value)])
    assert all(value not in published for value in (COMMENT_TOKEN, HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE))
