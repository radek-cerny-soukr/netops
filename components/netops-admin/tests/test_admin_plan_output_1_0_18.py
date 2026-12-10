"""Upgrade from 1.0.18: no output of Admin gives a value that 1.0.19 masks from a stored record or plan of 1.0.18.

A journal record of Admin 1.0.18 holds its plan with the values that the value rules of 1.0.18 published and those of
1.0.19 mask: the token in the path of an incoming webhook URL, a PagerDuty routing_key in a JSON body and a FortiToken
activation code (docs/security/redaction-versions.md, rule 4). The journal is never rewritten (plan_sha256 binds the
plan); every output projects these values when it reads the journal (public_output), and the comparison of verify
writes no value of the stored plan into a new record (engine._difference).

Real path: the records in fixtures/fortios_plan_1_0_18 were written by Admin 1.0.18 itself (make_fixture.py,
PROVENANCE.md): execute.apply of an update of the subnet of spare-host on FakeFortiOS, whose comment holds the three
values (RECORD_COMMENT), interrupted right after the change (record-crash.json, the operation stays running with its
safeguard) or with the management path lost right after the safeguard was removed (record-unknown.json, unknown and
blocked). The device is FakeFortiOS in the state that run left; the journal of 1.0.19 holds the record of 1.0.18 as it
was written. The CLI runs through cli.main, the MCP tools through the FastMCP client, recover and the unblock through
execute over the Admin access of the simulated device.
"""
from __future__ import annotations

import asyncio
import dataclasses
import datetime
import itertools
import json

import pytest
from approved_apply import approved_apply
from fake_fortios import FakeFortiOS
from test_execute import make_runtime, request
from test_fortios_plan_values_upgrade import (FIXTURE, RECORD_CODE, RECORD_COMMENT, RECORD_KEY, RECORD_REQUEST,
                                              RECORD_ROUTING_KEY, RECORD_TOKEN)

from netops_admin import cli, config, engine, fortios_redact, junos_aaa, public_output
from netops_admin.cli import main
from netops_admin.errors import Rejected

fastmcp = pytest.importorskip("fastmcp")

from netops_admin import mcp_server  # noqa: E402

VALUES = (RECORD_TOKEN, RECORD_ROUTING_KEY, RECORD_CODE)
# what the public form of the comment keeps: the host and the ID of the webhook, the member name, the label
PUBLIC_COMMENT = ('ops https://discord.com/api/webhooks/1187364520918273649/%s {"routing_key": "%s"} '
                  'activation-code %s') % ((fortios_redact.SECRET,) * 3)
PERSON = "moved to the ops channel"


def leaks(text):
    return [value for value in VALUES if value in text]


def stored(name):
    document = json.loads((FIXTURE / name).read_text())
    return document["record"], document["blocked"], document["device"]


def device_of(state):
    """FakeFortiOS in the state the run of Admin 1.0.18 left (make_fixture._device_state)."""
    device = FakeFortiOS()
    device.addresses, device.actions, device.triggers = state["addresses"], state["actions"], state["triggers"]
    device.stitches, device.trigger_types = state["stitches"], state["trigger_types"]
    device.fired = set(state["fired"])
    device.clock = datetime.datetime.fromisoformat(state["clock"])
    device.uuids = itertools.count(state["next_uuid"])
    return device


def journal(tmp_path, name):
    """The runtime of 1.0.19 whose journal holds the record of 1.0.18 (and its block) as 1.0.18 wrote them."""
    record, blocked, state = stored(name)
    device = device_of(state)
    runtime = make_runtime(tmp_path, device)
    runtime.store.save(record)
    if blocked is not None:
        runtime.store.block(blocked["device"], blocked["change_id"], blocked["reason"])
    return device, runtime, record


def journal_text(runtime, change_id):
    return (runtime.store.operations / ("%s.json" % change_id)).read_text()


def run_cli(monkeypatch, capsys, runtime, *argv):
    monkeypatch.setattr(config, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    code = main([argv[0], "--config", "admin.json", *argv[1:]])
    return code, capsys.readouterr().out


def serve(monkeypatch, runtime):
    runtime.config = dataclasses.replace(runtime.config, mcp_undo=True)
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda _config, **_options: runtime)


def call(name, arguments):
    async def run():
        async with fastmcp.Client(mcp_server.mcp) as client:
            result = await client.call_tool(name, arguments, raise_on_error=False)
            if result.structured_content is not None:
                return result.structured_content
            return json.loads(result.content[0].text)

    return asyncio.run(run())


def test_the_records_are_ones_of_admin_1_0_18():
    for name in ("record-crash.json", "record-unknown.json"):
        record, _blocked, state = stored(name)
        plan = record["plan"]
        assert plan["admin_version"] == "1.0.18" and plan["snapshot_input"] == "redacted-v2"
        assert engine._read_plan(plan)["plan_sha256"] == plan["plan_sha256"]
        assert plan["predicted"]["before"]["comment"] == plan["predicted"]["after"]["comment"] == RECORD_COMMENT
        assert state["addresses"][RECORD_KEY]["comment"] == RECORD_COMMENT
    assert stored("record-crash.json")[0]["status"] == "running"
    assert stored("record-unknown.json")[0]["result"] == "unknown"


def test_the_public_text_masks_what_the_public_text_of_a_read_masks():
    """The projection gives the comment as the public text of a live read of 1.0.19 shows it (Public)."""
    assert public_output.public_text(RECORD_COMMENT) == PUBLIC_COMMENT
    assert public_output.public_text(PUBLIC_COMMENT) == PUBLIC_COMMENT
    read = fortios_redact.public_text(FakeFortiOS().snapshot().replace('"unused"', json.dumps(RECORD_COMMENT)),
                                      b"k" * 32)
    shown = '{"routing_key": "%s"}' % fortios_redact.SECRET
    # Public masks the activation code after its label in a free text too (the Helper value rules, Core
    # mask_labeled_secret_values, class rule token-label), as the projection and the gateway do
    assert not leaks(read) and "webhooks/1187364520918273649/" + fortios_redact.SECRET in read
    assert "activation-code " + fortios_redact.SECRET in read
    assert shown.replace('"', '\\"') in read
    # the escaped JSON of a FortiOS http-body and a member of a JSON document
    escaped = 'set http-body "{\\"routing_key\\": \\"%s\\", \\"event_action\\": \\"trigger\\"}"' % RECORD_ROUTING_KEY
    assert public_output.public_text(escaped) == escaped.replace(RECORD_ROUTING_KEY, fortios_redact.SECRET)
    assert public_output.project({"service_key": RECORD_ROUTING_KEY, "activation-code": "", "x": ("activation-code "
                                  + RECORD_CODE,)}) == {"service_key": fortios_redact.SECRET, "activation-code": "",
                                                        "x": ("activation-code " + fortios_redact.SECRET,)}


def test_cli_status_and_notify_retry_of_a_record_of_1_0_18(tmp_path, monkeypatch, capsys):
    _device, runtime, record = journal(tmp_path, "record-unknown.json")
    change = record["change_id"]
    code, out = run_cli(monkeypatch, capsys, runtime, "status", "--change-id", change)
    assert code == 0 and not leaks(out)
    shown = json.loads(out)
    assert shown["change_id"] == change and shown["plan"]["plan_sha256"] == record["plan"]["plan_sha256"]
    assert shown["plan"]["predicted"]["after"]["comment"] == PUBLIC_COMMENT
    # the journal is not rewritten: it keeps the plan of 1.0.18 bound by its plan_sha256
    kept = json.loads(journal_text(runtime, change))
    assert kept["plan"] == record["plan"] and leaks(json.dumps(kept["plan"], ensure_ascii=False)) == list(VALUES)
    sent = []
    runtime.notifier = lambda document: sent.append(document) or "sent"
    code, out = run_cli(monkeypatch, capsys, runtime, "notify-retry", "--change-id", change)
    assert code == 0 and not leaks(out) and json.loads(out)["notification"] == "sent"
    assert len(sent) == 1 and not leaks(json.dumps(sent, ensure_ascii=False))


def test_recover_of_a_record_of_1_0_18_with_a_mismatch(tmp_path, monkeypatch, capsys):
    """The run of 1.0.18 was interrupted after the change; a person replaced the comment meanwhile. recover of 1.0.19
    lets the safeguard return the change and compares the device with the state before of the stored plan: the
    comparison names the attribute, never the value of the plan, in the new record, the CLI and admin_status."""
    device, runtime, record = journal(tmp_path, "record-crash.json")
    change = record["change_id"]
    assert device.stitches and device.addresses[RECORD_KEY]["subnet"] == "192.0.2.41 255.255.255.255"
    device.addresses[RECORD_KEY]["comment"] = PERSON
    code, out = run_cli(monkeypatch, capsys, runtime, "recover", "--device", "lab")
    assert not leaks(out), out
    settled, = json.loads(out)["settled"]
    assert settled["change_id"] == change and settled["status"] == "finished"
    assert settled["result"] in ("revert-failed", "unknown"), (settled["result"], settled["reason"])
    differences = settled["differences"]
    assert any(item.startswith("comment: expected ") and PERSON in item for item in differences), differences
    assert device.addresses[RECORD_KEY]["subnet"] == "192.0.2.21 255.255.255.255"
    # the new record of the journal: its differences hold no value of the stored plan
    kept = json.loads(journal_text(runtime, change))
    assert kept["differences"] == differences and not leaks(json.dumps(kept["differences"], ensure_ascii=False))
    serve(monkeypatch, runtime)
    status = call("admin_status", {"change_id": change})
    assert status["change_id"] == change and status["differences"] == differences, status
    assert not leaks(json.dumps(status, ensure_ascii=False))


def test_verify_with_a_mismatch_names_the_attribute_without_the_value(tmp_path):
    _device, runtime, record = journal(tmp_path, "record-unknown.json")
    plan = record["plan"]
    shown = FakeFortiOS().snapshot().replace('"unused"', json.dumps(PERSON))
    read = fortios_redact.public_text(shown, runtime.store.secret_tag_key()).encode("utf-8")
    verdict = engine.verify(plan, read, "before")
    assert verdict["result"] == "mismatch"
    assert verdict["differences"][0] == "comment: expected %r, found %r" % (PUBLIC_COMMENT, PERSON)
    assert not leaks(json.dumps(verdict, ensure_ascii=False))


def test_mcp_unblock_preview_of_a_plan_of_1_0_18(tmp_path, monkeypatch):
    """The device is on the after side of the plan of 1.0.18, which the check account reads masked: the unblock is
    verified over the public form of both states and its answer gives the stored state in its public form."""
    device, runtime, record = journal(tmp_path, "record-unknown.json")
    change = record["change_id"]
    serve(monkeypatch, runtime)
    status = call("admin_status", {"change_id": change})
    assert status["result"] == "unknown" and not leaks(json.dumps(status, ensure_ascii=False))
    ahead = call("admin_unblock_preview", {"device": "lab"})
    assert ahead["result"] == "ready", ahead
    assert ahead["observed"] == "after" and ahead["change_id"] == change
    assert ahead["object"] == {"comment": PUBLIC_COMMENT, "subnet": "192.0.2.41 255.255.255.255"}
    assert not leaks(json.dumps(ahead, ensure_ascii=False))
    lifted = call("admin_unblock", {"device": "lab", "reason": "investigated",
                                    "expected_unblock_sha256": ahead["unblock_sha256"]})
    assert lifted["result"] == "unblocked" and not leaks(json.dumps(lifted, ensure_ascii=False))
    assert runtime.store.blocked("lab") is None
    # another value on the device is still another state
    runtime.store.block("lab", change, "confirmation unverified")
    device.addresses[RECORD_KEY]["comment"] = RECORD_COMMENT.replace(RECORD_TOKEN, "Pr0bAdmOtherTokenValue00")
    refused = call("admin_unblock_preview", {"device": "lab"})
    assert refused["result"] == "rejected" and refused["reason_codes"] == ["unblock_state_unverified"], refused
    assert not leaks(json.dumps(refused, ensure_ascii=False))


def test_the_answer_of_a_submission_stored_by_1_0_18(tmp_path, monkeypatch):
    """admin_submit of Admin 1.0.18 saved the answer of the operation as it was (its _run_submission had no projection):
    admin_status by the request_id and a replay of the same admin_submit give it in its public form; the receipt is
    not rewritten. The stored answer is the summary of the record of 1.0.18 (mcp_server._status_summary, unchanged
    since 1.0.18) with the differences of a comparison in the format of 1.0.18, which named the stored value."""
    _device, runtime, record = journal(tmp_path, "record-unknown.json")
    request_id = record["request_id"]
    arguments = {"device": "lab", "table": record["plan"]["table"], "op": RECORD_REQUEST["op"], "key": RECORD_KEY,
                 "changes": RECORD_REQUEST["changes"], "reason": RECORD_REQUEST["reason"],
                 "user_request": RECORD_REQUEST["user_request"], "request_id": request_id,
                 "expected_plan_sha256": record["plan"]["plan_sha256"]}
    encoded = mcp_server._submission_arguments(mcp_server._SUBMIT_HANDLERS["admin_apply"], arguments)
    answer = dict(mcp_server._status_summary(runtime, record, False),
                  differences=["comment: expected %r, found %r" % (RECORD_COMMENT, PERSON)])
    assert leaks(json.dumps(answer, ensure_ascii=False)) == list(VALUES)
    runtime.store.save_submission({"request_id": request_id, "tool": "admin_apply", "response": answer,
                                   "fingerprint": mcp_server._submission_fingerprint(runtime, request_id, encoded)})
    shown = ["comment: expected %r, found %r" % (PUBLIC_COMMENT, PERSON)]
    serve(monkeypatch, runtime)
    # the layer below admin_submit hands out the stored answer as it is: only the projection in admin_submit itself
    # (nothing in the FastMCP path projects it) keeps the replay free of the values
    handler = mcp_server._SUBMIT_HANDLERS["admin_apply"]
    below = mcp_server._accept_submission(handler, arguments, request_id, encoded)
    assert below["status"] == "finished" and leaks(json.dumps(below, ensure_ascii=False)) == list(VALUES), below
    status = call("admin_status", {"request_id": request_id})
    assert status["status"] == "finished" and status["response"]["differences"] == shown, status
    assert not leaks(json.dumps(status, ensure_ascii=False))
    replay = call("admin_submit", {"request_id": request_id, "tool": "admin_apply", "arguments": arguments})
    assert replay["status"] == "finished" and replay["response"]["differences"] == shown, replay
    assert not leaks(json.dumps(replay, ensure_ascii=False))
    assert runtime.store.submission(request_id)["response"] == answer


def test_the_outputs_of_a_plan_of_1_0_19_are_unchanged(tmp_path, monkeypatch):
    """A record of 1.0.19 holds no such value: the projection leaves it as it is, and the MCP unblock of such a plan
    compares the states as they are and answers with the stored state (the run of 1.0.19 loses the management path
    right after the safeguard was removed, as record-unknown.json of 1.0.18). The running version is pinned to 1.0.19
    (netops.__version__ is still 1.0.18 before the freeze raises it; engine reads it as __version__), so the plan is
    one of 1.0.19 and not of the range 1.0.14 - 1.0.18 (engine.RELEASED_VALUE_RULES_UNTIL), which compares with the
    released public text."""
    monkeypatch.setattr(engine, "__version__", "1.0.19")
    device = FakeFortiOS()
    blocks = []

    def lost(fake, lines):
        blocks.append(lines)
        if len(blocks) == 3:
            fake.unreachable_after_apply = lambda _lines: True

    device.on_apply = lost
    runtime = make_runtime(tmp_path, device)
    approved_apply(runtime, "lab", request(op="update", key=RECORD_KEY, changes={"comment": "two words"},
                                           request_id="req-record-1019-0001"))
    device.on_apply = device.unreachable_after_apply = None
    device.unreachable = False
    record, = runtime.store.records()
    assert (record["status"], record["result"]) == ("finished", "unknown") and runtime.store.blocked("lab")
    assert public_output.public_record(record) == junos_aaa.public_document(record)
    assert record["plan"]["admin_version"] == "1.0.19"
    assert not (1, 0, 14) <= engine._admin_version(record["plan"]["admin_version"]) < engine.RELEASED_VALUE_RULES_UNTIL
    after = record["plan"]["predicted"]["after"]
    assert after["comment"] == "two words"
    serve(monkeypatch, runtime)
    ahead = call("admin_unblock_preview", {"device": "lab"})
    assert ahead["result"] == "ready", ahead
    assert ahead["observed"] == "after" and ahead["change_id"] == record["change_id"]
    assert ahead["object"] == after
    lifted = call("admin_unblock", {"device": "lab", "reason": "investigated",
                                    "expected_unblock_sha256": ahead["unblock_sha256"]})
    assert lifted["result"] == "unblocked", lifted
    assert runtime.store.blocked("lab") is None


def test_a_plan_of_1_0_19_never_holds_a_value_of_the_classes(tmp_path, monkeypatch):
    """The path of 1.0.19 differs from that of 1.0.14 - 1.0.18 in what a plan can hold: Admin 1.0.18 planned a change
    of an object whose comment holds the three values (the record fixtures), 1.0.19 refuses such a plan (rule 7 of
    fortios_redact, reason code REDACTED_IN_PLAN) instead of storing the value or its public form."""
    monkeypatch.setattr(engine, "__version__", "1.0.19")
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    with pytest.raises(Rejected) as refused:
        approved_apply(runtime, "lab", request(op="update", key=RECORD_KEY, changes={"comment": RECORD_COMMENT},
                                               request_id="req-record-1019-0002"))
    assert refused.value.reason_codes == [fortios_redact.REDACTED_IN_PLAN]
    assert not leaks(json.dumps(refused.value.reasons)) and not runtime.store.records()
