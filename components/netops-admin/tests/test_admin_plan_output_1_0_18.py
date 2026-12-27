"""Historical outputs stay redacted. A stored plan cannot authorize recovery or an unblock after an upgrade.
"""
from __future__ import annotations

from netops_admin import plugin_host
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

import netops_admin
from netops_admin import cli, config, engine, public_output
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.cli import main
from netops_admin.errors import Rejected

junos_aaa = plugin_host.family_layer("junos", "plan.junos_aaa")

# Synthetic probes are split so secret scanners do not flag them.
_DISCORD_WEBHOOK_BASE = "".join(('discord.com', '/api/webhooks/'))

fastmcp = pytest.importorskip("fastmcp")

from netops_admin import mcp_server  # noqa: E402

VALUES = (RECORD_TOKEN, RECORD_ROUTING_KEY, RECORD_CODE)
# what the public form of the comment keeps: the host and the ID of the webhook, the member name, the label
PUBLIC_COMMENT = (f'ops https://{_DISCORD_WEBHOOK_BASE}1187364520918273649/%s {{"routing_key": "%s"}} '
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
        with pytest.raises(Rejected, match="new preview"):
            engine._read_plan(plan)
        assert plan["predicted"]["before"]["comment"] == plan["predicted"]["after"]["comment"] == RECORD_COMMENT
        assert state["addresses"][RECORD_KEY]["comment"] == RECORD_COMMENT
    assert stored("record-crash.json")[0]["status"] == "running"
    assert stored("record-unknown.json")[0]["result"] == "unknown"


def test_the_public_text_masks_what_the_public_text_of_a_read_masks():
    """The projection gives the comment as the public text of a live read of 1.0.19 shows it (Public)."""
    assert public_output.public_text(RECORD_COMMENT) == PUBLIC_COMMENT
    assert public_output.public_text(PUBLIC_COMMENT) == PUBLIC_COMMENT
    read = fortios_redact.public_text(FakeFortiOS().snapshot().replace('"unused"', json.dumps(RECORD_COMMENT)),
                                      b"k" * 32, configuration=plugin_host.host().configuration)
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


def test_recover_refuses_an_old_record_without_disclosing_values(tmp_path, monkeypatch, capsys):
    device, runtime, record = journal(tmp_path, "record-crash.json")
    before = journal_text(runtime, record["change_id"])
    code, out = run_cli(monkeypatch, capsys, runtime, "recover", "--device", "lab")
    assert code != 0 and not leaks(out)
    assert json.loads(out)["reason_codes"] == ["plan_changed"]
    assert journal_text(runtime, record["change_id"]) == before


def test_mcp_unblock_preview_refuses_an_old_plan_without_disclosing_values(tmp_path, monkeypatch):
    device, runtime, record = journal(tmp_path, "record-unknown.json")
    serve(monkeypatch, runtime)
    before = runtime.store.blocked("lab")
    ahead = call("admin_unblock_preview", {"device": "lab"})
    assert ahead["result"] == "rejected" and not leaks(json.dumps(ahead, ensure_ascii=False))
    assert before and runtime.store.blocked("lab") == before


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


def test_the_outputs_of_a_current_plan_are_unchanged(tmp_path, monkeypatch):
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
    assert record["plan"]["admin_version"] == netops_admin.__version__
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


def test_a_current_plan_never_holds_a_value_of_the_classes(tmp_path):
    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    with pytest.raises(Rejected) as refused:
        approved_apply(runtime, "lab", request(op="update", key=RECORD_KEY, changes={"comment": RECORD_COMMENT},
                                               request_id="req-record-1019-0002"))
    assert refused.value.reason_codes == [fortios_redact.REDACTED_IN_PLAN]
    assert not leaks(json.dumps(refused.value.reasons)) and not runtime.store.records()
