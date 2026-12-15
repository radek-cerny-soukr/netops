"""A token changed while the gateway writes the audit of a finished operation ends the right to its result.

The real AuditBoundary runs over a real token state directory: the owner and read token files are written and
changed with the functions `netops token rotate` / `--scope read revoke` call (access_tokens). Only the role
application behind the boundary is a counting double; the audit is the real local audit, and the test controls
when its write of the operation result completes.
"""
import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netops import access_tokens, gateway
from netops.audit import Audit
from netops.files import UIDS
from netops.gateway import AuditBoundary
import state_key_support

setUpModule, tearDownModule = state_key_support.module_fixture()

OWNER = "synthetic-owner-token-for-test-only-1234567890"
READ = "synthetic-read-token-for-test-only-1234567890ab"
PROTECTED = "synthetic-protected-result-0f3c"
RESULT = {"content": [{"type": "text", "text": PROTECTED}], "structuredContent": {"value": PROTECTED},
          "isError": False}
WITHHELD = {"error": "token_rotated", "operation_may_have_completed": True, "automatic_retry": False}


class TokenChangeBeforeDelivery(unittest.IsolatedAsyncioTestCase):
    async def exercise(self, token, change=None, *, streamed=False):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            (state / "gateway").mkdir(parents=True, mode=0o700)
            self.enterContext(patch.dict(UIDS, {"gateway": os.geteuid()}))
            self.enterContext(patch.object(gateway, "STATE", state))
            access_tokens.write(state, access_tokens.OWNER_FILE, OWNER)
            access_tokens.write(state, access_tokens.READ_FILE, READ)
            audit = Audit(Path(directory) / "audit", {"mode": "local"})
            operations = []
            progress_sent = asyncio.Event()

            async def app(scope, receive, send):
                operations.append(scope["path"])
                if streamed:
                    await gateway.PROGRESS_SINK.get()({"progress": 1, "total": 2, "message": "step"})
                    await progress_sent.wait()
                await send({"type": "http.response.start", "status": 200,
                            "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body",
                            "body": json.dumps({"jsonrpc": "2.0", "id": 7, "result": RESULT}).encode()})

            write = audit.record
            changed = []

            async def controlled(direction, payload, *args, **kwargs):
                # The audit write of the operation result is in progress when the operator changes the token.
                pending = asyncio.ensure_future(write(direction, payload, *args, **kwargs))
                if direction == "response" and kwargs.get("status") == 200 and change is not None and not changed:
                    await asyncio.sleep(0)
                    change(state)
                    changed.append(direction)
                return await pending

            audit.record = controlled
            boundary = AuditBoundary(app, audit)
            request = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                       "params": {"name": "triage_health", "arguments": {"target": "fortiadc-a"}}}
            if streamed:
                request["params"]["_meta"] = {"progressToken": "tok-1"}
            scope = {"type": "http", "scheme": "https", "method": "POST", "path": "/mcp",
                     "headers": [(b"authorization", ("Bearer " + token).encode()),
                                 (b"accept", b"application/json, text/event-stream"),
                                 (b"content-type", b"application/json")]}
            received = False
            events = []

            async def receive():
                nonlocal received
                if not received:
                    received = True
                    return {"type": "http.request", "body": json.dumps(request).encode(), "more_body": False}
                await asyncio.Event().wait()

            async def send(event):
                events.append(event)
                if event["type"] == "http.response.body" and b"notifications/progress" in event.get("body", b""):
                    progress_sent.set()

            await asyncio.wait_for(boundary(scope, receive, send), 5)
            # The read token caller has its own audit file (READ_CALLER); the owner uses the protected one.
            current = audit.read_current if token == READ else audit.current
            records = [json.loads(line) for line in current.read_text().splitlines()]
            self.assertEqual(changed, [] if change is None else ["response"])
            return operations, events, records

    def delivered(self, events):
        starts = [event for event in events if event["type"] == "http.response.start"]
        self.assertEqual(len(starts), 1)
        bodies = [event for event in events if event["type"] == "http.response.body"]
        self.assertEqual(sum(not event.get("more_body", False) for event in bodies), 1)
        return starts[0]["status"], b"".join(event.get("body", b"") for event in bodies).decode()

    def audited_result(self, records):
        """The audit keeps the real outcome of the operation: one response record with the protected result."""
        responses = [record for record in records if record["direction"] == "response"]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["status"], 200)
        self.assertIn(PROTECTED, json.dumps(responses[0]["payload"]))
        self.assertEqual(sum(record["direction"] == "request" for record in records), 1)

    def assert_withheld(self, operations, events, records):
        status, body = self.delivered(events)
        self.assertEqual(operations, ["/mcp"])  # the operation ran once and was not repeated
        self.assertNotIn(PROTECTED, body)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body), WITHHELD)
        self.audited_result(records)
        withheld = [record for record in records if record["direction"] == "response_withheld"]
        self.assertEqual(len(withheld), 1)
        self.assertEqual((withheld[0]["status"], withheld[0]["payload"]), (401, WITHHELD))
        self.assertEqual([record["direction"] for record in records][-2:], ["connection_end", "response_withheld"])

    async def test_a_valid_owner_token_gets_the_result_exactly_once(self):
        operations, events, records = await self.exercise(OWNER)
        status, body = self.delivered(events)
        self.assertEqual((operations, status), (["/mcp"], 200))
        self.assertIn(PROTECTED, body)
        self.assertEqual(json.loads(body)["result"]["structuredContent"]["value"], PROTECTED)
        self.audited_result(records)
        self.assertNotIn("response_withheld", [record["direction"] for record in records])

    async def test_an_owner_token_rotated_during_the_result_audit_gets_no_result(self):
        self.assert_withheld(*await self.exercise(OWNER, access_tokens.rotate_owner))

    async def test_an_owner_token_rotated_during_the_streamed_result_audit_gets_no_result(self):
        operations, events, records = await self.exercise(OWNER, access_tokens.rotate_owner, streamed=True)
        self.assertEqual(operations, ["/mcp"])
        status, body = self.delivered(events)
        self.assertEqual(status, 200)  # the stream had already started with progress
        self.assertNotIn(PROTECTED, body)
        last = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")][-1]
        self.assertEqual((last["id"], last["error"]["message"]), (7, "token_rotated"))
        self.assertNotIn("result", last)
        directions = [record["direction"] for record in records]
        self.assertIn("response_withheld", directions)
        self.assertTrue(any(record["direction"] == "response" and PROTECTED in json.dumps(record["payload"])
                            for record in records))

    async def test_a_valid_read_token_gets_the_result_exactly_once(self):
        operations, events, records = await self.exercise(READ)
        status, body = self.delivered(events)
        self.assertEqual((operations, status), (["/mcp"], 200))
        self.assertIn(PROTECTED, body)
        self.audited_result(records)

    async def test_a_read_token_rotated_during_the_result_audit_gets_no_result(self):
        self.assert_withheld(*await self.exercise(READ, access_tokens.rotate_read))

    async def test_a_read_token_revoked_during_the_result_audit_gets_no_result(self):
        self.assert_withheld(*await self.exercise(READ, access_tokens.revoke_read))

    async def test_rotating_the_read_token_does_not_withhold_the_owner_result(self):
        operations, events, records = await self.exercise(OWNER, access_tokens.rotate_read)
        status, body = self.delivered(events)
        self.assertEqual((operations, status), (["/mcp"], 200))
        self.assertIn(PROTECTED, body)
        self.assertNotIn("response_withheld", [record["direction"] for record in records])


if __name__ == "__main__":
    unittest.main()
