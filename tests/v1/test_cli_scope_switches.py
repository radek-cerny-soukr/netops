"""`--kinds` and `--lines` never change the scope of an operation silently (#23 R3, R7).

The capture runs go through the real CLI (`cli.main`) and the real capture client (`capture.main`); only the
HTTPS transport is replaced, so every request that would reach the service is counted. The audit runs read a
real audit directory through the real CLI.
"""
import contextlib
import functools
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import httpx

from netops import capture, cli
from netops.files import UIDS, write_private


class Service:
    """Counts every HTTP request and answers history_capture with a JSON-RPC error (the call is refused)."""

    def __init__(self):
        self.requests = []
        self.tools = []

    def __call__(self, request):
        incoming = json.loads(request.content)
        self.requests.append(incoming["method"])
        if incoming["method"] == "notifications/initialized":
            return httpx.Response(202)
        if incoming["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "result": {"protocolVersion": capture.PROTOCOL}})
        self.tools.append((incoming["params"]["name"], incoming["params"]["arguments"]))
        if incoming["params"]["name"] == "target_scope":
            structured = {"ssh_platform": "exos", "read_inventory": {"config_access": ["read", "compare"]}}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                             "result": {"structuredContent": structured}})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"],
                                         "error": {"code": -32000, "message": "refused"}})


class CaptureKinds(unittest.TestCase):
    def run_capture(self, *arguments):
        service = Service()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        real = capture.main
        factory = lambda *_: httpx.Client(transport=httpx.MockTransport(service))
        argv = ["netops", "capture", "--endpoint", "https://netops.example/mcp", "--ca", "ca.pem",
                "--token-file", "token", "--lock-file", str(Path(temporary.name) / "capture.lock"), *arguments]
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(capture, "main", functools.partial(real, client_factory=factory)), \
                patch.object(sys, "argv", argv), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            try:
                rc = cli.main()
            except SystemExit as stop:
                rc = stop.code
        return rc, errors.getvalue(), service

    def test_empty_or_blank_items_are_refused_without_a_call(self):
        for value in ("", ",,", "mac,,arp", " ", "mac,", ",mac", "mac, ,arp"):
            with self.subTest(value=value):
                rc, errors, service = self.run_capture("--kind", "state", "--kinds", value)
                self.assertEqual(rc, 2)
                self.assertIn("--kinds", errors)
                self.assertIn("empty", errors)
                self.assertEqual(service.requests, [])

    def test_kinds_with_config_is_refused_even_when_empty(self):
        for value in ("", ",,", "mac", "mac,arp", " mac "):
            with self.subTest(value=value):
                rc, errors, service = self.run_capture("--kind", "config", "--target", "example", "--kinds", value)
                self.assertEqual(rc, 2)
                self.assertIn("--kinds", errors)
                self.assertEqual(service.requests, [])

    def test_valid_kinds_are_trimmed_and_sent_exactly(self):
        for value, sent in (("mac", ["mac"]), ("mac,arp", ["mac", "arp"]), (" mac , arp ", ["mac", "arp"]),
                            ("mac,mac", ["mac"])):
            with self.subTest(value=value):
                rc, errors, service = self.run_capture("--kind", "state", "--kinds", value)
                self.assertEqual(errors, "")
                self.assertEqual(rc, 1)
                self.assertEqual(service.tools, [("history_capture", {"kinds": sent, "timeout_seconds": capture.STATE_TIMEOUT_SECONDS})])
                self.assertEqual(service.requests, ["initialize", "notifications/initialized", "tools/call"])

    def test_omitted_kinds_keeps_the_default_scope(self):
        rc, errors, service = self.run_capture("--kind", "state")
        self.assertEqual((rc, errors), (1, ""))
        self.assertEqual(service.tools, [("history_capture", {"timeout_seconds": capture.STATE_TIMEOUT_SECONDS})])
        rc, errors, service = self.run_capture("--kind", "config", "--target", "example")
        self.assertEqual(errors, "")
        self.assertEqual([name for name, _ in service.tools], ["target_scope", "config_backup"])


def audit_record(number):
    return {"time": "2026-01-01T00:%02d:%02d+00:00" % divmod(number, 60), "direction": "request", "correlation": "c%03d" % number,
            "payload": {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": "synthetic_tool"}}}


class AuditLines(unittest.TestCase):
    COUNT = 150  # more than the default of 100 lines

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        audit = self.state / "gateway" / "audit"
        audit.mkdir(parents=True, mode=0o700)
        write_private(self.state / "gateway" / "config.json", b"{}", UIDS["gateway"])
        data = b"".join(json.dumps(audit_record(number)).encode() + b"\n" for number in range(self.COUNT))
        write_private(audit / "current.jsonl", data, UIDS["gateway"])

    def audit(self, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli, "STATE", self.state), patch.object(sys, "argv", ["netops", "audit", *arguments]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            try:
                rc = cli.main()
            except SystemExit as stop:
                rc = stop.code
        return rc, [json.loads(line) for line in output.getvalue().splitlines()], errors.getvalue()

    def numbers(self, rows):
        return [row["payload"]["id"] for row in rows]

    def test_lines_is_refused_for_every_action_but_tail(self):
        for action in ("show", "export", "pending", "stats"):
            for value in ("1", "5", "100", "0"):
                with self.subTest(action=action, value=value):
                    rc, rows, errors = self.audit(action, "--lines", value)
                    self.assertEqual((rc, rows), (2, []))
                    self.assertIn("--lines", errors)
                    self.assertIn("tail", errors)
        rc, rows, errors = self.audit("--lines", "5")  # the default action is show
        self.assertEqual((rc, rows), (2, []))

    def test_show_and_export_stay_complete(self):
        for action in ("show", "export"):
            with self.subTest(action=action):
                self.assertEqual(self.audit(action), (0, [audit_record(n) for n in range(self.COUNT)], ""))
        self.assertEqual(self.audit()[1], self.audit("show")[1])

    def test_tail_requires_a_positive_count(self):
        for value in ("0", "-1", "-100", "x", "1.5", ""):
            with self.subTest(value=value):
                rc, rows, errors = self.audit("tail", "--lines", value)
                self.assertEqual((rc, rows), (2, []))
                self.assertIn("--lines", errors)

    def test_tail_boundaries(self):
        for value, expected in (("1", [self.COUNT - 1]), ("2", [self.COUNT - 2, self.COUNT - 1]),
                                (str(self.COUNT - 1), list(range(1, self.COUNT))),
                                (str(self.COUNT), list(range(self.COUNT))),
                                (str(self.COUNT + 1), list(range(self.COUNT))),
                                ("10000", list(range(self.COUNT)))):
            with self.subTest(value=value):
                rc, rows, errors = self.audit("tail", "--lines", value)
                self.assertEqual((rc, errors), (0, ""))
                self.assertEqual(self.numbers(rows), expected)
        rc, rows, errors = self.audit("tail")
        self.assertEqual((rc, errors, self.numbers(rows)), (0, "", list(range(self.COUNT - 100, self.COUNT))))

    def test_tail_above_the_limit_is_refused(self):
        rc, rows, errors = self.audit("tail", "--lines", "10001")
        self.assertEqual((rc, rows), (2, []))
        self.assertIn("10000", errors)

    def test_help_names_the_tail_only_switch(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["netops", "audit", "--help"]), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit):
                cli.main()
        text = " ".join(output.getvalue().split())
        self.assertIn("--lines", text)
        self.assertIn("audit tail only", text)
        output = io.StringIO()
        with patch.object(sys, "argv", ["netops", "capture", "--help"]), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit):
                cli.main()
        self.assertIn("--kind state only", " ".join(output.getvalue().split()))


if __name__ == "__main__":
    unittest.main()
