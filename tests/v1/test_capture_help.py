"""The state capture guidance must describe the request that reaches Helper."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import sys
import unittest
from unittest.mock import Mock, patch

from netops import capture, cli
from netops_core.history_kinds import DEFAULT_KINDS, requested
from netops_helper.history import kinds
from netops_helper.overview.model import Scope


class CaptureHelp(unittest.TestCase):
    command = ["netops", "capture", "--kind", "state", "--endpoint", "https://netops.example/mcp",
               "--ca", "unused", "--token-file", "unused"]

    def arguments(self, *options):
        with patch.object(sys, "argv", self.command + list(options)), patch.object(capture, "main", return_value=0) as run:
            self.assertEqual(cli.main(), 0)
        helper = Mock()
        helper.call.return_value = {
            "status": "complete", "devices": [], "pending": [],
            "selection": {"matched": 0, "returned": 0, "remaining": 0, "unverified": 0, "next_after": None},
        }
        result = capture.capture_state(helper, run.call_args.args[0])
        self.assertTrue(result["position"]["complete"])
        helper.call.assert_called_once()
        self.assertEqual(helper.call.call_args.args[0], "history_capture")
        return helper.call.call_args.args[1]

    def test_help_and_empty_list_match_the_default_request(self):
        arguments = self.arguments()
        self.assertNotIn("kinds", arguments)
        self.assertEqual(requested(arguments), list(DEFAULT_KINDS))
        for options, code in ((["--help"], 0), (["--kinds", ""], 2), (["--kinds", "mac, "], 2)):
            with self.subTest(options=options):
                out, err = StringIO(), StringIO()
                with patch.object(sys, "argv", self.command + options), redirect_stdout(out), redirect_stderr(err), \
                        self.assertRaises(SystemExit) as stopped:
                    cli.main()
                self.assertEqual(stopped.exception.code, code)
                text = " ".join((err if code else out).getvalue().split())
                self.assertIn("default subset (" + ", ".join(requested(arguments)) + ")", text)
                self.assertIn("--kinds default,route4", text)
                self.assertIn("permissions", text)
                self.assertNotIn("every allowed kind", text)

    def test_explicit_route_adds_only_route4_and_respects_permissions(self):
        arguments = self.arguments("--kinds", "default,route4")
        self.assertEqual(arguments["kinds"], ["default", "route4"])
        self.assertNotIn("route4", DEFAULT_KINDS)
        self.assertCountEqual(requested(arguments), [*DEFAULT_KINDS, "route4"])
        for enabled, expected in (((), "policy_scope"), (("bridge_mac_table",), None)):
            with self.subTest(enabled=enabled):
                scope = Scope("fortinet", enabled, {"switches": ["lan"]}, ("firewall",))
                units = {(name, serial): reason for name, serial, reason in kinds.units(scope, arguments)}
                self.assertEqual(units["mac", None], expected)
                self.assertIn(("route4", None), units)
