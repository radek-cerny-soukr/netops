"""Stored syslog targets are checked before startup or delivery can use them."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netops import __version__, bootstrap, state
from netops.audit import Audit
from netops.files import UIDS, write_private


class StoredSyslogTarget(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.gateway = self.root / "gateway"
        self.gateway.mkdir(mode=0o700)
        patcher = patch.dict(UIDS, {"gateway": os.geteuid()})
        patcher.start()
        self.addCleanup(patcher.stop)

    def store(self, host):
        audit = {"mode": "syslog", "host": host, "port": 1}
        write_private(self.gateway / "config.json", json.dumps({
            "version": 1, "product_version": __version__, "audit": audit,
        }).encode(), replace=True)

    def deliver(self):
        settings = state.read_state_settings(self.root)
        Audit(self.gateway / "audit", settings["audit"])._deliver([])

    def test_nul_rejection_stored_syslog_host_before_delivery(self):
        for host, reason in (
            ("127.0.0.1\x00.invalid", "a null byte"),
            ("127.0.0.1\r", "U+000D"),
            ("local\u200bhost", "U+200B"),
            ("https://synthetic-only.invalid", "a valid DNS name or IP address"),
            (None, "a non-empty string"),
        ):
            with self.subTest(reason=reason):
                self.store(host)
                with patch("socket.getaddrinfo") as resolve, patch("socket.create_connection") as connect:
                    with self.assertRaisesRegex(state.StateCompatibilityError, r"audit\.host") as caught:
                        self.deliver()
                self.assertIn(reason, str(caught.exception))
                if isinstance(host, str):
                    self.assertNotIn(host, str(caught.exception))
                resolve.assert_not_called()
                connect.assert_not_called()

    def test_nul_rejection_stored_syslog_host_at_start(self):
        self.store("127.0.0.1\x00.invalid")
        with patch.object(bootstrap, "STATE", self.root), patch.object(bootstrap, "prepare") as prepare, \
                patch("socket.getaddrinfo") as resolve, patch("socket.create_connection") as connect:
            with self.assertRaisesRegex(state.StateCompatibilityError, r"audit\.host"):
                bootstrap.serve()
        prepare.assert_not_called()
        resolve.assert_not_called()
        connect.assert_not_called()

    def test_a_clean_stored_syslog_host_reaches_the_resolver(self):
        self.store("127.0.0.1")
        with patch("socket.getaddrinfo", side_effect=ConnectionRefusedError) as resolve:
            with self.assertRaises(ConnectionRefusedError):
                self.deliver()
        self.assertEqual(resolve.call_args.args[:2], ("127.0.0.1", 1))
