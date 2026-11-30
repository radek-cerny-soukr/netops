import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from netops_admin import config, notify
from netops_admin.errors import Rejected
from netops_auditor.collect import CollectError, collect_fortios_rest


class RequiredNulRejection(unittest.TestCase):
    def assert_config_rejects_nul(self, field):
        device = {"platform": "fortios", "address": "192.0.2.1", "check_address": "192.0.2.2",
                  "host_key_fingerprint": "SHA256:" + "A" * 43, "vault": "/example/vault.json",
                  "credential": "write-record", "check_credential": "read-record"}
        notification = {"server": "https://notify.example.invalid", "topic_file": "/example/topic"}
        data = {"version": 1, "state_dir": "/example/state", "audit_file": "/example/audit.jsonl",
                "devices": {"example": device}, "notify": notification}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "admin.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            config.load_config(path)

            if field == "notify.server":
                notification["server"] += "\x00"
                rejected_field = "config.notify.server"
            else:
                device[field] += "\x00"
                rejected_field = f"config.devices[].{field}"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(Rejected) as error:
                config.load_config(path)
            self.assertEqual(error.exception.diagnostic[0], rejected_field)

    def test_admin_rejects_nul_in_device_address(self):
        self.assert_config_rejects_nul("address")

    def test_admin_rejects_nul_in_check_address(self):
        self.assert_config_rejects_nul("check_address")

    def test_admin_rejects_nul_in_notification_url(self):
        self.assert_config_rejects_nul("notify.server")

    def test_ntfy_rejects_nul_before_delivery(self):
        with patch.object(notify, "_topic", return_value="synthetic-topic"), \
                patch.object(notify.subprocess, "run") as sender:
            result = notify.NtfyNotifier("https://notify.example.invalid\x00", "/example/topic", 1)({})
            self.assertEqual(result, "failed")
            sender.assert_not_called()

    def test_auditor_rejects_nul_before_opening_rest_connection(self):
        connect = Mock(side_effect=AssertionError("must reject before opening a connection"))
        with self.assertRaises(CollectError):
            collect_fortios_rest("example", "rest.example.invalid\x00", Mock(), "example", opener=connect)
        connect.assert_not_called()
