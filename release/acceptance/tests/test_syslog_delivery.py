"""Drive the delivery report with synthetic RFC 5424 messages and a local queue."""
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import syslog_delivery as delivery


class Delivery(unittest.TestCase):
    def exercise(self, fault=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "report.json"
            compose = root / "compose.yaml"
            compose.touch()
            queue = root / "audit"
            queue.mkdir()
            pending = queue / "1.queue"
            pending.write_bytes(b"pending")
            messages, records, rebuilt = [], {}, []
            measurements = []

            def post(url, body, **kwargs):
                raw = body["params"]["arguments"]["rule_id"].encode()
                key = str(len(records))
                records[key] = raw.decode()
                for part, chunk in enumerate((raw[:20], raw[20:])):
                    row = dict(record_id=key, parts=2, part=part, sha256=hashlib.sha256(raw).hexdigest(),
                               data_b64=base64.b64encode(chunk).decode())
                    messages.append(dict(event="message", text="<1>1 - - netops - - - " + json.dumps(row)))
                return 200, {}, b""

            def transport(cmd, cwd=None, stdin=None, **kwargs):
                def response(out="", rc=0):
                    return subprocess.CompletedProcess(cmd, rc, out, "")
                if cmd[:3] == ["docker", "compose", "exec"]:
                    measurements.append(len(rebuilt))
                    if len(measurements) == 1 and fault == "initially absent":
                        pending.unlink()
                    if len(measurements) == 2:
                        pending.unlink(missing_ok=True)
                    if rebuilt:
                        if fault == "empty":
                            return response()
                        if fault == "exec":
                            return response("0", 1)
                        if fault == "missing directory":
                            queue.rmdir()
                        if fault == "bad file":
                            pending.mkdir()
                        if fault == "zero":
                            pending.touch()
                    args = [s.replace("/var/lib/netops/gateway/audit", str(queue)) for s in cmd[cmd.index("netops") + 1:]]
                    return subprocess.run(args, text=True, capture_output=True)
                if "reassemble" in cmd:
                    rebuilt.append(cmd[-1])
                    return response(records[cmd[-1]])
                return response()

            def certificates(directory):
                Path(directory, "rxca.pem").touch()

            argv = ["syslog_delivery", "--compose-file", str(compose), "--image", "test", "--output", str(output)]
            with (patch.object(sys, "argv", argv), patch.object(delivery, "run", transport),
                  patch.object(delivery, "pki", certificates), patch.object(delivery.time, "sleep"),
                  patch.object(delivery.blackbox, "tls_context"), patch.object(delivery.blackbox, "mcp_session"),
                  patch.object(delivery.blackbox, "post", post),
                  patch.object(delivery, "events", side_effect=[[{"event": "tls_failed"}], messages]),
                  contextlib.redirect_stdout(io.StringIO())):
                rc = delivery.main()
            checks = json.loads(output.read_text())["checks"]
            if fault != "initially absent":
                self.assertEqual(len(rebuilt), 3)
                self.assertEqual(measurements, [0, 0, 3])
            return rc, {c["check"]: c["status"] for c in checks}

    def test_delivery_needs_a_successful_final_measurement(self):
        for fault in ("empty", "exec", "missing directory", "bad file"):
            with self.subTest(fault=fault):
                rc, statuses = self.exercise(fault)
                self.assertEqual((rc, statuses["syslog-delivery"]), (1, "FAIL"))

    def test_empty_queue_after_delivery_only(self):
        for fault in (None, "zero"):
            with self.subTest(fault=fault):
                self.assertEqual(self.exercise(fault), (0, {"syslog-untrusted-receiver": "PASS", "syslog-delivery": "PASS"}))
        self.assertEqual(self.exercise("initially absent")[0], 1)


if __name__ == "__main__":
    unittest.main()
