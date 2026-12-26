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
            messages, records, rebuilt, inspected = [], {}, [], []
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
                if cmd[:2] == ["docker", "run"] and fault == ("refused", cmd[cmd.index("--name") + 1]):
                    return subprocess.CompletedProcess(cmd, 125, "", "synthetic daemon refusal")
                if cmd[:2] == ["docker", "inspect"]:
                    inspected.append(cmd[-1])
                    # "exited" stops before the first check, "stopped" between the start and the later check.
                    down = fault == ("exited", cmd[-1]) or (
                        fault == ("stopped", cmd[-1]) and inspected.count(cmd[-1]) > 1)
                    return response("exited 1\n" if down else "running 0\n")
                if cmd[:2] == ["docker", "logs"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "synthetic receiver traceback")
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
                  contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors):
                rc = delivery.main()
            checks = json.loads(output.read_text())["checks"]
            if isinstance(fault, tuple):
                return rc, checks, errors.getvalue()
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

    def test_a_receiver_that_does_not_run_is_named_with_its_log(self):
        for name in ("netopssyslogcheck-syslog-bad", "netopssyslogcheck-syslog-rx"):
            for kind, reason in (("refused", "docker run rc 125"), ("exited", "state exited 1"),
                                 ("stopped", "state exited 1")):
                with self.subTest(receiver=name, kind=kind):
                    rc, checks, errors = self.exercise((kind, name))
                    self.assertEqual((rc, checks[-1]["check"], checks[-1]["status"]), (1, "syslog-delivery", "FAIL"))
                    self.assertIn("syslog receiver %s is not running (%s)" % (name, reason), checks[-1]["detail"])
                    self.assertIn("synthetic receiver traceback", errors)
                    if kind == "refused":
                        self.assertIn("synthetic daemon refusal", errors)


if __name__ == "__main__":
    unittest.main()
