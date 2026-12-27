"""Drive the delivery report with synthetic RFC 5424 messages and a local queue."""
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    import syslog_delivery as delivery


BAD = "netopssyslogcheck-syslog-bad"
TRUSTED = "netopssyslogcheck-syslog-rx"
LISTEN = "NETOPS_SYSLOG_LISTENING"


class Delivery(unittest.TestCase):
    def test_listener_signals_after_listen_before_accept_without_a_connection(self):
        order = []

        def signal(line, *, flush):
            self.assertTrue(flush)
            order.append(line)

        with (patch.object(sys, "argv", ["receiver", "cert", "key", "events"]),
              patch("ssl.SSLContext"), patch("socket.socket") as sock, patch("builtins.print", signal)):
            sock.return_value.listen.side_effect = lambda backlog: order.append("listen")
            sock.return_value.accept.side_effect = StopIteration
            with self.assertRaises(StopIteration):
                runpy.run_path(str(Path(delivery.HERE, "syslog_receiver.py")))
        self.assertEqual(order, ["listen", LISTEN])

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
            measurements, networks, starts, logs = [], [], [], []
            created, removed = {}, []
            ready, premature = set(), []
            now = 0

            def sleep(seconds):
                nonlocal now
                now += seconds

            def post(url, body, **kwargs):
                if (BAD if not records else TRUSTED) not in ready:
                    premature.append(len(records))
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
                if cmd[:2] == ["docker", "network"]:
                    networks.append(cmd[2])
                    name = TRUSTED if starts else BAD
                    if fault == ("missing", name):
                        return response(rc=1)
                    project = "other" if fault == ("foreign", name) else "netopssyslogcheck"
                    return response("netopssyslogcheck_default %s default" % project)
                if cmd[:3] == ["docker", "compose", "up"] and fault == ("up", BAD):
                    return response(rc=17)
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
                if cmd[:2] == ["docker", "run"]:
                    name = cmd[cmd.index("--name") + 1]
                    starts.append(name)
                    label = cmd[cmd.index("--label") + 1] if "--label" in cmd else ""
                    created[name] = (label, hashlib.sha256(name.encode()).hexdigest())
                    if fault == ("created", name):
                        return response(rc=125)
                    if fault == ("refused", name):
                        created[name] = ("foreign", "a" * 64)
                        return subprocess.CompletedProcess(cmd, 125, "", "synthetic daemon refusal")
                    return response(created[name][1])
                if cmd[:2] == ["docker", "rm"]:
                    removed.extend(cmd[3:])
                    return response()
                if cmd[:2] == ["docker", "ps"]:
                    selector = cmd[cmd.index("--filter") + 1]
                    return response("\n".join(cid for label, cid in created.values() if cid not in removed and selector == "label=" + label))
                if cmd[:2] == ["docker", "inspect"]:
                    inspected.append(cmd[-1])
                    if fault == ("inspect", cmd[-1]):
                        return response(rc=2)
                    down = fault == ("exited", cmd[-1]) or (
                        fault == ("stopped", cmd[-1]) and inspected.count(cmd[-1]) > 1)
                    return response("exited 1\n" if down else "running 0\n")
                if cmd[:2] == ["docker", "logs"]:
                    name = cmd[-1]
                    logs.append(name)
                    if fault == ("logs", name):
                        return response(rc=3)
                    if fault == ("timeout", name):
                        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])
                    if fault == ("no listen", name) or (fault == ("delay", name) and logs.count(name) < 3):
                        return response("unrelated " + LISTEN)
                    ready.add(name)
                    return subprocess.CompletedProcess(cmd, 0, LISTEN + "\n", "synthetic receiver traceback")
                if "reassemble" in cmd:
                    rebuilt.append(cmd[-1])
                    return response(records[cmd[-1]])
                return response()

            def certificates(directory):
                Path(directory, "rxca.pem").touch()

            refused = [] if fault == ("silent", BAD) else [{"event": "tls_failed"}]
            delivered = [] if fault == ("silent", TRUSTED) else messages
            argv = ["syslog_delivery", "--compose-file", str(compose), "--image", "test", "--output", str(output)]
            with (patch.object(sys, "argv", argv), patch.object(delivery, "run", transport),
                  patch.object(delivery, "pki", certificates), patch.object(delivery, "time") as clock,
                  patch.object(delivery.blackbox, "tls_context"), patch.object(delivery.blackbox, "mcp_session"),
                  patch.object(delivery.blackbox, "post", post),
                  patch.object(delivery, "events", side_effect=[refused, delivered]),
                  contextlib.redirect_stdout(io.StringIO()) as output_text, contextlib.redirect_stderr(io.StringIO()) as errors):
                clock.monotonic.side_effect = lambda: now
                clock.sleep.side_effect = sleep
                rc = delivery.main()
            checks = json.loads(output.read_text())["checks"]
            self.assertNotIn("synthetic", errors.getvalue() + output_text.getvalue() + output.read_text())
            if isinstance(fault, tuple):
                kind, name = fault
                if kind in ("missing", "foreign"):
                    self.assertNotIn(name, starts)
                if kind == "delay":
                    self.assertFalse(premature)
                    self.assertEqual(logs.count(name), 3)
                if kind == "no listen":
                    self.assertGreater(logs.count(name), 1)
                    self.assertLessEqual(now, 45)
                if kind in ("exited", "refused"):
                    self.assertLessEqual(inspected.count(name), 1)
                if kind == "created":
                    self.assertIn(created[name][1], removed)
                if kind == "refused":
                    self.assertNotIn(name, removed)
                    self.assertNotIn(created[name][1], removed)
                return rc, checks
            if fault is None:
                self.assertEqual(networks, ["inspect", "inspect"])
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

    def test_startup_failures_are_distinct_and_do_not_disclose_logs(self):
        for name in (BAD, TRUSTED):
            for kind, reason in (("missing", "network inspect rc 1"), ("foreign", "network ownership"),
                                 ("refused", "docker run rc 125"), ("exited", "state exited rc 1"),
                                 ("created", "docker run rc 125"),
                                 ("stopped", "state exited rc 1"), ("inspect", "inspect rc 2"),
                                 ("logs", "logs rc 3"), ("timeout", "timeout"), ("no listen", "listen timeout")):
                with self.subTest(receiver=name, kind=kind):
                    rc, checks = self.exercise((kind, name))
                    self.assertEqual((rc, checks[-1]["check"], checks[-1]["status"]), (1, "syslog-delivery", "FAIL"))
                    detail = checks[-1]["detail"]
                    self.assertIn(name, detail)
                    self.assertIn(reason, detail)
                    self.assertRegex(detail, r"after [0-9.]+ s")

    def test_up_failure_stops_before_delivery(self):
        rc, checks = self.exercise(("up", BAD))
        self.assertEqual(rc, 1)
        self.assertIn("compose up rc 17", checks[0]["detail"])

    def test_delayed_listen_and_ready_but_silent_receivers(self):
        for name in (BAD, TRUSTED):
            with self.subTest(receiver=name):
                rc, checks = self.exercise(("delay", name))
                self.assertEqual((rc, [item["status"] for item in checks]), (0, ["PASS", "PASS"]))
                rc, checks = self.exercise(("silent", name))
                self.assertEqual(rc, 1)
                failed, = [item["detail"] for item in checks if item["status"] == "FAIL"]
                self.assertIn("TLS refusals 0" if name == BAD else "not delivered complete", failed)


if __name__ == "__main__":
    unittest.main()
