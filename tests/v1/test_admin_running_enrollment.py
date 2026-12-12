import asyncio
import fcntl
import json
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from netops import __version__, bootstrap, operator
from netops.audit import Audit, directory_lock
from netops.files import UIDS, write_private


HOLD_TARGET = """
import os
import sys
from netops.bootstrap import demote
from netops.files import TARGET_LOCK_DIR, UIDS
from netops_core.target_lock import TARGET_LOCK_ENV, target_lock

demote(UIDS["helper"], target_lock=True)
os.environ[TARGET_LOCK_ENV] = str(TARGET_LOCK_DIR)
with target_lock(sys.argv[1]):
    print("locked", flush=True)
    sys.stdin.buffer.read(1)
"""

ENROLL = """
import sys
sys.stdin.buffer.read(1)
from netops.launcher import main
sys.argv = ["netops", "admin", "enroll", "--device", "example", "--probe", "192.0.2.254/32"]
raise SystemExit(main())
"""


class AdminRunningEnrollment(unittest.TestCase):
    def test_live_enroll_and_status_keep_operator_audit_and_use_shared_target_locks(self):
        with tempfile.TemporaryDirectory() as raw:
            lock = Path(raw) / "instance.lock"
            with lock.open("w") as holder:
                fcntl.flock(holder, fcntl.LOCK_EX)
                with (patch.object(operator, "read_state_settings"),
                      patch.object(operator.os, "geteuid", return_value=0),
                      patch.object(operator, "_open_instance_lock", side_effect=lambda: os.open(lock, os.O_RDWR)),
                      patch.object(operator, "_running_instance_here", return_value=True) as identity,
                      patch.object(operator, "_admin_audit_preflight") as audit,
                      patch.object(operator, "_role_main", return_value=0) as run):
                    # approve and approval-mode: the human approval of an MCP apply is given while NetOps serves
                    for action in ("enroll", "status", "approve", "approval-mode"):
                        arguments = [action, "--help"]
                        self.assertEqual(operator.role_cli("admin", arguments), 0)
                        audit.assert_called_with(arguments)
                        run.assert_called_with("admin", arguments, shared_target_lock=True)
                    with self.assertRaises(operator.InstanceRunningError):
                        operator.role_cli("admin", ["apply"])
                    identity.return_value = False
                    with self.assertRaisesRegex(operator.OperatorAccessError, "docker compose exec"):
                        operator.role_cli("admin", ["enroll"])
                    self.assertEqual(audit.call_count, 4)
                    self.assertEqual(run.call_count, 4)

    def test_the_approval_commands_have_their_own_operator_preflight_workflow(self):
        for action in ("approve", "approval-mode"):
            with patch.object(operator, "_operator_audit_preflight") as preflight:
                operator._admin_audit_preflight([action, "0" * 32])
            preflight.assert_called_once_with("admin", action)
            self.assertIn(action, operator.PREFLIGHT_WORKFLOWS)

    @unittest.skipUnless(os.geteuid() == 0 and os.getpid() == 1 and
                         b"serve" in Path("/proc/self/cmdline").read_bytes().split(b"\0"),
                         "requires the isolated root test container started as PID 1 with a serve argument")
    def test_running_enroll_uses_the_real_target_and_gateway_audit_locks(self):
        pin = "SHA256:" + "A" * 43
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            root.chmod(0o711)
            state, runtime = root / "state", root / "run"
            state.mkdir()
            runtime.mkdir()
            with patch.object(bootstrap, "STATE", state), patch.object(bootstrap, "RUNTIME", runtime):
                bootstrap.prepare()
            gateway = state / "gateway"
            write_private(gateway / "config.json", json.dumps({
                "version": 1, "product_version": __version__, "audit": {"mode": "local"},
            }).encode(), UIDS["gateway"])
            admin = state / "admin"
            write_private(admin / "config.json", json.dumps({
                "version": 1, "state_dir": str(admin / "changes"), "audit_file": str(admin / "operations.jsonl"),
                "devices": {"example": {"platform": "fortios", "address": "192.0.2.1",
                                        "host_key_fingerprint": pin, "vault": str(admin / "vault.json"),
                                        "credential": "rw", "check_credential": "ro"}},
            }).encode(), UIDS["admin"])
            env = dict(os.environ, NETOPS_STATE_DIR=str(state), NETOPS_RUNTIME_DIR=str(runtime))
            audit_dir = gateway / "audit"
            with patch.object(operator, "STATE", state):
                instance = operator._open_instance_lock()
            try:
                fcntl.flock(instance, fcntl.LOCK_EX)
                with subprocess.Popen([sys.executable, "-B", "-c", HOLD_TARGET, pin], env=env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as target:
                    try:
                        self.assertTrue(select.select([target.stdout], [], [], 10)[0])
                        self.assertEqual(target.stdout.readline(), b"locked\n")
                        with subprocess.Popen([sys.executable, "-B", "-c", ENROLL], env=env,
                                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE) as enroll:
                            try:
                                os.seteuid(UIDS["gateway"])
                                try:
                                    audit = Audit(audit_dir, {"mode": "local"})
                                    asyncio.run(audit.record("request", {"tool": "admin_status"}, "gateway-test"))
                                    with directory_lock(audit_dir):
                                        enroll.stdin.write(b"1")
                                        enroll.stdin.flush()
                                        inode = str(audit_dir.stat().st_ino)
                                        deadline = time.monotonic() + 10
                                        while time.monotonic() < deadline:
                                            locks = Path("/proc/locks").read_text().splitlines()
                                            if any("-> FLOCK" in line and line.split()[-3].endswith(":" + inode)
                                                   for line in locks):
                                                break
                                            self.assertIsNone(enroll.poll())
                                            time.sleep(0.02)
                                        else:
                                            self.fail("operator preflight did not wait for the gateway audit lock")
                                        self.assertEqual(len(audit.current.read_bytes().splitlines()), 1)
                                    asyncio.run(audit.record("response", {"result": "running"}, "gateway-test"))
                                finally:
                                    os.seteuid(0)
                                stdout, stderr = enroll.communicate(timeout=10)
                                self.assertEqual(enroll.returncode, 3, stderr.decode())
                                self.assertEqual(json.loads(stdout)["reasons"], ["target is busy with another operation"])
                            finally:
                                if enroll.poll() is None:
                                    enroll.kill()
                    finally:
                        target.stdin.close()
                events = [json.loads(line) for line in (audit_dir / "current.jsonl").read_bytes().splitlines()]
                self.assertEqual(sorted(event["direction"] for event in events), ["operator", "request", "response"])
                recorded = next(event["payload"] for event in events if event["direction"] == "operator")
                self.assertEqual(recorded, {"role": "admin", "action": "operator-preflight", "workflow": "enroll"})
                self.assertFalse(list((admin / "changes" / "operations").glob("*.json")))
            finally:
                os.close(instance)
