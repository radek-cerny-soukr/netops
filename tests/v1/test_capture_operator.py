from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import httpx

from netops import capture
from netops.files import UIDS


@unittest.skipUnless(os.geteuid() == 0, "requires the container bootstrap capabilities")
class CaptureOperator(unittest.TestCase):
    def test_existing_gateway_lock_is_reused_after_privilege_drop(self):
        uid = UIDS["gateway"]
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            state.chmod(0o711)
            gateway = state / "gateway"
            gateway.mkdir(mode=0o700)
            os.chown(gateway, uid, uid)
            lock = gateway / "capture.lock"
            lock.touch(mode=0o600)
            original = lock.stat()

            # The operator's explicit lock survives the upgrade. Invalid client
            # input must fail at the client stage after the lock was acquired.
            result = subprocess.run(
                [sys.executable, "-B", "-c",
                 "from netops.launcher import main; raise SystemExit(main(container=True))",
                 "capture", "--kind", "state", "--lock-file", str(lock),
                 "--endpoint", "invalid", "--ca", "unused", "--token-file", "unused"],
                env=dict(os.environ, NETOPS_STATE_DIR=str(state)),
                capture_output=True, timeout=30,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["reason"], "gateway_unavailable")
            current = lock.stat()
            self.assertEqual((current.st_ino, current.st_uid, current.st_gid), (original.st_ino, uid, uid))


class ConfigurationCapture(unittest.TestCase):
    def test_gateway_backup_status_controls_timer_exit_and_keeps_snapshot_id(self):
        for status, exit_code, unit_status, reason in (
            ("complete", 0, "ok", None),
            ("incomplete", 2, "incomplete", "configuration_visibility_incomplete"),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temporary:
                args = Namespace(kind="config", target=["example"], inventory_group=None,
                                 endpoint="https://netops.example/mcp", lock_file=str(Path(temporary) / "capture.lock"))
                output = StringIO()
                calls = []

                def gateway(request):
                    incoming = json.loads(request.content)
                    method = incoming["method"]
                    if method == "notifications/initialized":
                        return httpx.Response(202)
                    if method == "initialize":
                        result = {"protocolVersion": capture.PROTOCOL}
                    else:
                        tool = incoming["params"]["name"]
                        calls.append(tool)
                        if tool == "target_scope":
                            structured = {"ssh_platform": "exos",
                                          "read_inventory": {"config_access": ["read", "compare"]}}
                        else:
                            structured = {"ok": True, "target": "example", "platform": "exos",
                                          "status": status, "snapshot_id": "cfg_" + "e" * 32}
                            if reason:
                                structured["reason"] = reason
                        result = {"structuredContent": structured}
                    return httpx.Response(200, json={"jsonrpc": "2.0", "id": incoming["id"], "result": result})

                with redirect_stdout(output):
                    rc = capture.main(args, client_factory=lambda *_: httpx.Client(transport=httpx.MockTransport(gateway)))
                self.assertEqual(calls, ["target_scope", "config_backup"])
                self.assertEqual(rc, exit_code)
                self.assertEqual(json.loads(output.getvalue())["units"], [{
                    "target": "example", "kind": "config", "status": unit_status, "snapshot_id": "cfg_" + "e" * 32,
                    **({"reason": reason} if reason else {}),
                }])
