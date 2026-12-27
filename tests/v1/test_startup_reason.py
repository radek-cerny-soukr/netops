"""Exercise serve through worker readiness and uvicorn lifespan startup."""
import asyncio
from contextlib import ExitStack, asynccontextmanager, redirect_stderr, redirect_stdout
from datetime import timedelta
from io import StringIO
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

from netops import bootstrap, cli, diagnostics, gateway, init, ipc, launcher
from netops.audit import RECOVER_HINT
from netops.certificates import ROTATE_HINT
from netops.diagnostics import OPERATION_SUFFIX
from test_admission_uvicorn import certificate


READY = {"tools": []}
PRIVATE = "synthetic private detail"


class StartupReason(unittest.TestCase):
    def start(self, replies, exits=(None, None)):
        roles = ["helper", "auditor"] + (["admin"] if len(exits) == 3 else [])
        children = [Mock() for role in roles]
        for child, status in zip(children, exits, strict=True):
            child.poll.return_value = status
        rpc = AsyncMock(side_effect=replies)
        settings = {"admin_enabled": "admin" in roles, "audit": {"mode": "local"}}

        def serve():
            asyncio.run(gateway.application(settings, roles, children))

        out, err = StringIO(), StringIO()
        with tempfile.TemporaryDirectory() as raw, patch.object(gateway, "STATE", Path(raw)), \
                patch.object(sys, "argv", ["netops", "serve"]), patch.object(bootstrap, "serve", serve), \
                patch.object(gateway, "startup_rpc", rpc), patch.object(asyncio, "sleep", AsyncMock()), \
                redirect_stdout(out), redirect_stderr(err):
            (Path(raw) / "gateway").mkdir()
            code = cli.main()
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(PRIVATE, err.getvalue())
        return code, err.getvalue(), rpc.await_args_list

    def test_exit_names_the_exited_child_before_polling_helper(self):
        for exits, role in (((None, 0), "auditor"), ((None, None, 1), "admin")):
            with self.subTest(role=role):
                code, error, calls = self.start([], exits)
                self.assertEqual((code, calls), (2, []))
                self.assertEqual(error, f"netops: {role} exited during startup" + OPERATION_SUFFIX)

    def test_simultaneous_exits_report_the_first_exited_role_in_bootstrap_order(self):
        self.assertEqual(self.start([], (None, 1, -signal.SIGKILL)),
                         (2, "netops: auditor exited during startup" + OPERATION_SUFFIX, []))

    def test_broken_pipe_rechecks_children_and_retries_readiness(self):
        self.assertEqual(self.start([BrokenPipeError(PRIVATE), READY, READY]),
                         (0, "", [call("helper"), call("helper"), call("auditor")]))

    def test_timeout_names_the_waited_role_with_admin_disabled(self):
        code, error, calls = self.start([READY] + [gateway.RoleUnavailable(PRIVATE)] * 120)
        self.assertEqual(code, 2)
        self.assertEqual(calls, [call("helper")] + [call("auditor")] * 120)
        self.assertEqual(error, "netops: auditor readiness timed out during startup" + OPERATION_SUFFIX)

    def test_final_attempt_succeeds_without_admin(self):
        result = self.start([gateway.RoleUnavailable] * 119 + [READY, READY])
        self.assertEqual(result, (0, "", [call("helper")] * 120 + [call("auditor")]))

    def test_unrelated_exception_text_is_private(self):
        for kind in (RuntimeError, ValueError):
            with self.subTest(kind=kind):
                code, error, calls = self.start([kind(PRIVATE)])
                self.assertEqual((code, calls), (2, [call("helper")]))
                self.assertEqual(error, "netops: " + kind.__name__ + OPERATION_SUFFIX)

    def test_only_worker_names_and_known_reasons_are_accepted(self):
        for role, reason in ((PRIVATE, "exited"), ("gateway", "timeout"), ("helper", PRIVATE)):
            with self.subTest(role=role, reason=reason), self.assertRaises(ValueError) as caught:
                diagnostics.RoleStartupError(role, reason)
            self.assertNotIn(PRIVATE, str(caught.exception))
        error = diagnostics.RoleStartupError("helper", "timeout")
        error.args = (PRIVATE,)
        self.assertNotIn(PRIVATE, diagnostics.startup_message(error))

    def test_fixed_recovery_instructions_survive_but_extra_detail_does_not(self):
        for hint in ("Incomplete final audit record; " + RECOVER_HINT,
                     "Instance CA expires within 7 days and cannot renew the server certificate; " + ROTATE_HINT):
            with self.subTest(hint=hint):
                self.assertEqual(diagnostics.startup_message(ValueError(hint)), hint)
                self.assertEqual(diagnostics.startup_message(ValueError(hint + PRIVATE)), "ValueError")

    def test_ca_key_help_does_not_repeat_the_exception(self):
        message = diagnostics.startup_message(ValueError("Instance CA key cannot be opened: " + PRIVATE))
        self.assertIn("compose.yaml", message)
        self.assertIn("key directory", message)
        self.assertNotIn(PRIVATE, message)

    def test_bad_source_is_identified_only_by_position(self):
        with patch.dict(os.environ, {"NETOPS_TRUSTED_SOURCES": "192.0.2.1, , 198.51.100.0/24, " + PRIVATE}):
            with self.assertRaises(ValueError) as caught:
                init.trusted_sources()
            self.assertEqual(self.start([caught.exception])[:2],
                             (2, "netops: " + init.TRUSTED_SOURCES_HINT + "; invalid item 4" + OPERATION_SUFFIX))

    def test_worker_dies_with_the_request_still_unread(self):
        with tempfile.TemporaryDirectory() as raw, socket.socket(socket.AF_UNIX) as listener:
            state = Path(raw)
            (state / "helper").mkdir()
            listener.bind(str(state / "helper" / "worker.sock"))
            listener.listen()
            # Wait for queued bytes without consuming them. Closing this end then resets the RPC.
            worker = """import os, select, signal, socket, sys
conn, _ = socket.socket(fileno=int(sys.argv[1])).accept()
if select.select([conn], [], [], 5)[0]:
    os.kill(os.getpid(), signal.SIGKILL)
"""
            fd = listener.fileno()
            child = subprocess.Popen([sys.executable, "-c", worker, str(fd)], pass_fds=(fd,))
            listener.close()
            def serve():
                asyncio.run(asyncio.wait_for(gateway.application({}, ["helper"], [child]), 10))
            out, err = StringIO(), StringIO()
            try:
                with patch.object(ipc, "RUNTIME", state), patch.dict(ipc.UIDS, helper=os.geteuid()), \
                        patch.object(sys, "argv", ["netops", "serve"]), patch.object(bootstrap, "serve", serve), \
                        redirect_stdout(out), redirect_stderr(err):
                    code = cli.main()
                self.assertEqual(child.wait(timeout=5), -signal.SIGKILL)
                self.assertEqual((code, out.getvalue(), err.getvalue()),
                                 (2, "", "netops: helper exited during startup" + OPERATION_SUFFIX))
            finally:
                child.kill()
                child.wait()


def serve_child(phase, state):
    """Run the real launcher, bootstrap and TLS server with disposable role processes."""
    directory = state / "gateway"
    directory.mkdir(mode=0o700)
    cert, key = certificate(directory)
    cert.rename(directory / "server.pem")
    key.rename(directory / "server.key")
    settings = {"server_name": "localhost", "admin_enabled": False, "audit": {"mode": "local"}}
    children = []
    listener = gateway.gateway_listener
    main_loop = AsyncMock()
    rpc = AsyncMock(return_value=READY)
    attempts = 0

    def spawn(*args, **kwargs):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        children.append(child)
        return child

    async def unavailable(role):
        nonlocal attempts
        attempts += 1
        if attempts == 120:
            if phase == "sigterm":
                os.kill(os.getpid(), signal.SIGTERM)
            else:
                children[0].kill()
                children[0].wait(timeout=5)
        raise gateway.RoleUnavailable(PRIVATE)

    def fail_append(event):
        assert event["direction"] == "instance_start"
        (state / "attempted").touch()
        raise OSError(28, PRIVATE, str(directory / "current.jsonl"))

    @asynccontextmanager
    async def fail_lifespan(app):
        raise RuntimeError(PRIVATE)
        yield

    with ExitStack() as stack:
        def replace(obj, name, value):
            stack.enter_context(patch.object(obj, name, value))
        replace(sys, "argv", ["netops", "serve"])
        replace(bootstrap, "STATE", state)
        replace(bootstrap, "RUNTIME", state)
        replace(bootstrap, "subprocess", Mock(Popen=spawn))
        for name in ("prepare", "pseudonym_root", "demote"):
            replace(bootstrap, name, Mock())
        stack.enter_context(patch.dict(bootstrap.UIDS, gateway=os.geteuid()))
        stack.enter_context(patch("netops.state.read_state_settings", return_value=settings))
        stack.enter_context(patch("netops.state_key.require"))
        stack.enter_context(patch("netops.state_key.provide"))
        stack.enter_context(patch("netops.certificates.verify_pairs"))
        stack.enter_context(patch("netops.certificates.renew"))
        stack.enter_context(patch("netops.certificates.ca_notice", return_value=("", timedelta(days=365))))
        replace(gateway, "STATE", state)
        replace(gateway, "gateway_listener", lambda **kw: listener("127.0.0.1", 0, **kw))
        replace(gateway.GatewayServer, "main_loop", main_loop)
        replace(gateway, "startup_rpc", rpc)
        if phase in ("sigterm", "exit"):
            rpc.side_effect = unavailable
            replace(asyncio, "sleep", AsyncMock())
        elif phase == "audit":
            replace(gateway.Audit, "_append", staticmethod(fail_append))
        elif phase == "lifespan":
            original = gateway.FastMCP.http_app
            def http_app(*args, **kwargs):
                app = original(*args, **kwargs)
                app.router.lifespan_context = fail_lifespan
                return app
            replace(gateway.FastMCP, "http_app", http_app)
        elif phase in ("asgi", "shutdown"):
            dispatch = gateway.AuditBoundary.__call__
            async def controlled(self, scope, receive, send):
                if phase == "asgi":
                    raise RuntimeError(PRIVATE)
                async def fail_shutdown(message):
                    if message["type"] == "lifespan.shutdown.complete":
                        message = {"type": "lifespan.shutdown.failed", "message": "Synthetic shutdown failure"}
                    await send(message)
                await dispatch(self, scope, receive, fail_shutdown)
            replace(gateway.AuditBoundary, "__call__", controlled)
        try:
            return launcher.main()
        finally:
            statuses = [child.wait(timeout=5) for child in children]
            (state / "proof").write_text(json.dumps([statuses, main_loop.await_count, attempts]))


class ServeStartup(unittest.TestCase):
    def run_serve(self, phase):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            child = subprocess.run([sys.executable, "-B", __file__, phase, raw],
                                   capture_output=True, text=True, timeout=45)
            proof = json.loads((state / "proof").read_text())
            started = phase in ("success", "shutdown")
            first = -signal.SIGKILL if phase == "exit" else -signal.SIGTERM
            self.assertEqual(proof, [[first, -signal.SIGTERM], int(started),
                                     120 if phase in ("sigterm", "exit") else 0])
            self.assertEqual((state / "attempted").exists(), phase == "audit")
            rows = [json.loads(line)["direction"] for path in (state / "gateway/audit").glob("*.jsonl")
                    for line in path.read_text().splitlines()]
            self.assertEqual(rows, ["instance_start", "instance_stop"] if started else
                             ["instance_start"] if phase == "lifespan" else [])
            return child.returncode, child.stdout, child.stderr

    def test_exit_on_final_attempt_takes_precedence_over_timeout(self):
        self.assertEqual(self.run_serve("exit"), (2, "", "netops: helper exited during startup" + OPERATION_SUFFIX))

    def test_sigterm_on_final_attempt_stops_cleanly(self):
        self.assertEqual(self.run_serve("sigterm"), (0, "", ""))

    def test_first_audit_write_and_other_lifespan_failures_are_private(self):
        for phase in ("audit", "lifespan", "asgi"):
            with self.subTest(phase=phase):
                code, out, err = self.run_serve(phase)
                self.assertEqual((code, out, err), (2, "", "netops: Gateway startup failed" + OPERATION_SUFFIX))

    def test_successful_start_and_shutdown_are_audited(self):
        self.assertEqual(self.run_serve("success"), (0, "", ""))

    def test_shutdown_failure_still_reaches_the_uvicorn_log(self):
        code, out, err = self.run_serve("shutdown")
        self.assertEqual((code, out), (0, ""))
        self.assertIn("Synthetic shutdown failure", err)


if __name__ == "__main__":
    raise SystemExit(serve_child(sys.argv[1], Path(sys.argv[2])))
