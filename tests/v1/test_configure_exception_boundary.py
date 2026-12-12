import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from netops import __version__, cli, operator, state_seal
from state_key_support import gateway_token
from netops.diagnostics import configuration_error
from netops.files import UIDS, write_private

CANARY = "SYNTHETIC-PRIVATE-ERROR-MUST-NOT-APPEAR"
GENERIC = "netops: Configuration operation failed; inspect private state and audit before retrying; operation failed without automatic retry\n"

class ConfigureExceptionBoundary(unittest.TestCase):
    def invoke(self, function, role="auditor"):
        errors, output = io.StringIO(), io.StringIO()
        with patch.object(operator, "configure", function), \
                patch.object(sys, "argv", ["netops", "configure", role]), \
                contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output):
            rc = cli.main()
        self.assertEqual(rc, 2)
        self.assertEqual(output.getvalue(), "")
        return errors.getvalue()

    def test_untyped_validator_errors_never_cross_the_cli_boundary(self):
        for error in (ValueError(CANARY), UnicodeDecodeError("utf-8", b"\xff", 0, 1, CANARY)):
            with self.subTest(error=type(error).__name__):
                def reject(role):
                    raise error
                self.assertEqual(self.invoke(reject), GENERIC)

    def test_invalid_utf8_reaches_actual_input_parser_without_echoing_bytes(self):
        def actual_parser(role):
            stream = io.TextIOWrapper(io.BytesIO(b'{"tenant":"\xff"}'))
            with patch.object(operator.os, "geteuid", return_value=0), \
                    patch.object(operator, "acquire_state", return_value=99), \
                    patch.object(operator, "_operator_audit_preflight"), \
                    patch.object(operator, "demote"), patch.object(operator, "role_environment"), \
                    patch.object(operator.os, "close"), patch.object(sys, "stdin", stream):
                return operator.configure_auditor()
        self.assertEqual(self.invoke(actual_parser), "netops: Input JSON encoding is invalid; operation failed without automatic retry\n")

    def test_typed_renderer_retains_exact_schema_guidance(self):
        def reject(role):
            raise configuration_error(field="vault.version", code="version2")
        self.assertEqual(self.invoke(reject), "netops: Invalid role configuration: vault.version: version must be 2; operation failed without automatic retry\n")

    def test_delegation_profile_refusal_gives_platform_independent_guidance(self):
        def actual_configure(role):
            with (patch.object(operator.os, "geteuid", return_value=0),
                  patch.object(operator, "acquire_auditor_state", return_value=99),
                  patch.object(operator, "release_state") as release,
                  patch.object(operator, "_operator_audit_preflight"),
                  patch.object(operator.os, "fork", side_effect=[17, 18]),
                  patch.object(operator.os, "waitpid", side_effect=[(17, 0), (18, 256)])):
                try:
                    return operator.configure_auditor_delegation()
                finally:
                    release.assert_called_once_with(99)

        self.assertEqual(self.invoke(actual_configure, "auditor-delegation"),
                         "netops: Invalid or changed Auditor profile. Check the enrolled SSH host key, inventory and vault, "
                         "and use a new name when changing a profile; operation failed without automatic retry\n")

    @unittest.skipUnless(os.geteuid() == 0, "requires the container bootstrap capabilities")
    def test_delegation_validator_refusal_keeps_the_operator_preflight(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            state.chmod(0o711)
            for role in ("gateway", "auditor"):
                directory = state / role
                directory.mkdir(mode=0o700)
                os.chown(directory, UIDS[role], UIDS[role])
            gateway = state / "gateway"
            write_private(gateway / "config.json", json.dumps({
                "version": 1, "product_version": __version__, "audit": {"mode": "local"}
            }).encode(), UIDS["gateway"])
            write_private(gateway / "token", gateway_token(secrets.token_urlsafe(48)), UIDS["gateway"])
            result = subprocess.run(
                [sys.executable, "-B", "-c",
                 "from netops.launcher import main; raise SystemExit(main(container=True))",
                 "configure", "auditor-delegation"],
                input=b"{}", env=dict(os.environ, NETOPS_STATE_DIR=str(state)),
                capture_output=True, timeout=30,
            )
            self.assertEqual(result.returncode, 2, result.stderr.decode())
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, b"netops: Invalid Auditor delegation profiles, grants or tokens; "
                             b"operation failed without automatic retry\n")
            records = [json.loads(line) for line in (gateway / "audit/current.jsonl").read_bytes().splitlines()]
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["direction"], "operator")
            self.assertEqual(records[0]["payload"],
                             {"role": "auditor", "action": "operator-preflight", "workflow": "configure"})
            self.assertFalse((state / "auditor-delegation.json").exists())


@unittest.skipUnless(os.geteuid() == 0, "requires the container bootstrap capabilities")
class DemotedStateCommands(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root.chmod(0o711)
        self.state, self.runtime, self.keys = root / "state", root / "runtime", root / "keys"
        for directory in (self.state, self.runtime, self.keys):
            directory.mkdir()
        self.env = dict(os.environ, NETOPS_STATE_DIR=str(self.state), NETOPS_RUNTIME_DIR=str(self.runtime),
                        NETOPS_STATE_KEY_DIR=str(self.keys), NETOPS_SERVER_NAME="localhost",
                        NETOPS_BIND_IP="127.0.0.1", NETOPS_PORT="8443")
        self.env.pop(state_seal.KEY_FILE_ENV, None)
        self.command("init", "--audit", "local", "--accept-local-audit")

    def command(self, *args, document=None, rc=0, error=None):
        result = subprocess.run(
            [sys.executable, "-B", "-c",
             "from netops.launcher import main; raise SystemExit(main(container=True))", *args],
            env=self.env, input=json.dumps(document).encode(), capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, rc, result.stderr.decode())
        if error is not None:
            self.assertIn(error, result.stderr.decode())
        return result.stdout.strip()

    def test_default_ca_export_runs_as_gateway(self):
        result = subprocess.run(
            [sys.executable, "-B", "-c",
             "import os, sys; from netops.launcher import main; rc = main(container=True); "
             "print(os.geteuid(), file=sys.stderr); raise SystemExit(rc)", "ca"],
            env=self.env, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr.strip(), str(UIDS["gateway"]).encode())
        self.assertEqual(result.stdout.strip(), self.command("ca", "export"))

    def test_private_operator_files_give_actionable_access_errors(self):
        home = self.keys.parent / "operator"
        home.mkdir(mode=0o700)
        token = self.command("token", "show")
        write_private(home / "token", token)
        write_private(home / "ca.pem", self.command("ca"))
        gateway = self.state / "gateway"
        write_private(gateway / "client-token", token, UIDS["gateway"])
        inventory = gateway / "inventory.json"
        device = {
            "name": "example", "platform": "exos", "address": "192.0.2.10", "port": 22, "role": "internal",
            "credential": "account", "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None,
            "auditor": None, "helper": {
                "account_role": "read-only", "ssh_platform": "exos", "device_types": ["switch"],
                "enabled_queries": ["inline_power_port"], "read_inventory": {"interfaces": ["1"]},
                "intent": {"daily": {"poe": [{"port": "1", "min_w": 1, "max_w": 3}]}},
                "egress": {"addresses": ["192.0.2.10"], "tcp_ports": [22], "udp_ports": [],
                           "tcp_port_ranges": [], "udp_port_ranges": [], "allow_icmp": False,
                           "allow_dns": False, "tls_server_names": []},
            },
        }
        write_private(inventory, json.dumps({"version": 2, "devices": [device]}).encode(), UIDS["gateway"])
        for command, rc in ((["capture", "--kind", "state"], 1),
                            (["check-intent", "daily", "--inventory", str(inventory)], 2)):
            for option, path in (("--token-file", home / "token"), ("--ca", home / "ca.pem")):
                with self.subTest(command=command[0], option=option):
                    result = subprocess.run(
                        [sys.executable, "-B", "-c",
                         "from netops.launcher import main; raise SystemExit(main(container=True))",
                         *command, "--endpoint", "https://localhost/mcp", "--ca", str(home / "ca.pem"),
                         "--token-file", str(path if option == "--token-file" else gateway / "client-token")],
                        env=self.env, capture_output=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, rc)
                    self.assertFalse(token in result.stdout + result.stderr)
                    self.assertEqual(json.loads(result.stdout)["reason"], "gateway_unavailable")
                    for hint in (option, "51000", "0600", "0700"):
                        self.assertIn(hint, result.stderr.decode())
                    self.assertNotIn(str(home), result.stderr.decode())
                    self.assertEqual((path.stat().st_uid, path.stat().st_mode & 0o777), (0, 0o600))

    def check_key(self, role):
        uid = UIDS[role]
        for path, owner in ((self.keys / "state.key", 0), (self.runtime / "state-keys" / str(uid), uid)):
            info = path.stat()
            self.assertEqual((info.st_uid, info.st_mode & 0o777), (owner, 0o600))

    def test_gateway_reads_and_rotates_sealed_token_after_demotion(self):
        original = self.command("token", "show")
        self.assertEqual(len(original), 64)
        self.check_key("gateway")
        self.command("token", "rotate")
        rotated = self.command("token", "show")
        self.assertEqual(len(rotated), 64)
        self.assertFalse(original == rotated)
        self.assertFalse(rotated in (self.state / "gateway/token").read_bytes())

    def test_gateway_refuses_cached_key_after_master_is_removed(self):
        self.command("token", "show")
        (self.keys / "state.key").unlink()
        self.assertFalse(self.command("token", "show", rc=2, error="state.key is missing, but this state is encrypted"))

    def test_delegation_opens_immutable_sealed_profile_after_demotion(self):
        from test_config_block import HOST_KEY, HOST_KEY_PIN
        from test_state_at_rest import auditor_document

        profile = auditor_document()
        profile["inventory"]["devices"][0].update(host_key=HOST_KEY, host_key_fingerprint=HOST_KEY_PIN)
        document = {"profiles": {"example": {"inventory": profile["inventory"], "vault": profile["vault"]}},
                    "callers": {"reader": {"profile": "example", "collect": False, "token": secrets.token_urlsafe(48)}}}
        self.command("configure", "auditor-delegation", document=document)
        self.check_key("auditor")
        path = self.state / "auditor/delegated/example/vault.json"
        self.assertEqual(path.stat().st_uid, UIDS["auditor"])
        self.assertTrue(state_seal.is_sealed(path.read_bytes()))
        self.command("configure", "auditor-delegation", document=document)
        # Both validator and profile installer run after a real fork. A changed
        # profile must leave the published delegation and private vault intact.
        published = (self.state / "auditor-delegation.json").read_bytes()
        sealed = path.read_bytes()
        profile["inventory"]["devices"][0]["address"] = "192.0.2.2"
        self.assertFalse(self.command("configure", "auditor-delegation", document=document, rc=2,
                                      error="Invalid or changed Auditor profile. Check the enrolled SSH host key, "
                                      "inventory and vault, and use a new name when changing a profile"))
        self.assertTrue(published == (self.state / "auditor-delegation.json").read_bytes())
        self.assertTrue(sealed == path.read_bytes())
