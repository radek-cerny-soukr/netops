"""Private state at rest: credentials, tokens and the CA key are encrypted with the state key outside the volume.

The state is created by the real ``init`` and changed by the real operator commands; the documented backup and
restore (quickstart blocks B2/R2: ``tar -cpf`` of the state, ``tar -xpf`` into an empty target, manifest comparison)
copies it; the real start bootstrap (``bootstrap.serve``) converts the state of 1.0.21 and refuses state without its
key. Only root-only steps (ownership, privilege drop, role processes) are replaced. Every secret is a canary that must
not appear in any file of the state volume or of its backup.
"""
import argparse
import base64
import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from netops import (access_tokens, bootstrap, certificates, cli, gateway, init, operator, state as state_module,
                    state_key)
from netops.files import UIDS, write_private
from netops import state_seal
from netops_core import vault

CANARY = "SYNTHETIC-CANARY-PASSWORD-7f3e9a"
TOKEN_CANARY = "SYNTHETIC-CANARY-OWNER-TOKEN-0123456789-abcdefghijklmnopqrstuvwxyz"
READ_CANARY = "SYNTHETIC-CANARY-READ-TOKEN-0123456789-abcdefghijklmnopqrstuvwxyzAB"
PEM_PRIVATE = b"PRIVATE KEY-----"
STATE_MANIFEST = '''import hashlib
import json
import stat
from pathlib import Path

base = Path("/var/lib/netops")
rows = []
for path in [base, *sorted(base.rglob("*"))]:
    info = path.lstat()
    regular = stat.S_ISREG(info.st_mode)
    assert regular or stat.S_ISDIR(info.st_mode)
    assert not regular or info.st_nlink == 1
    digest = None
    if regular:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    rows.append([path.relative_to(base).as_posix(), info.st_uid, info.st_gid,
                 stat.S_IMODE(info.st_mode), info.st_size if regular else None, digest])
print(json.dumps(rows, separators=(",", ":")))'''


def manifest(state):
    program = STATE_MANIFEST.replace('Path("/var/lib/netops")', "Path(" + repr(str(state)) + ")")
    return subprocess.run([sys.executable, "-B", "-c", program], check=True, capture_output=True, timeout=120).stdout


def vault_document(value=CANARY):
    return {"version": 2, "credentials": {"example-credential": {
        "kind": "password", "login": "example-user", "value": value}}}


def auditor_document():
    return {"tenant": "example-tenant", "catalog": "fortios", "vault": vault_document(),
            "inventory": {"version": 2, "devices": [{
                "name": "example-device", "platform": "fortios", "address": "192.0.2.1", "port": 22,
                "role": "perimeter", "credential": "example-credential",
                "host_key_fingerprint": "SHA256:" + "A" * 43, "legacy_ssh": None,
                "helper": None, "auditor": {"channel": "ssh", "source": None,
                                            "required_sections": ["system global"], "tls_fingerprint": None}}]}}


class StateAtRest(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(UIDS, {role: os.geteuid() for role in UIDS}))
        self.stack.enter_context(patch.dict(os.environ, {"NETOPS_BIND_IP": "127.0.0.1", "NETOPS_PORT": "8443",
                                                         "NETOPS_SERVER_NAME": "rest.example.invalid",
                                                         "NETOPS_RUNTIME_DIR": str(self.directory / "no-runtime")}))
        os.environ.pop(state_seal.KEY_FILE_ENV, None)
        self.keys = self.key_directory("netops-key")

    def key_directory(self, name):
        directory = self.directory / name
        directory.mkdir(mode=0o700)
        self.stack.enter_context(patch.object(state_key, "KEY_DIRECTORY", directory))
        return directory

    def use_keys(self, directory):
        self.stack.enter_context(patch.object(state_key, "KEY_DIRECTORY", directory))

    def initialize(self, name):
        state = self.directory / name
        state.mkdir(mode=0o700)

        def prepare():
            for role in UIDS:
                (state / role).mkdir(mode=0o700)

        arguments = argparse.Namespace(audit="local", accept_local_audit=True, syslog_host=None, syslog_port=6514,
                                       disable_admin=False, audit_budget=268435456)
        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(init, "STATE", state))
            stack.enter_context(patch.object(init, "prepare", prepare))
            stack.enter_context(patch.object(init, "demote", lambda uid: None))
            stack.enter_context(patch.object(certificates, "DIRECTORY", state / "gateway"))
            stack.enter_context(contextlib.redirect_stdout(output))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            stack.enter_context(patch.object(init.os, "geteuid", return_value=0))
            self.assertEqual(init.initialize(arguments), 0)
        self.assertIn("State key: ", output.getvalue())
        self.init_output = output.getvalue()
        return state

    def files(self, state):
        return {path.relative_to(state).as_posix(): path.read_bytes() for path in sorted(state.rglob("*"))
                if path.is_file()}

    def assert_no_secret(self, files, *secrets):
        for secret in secrets:
            encoded = secret if isinstance(secret, bytes) else secret.encode()
            leaks = [name for name, data in files.items() if encoded in data]
            self.assertEqual(leaks, [], secret)

    def assert_no_private_key(self, files):
        # Uvicorn loads server.key by path. Renewal reuses the key for the next seven-day certificate.
        leaks = [name for name, data in files.items() if PEM_PRIVATE in data and not name.endswith("server.key")]
        self.assertEqual(leaks, [])

    def runtime_key(self, role):
        """The runtime key file that the privileged start gives a role process (state_key.provide as root)."""
        key_file = self.directory / ("runtime-key-" + role)
        key_file.unlink(missing_ok=True)
        write_private(key_file, state_key.derive(state_key.master(), state_key.STATE_PURPOSE))
        return patch.dict(os.environ, {state_seal.KEY_FILE_ENV: str(key_file)})

    def role_vault(self, state, role, relative="vault.json"):
        """The vault as the role process reads it: with its runtime key file."""
        with self.runtime_key(role):
            return vault.load(state / role / relative)

    def configure_auditor(self, state, document=None):
        stream = io.TextIOWrapper(io.BytesIO(json.dumps(document or auditor_document()).encode()))
        uid = os.geteuid()
        errors, output = io.StringIO(), io.StringIO()
        with self.runtime_key("auditor"), patch.object(operator, "STATE", state), patch.object(operator, "demote"), \
                patch.object(operator, "role_environment"), \
                patch.object(operator, "_operator_audit_preflight"), \
                patch.object(operator.os, "geteuid", side_effect=itertools.chain([0], itertools.repeat(uid))), \
                patch.object(sys, "stdin", stream), patch.object(sys, "argv", ["netops", "configure", "auditor"]), \
                contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output):
            result = cli.main()
        self.assertEqual(result, 0, errors.getvalue())
        return output.getvalue()

    def token(self, state, *arguments):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(cli, "STATE", state), patch.object(state_key, "STATE", state), \
                patch.object(sys, "argv", ["netops", "token", *arguments]), \
                patch.object(cli.os, "geteuid", return_value=0), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = cli.main()
        return result, output.getvalue(), errors.getvalue()

    def backup_and_restore(self, source, name="restored"):
        backup = self.directory / (name + ".tar")
        source_manifest = manifest(source)
        with open(backup, "xb") as stream:
            subprocess.run(["tar", "-C", str(source), "-cpf", "-", "."], stdout=stream, stdin=subprocess.DEVNULL,
                           check=True, timeout=120)
        target = self.directory / name
        target.mkdir(mode=0o700)
        with open(backup, "rb") as stream:
            subprocess.run(["tar", "-C", str(target), "-xpf", "-"], stdin=stream, check=True, timeout=120)
        self.assertEqual(manifest(target), source_manifest)
        return target, backup

    def start(self, state):
        """The start bootstrap up to the role processes (root-only steps replaced)."""
        runtime = self.directory / ("runtime-" + state.name)
        runtime.mkdir(exist_ok=True)
        opened = []
        original_open = os.open

        def tracked_open(path, *args, **kwargs):
            descriptor = original_open(path, *args, **kwargs)
            if Path(path) == state / "gateway" / "instance.lock":
                opened.append(descriptor)
            return descriptor

        def spawn(arguments, **options):
            child = MagicMock()
            child.pid = 2 ** 22
            return child

        errors = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.callback(lambda: [os.close(descriptor) for descriptor in opened])
            stack.enter_context(patch.object(bootstrap.os, "open", side_effect=tracked_open))
            for module in (bootstrap, init):
                stack.enter_context(patch.object(module, "STATE", state))
            stack.enter_context(patch.object(bootstrap, "RUNTIME", runtime))
            stack.enter_context(patch.object(certificates, "DIRECTORY", state / "gateway"))
            stack.enter_context(patch.object(bootstrap, "prepare"))
            stack.enter_context(patch.object(bootstrap, "demote"))
            stack.enter_context(patch.object(bootstrap, "role_environment"))
            stack.enter_context(patch.object(bootstrap.subprocess, "Popen", side_effect=spawn))
            stack.enter_context(patch.object(bootstrap.os, "kill"))
            stack.enter_context(patch.object(bootstrap, "stop_requested", return_value=False))
            stack.enter_context(contextlib.redirect_stderr(errors))
            serving = stack.enter_context(patch.object(gateway, "serve"))
            bootstrap.serve()
        return serving, errors.getvalue()

    def previous_release_state(self, name):
        """A state as NetOps 1.0.21 left it: plain vaults, plain CA key and plain tokens (fixture of 1.0.21)."""
        state = self.initialize(name)
        gateway_key = state_key.derive(state_key.master(), state_key.STATE_PURPOSE)
        ca_key = state / "gateway" / "ca.key"
        write_private(ca_key, state_seal.unseal(ca_key.read_bytes(), gateway_key, state_key.CA_KEY_PURPOSE),
                      replace=True)
        write_private(state / "gateway" / "token", (TOKEN_CANARY + "\n").encode(), replace=True)
        write_private(state / "gateway" / "token-read", (READ_CANARY + "\n").encode())
        for role in ("helper", "admin", "auditor"):
            write_private(state / role / "vault.json", json.dumps(vault_document(CANARY + "-" + role)).encode(),
                          replace=(state / role / "vault.json").exists())
        profile = state / "auditor" / "delegated" / "example"
        profile.mkdir(parents=True, mode=0o700)
        write_private(profile / "vault.json", json.dumps(vault_document(CANARY + "-delegated")).encode())
        (state / "gateway" / state_key.RECORD).unlink()
        config = state / "gateway" / "config.json"
        settings = json.loads(config.read_bytes())
        previous = state_module.STATE_PREDECESSORS[state_module.__version__]
        write_private(config, json.dumps(dict(settings, product_version=previous)).encode(), replace=True)
        files = self.files(state)
        self.assertIn(CANARY.encode(), files["helper/vault.json"])
        self.assertIn(PEM_PRIVATE, files["gateway/ca.key"])
        self.assertIn(TOKEN_CANARY.encode(), files["gateway/token"])
        return state

    def test_clean_install_creates_the_key_outside_the_volume_and_no_plain_secret(self):
        state = self.initialize("source")
        key_file = self.keys / state_key.KEY_NAME
        info = key_file.lstat()
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_nlink), (0o600, 1))
        self.assertEqual(len(base64.b64decode(key_file.read_bytes().strip(), validate=True)), 32)
        files = self.files(state)
        self.assertFalse(any(state_key.KEY_NAME in name for name in files))
        self.assertNotIn(key_file.read_bytes().strip(), b"".join(files.values()))
        for name in ("gateway/ca.key", "helper/vault.json", "admin/vault.json"):
            self.assertTrue(state_seal.is_sealed(files[name]), name)
        record = access_tokens.parse(files["gateway/token"])
        result, shown, _ = self.token(state, "show")
        self.assertEqual(result, 0)
        token = shown.strip()
        self.assertTrue(access_tokens.matches(record, token))
        self.assertFalse(access_tokens.matches(record, token[:-1] + ("A" if token[-1] != "A" else "B")))
        self.assert_no_secret(files, token)
        self.assert_no_private_key(files)
        self.assertEqual(self.role_vault(state, "helper").names(), ())
        # The Auditor configuration with a credential stores it encrypted.
        self.configure_auditor(state)
        files = self.files(state)
        self.assertTrue(state_seal.is_sealed(files["auditor/vault.json"]))
        self.assert_no_secret(files, CANARY, token)
        self.assertEqual(self.role_vault(state, "auditor").credential("example-credential").use(), CANARY)
        # A role process without its runtime key cannot open the vault.
        with patch.dict(os.environ, {state_seal.KEY_FILE_ENV: str(self.directory / "missing-key")}):
            with self.assertRaises(vault.VaultError) as raised:
                vault.load(state / "auditor" / "vault.json")
        self.assertIn("state key of this process is unavailable", str(raised.exception))
        self.assertNotIn(CANARY, str(raised.exception))

    def test_restart_keeps_the_encrypted_state_byte_identical(self):
        state = self.initialize("source")
        self.configure_auditor(state)
        self.start(state)
        before = self.files(state)
        serving, errors = self.start(state)
        self.assertEqual(serving.call_args.kwargs, {})
        self.assertNotIn("encrypted the private state files", errors)
        after = self.files(state)
        for name in ("gateway/ca.key", "gateway/token", "helper/vault.json", "admin/vault.json", "auditor/vault.json",
                     "gateway/" + state_key.RECORD):
            self.assertEqual(after[name], before[name], name)

    def test_upgrade_of_a_previous_release_state_converts_without_losing_access(self):
        state = self.previous_release_state("previous")
        previous = state_module.STATE_PREDECESSORS[state_module.__version__]
        # The previous release has no key: the first start creates it in the key directory, outside the volume.
        (self.keys / state_key.KEY_NAME).unlink()
        restored, _ = self.backup_and_restore(state, "upgraded")
        serving, errors = self.start(restored)
        self.assertEqual(serving.call_args.kwargs, {"upgraded_from": previous})
        self.assertIn("encrypted the private state files of the previous release", errors)
        self.assertTrue((self.keys / state_key.KEY_NAME).exists())
        files = self.files(restored)
        self.assert_no_secret(files, CANARY, TOKEN_CANARY, READ_CANARY)
        self.assert_no_private_key(files)
        # The same tokens authenticate; operators can still display them with the key.
        self.assertTrue(access_tokens.matches(access_tokens.owner_record(restored), TOKEN_CANARY))
        self.assertTrue(access_tokens.matches(access_tokens.read_record(restored), READ_CANARY))
        self.assertEqual(self.token(restored, "show")[1], TOKEN_CANARY + "\n")
        self.assertEqual(self.token(restored, "show", "--scope", "read")[1], READ_CANARY + "\n")
        for role in ("helper", "admin", "auditor"):
            self.assertEqual(self.role_vault(restored, role).credential("example-credential").use(), CANARY + "-" + role)
        self.assertEqual(self.role_vault(restored, "auditor", "delegated/example/vault.json")
                         .credential("example-credential").use(), CANARY + "-delegated")
        with self.runtime_key("gateway"), patch.object(certificates, "DIRECTORY", restored / "gateway"):
            certificates.verify_pairs()
        # A second start converts nothing more.
        converted = self.files(restored)
        _, errors = self.start(restored)
        self.assertNotIn("encrypted the private state files", errors)
        self.assertEqual(self.files(restored)["gateway/token"], converted["gateway/token"])

    def test_token_rotation_stores_only_a_record_and_invalidates_the_old_token(self):
        state = self.initialize("source")
        old = self.token(state, "show")[1].strip()
        self.assertEqual(self.token(state, "rotate")[0], 0)
        new = self.token(state, "show")[1].strip()
        self.assertNotEqual(new, old)
        record = access_tokens.owner_record(state)
        self.assertTrue(access_tokens.matches(record, new))
        self.assertFalse(access_tokens.matches(record, old))
        self.assertEqual(self.token(state, "rotate", "--scope", "read")[0], 0)
        read = self.token(state, "show", "--scope", "read")[1].strip()
        self.assertTrue(access_tokens.matches(access_tokens.read_record(state), read))
        self.assert_no_secret(self.files(state), new, old, read)

    def test_backup_restores_with_the_key_and_refuses_clearly_without_or_with_another_key(self):
        source = self.initialize("source")
        self.configure_auditor(source)
        token = self.token(source, "show")[1].strip()
        restored, backup = self.backup_and_restore(source)
        # The vault and owner token are encrypted. The archive excludes state.key but includes plaintext server.key.
        with tarfile.open(backup) as archive:
            names = archive.getnames()
            members = b"".join(archive.extractfile(member).read() for member in archive.getmembers() if member.isfile())
        self.assertFalse(any(state_key.KEY_NAME in name for name in names))
        self.assertNotIn((self.keys / state_key.KEY_NAME).read_bytes().strip(), members)
        self.assertNotIn(CANARY.encode(), members)
        self.assertNotIn(token.encode(), members)
        # A new instance with the backed-up key starts and keeps the credentials and the token.
        self.start(restored)
        self.assertEqual(self.role_vault(restored, "auditor").credential("example-credential").use(), CANARY)
        self.assertTrue(access_tokens.matches(access_tokens.owner_record(restored), token))
        # A new instance without the key refuses with a clear error, writes no key and changes no file.
        empty = self.directory / "new-instance-key"
        empty.mkdir(mode=0o700)
        self.use_keys(empty)
        without, _ = self.backup_and_restore(source, "restored-without-key")
        before = self.files(without)
        with self.assertRaises(state_key.StateKeyError) as raised:
            self.start(without)
        self.assertIn("is missing, but this state is encrypted", str(raised.exception))
        self.assertEqual(list(empty.iterdir()), [])
        self.assertEqual(self.files(without), before)
        result, output, errors = self.token(without, "show")
        self.assertEqual(result, 2)
        self.assertNotIn(token, output + errors)
        self.assertIn("state.key is missing, but this state is encrypted; copy the state.key file that was backed up",
                      errors)
        # Another key is refused, never used or replaced.
        other = self.directory / "other-key"
        other.mkdir(mode=0o700)
        write_private(other / state_key.KEY_NAME, base64.b64encode(os.urandom(32)) + b"\n")
        self.use_keys(other)
        with self.assertRaises(state_key.StateKeyError) as raised:
            self.start(without)
        self.assertIn("does not match this state", str(raised.exception))
        self.assertEqual(self.files(without), before)

    def test_missing_key_with_unreadable_state_does_not_assume_encryption(self):
        state = self.previous_release_state("previous")
        (self.keys / state_key.KEY_NAME).unlink()
        (state / "gateway/token").chmod(0o644)
        with self.assertRaises(state_key.StateKeyError) as raised:
            state_key.require(state)
        self.assertIn("cannot determine whether", str(raised.exception))
        self.assertNotIn("backed up", str(raised.exception))
        self.assertFalse(state_key.key_path().exists())

    def test_key_messages_name_the_compose_key_directory_and_fit_the_state(self):
        # The host-side mount is checked by release/tests/test_compose_config.py.
        state = self.initialize("source")
        self.assertIn("netops-key/state.key beside compose.yaml on the host", self.init_output)
        self.assertNotIn("NETOPS_KEY_DIR", self.init_output)
        for name in ("NOT_MOUNTED", "MISSING", "MISSING_ENCRYPTED", "INVALID", "MISMATCH", "CREATED"):
            self.assertNotIn("NETOPS_KEY_DIR", getattr(state_key, name), name)
            self.assertNotIn("${", getattr(state_key, name), name)
        # A restored state of the previous release before its first start has no key and no key backup yet: a
        # changing command refuses with the upgrade hint, and no message advises a key backup.
        previous = self.previous_release_state("previous")
        (self.keys / state_key.KEY_NAME).unlink()
        before = self.files(previous)
        result, output, errors = self.token(previous, "rotate")
        self.assertEqual(result, 2)
        self.assertIn("to upgrade it before running this command", errors)
        self.assertNotIn("backed up", errors)
        # Its token is still displayed: the plain token of the previous release needs no key.
        self.assertEqual(self.token(previous, "show")[1], TOKEN_CANARY + "\n")
        # The privileged key lookup of a command on that state names the first start, not a key backup.
        with patch.object(state_key, "STATE", previous), patch.object(state_key.os, "geteuid", return_value=0):
            with self.assertRaises(state_key.StateKeyError) as raised:
                state_key.key(state_key.TOKEN_PURPOSE)
        self.assertIn("state.key does not exist yet; start NetOps once with docker compose up -d --wait",
                      str(raised.exception))
        self.assertNotIn("backed up", str(raised.exception))
        self.assertEqual(self.files(previous), before)
        self.assertEqual(list(self.keys.iterdir()), [])
        # Encrypted state without its key names the key backup.
        result, _, errors = self.token(state, "rotate")
        self.assertEqual(result, 2)
        self.assertIn("is missing, but this state is encrypted; copy the state.key file that was backed up", errors)
        # Without the mounted key directory (an older compose.yaml) the message names the mount, not a backup.
        self.use_keys(self.directory / "not-mounted")
        result, _, errors = self.token(state, "rotate")
        self.assertEqual(result, 2)
        self.assertIn("The state key directory %s is not mounted" % (self.directory / "not-mounted"), errors)
        self.assertIn("mounts the key directory netops-key beside compose.yaml", errors)

    def test_gateway_accepts_only_the_presented_token_matching_the_record(self):
        state = self.initialize("source")
        token = self.token(state, "show")[1].strip()
        record = access_tokens.owner_record(state)
        self.assertEqual(set(record), {"format", "salt", "sha256", "sealed"})
        self.assertNotIn(token, json.dumps(record))
        self.assertTrue(access_tokens.matches(record, token))
        for wrong in ("", token + "x", token[1:], "Bearer " + token):
            self.assertFalse(access_tokens.matches(record, wrong), wrong)
        # The gateway check needs no key: it works in a process without any state key.
        empty = self.directory / "gateway-process-keys"
        empty.mkdir(mode=0o700)
        self.use_keys(empty)
        self.assertTrue(access_tokens.matches(access_tokens.owner_record(state), token))


if __name__ == "__main__":
    unittest.main()
