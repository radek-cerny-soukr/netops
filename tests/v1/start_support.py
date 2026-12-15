"""Isolated current state for start tests."""
import contextlib
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from netops import __version__, bootstrap, certificates, cli, gateway, init, operator, state_key, state_seal
from netops.files import UIDS, write_private
import state_key_support


class StartFixture(unittest.TestCase):
    product_version = __version__

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = directory / "state"
        self.root.mkdir(mode=0o700)
        self.runtime = directory / "runtime"
        self.runtime.mkdir()
        self.path = self.root / "gateway/config.json"
        self.path.parent.mkdir(mode=0o700)
        self.stack.enter_context(patch.dict(UIDS, {"gateway": os.geteuid()}))
        for module in (bootstrap, cli, init, operator, gateway):
            self.stack.enter_context(patch.object(module, "STATE", self.root))
        self.stack.enter_context(patch.object(bootstrap, "RUNTIME", self.runtime))
        self.stack.enter_context(patch.object(bootstrap, "stop_requested", return_value=False))
        self.prepare = self.stack.enter_context(patch.object(bootstrap, "prepare"))
        self.stack.enter_context(patch.object(bootstrap, "demote"))
        self.stack.enter_context(patch.object(bootstrap, "role_environment"))
        self.children = self.stack.enter_context(patch.object(bootstrap.subprocess, "Popen"))
        self.children.return_value.poll.return_value = None
        self.children.return_value.pid = 123456
        self.stack.enter_context(patch.object(bootstrap.os, "kill"))
        self.serve_gateway = gateway.serve
        self.gateway_start = self.stack.enter_context(patch.object(gateway, "serve"))
        self.settings = {
            "version": 1, "product_version": self.product_version,
            "server_name": "upgrade.example.invalid", "external_port": 8443,
            "admin_enabled": False,
            "audit": {"mode": "local", "budget_bytes": 16777216,
                      "segment_bytes": 4194304, "retention_seconds": 604800},
            "preserved_extension": {"values": [0, False, None, "synthetic-preserved"]},
        }
        self.store(self.settings)
        self.stack.enter_context(patch.dict(os.environ, {"NETOPS_SERVER_NAME": self.settings["server_name"]}))
        self.stack.enter_context(patch.object(certificates, "DIRECTORY", self.path.parent))
        certificates.create_ca(self.settings["server_name"])
        certificates.renew(self.settings["server_name"])
        self.token = "synthetic-existing-token-" + "x" * 40
        for name in ("gateway/token",
                     "helper/inventory.json", "helper/vault.json",
                     "auditor/store.sqlite", "admin/operations.jsonl"):
            path = self.root / name
            path.parent.mkdir(mode=0o700, exist_ok=True)
            data = ("synthetic-existing-" + name + "\n").encode()
            if name == "gateway/token":
                data = state_key_support.token_record(self.token)
            elif name == "helper/vault.json":
                data = state_seal.seal(data, state_key.key(), state_key.VAULT_PURPOSE)
            write_private(path, data)
        state_key.ensure(self.root)

    def store(self, settings):
        write_private(self.path, (json.dumps(settings, indent=2) + "\n").encode(),
                      UIDS["gateway"], replace=self.path.exists())

    def snapshot(self):
        result = {}
        for path in self.root.rglob("*"):
            if path.is_file():
                info = path.stat()
                result[str(path.relative_to(self.root))] = (
                    path.read_bytes(), info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        return result

    def start(self):
        opened = []
        original_open = os.open

        def tracked_open(path, *args, **kwargs):
            descriptor = original_open(path, *args, **kwargs)
            if Path(path) == self.path.parent / "instance.lock":
                opened.append(descriptor)
            return descriptor

        try:
            with patch.object(bootstrap.os, "open", side_effect=tracked_open):
                bootstrap.serve()
        finally:
            for descriptor in opened:
                with contextlib.suppress(OSError):
                    os.close(descriptor)

    def after_exclusive_lock(self, change):
        original = fcntl.flock
        touched = []

        def acquire(descriptor, operation):
            result = original(descriptor, operation)
            if operation == fcntl.LOCK_EX | fcntl.LOCK_NB and not touched:
                touched.append(True)
                change()
            return result

        return patch.object(fcntl, "flock", side_effect=acquire), touched

    def renewal_views(self, leaf_days, ca_days):
        now = datetime.now(timezone.utc)
        leaf = (self.path.parent / "server.pem").read_bytes()
        ca = (self.path.parent / "ca.pem").read_bytes()
        def view(payload):
            if payload == leaf:
                return SimpleNamespace(not_valid_after_utc=now + timedelta(days=leaf_days))
            if payload == ca:
                return SimpleNamespace(not_valid_after_utc=now + timedelta(days=ca_days))
            raise AssertionError("Unexpected synthetic certificate input")
        return view, now

    def put_admission_case(self, value):
        if self.path.is_symlink() or self.path.exists():
            self.path.unlink()
        if value == "mode0644":
            self.store(dict(self.settings))
            self.path.chmod(0o644)
        elif value == "symlink":
            target = self.root / "outside.json"
            if target.exists():
                target.unlink()
            write_private(target, json.dumps(self.settings).encode())
            self.path.symlink_to(target)
        elif isinstance(value, bytes):
            write_private(self.path, value)
        else:
            self.store(value)
