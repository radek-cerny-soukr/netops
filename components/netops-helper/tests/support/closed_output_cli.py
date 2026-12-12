"""Proxy CLI with an owned runner session whose forward fails (test_cli_closed_output).

Kept free of pytest so that the shutdown test's child interpreter imports only the proxy: ``monkeypatch`` is
any object with ``setattr(target, name, value)`` (pytest's MonkeyPatch in the tests, ``Patch`` in the child).
"""

import io
from types import SimpleNamespace

from netops_helper import proxy


class Patch:
    """``setattr`` without undo, for a child interpreter that exits after the call."""

    @staticmethod
    def setattr(target, name, value):
        setattr(target, name, value)


def cli(monkeypatch, tmp_path, failure):
    stopped = []
    monkeypatch.setattr(proxy.sys, "argv", ["netops-helper-proxy"])
    monkeypatch.setattr(proxy.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"request\n")))
    monkeypatch.setattr(proxy.legacy_configuration, "legacy_configuration_detail", lambda path: None)
    monkeypatch.setattr(proxy.Proxy, "_load_runner", lambda self: {"credential": "owned", "host": "runner.example.invalid", "port": 22, "host_key_fingerprint": "owned-pin"})
    monkeypatch.setattr(proxy.Proxy, "_vault", lambda self, names: {})
    monkeypatch.setattr(proxy.Proxy, "_credential", lambda self, vault, name: SimpleNamespace(kind="ssh-key"))
    monkeypatch.setattr(proxy.Proxy, "_session_secrets", lambda *args: ())
    monkeypatch.setattr(proxy, "_private_directory", lambda: str(tmp_path / "owned"))
    monkeypatch.setattr(proxy.hostkey, "scan", lambda *args: "owned-key")
    monkeypatch.setattr(proxy.hostkey, "known_hosts_file", lambda *args: "owned-known-hosts")

    class Controller:
        def __init__(self, *args):
            pass

        def start(self):
            return True

        def forward(self, line):
            raise failure

        def stop(self):
            stopped.append(True)
            return 0

    monkeypatch.setattr(proxy, "_SessionController", Controller)
    return stopped
