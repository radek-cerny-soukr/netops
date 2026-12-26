"""The simulated R610 of fake_ruckus_e23 behind a fake ssh client, for the tests of the Admin's own SSH sessions.

Runtime -> DeviceAccess -> the Core SSH PTY -> the client below, which only carries bytes to the AP of the test process.
The dialogue is the measured one (R610, 200.15.6.212 build 27): the CLI asks for the login and the password itself, the
echo ends with CR CR LF, one privileged user is admitted at a time and a context left without end or exit saves nothing.
"""
from __future__ import annotations

import json
import re
import socket
import sys
import threading
from base64 import b64encode
from collections import Counter

from fake_ruckus_e23 import FakeRuckusE23
from netops_core import hostkey

KEY = b64encode(b"\x00\x00\x00\x07ssh-rsa" + b"z" * 32).decode()
PASSWORD = "Fictitious-login-1"
BUSY = "A privileged user is already logged in. Please try again later or use {force} option to login."
CLIENT = r'''
import os, select, socket, sys, tty
tty.setraw(0)
ap = socket.socket(socket.AF_UNIX)
ap.connect("\0" + NAME)
while True:
    ready = select.select([0, ap], [], [])[0]
    if ap in ready:
        data = ap.recv(65536)
        if not data:
            sys.exit(0)
        while data:
            data = data[os.write(1, data):]
    if 0 in ready:
        ap.sendall(os.read(0, 65536))
'''
KEYSCAN = r'''
import sys
if sys.argv[sys.argv.index("-t") + 1] == "rsa":
    print("%s ssh-rsa %s" % (sys.argv[-1], KEY))
'''


class RuckusSSH:
    """`log` holds (number of the session, login, command) of every privileged command, `logins` the sessions that
    entered the privileged mode. fault(command, nth, action) acts on the nth occurrence of a command from now on:
    "drop" ends the session before the command runs, "lost" after it ran and before its answer, "late" adds text and
    a second prompt after the answer. foreign = (event, seconds): once the next session that wrote ("write") or only
    read as a login (its name) has ended, another user holds the privileged mode for that long (None: for good)."""

    def __init__(self, tmp_path, device=None):
        self.device = device or FakeRuckusE23()
        self.name = "netops-fake-ruckus-%d-%s" % (id(self), tmp_path.name[-40:])
        self.accounts = {"admin": PASSWORD}
        self.log, self.logins, self.faults, self.counts = [], [], {}, Counter()
        self.privileged = self.foreign = None
        self.opened = self.refused = 0
        self.lock = threading.Lock()
        self.sessions = []
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind("\0" + self.name)
        self.server.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()

    def programs(self, directory):
        for name, values, text in (("ssh", {"NAME": self.name}, CLIENT), ("ssh-keyscan", {"KEY": KEY}, KEYSCAN)):
            program = directory / name
            program.write_text("#!%s -IS\n" % sys.executable + "".join("%s = %r\n" % item for item in values.items()) + text)
            program.chmod(0o700)

    def close(self):
        self.server.close()

    def finished(self):
        """Every session has ended (the AP saw its client close)."""
        for thread in self.sessions:
            thread.join(10)
        return not any(thread.is_alive() for thread in self.sessions) and self.privileged is None

    def fault(self, command, nth, action):
        self.faults[command, self.counts[command] + nth] = action

    def commands(self, since=0):
        return [command for _session, _login, command in self.log[since:]]

    def _accept(self):
        while True:
            try:
                peer, _ = self.server.accept()
            except OSError:
                return
            self.opened += 1
            thread = threading.Thread(target=self._serve, args=(peer, self.opened), daemon=True)
            self.sessions.append(thread)
            thread.start()

    def _serve(self, peer, number):
        try:
            with peer, peer.makefile("rb") as lines:
                self._dialogue(lambda text: peer.sendall(text.encode()), lambda: self._line(lines), number)
        except (OSError, EOFError):
            pass
        finally:
            with self.lock:
                if self.privileged == number:
                    self.privileged = None
                    self._foreign_user([row for row in self.log if row[0] == number])

    def _foreign_user(self, rows):
        event = "write" if any(command == "config" for _number, _login, command in rows) else rows and rows[0][1]
        if self.foreign is None or self.foreign[0] != event:
            return
        self.privileged, seconds, self.foreign = "another administrator", self.foreign[1], None
        if seconds is not None:
            timer = threading.Timer(seconds, setattr, (self, "privileged", None))
            timer.daemon = True
            timer.start()

    @staticmethod
    def _line(lines):
        data = lines.readline()
        if not data:
            raise EOFError
        return data.decode().rstrip("\n")

    def _dialogue(self, out, line, number):
        out("Please login: ")
        login = line()
        out(login + "\r\r\nPassword: ")
        if self.accounts.get(login) != line():
            out("\r\r\nLogin incorrect\r\r\nPlease login: ")
            return
        out("\r\r\nWelcome to Ruckus Unleashed Network Command Line Interface\r\r\nruckus> ")
        while line() == "enable":
            with self.lock:
                if self.privileged is None:
                    self.privileged = number
                    self.logins.append(login)
                    break
                self.refused += 1
            out("enable\r\r\n%s\r\r\nruckus> " % BUSY)
        out("enable\r\r\nruckus# ")
        mode, pending, name = "enable", None, None
        while True:
            command = line()
            self.counts[command] += 1
            action = self.faults.get((command, self.counts[command]))
            if action == "drop":
                return
            self.log.append((number, login, command))
            if mode == "enable" and command.startswith("show "):
                # the listing carries the values the AP shows; Admin redacts them itself
                # and the AP prints one prompt, also where a measured listing already holds its own
                answer = self.device._answer(command, reveal_passphrases=True)
                answer = re.sub(r"(?m)^ruckus# ?$\n?", "", answer.removeprefix(command + "\n"))
            else:
                answer, mode, pending, name = self.device._line(command, mode, pending, name)
                answer += "\n"
            if action == "lost":
                return
            text = "%s\r\n%sruckus%s# " % (command + "\r", answer, self.device.PROMPTS[mode])
            out(re.sub(r"(?<!\r)\n", "\r\r\n", text))
            if action == "late":
                out("late text\r\r\nruckus# ")


def configuration(tmp_path, *, check_login="admin", secrets=None, **device):
    """The Admin configuration document of the AP, with one account or with a check account of its own. secrets: the
    values of the vault references of the changes."""
    vault = tmp_path / "vault.json"
    vault.write_text(json.dumps({"version": 2, "credentials": {
        "write": {"kind": "password", "login": "admin", "value": PASSWORD},
        "check": {"kind": "password", "login": check_login, "value": PASSWORD},
        **{name: {"kind": "api-token", "login": None, "value": value} for name, value in (secrets or {}).items()}}}))
    vault.chmod(0o600)
    entry = {"platform": "ruckus", "address": "192.0.2.5", "port": 22, "legacy_ssh": "rsa-sha1",
             "host_key_fingerprint": hostkey.fingerprint_of(KEY), "vault": str(vault), "credential": "write",
             "check_credential": "check", "safeguard_seconds": 180, "confirm_margin_seconds": 45, **device}
    return {"version": 1, "state_dir": str(tmp_path / "state"), "audit_file": str(tmp_path / "audit.jsonl"),
            "devices": {"ap": entry}}
