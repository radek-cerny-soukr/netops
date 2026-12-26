"""A model of the boot state of an ExtremeXOS switch that answers the real maintenance commands.

The answers are the measured X440-G2 outputs (fixtures/exos_maintenance, PROVENANCE.md) with the fields of the
modelled state put in: saved files, Config Selected/Booted, image partitions, sessions, the unsaved marker and the
difference of the running configuration against a saved file.  Writes are the real lines: ``use configuration
NAME``, ``use image PARTITION``, ``download image SERVER FILE vr VR PARTITION`` answered ``y``, ``reboot``
answered ``y`` and ``save configuration`` answered ``y`` (the selected file then holds the running configuration).

Writes are not interpreted by the model directly: the module's steps go through the production transport
(access.DeviceAccess.apply) into ExosTerminal, an emulated interactive ExtremeXOS CLI.  It echoes each line, prints
the prompt (``* `` with unsaved changes), and prints the questions of ``reboot`` and ``download image`` as
ExtremeXOS prints them.  The transport must match those questions with the module's patterns before it writes the
answer, so a pattern that does not match the question never reaches the answer.  REBOOT_TEXT and
REBOOT_ANSWER_TEXT are measured on the lab X440-G2 (33.7.1.6-patch1-11, 2026-12-02): the question, the echo "Yes" of
the answer y, the session kept open by the switch, and a restart only when the client keeps the session open after
the answer (a session closed at once left the switch running).  INSTALL_TEXT follows the ExtremeXOS 33 command
reference (no download was run: no image file for the lab model).
"""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from types import SimpleNamespace

from netops_admin import access
from netops_admin.access import AccessError
from netops_core import session

from fake_exos import counted

FIXTURES = Path(__file__).parent / "fixtures" / "exos_maintenance"
XML = (Path(__file__).parent / "fixtures" / "exos-switch-config-derived.cfg").read_text(encoding="utf-8")


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def saved_xml(platform="X440G2-12p-10G4", marker=""):
    """The derived native configuration of the backup tests with the platform of the modelled switch."""
    text = XML.replace('version="33.6.1.14" platform="EXOS-VM"', 'version="33.7.1.6" platform="%s"' % platform)
    return text.replace("<xos-module-aaa />", "<xos-module-aaa />%s" % marker, 1).encode()


class FakeExosBoot:
    connection = None      # the open SSH connection of the operation

    def __init__(self, hostname="sw-lab"):
        self.hostname = hostname
        self.system_type = "X440G2-12p-10G4"
        self.system_mac = "00:00:5E:00:53:67"      # the System MAC of the measured show switch
        base = ["create vlan \"DATA\"", "configure vlan DATA tag 10", "configure vlan Default add ports 1-16 untagged"]
        self.running = list(base)
        # saved file -> (CLI lines for the difference, native XML for SFTP)
        self.files = {"primary.cfg": (list(base), saved_xml()), "site-a.cfg": (list(base), saved_xml(marker=" "))}
        self.config_selected, self.config_booted = "site-a.cfg", "primary.cfg"
        self.image_selected, self.image_booted = "primary", "primary"
        self.slots = {"primary": ("33.7.1.6", "patch1-11", "summitX-33.7.1.6-patch1-11.xos", "33.7.1.6-patch1-11"),
                      "secondary": ("32.6.2.68", None, "summitX-32.6.2.68.xos", "32.6.2.68")}
        self.unsaved = False
        self.foreign_sessions = []
        self.next_reboot = "None scheduled"
        self.boot_count = 53
        self.free_kib = 174964
        self.writes = []
        # the number of the line (counted per session) the switch answers with an error
        self.refuse = None
        # an interruption of the emulated session: "before-question" (the session ends after the command, before
        # the question is printed) or "before-answer" (the question is printed, the answer cannot be written)
        self.cut = None
        # Echo, application of the reboot and loss of the session are independent.
        self.reboot_echo = True
        self.reboot_occurs = True
        self.reboot_session_end = "disconnected"
        # a download that also changes Image Selected (not measured; the readback must catch it)
        self.download_selects = False
        # replaces the answer of show session (an empty, cut or unrecognised table)
        self.session_override = None
        self.terminal_lines = []
        self.download_installs = None
        self.check_override = None
        self.unreadable = set()
        self.rebooted = False
        self.reads = []
        self.saves = 0
        self.credential = SimpleNamespace(login="netops-rw")

    # --- reads -----------------------------------------------------------------------------------------------
    def _switch(self):
        text = fixture("x440__show-switch.out").replace("sw-lab", self.hostname)
        text = text.replace("System Type:      X440G2-12p-10G4", "System Type:      " + self.system_type)
        text = text.replace("System MAC:       00:00:5E:00:53:67", "System MAC:       " + self.system_mac)
        text = re.sub(r"^Image Selected:   \S+", "Image Selected:   " + self.image_selected, text, flags=re.M)
        text = re.sub(r"^Image Booted:     \S+", "Image Booted:     " + self.image_booted, text, flags=re.M)
        text = re.sub(r"^Config Selected:  \S+", "Config Selected:  " + self.config_selected, text, flags=re.M)
        text = re.sub(r"^Config Booted:    \S+", "Config Booted:    " + self.config_booted, text, flags=re.M)
        text = re.sub(r"^Next Reboot:      .*$", "Next Reboot:      " + self.next_reboot, text, flags=re.M)
        text = re.sub(r"^Boot Count:       \d+", "Boot Count:       %d" % self.boot_count, text, flags=re.M)
        versions = []
        for slot in ("primary", "secondary"):
            version, patch = self.slots[slot][:2]
            versions.append("%-18s%-24s\n" % (slot.capitalize() + " ver:", version)
                            + ("                  %s\n" % patch if patch else ""))
        return re.sub(r"^Primary ver:.*?\n(?=\n)", "".join(versions), text, flags=re.M | re.S)

    def _images(self):
        rows = []
        for slot in ("primary", "secondary"):
            version, _patch, name, branch = self.slots[slot]
            rows.append("Switch %-9s Thu Oct 8 09:34:23 UTC 2026 %s %s %s" % (slot, version, name, branch))
        head = "\n".join(fixture("x440__show-version-images.out").splitlines()[:2])
        return head + "\n" + "\n".join(rows) + "\n"

    def _ls(self):
        rows = ["-rw-rw-rw-    1 admin    admin       %6d Dec  2 04:45 %s" % (len(xml), name)
                for name, (_lines, xml) in sorted(self.files.items())]
        rows.append("drw-r--r--    4 root     root          1024 Oct  8 10:08 ssl")
        used = 177480 - self.free_kib
        return "\n".join(rows) + "\n\n 1K-blocks      Used Available Use%%\n    177480 %9d %9d   1%%\n" % (used, self.free_kib)

    def _sessions(self):
        rows = ["*5485       Wed Dec  2 05:43:23 2026 netops-rw ssh2    sshKey        dis  192.0.2.9  "]
        rows += [" %d       Wed Dec  2 05:40:01 2026 %-8s ssh2    sshKey        dis  192.0.2.8  " % (5400 + i, user)
                 for i, user in enumerate(self.foreign_sessions)]
        return "\n".join(fixture("x440__show-session.out").splitlines()[:3]) + "\n" + "\n".join(rows) + "\n"

    def _version(self):
        version, patch = self.slots[self.image_booted][:2]
        build = version + ("-" + patch if patch else "")
        return fixture("x440__show-version.out").replace("33.7.1.6 33.7.1.6-patch1-11", "%s %s" % (version, build))

    def _difference(self, name):
        if name + ".cfg" not in self.files:
            return ('%% Unrecognized command:  "show configuration difference %s"\n%% Invalid input detected.\n' % name)
        lines = list(difflib.unified_diff(self.files[name + ".cfg"][0], self.running, lineterm="", n=1))
        if not lines:
            return ""
        lines[0] = "--- %s.cfg          \tFri Nov 27 20:09:43 2026\n" % name
        lines[1] = "+++ Running Configuration\tWed Dec  2 05:38:57 2026"
        return "\n".join(lines) + "\n"

    def _plain_difference(self, name):
        """The one-shot answer without the filter | count (X440-G2: empty above about 8 KB)."""
        return self._difference(name)

    def answer(self, command):
        self.reads.append(command)
        if command in self.unreadable:
            raise AccessError("query failed: timed out")
        if command == "show switch":
            return self._switch()
        if command == "show version images":
            return self._images()
        if command == "ls":
            return self._ls()
        if command == "show session":
            text = self._sessions()
            return text if self.session_override is None else self.session_override(text)
        if command == "show version":
            return self._version()
        if command.startswith("show configuration difference ") and command.endswith(" | count"):
            # the filtered one-shot read prints the complete comparison and its line count (X440-G2, measured)
            text = self._difference(command.split()[3])
            return text if text.startswith("%") else counted(text)
        if command.startswith("show configuration difference "):
            return self._plain_difference(command.split()[3])
        raise AssertionError("unexpected query %r" % command)

    def query(self, command):
        return self.answer(command)

    def query_status(self, command):
        return 0, self.answer(command)

    def check_query_status(self, command):
        assert command == "show switch", command
        text = self.answer(command)
        if self.check_override is not None:
            text = self.check_override(text)
        return 0, text

    def _host_key(self):
        return "192.0.2.2 ssh-rsa Zml4dHVyZQ=="

    def login_prefix(self, spec):
        # the real transport reads the marker from the prompt of an emulated interactive session
        return self._transport().login_prefix(spec)

    def _ssh_connection(self, credential, address):
        assert (credential, address) == (self.credential, "192.0.2.2")
        return self.connection

    def read_saved(self, host, port, credential, pinned, filename, legacy, *, session=None):
        assert session is self.connection
        assert (host, port, legacy, pinned) == ("192.0.2.2", 22, "rsa-sha1", self._host_key())
        assert credential is self.credential
        return self.files[filename][1]

    # --- writes ----------------------------------------------------------------------------------------------
    def _transport(self):
        """The production interactive transport (access.DeviceAccess) on an emulated terminal of this model."""
        handle = access.DeviceAccess.__new__(access.DeviceAccess)
        handle.device = SimpleNamespace(legacy_ssh=None, platform="exos")
        handle.credential = self.credential
        handle._session = lambda **options: ExosTerminal(self, **options)
        return handle

    def apply(self, steps, spec, **options):
        """Every write runs through DeviceAccess.apply: the question patterns of the module are matched against the
        emulated ExtremeXOS questions, and the model changes only when the terminal receives the real line."""
        assert spec.anchor == ("%s." % self.hostname).encode("ascii")
        self.writes.append(list(steps))
        return self._transport().apply(steps, spec, **options)

    def _reboot(self):
        self.rebooted = True
        self.boot_count += 1
        self.image_booted, self.config_booted = self.image_selected, self.config_selected
        self.running = list(self.files[self.config_booted][0])


REBOOT_TEXT = "Are you sure you want to reboot the switch? (y/N) "
REBOOT_ANSWER_TEXT = "Yes\r\n\r"
# Measured from the answer echo on X440-G2. OpenSSH printed the final line at EOF.
REBOOT_EOF_SECONDS = 136.35
REBOOT_EOF_FINAL = "client_loop: send disconnect: Broken pipe"
INSTALL_TEXT = "Do you want to install image after downloading? (y - yes, n - no, <cr> - cancel) "
ERROR_TEXT = "\r\n%% Invalid input detected at '^' marker.\r\n"
# save configuration of the selected file (ExtremeXOS 33 command reference; the save of a change in the change flow)
SAVE_TEXT = "Do you want to save configuration to %s and overwrite it? (y/N) "
SAVE_DONE_TEXT = "Saving configuration on Primary ....... done!\r\nConfiguration saved to %s successfully.\r\n"


class ExosTerminal:
    """An emulated interactive ExtremeXOS session of a FakeExosBoot (the shell of access.DeviceAccess)."""

    def __init__(self, switch, *, keepalive=False):
        self.switch = switch
        self.keepalive = keepalive
        self.number = 1
        self.lines = 0
        self.question = None
        self.reboot_answered = False
        self.closed = False
        self.buffer = b"\r\n" + self._prompt()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.closed = True
        return False

    def _prompt(self):
        prompt = "%s%s.%d # " % ("* " if self.switch.unsaved else "", self.switch.hostname, self.number)
        self.number += 1
        return prompt.encode("ascii")

    def discard(self, data):
        return len(data)

    def expect(self, patterns, timeout_seconds, **_options):
        found = session.Session._match(None, self.buffer, list(patterns))
        if found is None:
            if self.reboot_answered:
                # The switch reboots before the SSH client detects that the connection is gone.
                if self.switch.reboot_occurs and not self.closed and not self.switch.rebooted:
                    self.switch._reboot()
                code = self.switch.reboot_session_end
                final = ""
                elapsed = timeout_seconds
                if code == "disconnected" and self.switch.reboot_echo:
                    if timeout_seconds < REBOOT_EOF_SECONDS:
                        code = "timeout"
                    else:
                        elapsed, final = REBOOT_EOF_SECONDS, REBOOT_EOF_FINAL
                if code == "keepalive":
                    assert self.keepalive
                    elapsed, final, code = 75, "Timeout, server 192.0.2.2 not responding.", "disconnected"
                on_wait = _options.get("on_wait")
                if on_wait is not None:
                    for second in range(int(elapsed)):
                        on_wait(second)
                self.closed = code == "disconnected"
                raise session.SessionError("no further reply after the reboot answer", final=final, code=code)
            raise session.SessionError("the session ended before any of the %d awaited pattern(s) matched"
                                       % len(patterns) if self.closed else
                                       "the switch did not answer any of the %d awaited pattern(s)" % len(patterns))
        index, cut = found
        data, self.buffer = self.buffer[:cut], self.buffer[cut:]
        return index, data

    def send(self, line):
        if self.closed:
            raise session.SessionError("the session is already closed")
        if self.question is not None and self.switch.cut == "before-answer":
            self.closed = True
            raise session.SessionError("cannot write to the session (BrokenPipeError)")
        self.lines += 1
        self.switch.terminal_lines.append(line)
        echo = line + "\r\n"
        if self.question is not None:
            question, self.question = self.question, None
            if line != "y":
                self.buffer += (echo + "\r\n").encode() + self._prompt()
                return
            if question == "save configuration":
                # the running configuration goes into the selected file (a new native file, so a new SHA-256)
                self.switch.saves += 1
                lines = list(self.switch.running)
                self.switch.files[self.switch.config_selected] = (lines, saved_xml(marker=" " * (8 + self.switch.saves)))
                self.switch.unsaved = False
                self.buffer += (echo + SAVE_DONE_TEXT % self.switch.config_selected).encode() + self._prompt()
                return
            if question == "reboot":
                # measured on the X440-G2: the answer y is echoed as "Yes", the session stays open and the switch
                # goes down only when the session is kept open (a session closed at once left the switch running)
                if self.switch.reboot_echo:
                    self.buffer += REBOOT_ANSWER_TEXT.encode()
                self.reboot_answered = True
                return
            words = question.split()
            if self.switch.download_installs is not None:
                self.switch.slots[words[6]] = self.switch.download_installs
            if self.switch.download_selects:
                self.switch.image_selected = words[6]
            self.buffer += (echo + "Downloading to Switch....................\r\n"
                            "Installation to %s partition complete.\r\n" % words[6]).encode() + self._prompt()
            return
        if self.switch.refuse == self.lines:
            self.buffer += (echo + ERROR_TEXT).encode() + self._prompt()
            return
        words = line.split()
        if line == "save configuration":
            self.buffer += (echo + SAVE_TEXT % self.switch.config_selected).encode()
            self.question = line
            return
        if line in ("reboot",) or words[:2] == ["download", "image"]:
            if words[:2] == ["download", "image"]:
                assert len(words) == 7 and words[4] == "vr" and words[6] in ("primary", "secondary"), words
            self.buffer += echo.encode()
            if self.switch.cut == "before-question":
                self.closed = True
                return
            self.question = line
            self.buffer += (REBOOT_TEXT if line == "reboot" else INSTALL_TEXT).encode()
            return
        if words[:2] == ["use", "configuration"] and len(words) == 3:
            if words[2] + ".cfg" not in self.switch.files:
                self.buffer += (echo + ERROR_TEXT).encode() + self._prompt()
                return
            self.switch.config_selected = words[2] + ".cfg"
        elif words[:2] == ["use", "image"] and len(words) == 3 and words[2] in ("primary", "secondary"):
            self.switch.image_selected = words[2]
        else:
            raise AssertionError("unexpected line %r" % line)
        self.buffer += echo.encode() + self._prompt()
