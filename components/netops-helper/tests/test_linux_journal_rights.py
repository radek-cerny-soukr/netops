"""`service_logs_recent` with an account that may not read the system journal.

The exit status and texts were measured on Raspberry Pi OS 13.7 (systemd 257) on 2026-12-23 with a volatile and a
persistent journal, with and without the group systemd-journal. Only the SSH exec under the engine is replaced.
"""
from dataclasses import replace
import json

import pytest

from conftest import _target
from netops_core import security_modes
from netops_core.ssh import Result
from netops_helper import disclosure, engine, read_visibility

IDENTITY = "uname -a"
COMMAND = "journalctl --no-pager -u ssh.service --since -1h"
HINT = ("Hint: You are currently not seeing messages from other users and the system.\n"
        "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
        "      Pass -q to turn off this notice.\n")
NO_FILES = "No journal files were opened due to insufficient permissions.\n"
NO_ENTRIES = "-- No entries --\n"
ROW = "Dec 23 08:57:03 host01 sshd[812]: Server listening on 0.0.0.0 port 22.\n"
MODES = [disclosure.Input({"schema": security_modes.SCHEMA}),
         disclosure.Input({"schema": security_modes.SCHEMA, "disclosure": "standard"})]


def read(monkeypatch, mode, rc, stdout, stderr):
    auth = replace(_target("linux", "service_logs_recent"), read_inventory={"services": ("ssh.service",)})
    sent = []

    def exec_command(_auth, _address, _line, _credential, command, _platform, *args, **options):
        sent.append(command)
        if command == IDENTITY:
            return Result(0, b"Linux host01 6.12.0 #1 SMP aarch64 GNU/Linux\n", "", "", "", b"")
        return Result(rc, stdout.encode(), "", "2026-12-23T08:57:03Z", "2026-12-23T08:57:03Z", stderr.encode())

    monkeypatch.setattr(engine, "_read_endpoint", lambda *args: ("192.0.2.10", "known-host"))
    monkeypatch.setattr(engine, "_exec_command", exec_command)
    monkeypatch.setattr(engine, "record", lambda *args, **fields: None)
    with disclosure.use(mode):
        result = read_visibility.ssh_read(auth, "wire-test", "linux", "service_logs_recent",
                                          {"service": "ssh.service"}, 0, 48_000)
    assert sent == [IDENTITY, COMMAND]
    return result


@pytest.mark.parametrize("mode", MODES, ids=["strict", "standard"])
@pytest.mark.parametrize(("rc", "stdout", "stderr"), [
    (1, "", HINT + NO_FILES),  # volatile journal
    (1, "", NO_FILES),
    (0, NO_ENTRIES, HINT),  # persistent journal
    (0, "", HINT),
    (0, ROW, HINT),  # only messages of the account itself
    (0, NO_ENTRIES, HINT.replace("\n", "\r\n")),
])
def test_missing_journal_rights_are_an_error_that_names_the_group(monkeypatch, mode, rc, stdout, stderr):
    result = read(monkeypatch, mode, rc, stdout, stderr)
    assert result["ok"] is False and result["complete"] is False and result["rc"] == rc
    assert result["error_code"] == result["status"] == "permission_denied"
    assert "systemd-journal" in result["error"]
    assert "No entries" not in json.dumps(result) and "sshd" not in json.dumps(result)


@pytest.mark.parametrize("mode", MODES, ids=["strict", "standard"])
@pytest.mark.parametrize("stdout", [NO_ENTRIES, ROW])
@pytest.mark.parametrize("stderr", ["", "Warning: Permanently added '192.0.2.10' (ED25519) to the list of known hosts.\n"])
def test_an_account_with_the_group_reads_the_log_or_its_absence(monkeypatch, mode, stdout, stderr):
    result = read(monkeypatch, mode, 0, stdout, stderr)
    assert result["ok"] is True and result["complete"] is True
    assert "error" not in result and "error_code" not in result


def test_a_log_line_that_quotes_the_notice_stays_a_log_line(monkeypatch):
    result = read(monkeypatch, MODES[1], 0, "Dec 23 08:57:03 host01 app[9]: " + NO_FILES, "")
    assert result["ok"] is True and "insufficient permissions" in result["untrusted_device_output"]
