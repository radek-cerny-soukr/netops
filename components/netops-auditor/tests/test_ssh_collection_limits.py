"""SSH collection limits: measured defaults and the operator's --max-response-bytes on every SSH platform.

`fixtures/real-sections/fortigate-60f-collection.json` holds the sizes and gaps of a live
FortiGate 60F collection (see its `what` field). FortiOS runs through a real Fortinet session
against the fake OpenSSH client of `test_fortinet_ssh_collection`; the EXOS answer is the redacted
X440-G2 `show configuration` capture of the Helper fixtures (see its PROVENANCE), served by the
same fake client.
"""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_core.plugins.ft.audit import collect_ssh as fortios_ssh

from netops_auditor import cli, collect, engine, plugin_host
from netops_core import session, ssh, ssh_collection
from netops_core.plugins.ft.identity import dialog
from test_channel_events_on_failure import (
    CONSOLE, DEVICE, DUMP, HOST, KEY_PIN, SHOW, TENANT, Credential, write_inventory, write_vault,
)
from test_fortinet_ssh_collection import PUBLIC_KEY, ROUTES, _fake_client

FIXTURES = Path(__file__).parent / "fixtures"
MEASURED = json.loads((FIXTURES / "real-sections/fortigate-60f-collection.json").read_text(encoding="utf-8"))
EXOS_CAPTURE = Path(__file__).resolve().parents[2] / (
    "netops-helper/tests/fixtures/real/exos/switch-config-20261118/x440-running.out")


def _snapshot():
    routes = ROUTES.read_bytes()
    start = routes.index(b"config router static\n")
    return DUMP.encode() + routes[start:routes.index(b"\nend\n", start) + len(b"\nend\n")]


def test_default_ssh_limits_keep_a_margin_over_the_measured_fortios_dump():
    commands = MEASURED["commands"]
    assert MEASURED["collection"]["bytes"] == sum(
        item["output_bytes"] for item in commands if item["command"] != "show full-configuration")
    # The byte budget is shared by all commands of one collection.
    assert collect.SSH_MAX_RESPONSE_BYTES >= 10 * MEASURED["collection"]["bytes"]
    assert collect.SSH_MAX_RESPONSE_BYTES >= 5 * MEASURED["show_full_configuration"]["bytes"]
    # The idle limit counts from the command and from every received chunk.
    assert ssh_collection.SSH_IDLE_TIMEOUT_SECONDS >= 20 * max(item["max_gap_s"] for item in commands)
    assert collect.SSH_TIMEOUT_SECONDS >= 10 * max(item["seconds"] for item in commands)


def test_fortios_session_is_opened_with_the_ssh_limits(tmp_path, monkeypatch):
    _fake_client(tmp_path, monkeypatch, CONSOLE, DUMP.encode())
    opened = []
    real = fortios_ssh.fortinet_session

    def recorded(target, credential, **limits):
        opened.append(limits)
        return real(target, credential, **limits)

    monkeypatch.setattr(fortios_ssh, "fortinet_session", recorded)
    snapshot, _ = collect.collect_ssh(DEVICE, "fortios", HOST, 22, Credential(), KEY_PIN, host_key=PUBLIC_KEY)
    assert snapshot.text == DUMP
    assert [(item["idle_timeout_seconds"], item["capture_max_bytes"], item["timeout_seconds"]) for item in opened] == [
        (ssh_collection.SSH_IDLE_TIMEOUT_SECONDS, collect.SSH_MAX_RESPONSE_BYTES, collect.SSH_TIMEOUT_SECONDS)]


def _collect_cli(tmp_path, *options):
    inventory = write_inventory(tmp_path)
    document = json.loads(inventory.read_text())
    document["devices"][0]["host_key"] = PUBLIC_KEY
    inventory.write_text(json.dumps(document))
    database = tmp_path / "audit.sqlite"
    code = cli.main(["collect", "--inventory", str(inventory), "--vault", str(write_vault(tmp_path)),
                     "--device", DEVICE, "--tenant", TENANT, "--store", str(database), "--json", *options])
    with closing(sqlite3.connect(database)) as connection:
        rows = connection.execute("SELECT request, outcome FROM channel_events ORDER BY id").fetchall()
    return code, rows


@pytest.mark.parametrize("failure", ("output-limit", "timeout"))
def test_cli_reports_an_incomplete_fortios_snapshot(tmp_path, monkeypatch, capsys, failure):
    snapshot = _snapshot()
    _fake_client(tmp_path, monkeypatch, CONSOLE, snapshot)
    options = ("--max-response-bytes", str(len(snapshot) // 2))
    if failure == "timeout":
        monkeypatch.setattr(plugin_host.host().collect, "SSH_IDLE_TIMEOUT_SECONDS", 0.4)
        for name in ("ssh", "ssh-keyscan"):
            client = tmp_path / name
            client.write_text(client.read_text().replace(
                "    body = answer(command.decode())",
                "    if command == b'show':\n"
                "        sys.stdout.buffer.write(b'show\\r\\n' + ANSWERS['show'][:30])\n"
                "        sys.stdout.buffer.flush()\n"
                "        continue\n"
                "    body = answer(command.decode())",
            ))
        options = ()
    code, rows = _collect_cli(tmp_path, *options)
    assert code == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    assert not report["evaluation_complete"]
    marker, = report["findings"]
    assert marker["rule_id"] == "fortios.snapshot.incomplete"
    assert marker["evidence"]["reason"] == failure
    assert {row["status"] for row in report["rule_status"].values()} == {engine.NOT_EVALUATED}
    assert rows[-1] == (SHOW, "failed")
    assert len(rows) == 3


def _record_fortinet_reads(monkeypatch):
    original = dialog._FortinetSession._read_output
    reads = []

    def recorded(self, output, deadline, idle, budget, max_pages):
        before = self.seen_bytes
        try:
            return original(self, output, deadline, idle, budget, max_pages)
        finally:
            if max_pages is not None:
                reads.append((idle, budget, self.seen_bytes - before))

    monkeypatch.setattr(dialog._FortinetSession, "_read_output", recorded)
    return reads


@pytest.mark.parametrize("borrowed", (False, True))
def test_fortios_transport_shares_the_collection_budget(tmp_path, monkeypatch, borrowed):
    data = _snapshot()
    _fake_client(tmp_path, monkeypatch, CONSOLE, data)
    reads = _record_fortinet_reads(monkeypatch)
    budget = len(data) + 60
    args = (DEVICE, "fortios", HOST, 22, Credential(), KEY_PIN)
    options = dict(host_key=PUBLIC_KEY, max_response_bytes=budget)
    if borrowed:
        # Keep an idle limit stricter than Auditor's default while enforcing its byte budget.
        target = SimpleNamespace(platform="fortios", address=HOST, port=22, legacy_ssh=None,
                                 host_key_fingerprint=KEY_PIN, host_key=PUBLIC_KEY)
        with session.fortinet_session(target, Credential(), idle_timeout_seconds=1.0) as opened:
            snapshot, events = collect.collect_ssh(*args, session=opened, **options)
    else:
        snapshot, events = collect.collect_ssh(*args, **options)

    assert len(reads) == 3
    remaining = budget
    for idle, cap, received in reads:
        assert idle == (1.0 if borrowed else ssh_collection.SSH_IDLE_TIMEOUT_SECONDS)
        assert cap == remaining
        assert received <= cap
        remaining -= received
    assert remaining == 0
    assert events[-1].request == SHOW and events[-1].outcome == "failed"
    assert snapshot.metadata.integrity_reason == "output-limit"
    assert not snapshot.text


def test_exos_transport_applies_remaining_bytes_to_the_version_read(tmp_path, monkeypatch):
    data = EXOS_CAPTURE.read_bytes()
    version = b"Image: ExtremeXOS version " + b"x" * 400 + b"\n"
    _fake_client(tmp_path, monkeypatch, CONSOLE, b"")
    client = tmp_path / "ssh"
    client.write_text(client.read_text().replace("ANSWERS = {", "ANSWERS = {%r: %r, %r: %r, " %
                                                ("show configuration", data, "show version", version), 1))
    caps = []
    original = ssh._run_capped

    def recorded(call, cap, **options):
        if call[0] == ssh.SSH_BINARY:
            caps.append((call[-1], cap))
        return original(call, cap, **options)

    monkeypatch.setattr(ssh, "_run_capped", recorded)
    budget = len(data) + 30
    snapshot, events = collect.collect_ssh(DEVICE, "exos", HOST, 22, Credential(), KEY_PIN,
                                           max_response_bytes=budget)
    assert caps == [("show configuration", budget), ("show version", 30)]
    assert [event.outcome for event in events] == ["ok", "failed"]
    assert snapshot.metadata.visibility("version").reason == "output-limit"


def test_cli_without_a_budget_keeps_the_ssh_default(tmp_path, monkeypatch, capsys):
    _fake_client(tmp_path, monkeypatch, CONSOLE, _snapshot())
    opened = []
    real = fortios_ssh.fortinet_session
    monkeypatch.setattr(fortios_ssh, "fortinet_session",
                        lambda target, credential, **limits: opened.append(limits) or real(target, credential, **limits))
    code, _ = _collect_cli(tmp_path)
    assert code == cli.EXIT_OK, capsys.readouterr().err
    assert [item["capture_max_bytes"] for item in opened] == [collect.SSH_MAX_RESPONSE_BYTES]


@pytest.mark.parametrize("budget, refused", ((None, False), ("half", True)))
def test_exos_configuration_read_is_bounded_by_the_budget(tmp_path, monkeypatch, budget, refused):
    data = EXOS_CAPTURE.read_bytes()
    log = _fake_client(tmp_path, monkeypatch, CONSOLE, b"")
    # The fake client answers an exec command from ANSWERS; give it the EXOS reads.
    for name in ("ssh", "ssh-keyscan"):
        client = tmp_path / name
        client.write_text(client.read_text().replace(
            "ANSWERS = {", "ANSWERS = {%r: %r, " % ("show configuration", data), 1))
    options = {} if budget is None else {"max_response_bytes": len(data) // 2}
    if refused:
        with pytest.raises(collect.CollectError, match="show configuration") as error:
            collect.collect_ssh(DEVICE, "exos", HOST, 22, Credential(), KEY_PIN, **options)
        assert error.value.events[-1].outcome == "failed"
    else:
        _, events = collect.collect_ssh(DEVICE, "exos", HOST, 22, Credential(), KEY_PIN, **options)
        assert (events[0].response_bytes, events[0].outcome) == (len(data), "ok")
    assert "command: show configuration" in log.read_text().splitlines()
