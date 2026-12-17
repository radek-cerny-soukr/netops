"""A restricted FortiOS access profile, replayed from live FortiOS 7.6.8 replies.

`fixtures/fortios-delegated/` holds the replies a FortiGate 60F gave an account whose
access profile grants no administrator, user or log tables. The fake OpenSSH process
below plays them through the real Fortinet session, so the CLI refusals are classified
by the same code that reads a device.
"""

import hashlib
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from netops_auditor import cli
from netops_core.plugins.ft.audit import fortios_audit
from test_channel_events_on_failure import (
    DEVICE, HOST, IDENTITY, LOGIN, TENANT, write_inventory, write_vault,
)
from test_fortinet_ssh_collection import FAKE_CLIENT, PUBLIC_KEY


FIXTURES = Path(__file__).parent / "fixtures" / "fortios-delegated"
SNAPSHOT = (FIXTURES / "ltd-show.conf").read_bytes()
# The `Version` line of `get system status` from the same FortiGate.
STATUS = (FIXTURES / "ltd-status.txt").read_bytes()
POLICY = {"audit_intent": {"external_aaa_required": True, "ntp_auth_required": True, "syslog_severity": "warning"}}
HIDDEN_RULES = {
    "fortios.aaa.external-login", "fortios.auth.ldap-without-tls", "fortios.logging.event-disabled",
    "fortios.logging.faz-unencrypted", "fortios.logging.no-syslog-target", "fortios.logging.syslog-level",
    "fortios.mgmt.admin-no-trusthost", "fortios.mgmt.default-admin-account",
    "fortios.mgmt.netops-safeguard-leftover",
}


def live_replies():
    replies = {}
    for chunk in (FIXTURES / "ltd-replies.txt").read_text().split("### ")[1:]:
        command, _, body = chunk.partition("\n")
        replies[command] = body.encode()
    return replies


def restricted_client(tmp_path, monkeypatch, replies, status=STATUS, *, login_refused=False):
    log = tmp_path / "client.log"
    answers = {"get system status": status, "show": SNAPSHOT, **replies}
    prompt = 'b"FortiGate-60F # "'
    assert prompt in FAKE_CLIENT
    client_source = FAKE_CLIENT.replace(prompt, 'b"FortiGate-60F $ "')
    if login_refused:
        client_source = client_source.replace(
            "tty.setraw(0)", 'sys.stderr.write("Permission denied (password).\\n")\nsys.exit(255)'
        )
    script = (
        f"#!{sys.executable}\nLOG = {str(log)!r}\nKEY_LINE = {f'{HOST} {PUBLIC_KEY}'!r}\n"
        f"ANSWERS = {answers!r}\n" + client_source
    )
    for name in ("ssh", "ssh-keyscan"):
        client = tmp_path / name
        client.write_text(script)
        client.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    return log


def run_collect(tmp_path, capsys):
    inventory = write_inventory(tmp_path)
    document = json.loads(inventory.read_text())
    document["devices"][0]["host_key"] = PUBLIC_KEY
    inventory.write_text(json.dumps(document))
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(POLICY))
    database = tmp_path / "audit.sqlite"
    code = cli.main([
        "collect", "--inventory", str(inventory), "--vault", str(write_vault(tmp_path)), "--device", DEVICE,
        "--tenant", TENANT, "--policy", str(policy), "--store", str(database), "--json",
    ])
    out, err = capsys.readouterr()
    with closing(sqlite3.connect(database)) as connection:
        rows = connection.execute("SELECT request, outcome FROM channel_events ORDER BY id").fetchall()
    return code, json.loads(out) if out else None, err, rows


def test_the_live_replies_answer_every_collection_step():
    replies = live_replies()
    assert set(replies) | {"get system status", "show"} == {step.command for step in fortios_audit.SSH_STEPS}


def test_restricted_profile_collects_and_marks_hidden_sections_as_gaps(tmp_path, monkeypatch, capsys):
    # A super_admin session read every refused path on FortiGate 60F, FortiOS 7.6.8 build 3744
    # (PROVENANCE.md), so the refusals on that release name the access profile.
    replies = live_replies()
    refused = {command for command, body in replies.items() if b"command parse error" in body}
    log = restricted_client(tmp_path, monkeypatch, replies)
    code, report, err, rows = run_collect(tmp_path, capsys)

    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    assert report["collection"]["snapshot_sha256"] == hashlib.sha256(SNAPSHOT).hexdigest()
    gaps = {gap["rule_id"]: gap["reason"] for gap in report["coverage"]["actionable_gaps"]}
    denied = {rule for rule, reason in gaps.items() if reason == "permission-denied"}
    assert denied == HIDDEN_RULES
    # The reduced interface table leaves the policy destinations unresolved (PROVENANCE.md).
    assert set(gaps.values()) == {"permission-denied", "dstintf-unresolved"}
    assert report["coverage"]["complete"] is False
    # Nothing is concluded from a table the profile hides.
    assert not {finding["rule_id"] for finding in report["findings"]} & HIDDEN_RULES
    # Visible tables are still evaluated, including the SSL VPN rule of a model without SSL VPN.
    status = report["rule_status"]
    for rule in ("fortios.mgmt.wan-admin-access", "fortios.crypto.static-key-ciphers",
                 "fortios.time.ntp-auth", "fortios.vpn.ssl-legacy-tls"):
        assert status[rule]["status"] == "evaluated", rule
    assert "fortios.mgmt.wan-admin-access" in {finding["rule_id"] for finding in report["findings"]}

    sent = ["command: " + step.command for step in fortios_audit.SSH_STEPS]
    assert log.read_text().splitlines() == ["ssh", *sent]
    outcomes = {request.removeprefix(f"{LOGIN}@{HOST} "): outcome for request, outcome in rows}
    assert {command for command, outcome in outcomes.items() if outcome == "failed"} == refused


def test_a_malformed_probe_reply_is_a_gap_not_a_pass(tmp_path, monkeypatch, capsys):
    replies = live_replies()
    replies["show log eventfilter | grep -c config"] = b"0\n"
    replies["show firewall policy | grep -c config"] = b"config firewall policy\n"
    restricted_client(tmp_path, monkeypatch, replies)
    code, report, err, _ = run_collect(tmp_path, capsys)

    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    status = report["rule_status"]
    assert status["fortios.logging.event-disabled"]["reason"] == "truncated"
    for rule in ("fortios.policy.logging-disabled", "fortios.policy.service-all"):
        assert (status[rule]["status"], status[rule]["reason"]) == ("not-evaluated", "truncated")


def test_a_refusal_on_an_unproven_release_keeps_a_neutral_reason(tmp_path, monkeypatch, capsys):
    # The same refusals from a device whose status names no model and build: FortiOS words a
    # missing path like a withheld one, so the cause stays open and nothing is concluded.
    replies = live_replies()
    refused = {command for command, body in replies.items() if b"command parse error" in body}
    restricted_client(tmp_path, monkeypatch, replies, status=IDENTITY)
    code, report, err, rows = run_collect(tmp_path, capsys)

    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    gaps = {gap["rule_id"]: gap["reason"] for gap in report["coverage"]["actionable_gaps"]}
    assert {rule for rule, reason in gaps.items() if reason == "command-rejected"} == HIDDEN_RULES
    assert "permission-denied" not in gaps.values()
    assert not {finding["rule_id"] for finding in report["findings"]} & HIDDEN_RULES
    outcomes = {request.removeprefix(f"{LOGIN}@{HOST} "): outcome for request, outcome in rows}
    assert {command for command, outcome in outcomes.items() if outcome == "failed"} == refused


def test_every_read_path_is_proven_on_the_captured_release():
    release = fortios_audit._release({"system status": STATUS.decode()})
    assert release == ("FortiGate-60F", "7.6.8", "3744")
    assert set(fortios_audit.SECTIONS) | set(fortios_audit.PROBES) == fortios_audit.PROVEN_PATHS[release]


def test_a_refusal_on_the_successor_60f_build_names_the_access_profile(tmp_path, monkeypatch, capsys):
    # FortiOS 7.6.9 build3752 on the same FortiGate 60F shows every path of the 7.6.8 proof in
    # `show full-configuration` (2026-12-05), so its refusals name the access profile as on 7.6.8.
    status = STATUS.replace(b"v7.6.8,build3744", b"v7.6.9,build3752")
    assert status != STATUS
    assert fortios_audit._release({"system status": status.decode()}) == ("FortiGate-60F", "7.6.9", "3752")
    restricted_client(tmp_path, monkeypatch, live_replies(), status=status)
    code, report, err, _ = run_collect(tmp_path, capsys)

    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    gaps = {gap["rule_id"]: gap["reason"] for gap in report["coverage"]["actionable_gaps"]}
    assert {rule for rule, reason in gaps.items() if reason == "permission-denied"} == HIDDEN_RULES
    assert "command-rejected" not in gaps.values()
    assert fortios_audit.PROVEN_PATHS[("FortiGate-60F", "7.6.9", "3752")] == fortios_audit.PROVEN_PATHS[
        ("FortiGate-60F", "7.6.8", "3744")]


def test_a_probe_only_proves_access_not_the_table_in_show(tmp_path, monkeypatch, capsys):
    # The live probe counts `config antivirus settings`, but the reduced `show` lacks the table.
    # As documented, the rule then evaluates the absent table as on an offline snapshot.
    replies = live_replies()
    assert replies["show antivirus settings | grep -c config"] == b"1\n"
    assert b"config antivirus settings" not in SNAPSHOT
    restricted_client(tmp_path, monkeypatch, replies)
    code, report, err, _ = run_collect(tmp_path, capsys)

    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    rule = "fortios.av.detection-disabled"
    assert report["rule_status"][rule]["status"] == "evaluated"
    assert rule not in {gap["rule_id"] for gap in report["coverage"]["actionable_gaps"]}
    assert rule in {finding["rule_id"] for finding in report["findings"]}
