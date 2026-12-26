"""Replay observed ZoneFlex CLI responses through Core, Auditor and MCP."""
import asyncio
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import sys

import pytest

from netops_auditor import cli, collect, mcp_server
from netops_auditor.plugin_host import ru_layer
from netops_core import hostkey, session, transport_session
from netops_core.plugins.ru.identity import ruckus_zoneflex_ssh

from test_ruckus_auditor import CREDENTIAL, _collect_args, _inputs

l1_ruckus = ru_layer("audit.l1_ruckus")
l1_ruckus_zoneflex = ru_layer("audit.l1_ruckus_zoneflex")
HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "ruckus-zoneflex" / "baseline.json"
MARKER = "AUDIT_TEST_ZONEFLEX_SECRET"

FAKE_AP = r"""
import json
import sys
import tty

with open(sys.argv[1]) as stream:
    frames = json.load(stream)
tty.setraw(0)
def send(text):
    sys.stdout.buffer.write(text.replace("\n", "\r\n").encode())
    sys.stdout.buffer.flush()

send("Please login: ")
assert sys.stdin.readline().strip() == "auditor"
send("password: ")
assert sys.stdin.readline().strip() == "AUDIT_TEST_LOGIN"
send("\nrkscli: ")
for line in sys.stdin:
    command = line.strip()
    if command == "exit":
        send("Quit:\nOK\n")
        break
    send(frames[command])
"""


def _frames():
    return json.loads(FIXTURE.read_text())


def _fake_transport(monkeypatch, tmp_path, frames):
    fixture = tmp_path / "fake-fixture.json"
    fixture.write_text(json.dumps(frames))
    original = transport_session._spawn
    calls = []

    def spawn(argv, env):
        assert "StrictHostKeyChecking=yes" in argv and "HostKeyAlgorithms=+ssh-rsa" in argv
        calls.append(argv)
        return original([sys.executable, "-c", FAKE_AP, str(fixture)], env)

    monkeypatch.setattr(transport_session, "_spawn", spawn)
    # Settle time after each of about 120 replies; the replay itself is unchanged.
    monkeypatch.setattr(ruckus_zoneflex_ssh, "_QUIET", 0.02)
    return calls


def _inputs_zoneflex(tmp_path):
    inputs = _inputs(tmp_path)
    inventory = json.loads(inputs[0].read_text())
    inventory["devices"][0]["platform"] = "ruckus_zoneflex"
    inputs[0].write_text(json.dumps(inventory))
    return inputs


def _private_free(*outputs):
    for output in outputs:
        assert MARKER.encode() not in output
        assert CREDENTIAL.encode() not in output
        assert hashlib.sha256(MARKER.encode()).hexdigest().encode() not in output


def test_zoneflex_replay_to_store_and_mcp(tmp_path, monkeypatch, capsys, caplog):
    answers = _frames()
    snmp_metadata = {"contact": "Network Operations", "location": "West Wing"}
    for field, value in snmp_metadata.items():
        answers["get snmp"], count = re.subn(
            rf"(?m)^(SNMPv2 sys {field}[ \t]*: )\[REDACTED\]$",
            rf"\g<1>{value}", answers["get snmp"],
        )
        assert count == 1
    for command in ("get encryption wlan102", "get snmp", "get snmpv3", "get login"):
        assert "[REDACTED]" in answers[command]
        answers[command] = answers[command].replace("[REDACTED]", MARKER)
    answers["get snmpv3"] = re.sub(r"(?mi)^(SNMPv3\s+ro\s+auth key[ \t]*:)[^\n]*",
                                   r"\1 " + MARKER, answers["get snmpv3"])
    called = _fake_transport(monkeypatch, tmp_path, answers)
    inputs = _inputs_zoneflex(tmp_path)
    real_collect = collect.collect_ssh
    recorded = []

    def capture(*args, **kwargs):
        result = real_collect(*args, **kwargs)
        recorded.append(result)
        return result

    monkeypatch.setattr(collect, "collect_ssh", capture)
    report, _, run_id = cli.collection_report(_collect_args(inputs))
    assert run_id == 1 and len(called) == 1
    assert report["collection"]["profile"] == "ruckus-zoneflex-standalone"
    assert report["collection"]["firmware_support"]["status"] == "tested"
    assert "collection-firmware-support: tested" in cli._text_report(report).splitlines()
    assert report["collection"]["version"] == "104.0.0.0.1347"
    outcomes = report["coverage"]["rule_outcomes"]
    assert outcomes["ruckus.mgmt.telnet-enabled"] == "pass"
    assert outcomes["ruckus.mgmt.http-enabled"] == "pass"
    assert outcomes["ruckus.l2.weak-wlan-encryption"] == "fail"
    assert outcomes["ruckus.logging.no-syslog-target"] == "fail"
    assert outcomes["ruckus.time.no-ntp-source"] == "pass"
    assert outcomes["ruckus.snmp.legacy-read-write"] == "pass"
    coverage = report["coverage"]
    unavailable = {
        "ruckus.aaa.unprotected-admin", "ruckus.aaa.unauthorized-admin", "ruckus.aaa.admin-policy-missing",
        "ruckus.l2.guest-client-isolation", "ruckus.l2.guest-internal-access", "ruckus.services.firmware-security",
    }
    assert coverage["not_applicable_reasons"] == {
        **dict.fromkeys(unavailable, "not-applicable: ssh-projection-unavailable"),
        **dict.fromkeys({
            "ruckus.snmp.v3-authpriv-unavailable", "ruckus.l2.wpa3-required", "ruckus.l2.pmf-required",
            "ruckus.mgmt.acl-outside-policy", "ruckus.services.firmware-below-minimum",
        }, "not-applicable"),
    }
    assert coverage["outcomes"] == {"pass": 6, "fail": 2, "not_evaluated": 0, "not_applicable": 11}
    assert {"wlan/0", "wlan/8"} == {f["object_key"] for f in report["findings"]
                                   if f["rule_id"] == "ruckus.l2.weak-wlan-encryption"}
    snapshot, events = recorded[0]
    identity = snapshot.metadata.identity
    assert identity.os == "ruckus_zoneflex"
    assert identity.model == snapshot.metadata.tree.section("identity")["model"]
    assert l1_ruckus.parse(snapshot.text) == snapshot.metadata.tree
    stored = json.loads(snapshot.text)
    assert stored["format"] == "ruckus-audit-v2"
    data = stored["sections"]
    assert data["wlan"]["102"]["encryption"] == "wpa2"
    assert data["wlan"]["102"]["cipher"] == "aes"
    assert data["wlan"]["102"]["ssid"] == "ssid09"
    assert data["wlan"]["102"]["vlan_id"] == 1
    assert data["ntp"]["active_server"] == "host02.example"
    assert data["ntp"]["backup_server"] == "host02.example"
    assert data["syslog"]["target_present"] is False
    assert "target" not in data["syslog"]
    assert data["wlan"]["0"]["pmf"] == "disabled"
    assert data["wlan"]["0"]["isolation_per_ap"] is False
    assert "admin" not in data and "acl" not in data

    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    mcp_server.configure({
        "NETOPS_AUDITOR_STORE": str(inputs[2]), "NETOPS_AUDITOR_TENANT": "example",
        "NETOPS_AUDITOR_CATALOG": "ruckus",
    })
    authorizations = []
    scope = mcp_server.Delegation(inputs[2], frozenset({"ap-a"}), lambda name: cli.collect_for_delegate(
        *inputs, "example", "ruckus", name, authorize=lambda: authorizations.append(True),
    ))
    with mcp_server.delegation_scope(scope):
        receipt = asyncio.run(mcp_server.audit_collect("ap-a"))
        status = mcp_server.audit_status(device="ap-a", platform="ruckus")
        findings = mcp_server.list_findings(device="ap-a")
    assert receipt["run_id"] == 2 and receipt["coverage"] == report["coverage"]
    assert len(called) == 2 and authorizations
    digests = {hashlib.sha256(answer.encode()).hexdigest() for answer in answers.values() if MARKER in answer}
    assert not digests.intersection(event.response_sha256 for event in events)
    _private_free(snapshot.text.encode(), repr(events).encode(), inputs[2].read_bytes(),
                  json.dumps([report, receipt, status, findings]).encode(),
                  (caplog.text + str(capsys.readouterr())).encode())
    for field, value in snmp_metadata.items():
        assert data["snmp"].get(field) == value, f"SNMP {field} missing or incorrect"


def test_zoneflex_public_monitoring_fields_and_secret_canary():
    snmp = l1_ruckus_zoneflex.snmp(
        f"SNMP enable: enable\nSNMP version: v2c\nSNMPv2 ro community: {MARKER}\n"
        "SNMPv2 sys contact: Network Operations\nSNMPv2 sys location: West Wing"
    )
    assert snmp["contact"] == "Network Operations"
    assert snmp["location"] == "West Wing"
    assert snmp["ro_present"] is True
    assert MARKER not in json.dumps(snmp)
    syslog = l1_ruckus_zoneflex.syslog(
        "Syslog is enabled\nSyslog Info:\nServer IP: 2001:db8::1\nServer Port: 514\n"
        "Server Protocol: UDP\nBusybox syslog daemon is running"
    )
    assert syslog["target"] == "2001:db8::1"
    assert syslog["target_present"] is True


@pytest.mark.parametrize("label", ("wlan102 SSID", "Server IP", "SNMPv2 sys contact"))
def test_zoneflex_rejects_enrolled_password_in_public_field(label):
    assert l1_ruckus_zoneflex.text(f"{label}: {CREDENTIAL}".encode(), CREDENTIAL) == (
        None, "authentication-failed",
    )


@pytest.mark.parametrize(("protocol", "outcome", "reason"), [
    ("wpa23-mixed", "pass", ""),
    (None, "not_applicable", "not-applicable: ssh-projection-unavailable"),
    ("unknown-protocol", "not_evaluated", "unknown-wlan-encryption"),
])
def test_zoneflex_policy_with_partial_wlan_projection(protocol, outcome, reason, tmp_path, monkeypatch):
    answers = _frames()
    wlan_list = answers["get wlanlist"].splitlines()
    row = next(line for line in wlan_list if re.search(r"\bAP\s+wlan0\s", line))
    answers["get wlanlist"] = "\n".join([*wlan_list[:3], row, "OK", "rkscli: "])
    answers["get ci wlan0"] = "get ci wlan0\nwlan0 Client Isolation Mode: enabled\nOK\nrkscli: "
    if protocol is not None:
        answers["get encryption wlan0"] = (
            "get encryption wlan0\nSSID: example\nNet Security: WPA\nAuthentication: PSK\n"
            f"Protocol Version: {protocol}\nCipher Algorithm: AES-CCMP\nOK\nrkscli: "
        )
    _fake_transport(monkeypatch, tmp_path, answers)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "version": 1, "platform": "ruckus", "allow_open_guest": True, "pmf_required": True,
        "wpa3_required": True, "management_prefixes": ["192.0.2.0/24"],
    }))
    report, _, _ = cli.collection_report(_collect_args(_inputs_zoneflex(tmp_path), "--policy", str(policy)))
    encryption = "ruckus.l2.weak-wlan-encryption"
    coverage = report["coverage"]
    assert coverage["rule_outcomes"][encryption] == outcome
    assert report["rule_status"][encryption]["reason"] == reason
    assert coverage["rule_outcomes"]["ruckus.l2.pmf-required"] == "fail"
    assert coverage["rule_outcomes"]["ruckus.l2.wpa3-required"] == (
        "not_evaluated" if protocol == "unknown-protocol" else "fail"
    )
    assert coverage["not_applicable_reasons"]["ruckus.mgmt.acl-outside-policy"] == (
        "not-applicable: ssh-projection-unavailable"
    )


@pytest.mark.parametrize(("frame", "reason"), [
    ("get http\nCommand is not recognized: " + MARKER + "\nrkscli: ", "command-rejected"),
    (MARKER + "\nHTTP access is disabled\nOK\nrkscli: ", "unrecognized-output"),
    ("get http\nHTTP access is disabled\nNew field: " + MARKER + "\nOK\nrkscli: ", "unrecognized-output"),
    ("get http\nHTTP access is disabled\n--More-- " + MARKER + "\nOK\nrkscli: ", "pager"),
    ("get http\nHTTP access is disabled\n" + MARKER + "\nrkscli: ", "truncated"),
], ids=["refused", "bad-echo", "unknown-line", "pager", "truncated"])
def test_http_gap_is_safe_and_does_not_invent_a_pass(frame, reason, tmp_path, monkeypatch, capsys, caplog):
    answers = _frames()
    answers["get http"] = frame
    _fake_transport(monkeypatch, tmp_path, answers)
    inputs = _inputs_zoneflex(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    assert report["rule_status"]["ruckus.mgmt.http-enabled"]["reason"] == reason
    assert report["coverage"]["rule_outcomes"]["ruckus.mgmt.secure-management-disabled"] == "pass"
    if reason in ("pager", "truncated"):
        with pytest.raises(cli.Failure, match="delegated snapshot is incomplete") as error:
            cli.collect_for_delegate(*inputs, "example", "ruckus", "ap-a")
        _private_free(str(error.value).encode())
    _private_free(json.dumps(report).encode(), inputs[2].read_bytes(), (caplog.text + str(capsys.readouterr())).encode())


def test_zoneflex_invalid_utf8_marks_only_the_http_read_unusable(tmp_path, monkeypatch):
    _fake_transport(monkeypatch, tmp_path, _frames())
    run = ruckus_zoneflex_ssh.ZoneFlexSession.run

    def corrupt(shell, command, **kwargs):
        reply = run(shell, command, **kwargs)
        return replace(reply, stdout=reply.stdout + b"\xff") if command == "get http" else reply

    monkeypatch.setattr(ruckus_zoneflex_ssh.ZoneFlexSession, "run", corrupt)
    inputs = _inputs_zoneflex(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    assert report["rule_status"]["ruckus.mgmt.http-enabled"]["reason"] == "invalid-utf8"
    assert report["coverage"]["rule_outcomes"]["ruckus.mgmt.secure-management-disabled"] == "pass"
    _private_free(json.dumps(report).encode(), inputs[2].read_bytes())


@pytest.mark.parametrize("inputs_for", [_inputs, _inputs_zoneflex], ids=["unleashed", "zoneflex"])
def test_ruckus_collectors_report_a_failed_host_key_pin(inputs_for, tmp_path, monkeypatch):
    def fail_pin(*args):
        raise hostkey.HostKeyError(MARKER)

    monkeypatch.setattr(hostkey, "pinned_line", fail_pin)
    inputs = inputs_for(tmp_path)
    with pytest.raises(cli.Failure, match="login: host-key-pin") as error:
        cli.collection_report(_collect_args(inputs))
    _private_free(str(error.value).encode(), inputs[2].read_bytes())


@pytest.mark.parametrize("code", ["unknown_code", "host_key_mismatch"])
def test_zoneflex_interrupted_snapshot_can_be_reparsed(code, tmp_path, monkeypatch):
    _fake_transport(monkeypatch, tmp_path, _frames())
    run = ruckus_zoneflex_ssh.ZoneFlexSession.run

    def interrupt(shell, command, **kwargs):
        if command == "get http":
            raise session.SessionError(MARKER, code=code)
        return run(shell, command, **kwargs)

    monkeypatch.setattr(ruckus_zoneflex_ssh.ZoneFlexSession, "run", interrupt)
    recorded = []
    real_collect = collect.collect_ssh

    def capture(*args, **kwargs):
        snapshot, events = real_collect(*args, **kwargs)
        recorded.append(snapshot)
        return snapshot, events

    monkeypatch.setattr(collect, "collect_ssh", capture)
    report, _, _ = cli.collection_report(_collect_args(_inputs_zoneflex(tmp_path)))
    assert not report["evaluation_complete"]
    snapshot, = recorded
    assert not snapshot.metadata.complete
    assert set(snapshot.metadata.tree.gaps.values()) == {"transport-error"}
    assert l1_ruckus.parse(snapshot.text) == snapshot.metadata.tree
    _private_free(snapshot.text.encode())


def test_wrong_mode_stops_before_secret_bearing_getters(tmp_path, monkeypatch, capsys):
    answers = {key: value for key, value in _frames().items() if key in ("get version", "get ap-mode")}
    answers["get ap-mode"] = "get ap-mode\n" + MARKER + "\nOK\nrkscli: "
    _fake_transport(monkeypatch, tmp_path, answers)
    inputs = _inputs_zoneflex(tmp_path)
    with pytest.raises(cli.Failure, match="identity unverified") as error:
        cli.collection_report(_collect_args(inputs))
    _private_free(str(error.value).encode(), inputs[2].read_bytes(), str(capsys.readouterr()).encode())


@pytest.mark.parametrize(("rw_value", "rw_outcome", "ro_outcome"), [
    ("", "pass", "fail"),
    ('""', "fail", "not_applicable"),
], ids=["empty-rw", "literal-quotes"])
def test_enabled_v2c_and_v3_use_agent_evidence_without_traps(rw_value, rw_outcome, ro_outcome,
                                                             tmp_path, monkeypatch):
    answers = _frames()
    for command in ("get snmp", "get snmpv3"):
        answers[command] = re.sub(r"(?mi)^(SNMP\s+enable[ \t]*:[ \t]*)disable$", r"\1enable", answers[command])
    answers["get snmp"] = re.sub(r"(?mi)^(SNMPv2\s+rw community[ \t]*:)[^\n]*",
                                 lambda match: match[1] + " " + rw_value, answers["get snmp"])
    _fake_transport(monkeypatch, tmp_path, answers)
    report, _, _ = cli.collection_report(_collect_args(_inputs_zoneflex(tmp_path)))
    outcomes = report["coverage"]["rule_outcomes"]
    assert outcomes["ruckus.snmp.legacy-read-write"] == rw_outcome
    assert outcomes["ruckus.snmp.legacy-read-only"] == ro_outcome
    assert outcomes["ruckus.snmp.v3-authpriv-unavailable"] == "fail"


LIVE_SECURITY = json.loads((HERE.parents[1] / "netops-helper/tests/fixtures/ruckus-zoneflex/security-live.json")
                           .read_text())["shapes"]


@pytest.mark.parametrize(("shape", "typed"), [
    ("wpa2-psk", {"encryption": "wpa2", "cipher": "aes"}),
    ("wpa2-eap", {"encryption": "wpa2", "cipher": "aes"}),
    ("wep", {"encryption": "wep"}),
])
def test_zoneflex_live_security_shapes_are_typed_without_the_value(shape, typed, tmp_path, monkeypatch, capsys,
                                                                     caplog):
    # Frames captured on the ZoneFlex 7055 (Solo 104.0.0.0.1347) after configuring the down test WLAN wlan1.
    answers = _frames()
    frame = LIVE_SECURITY[shape]["get encryption wlan1"]
    assert "[REDACTED]" in frame
    answers["get encryption wlan1"] = frame.replace("[REDACTED]", MARKER)
    _fake_transport(monkeypatch, tmp_path, answers)
    real_collect = collect.collect_ssh
    recorded = []

    def capture(*args, **kwargs):
        result = real_collect(*args, **kwargs)
        recorded.append(result)
        return result

    monkeypatch.setattr(collect, "collect_ssh", capture)
    inputs = _inputs_zoneflex(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    snapshot, events = recorded[0]
    wlan = json.loads(snapshot.text)["sections"]["wlan"]["1"]
    assert {key: wlan.get(key) for key in typed} == typed
    assert "cipher" in typed or "cipher" not in wlan
    _private_free(snapshot.text.encode(), repr(events).encode(), inputs[2].read_bytes(), json.dumps(report).encode(),
                  (caplog.text + str(capsys.readouterr())).encode())
