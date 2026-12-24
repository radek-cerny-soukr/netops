"""Offline Ruckus audit coverage using captured replies and synthetic projections."""
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import re

import pytest

from fastmcp import Client
from netops import auditor_inputs
from netops_auditor import cli, collect, disclosure, engine, mcp_server, platforms
from netops_auditor.management import validate_policy
from netops_auditor.state import coverage
from netops_auditor.mcp_server import ReadOnlyStore
from netops_auditor.plugin_host import ru_layer
from netops_core.session import SessionError

from fortiadc_fake import KEY_PIN, PUBLIC_KEY

l1_ruckus = ru_layer("audit.l1_ruckus")
ruckus_collect = ru_layer("audit.ruckus_collect")
HERE = Path(__file__).parent
COMPONENTS = HERE.parent.parent
DOCS = HERE.parent / "docs"
ADMIN = COMPONENTS / "netops-admin/tests/fixtures/ruckus_wireless_wlans"
HELPER = COMPONENTS / "netops-helper/tests/fixtures/ruckus_wireless_network_services"
LIVE = HERE / "fixtures/ruckus-unleashed-live"
# Digest of the v1 snapshot produced from the unanonymized live replies.
LIVE_SNAPSHOT_SHA256 = "5792dd3b75dc17832fc5fcea4f212ad92a5ad68af8ad54651e870933d8b5c8c0"
AUTHORITATIVE_POLICY = {
    "version": 1, "platform": "ruckus", "wpa3_required": True, "pmf_required": True,
    "minimum_firmware": "200.15.6.212.27", "management_prefixes": ["192.0.2.0/25"],
}
CREDENTIAL = "AUDIT_TEST_LOGIN"
PSK = "AUDIT_TEST_PSK"
RADIUS = "AUDIT_TEST_RADIUS"
PASSWORD = "AUDIT_TEST_PASSWORD"
COMMUNITY = "AUDIT_TEST_COMMUNITY"
TOKEN = "AUDIT_TEST_TOKEN"
PRIVATE = (b"AUDIT_TEST_", b"FAKE-SECRET", b"host01")


def test_the_ruckus_plugin_holds_the_catalogue_the_checks_and_the_parser():
    layer = ru_layer("audit.checks_ruckus")
    declared = {check.name: check for check in layer.checks()}
    assert {rule.check for rule in engine.load_catalog("ruckus")} == set(declared)
    assert len(declared) == len(layer.checks()) == 19
    assert all(engine.rule_engine().checks[name] is check for name, check in declared.items())
    assert engine.catalog_path("ruckus") == Path(layer.__file__).parent / "catalog/ruckus.json"
    assert platforms.PLATFORMS["ruckus"].parser is l1_ruckus
    assert collect.SECTION_PARSERS[collect.PLATFORM_RUCKUS] is l1_ruckus.parse
    assert not hasattr(disclosure, "_ruckus_value") and ru_layer("audit.disclosure_ruckus")._ruckus_value


def _responses():
    return {
        l1_ruckus.SYSINFO: (ADMIN / "show_sysinfo.out").read_text(),
        l1_ruckus.WLANS: (ADMIN / "show_wlan_all.out").read_text(),
        l1_ruckus.CONFIG: (HELPER / "show_config.out").read_text(),
        l1_ruckus.MGMT_ACL: (HELPER / "show_mgmt_acl_all.out").read_text(),
    }


def _fake_transport(monkeypatch, responses, *, legacy=None):
    calls = []

    class PTY:
        def __init__(self, address, port, login, credential, pin, **options):
            assert (address, port, login, pin) == (
                "192.0.2.31", 22, "auditor", f"192.0.2.31 {PUBLIC_KEY}",
            )
            assert options["legacy_ssh"] == legacy
            self.answer = b"Welcome\r\nPlease login: "
            self.pending = b""

        def __enter__(self):
            calls.append("open")
            return self

        def __exit__(self, *_):
            calls.append("close")

        def discard(self, data):
            assert data

        def send(self, value):
            if value == "auditor":
                self.answer = b"auditor\r\nPassword: "
            elif value == CREDENTIAL:
                self.answer = b"\r\nruckus> "
            elif value == "enable":
                calls.append(value)
                self.answer = b"enable\r\nruckus# "
            else:
                calls.append(value)
                assert value in responses
                result = responses[value]
                if isinstance(result, Exception):
                    self.answer = result
                elif isinstance(result, bytes):
                    self.answer = result + b"\r\nruckus# "
                else:
                    body = result.strip().removesuffix("ruckus#").rstrip()
                    self.answer = body.replace("\n", "\r\n").encode() + b"\r\nruckus# "

        def expect(self, patterns, timeout, *, capture_max_bytes, idle_timeout_seconds):
            assert 0 < idle_timeout_seconds <= timeout
            if isinstance(self.answer, Exception):
                raise self.answer
            data = self.pending + self.answer
            self.answer = b""
            if len(data) > capture_max_bytes:
                raise SessionError("fake output cap", code="output_limit")
            matches = [(match.start(), index, match.end()) for index, pattern in enumerate(patterns)
                       if (match := pattern.search(data))]
            if not matches:
                raise SessionError("fake prompt missing", code="timeout")
            _, index, end = min(matches)
            self.pending = data[end:]
            return index, data[:end]

    monkeypatch.setattr(ruckus_collect, "Session", PTY)
    return calls


def _inputs(tmp_path, *, legacy=None, source=None, required_sections=("identity",)):
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps({"version": 2, "devices": [{
        "name": "ap-a", "platform": "ruckus_unleashed", "address": "192.0.2.31", "port": 22,
        "role": "internal", "credential": "ap-audit" if source is None else None, "host_key_fingerprint": KEY_PIN,
        "legacy_ssh": legacy, "host_key": PUBLIC_KEY,
        "auditor": {"channel": "ssh" if source is None else "file",
                    "source": None if source is None else str(source),
                    "required_sections": required_sections, "tls_fingerprint": None},
        "helper": None,
    }]}))
    if source is not None:
        return inv, None, tmp_path / "store.sqlite"
    vault = tmp_path / "vault.json"
    vault.write_text(json.dumps({"version": 2, "credentials": {"ap-audit": {
        "kind": "password", "login": "auditor", "value": CREDENTIAL,
    }}}))
    vault.chmod(0o600)
    return inv, vault, tmp_path / "store.sqlite"


def _collect_args(inputs, *options):
    inventory, vault, store = inputs
    arguments = ["collect", "--inventory", str(inventory), "--store", str(store),
                 "--tenant", "example", "--device", "ap-a", *options]
    if vault is not None:
        arguments.extend(["--vault", str(vault)])
    return cli._parser().parse_args(arguments)


def _assert_clean(payload):
    assert not any(marker in payload for marker in PRIVATE), "private CLI values reached an audit output"


def test_replay_commits_and_mcp_reads_only_the_projected_snapshot(tmp_path, monkeypatch, capsys, caplog):
    responses = _responses()
    responses[l1_ruckus.WLANS] = responses[l1_ruckus.WLANS].replace("<redacted>", PSK).replace(
        "Encryption = wpa2", "Encryption = wep", 1)
    config = responses[l1_ruckus.CONFIG]
    config = config.replace("AAA:\n", f"AAA:\n  Shared Secret= {RADIUS}\n", 1)
    config = config.replace("Token= FAKE-SECRET-01", f"Token= {TOKEN}", 1)
    config = config.replace("Password= ", f"Password= {PASSWORD} ", 1)
    config = config.replace("RW Community= ", f"RW Community= {COMMUNITY} ", 1)
    config = config.replace("  Contact=\n", "  Contact= Network Operations\n", 1)
    config = config.replace("  Location=\n", "  Location= West Wing\n", 1)
    config = config.replace("SNMP Agent:\n  Status= Disabled", "SNMP Agent:\n  Status= Enabled", 1)
    responses[l1_ruckus.CONFIG] = config
    assert PSK in responses[l1_ruckus.WLANS] and all(
        marker in config for marker in (RADIUS, PASSWORD, COMMUNITY, TOKEN)
    )
    calls = _fake_transport(monkeypatch, responses, legacy="rsa-sha1")
    inputs = _inputs(tmp_path, legacy="rsa-sha1")
    snapshots = []
    real_collect = collect.collect_ssh

    def capture(*args, **kwargs):
        result = real_collect(*args, **kwargs)
        snapshots.append(result[0])
        return result

    monkeypatch.setattr(collect, "collect_ssh", capture)
    report, _, run_id = cli.collection_report(_collect_args(inputs))
    assert run_id == 1
    assert calls == ["open", "enable", *l1_ruckus.COMMANDS, "close"]
    snapshot, = snapshots
    assert l1_ruckus.parse(snapshot.text) == snapshot.metadata.tree
    data = snapshot.metadata.tree.sections
    assert data["management"] == {"telnet": False, "ssh": True}
    assert data["wlan"]["1"]["encryption"] == "wep"
    assert data["wlan_ssids"]["1"] == "ssid02"
    assert data["wlan"]["1"]["vlan_id"] == 1
    assert data["ntp"]["target"] == "tik.cesnet.cz" and data["ntp"]["target_present"] is True
    assert data["syslog"]["target"] == "192.0.2.34" and data["syslog"]["target_present"] is True
    assert data["snmp"]["rw_present"] is True
    assert data["snmp"]["contact"] == "Network Operations"
    assert data["snmp"]["location"] == "West Wing"
    assert json.loads(snapshot.text)["format"] == "ruckus-audit-v2"
    assert snapshot.metadata.tree.sections["admin"] == {"credential_present": True}
    assert snapshot.metadata.tree.gaps == {"acl": "visibility-unproven"}
    assert report["collection"]["version"] == "200.15.6.212.27"
    assert report["coverage"]["outcomes"]["fail"] == 2
    assert report["coverage"]["rule_outcomes"]["ruckus.l2.weak-wlan-encryption"] == "fail"
    assert {row["rule_id"] for row in report["findings"]} == {
        "ruckus.l2.weak-wlan-encryption", "ruckus.snmp.legacy-read-write",
    }
    assert report["rule_status"]["ruckus.mgmt.http-enabled"]["status"] == "not-evaluated"
    assert report["evaluation_complete"]
    assert report["coverage"]["rule_outcomes"]["ruckus.mgmt.secure-management-disabled"] == "pass"
    assert report["rule_status"]["ruckus.snmp.legacy-read-only"]["reason"] == "not-applicable"

    def authorize():
        calls.append("authorize")

    standard = {"disclosure": "standard"}
    scope = mcp_server.Delegation(inputs[2], frozenset({"ap-a"}), lambda name: cli.collect_for_delegate(
        *inputs, "example", "ruckus", name, authorize=authorize, security_modes=standard,
    ))
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    mcp_server.configure({
        "NETOPS_AUDITOR_STORE": str(inputs[2]), "NETOPS_AUDITOR_TENANT": "example",
        "NETOPS_AUDITOR_CATALOG": "ruckus",
    })

    async def initialize_delegated_mcp():
        async with Client(mcp_server.delegated_mcp, mode="legacy") as client:
            return client.initialize_result.instructions

    with mcp_server.delegation_scope(scope), mcp_server.disclosure_scope(standard):
        denied = asyncio.run(mcp_server.audit_collect("other"))
        receipt = asyncio.run(mcp_server.audit_collect("ap-a"))
        status = mcp_server.audit_status(device="ap-a", platform="ruckus")
        listing = mcp_server.list_findings(device="ap-a")
        catalog = mcp_server.list_rules(platform="ruckus")
        comparison = mcp_server.compare("ap-a", run_id, receipt["run_id"])
        instructions = asyncio.run(initialize_delegated_mcp())
    with mcp_server.delegation_scope(scope):
        strict = mcp_server.list_findings(device="ap-a")
    assert strict["counts"] == listing["counts"]
    assert {row["rule_id"]: row["evidence"]["code"] for row in strict["findings"]} == {
        "ruckus.l2.weak-wlan-encryption": "[section withheld] WLAN Service",
        "ruckus.snmp.legacy-read-write": "legacy-read-write",
    }
    assert denied == {"ok": False, "reason": mcp_server.COLLECTION_DENIED}
    assert receipt["run_id"] == 2 and receipt["coverage"] == report["coverage"]
    assert receipt["evaluation_complete"]
    assert comparison["counts"] == {"added": 0, "removed": 0, "kept": 2}
    assert calls[7:10] == ["authorize", "open", "enable"]
    assert len(catalog) == 19
    assert "Ruckus Unleashed or Ruckus ZoneFlex devices using fixed SSH read commands" in instructions
    delegation_docs = (DOCS / "tools.md").read_text()
    assert "Ruckus Unleashed delegation accepts the device's pinned `rsa-sha1` exception" in delegation_docs
    assert "Ruckus ZoneFlex negotiates `ssh-rsa` with the device's pinned host key" in delegation_docs
    assert receipt["coverage"]["score"] == report["coverage"]["score"]
    with ReadOnlyStore(inputs[2]) as store:
        assert store.last_run("example", "ap-a")["snapshot_sha256"] == snapshot.sha256
        assert store.last_run("example", "ap-a")["disclosure_at_capture"] == "standard"
        wlan_event = next(row for row in store.channel_events_for_run("example", run_id)
                          if row["request"].endswith(l1_ruckus.WLANS))
    wlan_projection = l1_ruckus.Snapshot({key: data[key] for key in ("wlan", "wlan_ssids")}, {}).text().encode()
    assert wlan_event["response_sha256"] == hashlib.sha256(wlan_projection).hexdigest()
    assert wlan_event["response_bytes"] == len(wlan_projection)
    channels_doc = " ".join((DOCS / "channels.md").read_text().split())
    assert "For Ruckus SSH, event hashes and lengths describe the [normalized projection]" in channels_doc
    _assert_clean(snapshot.text.encode())
    _assert_clean(inputs[2].read_bytes())
    _assert_clean(json.dumps([report, status, receipt, listing]).encode())
    _assert_clean((caplog.text + str(capsys.readouterr())).encode())
    assert snapshot.sha256 == hashlib.sha256(snapshot.text.encode()).hexdigest()


@pytest.mark.parametrize(("token", "outcome"), [
    ("wep-64", "fail"), ("wep-128", "fail"), ("wpa23-mixed", "pass"),
    ("AUDIT_TEST_UNKNOWN", "not_evaluated"),
])
def test_cli_encryption_modes_and_unknown_evidence(token, outcome, tmp_path, monkeypatch):
    # Captured show wlan all with the first Encryption field varied using the
    # Unleashed 200.9 CLI Reference Guide, Configure WLAN Settings Commands, open.
    replies = _responses()
    replies[l1_ruckus.WLANS] = replies[l1_ruckus.WLANS].replace(
        "Encryption = wpa2", f"Encryption = {token}", 1,
    )
    _fake_transport(monkeypatch, replies)
    inputs = _inputs(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    rule = "ruckus.l2.weak-wlan-encryption"
    assert report["coverage"]["rule_outcomes"][rule] == outcome
    assert report["rule_status"][rule]["reason"] == (
        "unknown-wlan-encryption" if outcome == "not_evaluated" else ""
    )
    assert report["evaluation_complete"] is (outcome != "not_evaluated")
    _assert_clean(json.dumps(report).encode())
    _assert_clean(inputs[2].read_bytes())


@pytest.mark.parametrize("configured", [False, True])
def test_wpa3_and_pmf_require_explicit_policy(configured, tmp_path, monkeypatch):
    replies = _responses()
    replies[l1_ruckus.WLANS] = replies[l1_ruckus.WLANS].replace("Encryption = wpa2", "Encryption = wpa3", 1)
    _fake_transport(monkeypatch, replies)
    options = []
    if configured:
        policy = tmp_path / "policy.json"
        policy.write_text(json.dumps({"version": 1, "platform": "ruckus",
                                      "wpa3_required": True, "pmf_required": True}))
        options = ["--policy", str(policy)]
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path), *options))
    outcomes = report["coverage"]["rule_outcomes"]
    expected = "fail" if configured else "not_applicable"
    assert outcomes["ruckus.l2.wpa3-required"] == expected
    assert outcomes["ruckus.l2.pmf-required"] == expected
    for rule in ("ruckus.l2.wpa3-required", "ruckus.l2.pmf-required"):
        assert report["rule_status"][rule]["required"] is configured


def test_guest_isolation_limits_are_visible_in_ssh_coverage(tmp_path, monkeypatch):
    replies = _responses()
    replies[l1_ruckus.WLANS] = (replies[l1_ruckus.WLANS].replace("Service = Disabled", "Service = Enabled", 1)
                              .replace("Isolation across AP = Disabled", "Isolation across AP = Enabled", 2))
    _fake_transport(monkeypatch, replies)
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"version": 1, "platform": "ruckus", "allow_open_guest": True}))
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path), "--policy", str(policy)))
    assert report["evaluation_complete"]
    for rule in ("ruckus.mgmt.http-enabled", "ruckus.aaa.unauthorized-admin", "ruckus.aaa.admin-policy-missing",
                 "ruckus.services.firmware-security", "ruckus.l2.guest-internal-access",
                 "ruckus.l2.weak-wlan-encryption"):
        reason = "not-applicable: ssh-projection-unavailable"
        assert report["coverage"]["not_applicable_reasons"][rule] == reason
        assert report["rule_status"][rule] == {"reason": reason, "status": "not-evaluated", "required": False}
    assert report["coverage"]["rule_outcomes"]["ruckus.l2.guest-client-isolation"] == "pass"


def test_unleashed_acl_policy_records_unavailable_ssh_projection(tmp_path, monkeypatch):
    _fake_transport(monkeypatch, _live_responses())
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "version": 1, "platform": "ruckus", "management_prefixes": ["192.0.2.0/25"],
    }))
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path), "--policy", str(policy)))
    rule = "ruckus.mgmt.acl-outside-policy"
    assert report["collection"]["sections"]["acl"] == {"state": "unproven", "reason": "visibility-unproven"}
    assert report["coverage"]["rule_outcomes"][rule] == "not_applicable"
    assert report["coverage"]["not_applicable_reasons"][rule] == "not-applicable: ssh-projection-unavailable"
    assert report["evaluation_complete"]


@pytest.mark.parametrize(("password_line", "outcome"), [
    ("  Password=", "fail"),
    ("  Password= [REDACTED]", "pass"),
    ("", "not_evaluated"),
])
def test_unleashed_admin_credential_projection(password_line, outcome, tmp_path, monkeypatch):
    replies = _live_responses()
    replies[l1_ruckus.CONFIG], changed = re.subn(
        r"(?m)^(Administrator Name/Password:\r?\n  Name=[^\r\n]*\r?\n)  Password=[^\r\n]*",
        lambda match: match[1] + password_line, replies[l1_ruckus.CONFIG],
    )
    assert changed == 1
    _fake_transport(monkeypatch, replies)
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path)))
    rule = "ruckus.aaa.unprotected-admin"
    assert report["coverage"]["rule_outcomes"][rule] == outcome
    assert any(item["rule_id"] == rule for item in report["findings"]) is (outcome == "fail")


@pytest.mark.parametrize(("reply", "reason"), [
    ("show config\nPermission denied", "permission-denied"),
    ("show config\n--More--", "pager"),
    (b"show config\r\n\xff", "invalid-utf8"),
    (SessionError("AUDIT_TEST_ECHO", code="idle_timeout"), "timeout"),
    (SessionError("AUDIT_TEST_ECHO", code="output_limit"), "output-limit"),
    (SessionError("AUDIT_TEST_ECHO", code="page_limit"), "pager"),
    (SessionError("AUDIT_TEST_ECHO", code="auth"), "authentication-failed"),
    (SessionError("AUDIT_TEST_ECHO", final="auditor@192.0.2.31: Permission denied (publickey,password).",
                  code="disconnected"), "authentication-failed"),
    (SessionError("AUDIT_TEST_ECHO", code="disconnected"), "transport-error"),
    (SessionError("AUDIT_TEST_ECHO", code="AUDIT_TEST_CODE"), "transport-error"),
])
def test_failed_show_config_preserves_management_gap(reply, reason, tmp_path, monkeypatch):
    replies = _responses()
    replies[l1_ruckus.CONFIG] = reply
    _fake_transport(monkeypatch, replies)
    inputs = _inputs(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    assert not report["evaluation_complete"]
    assert report["rule_status"]["ruckus.aaa.unprotected-admin"]["reason"] == reason
    gap = report["collection"]["sections"]["management"]
    assert gap == {"state": "hidden" if reason == "permission-denied" else "incomplete", "reason": reason}
    assert report["rule_status"]["ruckus.mgmt.secure-management-disabled"] == {
        "reason": reason, "status": "not-evaluated", "required": True,
    }
    _assert_clean(json.dumps(report).encode())
    _assert_clean(inputs[2].read_bytes())


@pytest.mark.parametrize("wlan", ["missing", "empty", "configured"])
def test_file_collection_checks_required_wlan_section(wlan, tmp_path, monkeypatch):
    _fake_transport(monkeypatch, _live_responses())
    snapshots = []
    real_collect = collect.collect_ssh

    def capture(*args, **kwargs):
        snapshot, events = real_collect(*args, **kwargs)
        snapshots.append(snapshot)
        return snapshot, events

    monkeypatch.setattr(collect, "collect_ssh", capture)
    cli.collection_report(_collect_args(_inputs(tmp_path)))
    snapshot, = snapshots
    tree = l1_ruckus.parse(snapshot.text)
    if wlan == "missing":
        del tree.sections["wlan"]
    elif wlan == "empty":
        tree.sections["wlan"] = {}
    path = tmp_path / "snapshot.json"
    path.write_text(tree.text())
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path, source=path, required_sections=["wlan"])))
    assert report["collection"]["channel"] == "file"
    markers = [row for row in report["findings"] if row["rule_id"] == "ruckus.snapshot.incomplete"]
    assert bool(markers) is (wlan == "missing")
    assert report["rule_status"]["ruckus.mgmt.http-enabled"]["required"]
    assert all(isinstance(header, tuple) and len(header) == 2 for header in collect.SECTION_HEADERS.values())


def test_invalid_ruckus_snapshot_is_refused_by_file_collection_and_run(tmp_path, capsys):
    path = tmp_path / "snapshot.json"
    path.write_text("{")

    with pytest.raises(collect.CollectError, match="invalid Ruckus audit snapshot") as error:
        collect.collect_file("ap", "ruckus", str(path), "offline")
    event = error.value.event
    assert (event.outcome, event.response_bytes, event.response_sha256) == (
        collect.OUTCOME_FAILED, 0, collect.EMPTY_SHA256,
    )

    assert cli.main(["run", "--platform", "ruckus", "--tenant", "lab", "--device", "ap",
                     "--config", str(path), "--json"]) == cli.EXIT_ERROR
    output = capsys.readouterr()
    assert "invalid Ruckus audit snapshot" in output.err
    assert output.out == ""


def test_delegation_rejection_lists_supported_platforms(tmp_path):
    inventory, vault, store = _inputs(tmp_path)
    document = json.loads(inventory.read_text())
    document["devices"][0]["platform"] = "arista_eos"
    inventory.write_text(json.dumps(document))
    with pytest.raises(collect.CollectError, match="FortiOS, Fabric Engine, Linux, Ruckus Unleashed or Ruckus ZoneFlex"):
        cli.collect_for_delegate(inventory, vault, store, "example", "arista-eos", "ap-a")


def _live_responses():
    # The live CLI echoes the command with CR LF and ends every body line with CR CR LF.
    # The fake transport adds one CR per line, so the body keeps one CR here.
    replies = {}
    for command in l1_ruckus.COMMANDS:
        name = command.replace(" ", "_").replace("-", "_") + ".out"
        echo, _, body = (LIVE / name).read_text().partition("\n")
        replies[command] = echo + "\n" + body.replace("\n", "\r\n")
    # Auditor fixtures hold no four-octet strings, so the stored build uses the five-part form.
    replies[l1_ruckus.SYSINFO] = replies[l1_ruckus.SYSINFO].replace(
        "Version= 200.15.6.212.27", "Version= 200.15.6.212 build 27", 1)
    assert "build 27" in replies[l1_ruckus.SYSINFO]
    return replies


def test_live_capture_replays_with_public_values_and_live_rule_outcomes(tmp_path, monkeypatch):
    calls = _fake_transport(monkeypatch, _live_responses(), legacy="rsa-sha1")
    inputs = _inputs(tmp_path, legacy="rsa-sha1")
    snapshots = []
    real_collect = collect.collect_ssh

    def capture(*args, **kwargs):
        result = real_collect(*args, **kwargs)
        snapshots.append(result[0])
        return result

    monkeypatch.setattr(collect, "collect_ssh", capture)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    assert calls == ["open", "enable", *l1_ruckus.COMMANDS, "close"]
    snapshot, = snapshots
    identity = snapshot.metadata.identity
    assert (identity.os, identity.model, identity.version, identity.build) == (
        "ruckus_unleashed", "r610", "200.15.6.212", "27")
    tree = snapshot.metadata.tree
    closed = {"isolation_across_ap": False, "isolation_per_ap": False, "pmf": "disabled"}
    legacy = {
        "admin": {"credential_present": True},
        "identity": {"model": "r610", "version": "200.15.6.212.27"},
        "management": {"ssh": True, "telnet": False},
        "ntp": {"enabled": True, "target_present": True},
        "snmp": {"legacy_enabled": False, "ro_present": True, "rw_present": True, "v3_enabled": False},
        "syslog": {"enabled": True, "target_present": True},
        "wlan": {
            "1": {"active": True, "guest": False, "encryption": "wpa2", "cipher": "aes", **closed},
            "2": {"active": False, "guest": True, "encryption": "open", **closed, "isolation_per_ap": True},
            "3": {"active": True, "guest": False, "encryption": "wpa2", "cipher": "aes", **closed},
        },
    }
    assert tree.gaps == {"acl": "visibility-unproven"}
    assert tree.sections["ntp"]["target"] == "ntp.example.org"
    assert tree.sections["syslog"]["target"] == "192.0.2.34"
    for identifier, vlan in (("1", 1), ("2", 30), ("3", 20)):
        assert tree.sections["wlan_ssids"][identifier] == f"ssid0{identifier}"
        assert tree.sections["wlan"][identifier]["vlan_id"] == vlan
    for section, facts in legacy.items():
        if section == "wlan":
            for identifier, row in facts.items():
                assert row.items() <= tree.sections[section][identifier].items()
        else:
            assert facts.items() <= tree.sections[section].items()
    legacy_text = json.dumps({"format": "ruckus-audit-v1", "sections": legacy, "gaps": tree.gaps},
                             sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    assert hashlib.sha256(legacy_text.encode()).hexdigest() == LIVE_SNAPSHOT_SHA256
    with pytest.raises(l1_ruckus.ParseError):
        l1_ruckus.parse(legacy_text)
    coverage_report = report["coverage"]
    unavailable = {
        "ruckus.aaa.admin-policy-missing", "ruckus.aaa.unauthorized-admin",
        "ruckus.l2.guest-internal-access",
        "ruckus.mgmt.http-enabled", "ruckus.services.firmware-security",
    }
    outside_policy_or_scope = {
        "ruckus.l2.guest-client-isolation", "ruckus.l2.pmf-required",
        "ruckus.l2.wpa3-required", "ruckus.mgmt.acl-outside-policy",
        "ruckus.services.firmware-below-minimum", "ruckus.snmp.v3-authpriv-unavailable",
    }
    assert {
        rule for rule, outcome in coverage_report["rule_outcomes"].items() if outcome == "not_applicable"
    } == unavailable | outside_policy_or_scope
    assert coverage_report["not_applicable_reasons"] == {
        **dict.fromkeys(unavailable, "not-applicable: ssh-projection-unavailable"),
        **dict.fromkeys(outside_policy_or_scope, "not-applicable"),
    }
    assert coverage_report["outcomes"] == {"pass": 8, "fail": 0, "not_evaluated": 0, "not_applicable": 11}
    assert coverage_report["complete"] and report["evaluation_complete"]
    assert coverage_report["score"] == 100.0 and report["findings"] == []
    _assert_clean(snapshot.text.encode())
    _assert_clean(json.dumps(report).encode())
    _assert_clean(inputs[2].read_bytes())
    assert b"redacted" not in snapshot.text.encode() + inputs[2].read_bytes()


@pytest.mark.parametrize("auth_priv", [False, True])
def test_both_snmp_agents_are_independent(auth_priv, tmp_path, monkeypatch):
    replies = _responses()
    config = replies[l1_ruckus.CONFIG].replace(
        "SNMP Agent:\n  Status= Disabled", "SNMP Agent:\n  Status= Enabled", 1,
    )
    config = config.replace("SNMPV3 Agent:\n  Status= Disabled", "SNMPV3 Agent:\n  Status= Enabled", 1)
    if not auth_priv:
        config = config.replace("Privacy Type= DES", "Privacy Type= None", 1)
    replies[l1_ruckus.CONFIG] = config
    _fake_transport(monkeypatch, replies)
    report, _, _ = cli.collection_report(_collect_args(_inputs(tmp_path)))
    outcomes = report["coverage"]["rule_outcomes"]
    assert outcomes["ruckus.snmp.v3-authpriv-unavailable"] == ("pass" if auth_priv else "fail")
    assert outcomes["ruckus.snmp.legacy-read-write"] == "fail"
    assert outcomes["ruckus.l2.weak-wlan-encryption"] == "pass"


@pytest.mark.parametrize(("reply", "reason"), [
    ("show wlan all\nUnrecognized command: AUDIT_TEST_ECHO", "command-rejected"),
    ("show wlan all\nPermission denied: AUDIT_TEST_ECHO", "permission-denied"),
    ("show wlan all\nWLAN Service:\n  ID:\n    1:\n      Service = Enabled\n --More-- AUDIT_TEST_ECHO", "pager"),
    ("AUDIT_TEST_ECHO\nWLAN Service:", "unrecognized-output"),
    (f"show wlan all\nWLAN Service:\n  ID:\n    1:\n      SSID = {CREDENTIAL}", "authentication-failed"),
    (SessionError("AUDIT_TEST_ECHO", code="timeout"), "timeout"),
], ids=["refusal", "permission", "pager", "bad-echo", "known-secret-in-ssid", "timeout"])
def test_unproven_frames_do_not_disclose_or_pass(reply, reason, tmp_path, monkeypatch):
    responses = _responses()
    responses[l1_ruckus.WLANS] = reply
    calls = _fake_transport(monkeypatch, responses)
    inputs = _inputs(tmp_path)
    report, _, _ = cli.collection_report(_collect_args(inputs))
    rule = report["rule_status"]["ruckus.l2.weak-wlan-encryption"]
    assert rule == {"reason": reason, "status": "not-evaluated", "required": True}
    assert report["rule_status"]["ruckus.mgmt.telnet-enabled"]["status"] == (
        "not-evaluated" if reason in ("pager", "timeout") else "evaluated"
    )
    _assert_clean(json.dumps(report).encode())
    _assert_clean(inputs[2].read_bytes())
    if reason in ("pager", "timeout"):
        assert calls == ["open", "enable", "show sysinfo", "show wlan all", "close"]
        with pytest.raises(cli.Failure, match="delegated snapshot is incomplete"):
            cli.collect_for_delegate(*inputs, "example", "ruckus", "ap-a")


def test_wrong_product_stops_before_secret_bearing_reads(tmp_path, monkeypatch):
    answers = _responses()
    answers[l1_ruckus.SYSINFO] = "show sysinfo\nAUDIT_TEST_ECHO"
    calls = _fake_transport(monkeypatch, answers)
    inputs = _inputs(tmp_path)
    with pytest.raises(cli.Failure, match="identity unverified") as error:
        cli.collection_report(_collect_args(inputs))
    _assert_clean(str(error.value).encode())
    assert calls == ["open", "enable", "show sysinfo", "close"]
    _assert_clean(inputs[2].read_bytes())


@pytest.mark.parametrize("kind", ["positive", "negative", "not-evaluated"])
@pytest.mark.parametrize("identifier", sorted(
    path.name for path in (HERE / "fixtures/rules").glob("ruckus.*")
))
def test_catalog_fixtures(identifier, kind):
    rule, = (rule for rule in engine.load_catalog("ruckus") if rule.id == identifier)
    text = (HERE / "fixtures/rules" / identifier / f"{kind}.conf").read_text()
    hits, states = engine.evaluate(l1_ruckus.parse(text), "example", "ap-a", (rule,),
                                  validate_policy(AUTHORITATIVE_POLICY, "ruckus"))
    assert [finding.rule_id for finding in hits] == ([identifier] if kind == "positive" else [])
    assert states[identifier][0] == ("not-evaluated" if kind == "not-evaluated" else "evaluated")


def test_acl_uses_first_match_and_both_address_families():
    rule, = (rule for rule in engine.load_catalog("ruckus") if rule.check == "ruckus_acl")
    ipv4 = {"default": "deny", "ordered_rules": [["allow", "192.0.2.0/25"]]}
    ipv6 = {"default": "allow", "ordered_rules": [["deny", "::/0"], ["allow", "2001:db8::/32"]]}
    data = l1_ruckus.Snapshot({"acl": {"ipv4": ipv4, "ipv6": ipv6}}, {})
    policy = validate_policy(AUTHORITATIVE_POLICY, "ruckus")
    assert not engine.run(l1_ruckus.parse(data.text()), "example", "ap-a", (rule,), policy)
    ipv6["ordered_rules"].reverse()
    assert engine.run(l1_ruckus.parse(data.text()), "example", "ap-a", (rule,), policy)
    ipv4["ordered_rules"][0][1] = "192.0.2.0/33"
    with pytest.raises(l1_ruckus.ParseError):
        l1_ruckus.parse(data.text())
    ipv4["ordered_rules"][0][1] = "192.0.2.0/25"
    del ipv6["default"]
    with pytest.raises(l1_ruckus.ParseError):
        l1_ruckus.parse(data.text())


def test_import_publishes_only_validated_projection_and_offline_score(tmp_path, monkeypatch, capsys):
    uid = os.geteuid()
    monkeypatch.setitem(auditor_inputs.UIDS, "auditor", uid)
    monkeypatch.setattr(auditor_inputs.os, "getegid", lambda: uid)
    tmp_path.chmod(0o700)
    document = l1_ruckus.Snapshot({"ntp": {"enabled": False}}, {}).text()
    args = ["import-snapshot", "--name", "offline", "--platform", "ruckus"]
    secret_document = document.replace('"enabled":false', f'"password":"{PASSWORD}"')
    assert auditor_inputs.main(tmp_path, args, io.BytesIO(secret_document.encode())) == 2
    assert not (tmp_path / "inputs/offline.conf").exists()
    assert auditor_inputs.main(tmp_path, args, io.BytesIO(document.encode())) == 0
    imported = tmp_path / "inputs/offline.conf"
    _assert_clean(imported.read_bytes())
    # The Ruckus projection is stored as before the Linux import change: the canonical document.
    assert imported.read_bytes() == document.encode()
    capsys.readouterr()
    code = cli.main(["run", "--device", "ap-a", "--tenant", "example", "--platform", "ruckus",
                     "--config", str(imported), "--json"])
    assert code == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["score"] == 0
    assert "score" not in coverage((), {
        "ruckus.aaa.admin-policy-missing": {"required": True, "status": "not-evaluated", "reason": "visibility-unproven"},
    })


def test_file_without_model_preserves_identity_gap(tmp_path):
    path = tmp_path / "snapshot.json"
    tree = l1_ruckus.Snapshot({}, {"identity": "truncated"})
    path.write_text(tree.text())
    snapshot, event = collect.collect_file("ap", "ruckus", str(path), "offline")
    assert snapshot.metadata is None and event.outcome == collect.OUTCOME_OK
    assert l1_ruckus.parse(snapshot.text).gaps == tree.gaps

    # A partial identity section is invalid in the typed file format.
    path.write_text(l1_ruckus.Snapshot({"identity": {"version": "200.15.6.212.27"}}, {}).text())
    with pytest.raises(collect.CollectError, match="invalid Ruckus audit snapshot"):
        collect.collect_file("ap", "ruckus", str(path), "offline")


@pytest.mark.parametrize("missing", ["identity", "version", "model"])
def test_partial_adapter_snapshot_keeps_missing_identity(monkeypatch, missing):
    from dataclasses import replace
    from netops_core.vault import Credential

    _fake_transport(monkeypatch, _live_responses())
    adapter = ruckus_collect.collect_unleashed

    def incomplete(*args):
        snapshot, events = adapter(*args)
        tree = snapshot.metadata.tree
        if missing == "identity":
            del tree.sections["identity"]
            tree.gaps["identity"] = "truncated"
        else:
            del tree.sections["identity"][missing]
        return replace(snapshot, metadata=replace(snapshot.metadata, complete=False)), events

    monkeypatch.setattr(ruckus_collect, "collect_unleashed", incomplete)
    credential = Credential("ap-audit", "password", CREDENTIAL, "auditor")
    snapshot, events = collect.collect_ssh("ap-a", "ruckus", "192.0.2.31", 22, credential, KEY_PIN,
                                           host_key=PUBLIC_KEY, inventory_platform="ruckus_unleashed")
    assert events and not snapshot.metadata.complete
    assert snapshot.metadata.identity is None
