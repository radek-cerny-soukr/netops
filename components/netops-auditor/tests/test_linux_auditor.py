"""Linux catalog (`linux`): rule fixtures, the fake SSH transport, redaction and the import recipe.

Identity answers are real captures from the Helper fixtures; the audit sources are synthetic
(tests/fixtures/linux/PROVENANCE.md). Parser and rules run unmocked; only SSH is replaced by a
transport that answers each fixed command with its fixture output, exit status and stderr.
"""
import asyncio
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired

import pytest

from netops_core import hostkey
from netops_core.secret_classes import BY_ID
from netops_auditor import cli, collect, engine, platforms
from netops_auditor.management import PolicyError, validate_intent
from netops_auditor.plugin_host import lx_layer
from netops_auditor.store import Store
from netops import auditor_inputs
from support import linux_fixtures as fx
from test_channel_events_on_failure import (
    Credential, DEVICE, HOST, KEY_BLOB, KEY_PIN, TENANT, write_inventory, write_vault,
)

l1_linux = lx_layer("audit.l1_linux")
PLATFORM = "linux"
RULES = {rule.id.removeprefix(PLATFORM + "."): rule for rule in engine.load_catalog(PLATFORM)}
DOCS = Path(__file__).resolve().parents[1] / "docs"
CANARY = "LinuxCanary7Q"
# The prefix the remote shell sees; spelled out here so that a changed product constant is noticed.
LOCALE = "env LC_ALL=C "


def _grep_answer(text):
    """The synthetic snapshots use ordinary paths without colons."""
    return re.sub(r"(?m)^(/etc/rsyslog[^:\n]*):", lambda m: m[1] + "\0", text)


class LinuxHost:
    """Answers each fixed Linux command with (exit status, stdout, stderr) from the fixtures.

    Like a Debian host installed in another language, it answers a command sent without the C
    locale (`env LC_ALL=C`) from `translated` when that holds the command. `commands` records the
    fixed commands without the locale prefix, `c_locale` whether each one carried it.
    """

    def __init__(self, items):
        self.answers = {}
        for name, (command, _) in l1_linux.SOURCES.items():
            item = items.get(name, {"rc": 1, "stderr": "other", "text": ""})
            text = _grep_answer(item["text"]) if name == "rsyslog" else item["text"]
            self.answers[command] = (item["rc"], text.encode(), fx.STDERR_TEXT[item["stderr"]].encode())
        self.translated = {}
        self.commands = []
        self.c_locale = []

    def scan(self, command, **kwargs):
        return CompletedProcess(command, 0, f"{HOST} ssh-ed25519 {KEY_BLOB}\n".encode(), b"")

    def run(self, command, **kwargs):
        assert "StrictHostKeyChecking=yes" in command
        key = command[-1]
        c_locale = key.startswith(LOCALE)
        key = key.removeprefix(LOCALE)
        self.commands.append(key)
        self.c_locale.append(c_locale)
        answer = self.answers[key] if c_locale or key not in self.translated else self.translated[key]
        if answer is None:
            raise TimeoutExpired(command, kwargs["timeout"])
        rc, stdout, stderr = answer
        return CompletedProcess(command, rc, stdout, stderr)

    def collect(self):
        return collect.collect_ssh(DEVICE, PLATFORM, HOST, 22, Credential(), KEY_PIN, run=self.run,
                                   keyscan=self.scan, inventory_platform=PLATFORM)

    def install(self, monkeypatch):
        scan, run_command = hostkey.scan, collect.ssh.run_command
        monkeypatch.setattr(hostkey, "scan", lambda *a, **kw: scan(*a, **dict(kw, run=self.scan)))
        monkeypatch.setattr(collect.ssh, "run_command", lambda *a, **kw: run_command(*a, **dict(kw, run=self.run)))


def _evaluate(tree, suffix, intent, metadata=None, live=False):
    context = platforms.AuditContext(validate_intent(intent, PLATFORM), metadata, live)
    rule = RULES[suffix]
    findings, states = engine.evaluate(tree, TENANT, DEVICE, [rule], context=context)
    return findings, states[rule.id]


def _all(tree, intent, metadata=None, live=False):
    context = platforms.AuditContext(validate_intent(intent, PLATFORM), metadata, live)
    return engine.evaluate(tree, TENANT, DEVICE, tuple(RULES.values()), context=context)


def _changed(items, name, *pairs, **fields):
    item = dict(items[name])
    for old, new in pairs:
        assert item["text"].count(old) == 1, old
        item["text"] = item["text"].replace(old, new)
    item.update(fields)
    return {**items, name: item}


def _invoke(tmp_path, host, monkeypatch, policy=None, required=("sshd",)):
    host.install(monkeypatch)
    inventory = write_inventory(tmp_path)
    document = json.loads(inventory.read_text())
    document["devices"][0]["platform"] = PLATFORM
    document["devices"][0]["auditor"]["required_sections"] = list(required)
    inventory.write_text(json.dumps(document))
    extra = []
    if policy is not None:
        path = tmp_path / "policy.json"
        path.write_text(json.dumps({"audit_intent": policy}))
        extra = ["--policy", str(path)]
    return cli.main(["collect", "--inventory", str(inventory), "--vault", str(write_vault(tmp_path)),
                     "--tenant", TENANT, "--device", DEVICE, "--store", str(tmp_path / "audit.sqlite"),
                     "--json", *extra])


def _stored_runs(path):
    if not path.exists():
        return 0
    with closing(sqlite3.connect(path)) as connection:
        return connection.execute("SELECT count(*) FROM runs").fetchone()[0]


# --- catalog and fixtures -------------------------------------------------------------------------

def test_the_linux_plugin_holds_the_catalogue_the_checks_and_the_steps():
    layer = lx_layer("audit.checks_linux")
    declared = {check.name: check for check in layer.checks()}
    assert {rule.check for rule in RULES.values()} == set(declared) and len(declared) == len(layer.checks())
    assert all(engine.rule_engine().checks[name] is check for name, check in declared.items())
    assert engine.catalog_path(PLATFORM) == Path(layer.__file__).parent / "catalog/linux.json"
    assert collect.SSH_STEPS[PLATFORM] is lx_layer("audit.linux_collect").SSH_STEPS
    assert platforms.PLATFORMS[PLATFORM].parser is l1_linux


def test_sources_and_fixture_commands_agree():
    assert {name: command for name, (command, _) in l1_linux.SOURCES.items()} == fx.COMMANDS
    assert list(l1_linux.SOURCES) == list(fx.COMMANDS)
    assert set(RULES) == set(fx.variants())
    assert len(RULES) == 28
    assert platforms.catalog_key("linux") == PLATFORM
    assert collect.SSH_STEPS[PLATFORM] and all(step.section in l1_linux.SOURCES for step in collect.SSH_STEPS[PLATFORM])


@pytest.mark.parametrize("suffix", sorted(fx.variants()))
def test_rule_fixture_files_are_generated(suffix):
    for case in fx.CASES:
        path = fx.RULE_FIXTURES / ("linux." + suffix) / (case + ".conf")
        assert path.read_text(encoding="utf-8") == fx.rule_fixture(suffix, case)


@pytest.mark.parametrize("suffix", sorted(fx.variants()))
@pytest.mark.parametrize("case", fx.CASES)
def test_catalog_fixture_offline(suffix, case):
    path = fx.RULE_FIXTURES / ("linux." + suffix) / (case + ".conf")
    findings, (status, reason) = _evaluate(l1_linux.parse(path.read_text()), suffix, fx.intent(suffix))
    assert bool(findings) == (case == "positive")
    assert status == (engine.NOT_EVALUATED if case == "not-evaluated" else engine.EVALUATED)
    assert bool(reason) == (case == "not-evaluated")
    for finding in findings:
        assert finding.rule_id == RULES[suffix].id
        assert set(dict(finding.evidence)) <= set(RULES[suffix].evidence_fields)


@pytest.mark.parametrize("suffix", sorted(fx.variants()))
@pytest.mark.parametrize("case", fx.CASES)
def test_catalog_fixture_through_ssh_transport(suffix, case):
    items = fx.sources(suffix, case)
    missing = l1_linux.SOURCES.keys() - items.keys()
    # The collector issues every read. Represent a missing optional source
    # as a refused command while the offline fixture still omits its block.
    refused = {"rc": 1, "stderr": "denied", "text": ""}
    items = {name: items.get(name, refused) for name in fx.COMMANDS if name not in fx.FEDORA_ONLY}
    missing -= set(fx.FEDORA_ONLY)
    host = LinuxHost(items)
    snapshot, events = host.collect()
    # A host that is not Fedora gets neither the dnf commands nor their blocks.
    assert host.commands == [command for name, (command, _) in l1_linux.SOURCES.items() if name not in fx.FEDORA_ONLY]
    assert len(events) == len(host.commands) and "dnf" not in snapshot.text
    assert snapshot.metadata.complete and snapshot.metadata.inventory_platform == PLATFORM
    collected = l1_linux.parse(snapshot.text).sources
    offline = l1_linux.parse(fx.snapshot_text(items)).sources
    assert {name: (item.rc, item.stderr, item.text) for name, item in collected.items()} == {
        name: (item.rc, item.stderr, item.text) for name, item in offline.items()}
    live = _evaluate(snapshot.metadata.tree, suffix, fx.intent(suffix), snapshot.metadata, live=True)
    file = _evaluate(l1_linux.parse(fx.snapshot_text(items)), suffix, fx.intent(suffix))
    assert [item.as_dict() for item in live[0]] == [item.as_dict() for item in file[0]]
    assert live[1] == file[1]
    if missing:
        assert live[0] == ()
        status, reason = live[1]
        assert status == engine.NOT_EVALUATED
        assert reason in {f"access-denied: {name}" for name in missing}


@pytest.mark.parametrize("identity", sorted(fx.IDENTITIES))
def test_clean_host_has_no_findings_on_each_captured_identity(identity):
    tree = l1_linux.parse(fx.snapshot_text(fx.sources(identity=identity)))
    findings, states = _all(tree, fx.merged_intent())
    assert findings == ()
    assert {state for state, _ in states.values()} == {engine.EVALUATED}


@pytest.mark.parametrize(("identity", "expected"), [
    ("ubuntu-24.04.5", ("ubuntu", "24.04.5", "debian", "6.8.0-147-generic", False)),
    ("debian-13.7", ("debian", "13.7", "debian", "6.12.111+deb13-cloud-amd64", False)),
    ("pve-debian-13.7", ("debian", "13.7", "debian", "7.0.14-28-pve", True)),
])
def test_identity_from_real_os_release_captures(identity, expected):
    found = l1_linux.parse(fx.snapshot_text(fx.sources(identity=identity))).identity
    assert (found.distribution, found.version, found.family, found.kernel, found.pve) == expected


def test_unknown_family_leaves_package_rules_not_evaluated():
    items = fx.sources()
    items["os-release"] = {"rc": 0, "stderr": "none", "text": 'ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux"\n'}
    findings, states = _all(l1_linux.parse(fx.snapshot_text(items)), fx.merged_intent())
    package = {RULES[name].id for name in ("services.security-updates", "services.no-auto-updates",
                                           "services.reboot-required")}
    assert findings == ()
    for rule_id, state in states.items():
        expected = (engine.NOT_EVALUATED, "unproven: distribution family") if rule_id in package else (engine.EVALUATED, "")
        assert state == expected


def test_proxmox_accepts_root_key_login_and_intent_can_accept_it_elsewhere():
    change = ("permitrootlogin no", "permitrootlogin prohibit-password")
    ubuntu = l1_linux.parse(fx.snapshot_text(_changed(fx.sources(), "sshd", change)))
    pve = l1_linux.parse(fx.snapshot_text(_changed(fx.sources(identity="pve-debian-13.7"), "sshd", change)))
    hits, _ = _evaluate(ubuntu, "mgmt.ssh-root-login", {})
    assert [dict(item.evidence) for item in hits] == [{"state": "prohibit-password"}]
    assert _evaluate(pve, "mgmt.ssh-root-login", {})[0] == ()
    assert _evaluate(ubuntu, "mgmt.ssh-root-login", {"ssh_root_key_login_allowed": True})[0] == ()


def test_linux_intent_fields_are_validated_and_bound_to_linux():
    validate_intent(fx.merged_intent(), PLATFORM)
    with pytest.raises(PolicyError, match="require Linux"):
        validate_intent({"ntp_servers": ["192.0.2.1"]}, "cisco-ios")
    for bad in ({"allowed_listeners": ["tcp/70000"]}, {"host_roles": ["firewall"]},
                {"account_baseline": {"login": ["root"]}}, {"ntp_servers": []},
                {"ssh_password_auth_allowed": "yes"}):
        with pytest.raises(PolicyError):
            validate_intent(bad, PLATFORM)


# --- collection through the CLI -------------------------------------------------------------------

@pytest.mark.parametrize("source", l1_linux.REQUIRED)
def test_refused_required_read_creates_no_audit(tmp_path, monkeypatch, capsys, source):
    items = fx.sources()
    items[source] = {"rc": 1, "stderr": "denied", "text": ""}
    assert _invoke(tmp_path, LinuxHost(items), monkeypatch) == cli.EXIT_ERROR
    output = capsys.readouterr()
    assert "refused a required read" in output.err and not output.out
    assert _stored_runs(tmp_path / "audit.sqlite") == 0


def test_successful_os_release_read_without_id_creates_no_audit(tmp_path, monkeypatch, capsys):
    items = fx.sources()
    items["os-release"] = {**items["os-release"], "text": 'NAME="Ubuntu"\n'}

    assert _invoke(tmp_path, LinuxHost(items), monkeypatch) == cli.EXIT_ERROR

    output = capsys.readouterr()
    assert "the Linux snapshot cannot be read: os-release carries no ID" in output.err
    assert output.out == ""
    assert _stored_runs(tmp_path / "audit.sqlite") == 0


def test_collect_records_findings_identity_and_coverage(tmp_path, monkeypatch, capsys):
    items = fx.sources("mgmt.ssh-password-auth", "positive")
    assert _invoke(tmp_path, LinuxHost(items), monkeypatch, policy=fx.merged_intent()) == cli.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert [item["rule_id"] for item in report["findings"]] == [RULES["mgmt.ssh-password-auth"].id]
    assert report["collection"]["distribution"] == "ubuntu"
    assert report["collection"]["family"] == "debian"
    assert report["collection"]["kernel"] == "6.8.0-147-generic"
    assert len(report["rule_status"]) == 28
    assert {item["status"] for item in report["rule_status"].values()} == {engine.EVALUATED}
    # The coverage shape is the same on every platform (outcomes and score, as for Ruckus).
    assert report["coverage"]["outcomes"] == {"pass": 27, "fail": 1, "not_evaluated": 0, "not_applicable": 0}
    assert report["coverage"]["rule_outcomes"][RULES["mgmt.ssh-password-auth"].id] == "fail"
    assert report["coverage"]["score"] == 96.43
    # Linux has no verified firmware list, so a collection carries no firmware warning.
    assert "warnings" not in report and "firmware_support" not in report["collection"]
    assert _stored_runs(tmp_path / "audit.sqlite") == 1
    with Store(tmp_path / "audit.sqlite") as store:
        assert store.last_run(TENANT, DEVICE)["disclosure_at_capture"] == "strict"


def test_refused_optional_read_leaves_only_its_rules_not_evaluated(tmp_path, monkeypatch, capsys):
    items = fx.sources()
    items["passwd-status"] = {"rc": 1, "stderr": "denied", "text": ""}
    assert _invoke(tmp_path, LinuxHost(items), monkeypatch) == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    gaps = {rule: item["reason"] for rule, item in report["rule_status"].items() if item["status"] != engine.EVALUATED}
    # Besides the rules without intent (policy-not-configured), only the refused read's rule.
    assert gaps == {RULES["aaa.empty-password"].id: "access-denied: passwd-status",
                    **{RULES[rule].id: reason for rule, reason in NOT_REQUESTED.items()}}


def test_timeout_leaves_an_incomplete_snapshot_marker(tmp_path, monkeypatch, capsys):
    host = LinuxHost(fx.sources())
    host.answers[l1_linux.SOURCES["nft"][0]] = None
    assert _invoke(tmp_path, host, monkeypatch) == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    marker, = report["findings"]
    assert marker["rule_id"] == "linux.snapshot.incomplete"
    assert marker["evidence"]["reason"] == "timeout"
    assert {item["status"] for item in report["rule_status"].values()} == {engine.NOT_EVALUATED}


def test_required_section_without_content_is_reported_missing(tmp_path, monkeypatch, capsys):
    items = fx.sources()
    items["nft"] = {"rc": 1, "stderr": "denied", "text": ""}
    assert _invoke(tmp_path, LinuxHost(items), monkeypatch, required=("sshd", "nft")) == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    marker, = report["findings"]
    assert marker["rule_id"] == "linux.snapshot.incomplete"
    assert marker["evidence"]["missing_sections"] == "nft"


def test_answer_with_a_section_header_is_refused():
    items = _changed(fx.sources(), "rsyslog", ("/etc/rsyslog.conf:$FileOwner syslog",
                                                "### netops-linux sshd rc=0 stderr=none"))
    with pytest.raises(collect.CollectError, match="section header"):
        LinuxHost(items).collect()


@pytest.mark.parametrize("source", ["snmpd", "rsyslog"])
def test_invalid_utf8_does_not_fingerprint_unredacted_output(source):
    host = LinuxHost(_canary_sources())
    command = l1_linux.SOURCES[source][0]
    rc, stdout, stderr = host.answers[command]
    host.answers[command] = (rc, stdout + b"\xff", stderr)

    snapshot, events = host.collect()

    assert snapshot.metadata.integrity_reason == "invalid-utf8"
    assert snapshot.text == ""
    event = events[-1]
    assert (event.outcome, event.response_bytes, event.response_sha256) == (
        collect.OUTCOME_FAILED, 0, collect.EMPTY_SHA256,
    )


@pytest.mark.parametrize("encoding", ["iso-8859-2", "cp1250"])
def test_rsyslog_comment_in_another_encoding_keeps_the_audit(tmp_path, encoding):
    (tmp_path / "etc/rsyslog.d").mkdir(parents=True)
    text = "\u017elu\u0165 " + CANARY
    # Not loaded, but read by the collector.
    (tmp_path / "etc/rsyslog.d/old.disabled").write_bytes(("  # %s \\\n%s\n" % (text, text)).encode(encoding))
    main = tmp_path / "etc/rsyslog.conf"
    main.write_bytes(("# %s\n*.* @@192.0.2.50:514\n" % text).encode(encoding))
    command = l1_linux.SOURCES["rsyslog"][0]
    host = LinuxHost(fx.sources())
    host.answers[command] = fx.run_rsyslog(tmp_path, command)
    snapshot, _ = host.collect()
    assert snapshot.metadata.complete and CANARY not in snapshot.text
    assert "/etc/rsyslog.conf:#\n/etc/rsyslog.conf:*.* @@192.0.2.50:514\n" in snapshot.text
    assert "/etc/rsyslog.d/old.disabled:#\\\n/etc/rsyslog.d/old.disabled:#\n" in snapshot.text
    assert _evaluate(snapshot.metadata.tree, "logging.no-remote", {}) == ((), (engine.EVALUATED, ""))

    # The same bytes in an active line are still refused.
    main.write_bytes(("*.* /var/log/%s\n" % text).encode(encoding))
    host.answers[command] = fx.run_rsyslog(tmp_path, command)
    snapshot, _ = host.collect()
    assert (snapshot.metadata.integrity_reason, snapshot.text) == ("invalid-utf8", "")


@pytest.mark.parametrize("line", [b'password="\xff"', b'https://user:\xff@example.org/', b'*.* /tmp/log # \xff',
                                  b'/* \xff */', b'\xff'])
def test_invalid_active_bytes_are_refused_before_secret_masking(line, capsys, caplog):
    host = LinuxHost(fx.sources())
    command = l1_linux.SOURCES["rsyslog"][0]
    raw = b"/etc/rsyslog.conf\0# " + CANARY.encode() + b"\xff\n/etc/rsyslog.conf\0" + line + b"\n"
    host.answers[command] = (2, raw, CANARY.encode())
    snapshot, events = host.collect()
    assert (snapshot.metadata.integrity_reason, snapshot.text) == ("invalid-utf8", "")
    assert (events[-1].response_bytes, events[-1].response_sha256) == (0, collect.EMPTY_SHA256)
    assert CANARY not in repr(events) + caplog.text + str(capsys.readouterr())


def test_failed_rsyslog_read_records_only_redacted_output(capsys, caplog):
    host = LinuxHost(fx.sources())
    command = l1_linux.SOURCES["rsyslog"][0]
    backup = "/etc/rsyslog.d/50-remote.conf.1234.2026-12-28@10:15:30~"
    raw = f"{backup}\0# {CANARY} \\\r\n{backup}\0{CANARY}".encode() + b"\xff\r\n"
    host.answers[command] = (2, raw, CANARY.encode())
    snapshot, events = host.collect()
    event = next(item for item in events if item.request.endswith(command))
    path = b"//etc/rsyslog.d/50-remote.conf.1234.2026-12-28%4010%3A15%3A30~:"
    body = path + b"#\\\n" + path + b"#\n"
    assert body.decode() in snapshot.text
    assert (event.outcome, event.response_bytes, event.response_sha256) == (
        collect.OUTCOME_FAILED, len(body), hashlib.sha256(body).hexdigest())
    assert CANARY not in snapshot.text + repr(events) + caplog.text + str(capsys.readouterr())


def test_offline_file_run_and_refused_required_source(tmp_path, capsys):
    path = tmp_path / "host.conf"
    path.write_text(fx.rule_fixture("services.cleartext", "positive"))
    arguments = ["run", "--platform", PLATFORM, "--tenant", TENANT, "--device", DEVICE, "--config", str(path), "--json"]
    assert cli.main(arguments) == cli.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert [item["rule_id"] for item in report["findings"]] == [RULES["services.cleartext"].id]
    items = fx.sources()
    items["sshd"] = {"rc": 1, "stderr": "denied", "text": ""}
    path.write_text(fx.snapshot_text(items))
    assert cli.main(arguments) == cli.EXIT_ERROR
    assert "required source sshd" in capsys.readouterr().err


@pytest.mark.parametrize(("rc", "stderr", "expected"), [
    (0, b"WARNING: apt does not have a stable CLI interface.\n", "none"),
    (127, b"", "command-missing"),
    (1, b"sudo: nft: command not found\n", "command-missing"),
    (1, b"sudo: a password is required\n", "denied"),
    (1, b"Sorry, user audit is not allowed to execute '/usr/sbin/nft list ruleset' as root.\n", "denied"),
    (1, b"cat: /etc/snmp/snmpd.conf: No such file or directory\n", "file-missing"),
    (1, b"Failed to query server: Connection refused\n", "other"),
    # Live answers (see PROVENANCE.md): sudo and sudo-rs naming a program that is not installed,
    # and the sudo-rs refusal of a command outside the account's sudoers entry.
    (1, b"sudo: /usr/sbin/nft: command not found\n", "command-missing"),
    (1, b"sudo: '/usr/bin/cvtsudoers': command not found\n", "command-missing"),
    (1, b"sudo: I'm sorry netops-audit. I'm afraid I can't do that\n", "denied"),
])
def test_stderr_is_kept_only_as_a_class(rc, stderr, expected):
    assert l1_linux.classify_stderr(rc, stderr) == expected


# --- redaction ------------------------------------------------------------------------------------

def _canary_sources():
    items = fx.sources()
    items = _changed(items, "running", fx.variants()["snmp.v1v2c-community"]["positive"]["running"]["replace"][0])
    items["snmpd"] = {"rc": 0, "stderr": "none", "text": (
        "rocommunity %s1 default\ncom2sec readonly default %s2\ntrap2sink 192.0.2.9 %s3\n"
        "createUser monitor SHA \"%s4\" AES \"%s5\"\nrouser monitor priv\n" % ((CANARY,) * 5)
        # snmpd.conf(5) trapsess and proxy take snmpcmd(1) options: -c community, -A/-X passphrases,
        # -3m/-3k keys, as a separate word or attached to the option.
        + "trapsess -v 2c -c %sa 192.0.2.9:162\n"
          "trapsess -Ci -v 3 -u monitor -l authPriv -a SHA -A %sb -x AES -X%sc 192.0.2.9\n"
          "proxy -v 2c -c%sd 192.0.2.10 .1.3.6.1.2.1.1\n"
          "trapsess -v 3 -u monitor -l authNoPriv -a SHA -3k 0x%se 192.0.2.9\n"
          "trapsess -v 3 -u monitor -l authNoPriv -a SHA -A \"pass phrase %sg\" 192.0.2.9\n" % ((CANARY,) * 6)
        # A quoted value is one word for snmpd; a directive naming a passphrase is masked whole.
        + 'rocommunity "quoted %sh" 192.0.2.0/24\ncom2sec quoted default "x %si"\ndefPrivPassphrase %sj\n'
        % ((CANARY,) * 3))}
    items = _changed(items, "passwd", ("operator1:x:1000", "operator1:$6$%s6$hash:1000" % CANARY))
    # A locked account keeps its hash behind "!"; only the bare placeholders stay unmasked.
    items = _changed(items, "passwd", ("netops-audit:x:1001", "netops-audit:!$6$%sf$hash:1001" % CANARY))
    items = _changed(items, "rsyslog", ("/etc/rsyslog.d/60-remote.conf:*.* @@192.0.2.50:514",
                                         '/etc/rsyslog.d/60-remote.conf:*.* @@192.0.2.50:514\n'
                                         '/etc/rsyslog.d/60-remote.conf:action(type="ommysql" server="192.0.2.8" '
                                         'db="log" uid="writer" pwd="%s7")\n'
                                         '/etc/rsyslog.d/60-remote.conf:*.* :ommysql:192.0.2.8,log,writer,%s8'
                                         % (CANARY, CANARY)))
    path = "/etc/rsyslog.d/60-remote.conf:"
    fields = f'password="{CANARY}" token="{CANARY}" url="https://user:{CANARY}@example.org/"'
    items["rsyslog"]["text"] += (
        f"{path}  # {CANARY} {fields} \\  \n"
        f"{path}{CANARY} {fields} \\\n"
        f"{path}{CANARY}\n"
        f'{path}action(type="omhttp" {fields})\n')
    items = _changed(items, "apt-config", ('APT::Periodic::Update', 'Acquire::http::Proxy "http://audit:pa?ss#1%s9@'
                                           'proxy.example.org:3128";\nAPT::Periodic::Update' % CANARY))
    return items


def test_redaction_keeps_secrets_out_of_snapshot_store_report_and_mcp(tmp_path, monkeypatch, capsys):
    items = _canary_sources()
    host = LinuxHost(items)
    # Standard error is only classified, never kept, even when it echoes a value.
    host.answers[l1_linux.SOURCES["chrony"][0]] = (1, b"", ("506 Cannot talk to daemon %s0\n" % CANARY).encode())
    snapshot, events = host.collect()
    assert CANARY not in snapshot.text and CANARY not in repr(events)
    assert "rocommunity NETOPS_REDACTED default" in snapshot.text
    assert "trapsess -v 2c -c NETOPS_REDACTED 192.0.2.9:162" in snapshot.text
    assert "-a SHA -A NETOPS_REDACTED 192.0.2.9" in snapshot.text
    assert "netops-audit:NETOPS_REDACTED:1001" in snapshot.text
    path = "/etc/rsyslog.d/60-remote.conf:"
    assert f"{path}#\\\n{path}#\\\n{path}#\n" in snapshot.text
    assert ('password="NETOPS_REDACTED" token="NETOPS_REDACTED" '
            'url="https://NETOPS_REDACTED@example.org/"') in snapshot.text
    assert "auth,authpriv.* /var/log/auth.log" in snapshot.text
    assert 'APT::Periodic::Unattended-Upgrade "1";' in snapshot.text
    assert 'Acquire::http::Proxy "http://NETOPS_REDACTED@proxy.example.org:3128";' in snapshot.text
    assert CANARY not in json.dumps({name: item.text for name, item in l1_linux.parse(fx.snapshot_text(items)).sources.items()})

    assert _invoke(tmp_path, host, monkeypatch) == cli.EXIT_OK
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err
    report = json.loads(output.out)
    assert RULES["snmp.v1v2c-community"].id in {item["rule_id"] for item in report["findings"]}
    store = tmp_path / "audit.sqlite"
    assert CANARY.encode() not in store.read_bytes()
    with closing(sqlite3.connect(store)) as connection:
        command = l1_linux.SOURCES["snmpd"][0]
        event = connection.execute(
            "SELECT response_sha256, response_bytes FROM channel_events WHERE request LIKE ?", ("% " + command,)
        ).fetchone()
    body = l1_linux.redact("snmpd", items["snmpd"]["text"]).encode()
    assert event == (hashlib.sha256(body).hexdigest(), len(body))

    pytest.importorskip("fastmcp")
    from fastmcp import Client
    from netops_auditor import mcp_server
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", None)
    mcp_server.configure({mcp_server.STORE_VARIABLE: str(store), mcp_server.TENANT_VARIABLE: TENANT,
                          mcp_server.CATALOG_VARIABLE: PLATFORM})

    async def requests():
        async with Client(mcp_server.mcp) as client:
            listed = await client.call_tool("list_findings", {"device": DEVICE})
            status = await client.call_tool("audit_status", {"device": DEVICE})
            rules = await client.call_tool("list_rules", {})
            return listed.content[0].text + status.content[0].text + rules.content[0].text

    answer = asyncio.run(requests())
    assert CANARY not in answer
    assert RULES["snmp.v1v2c-community"].id in answer


@pytest.mark.parametrize("form", [syntax.form for class_id in ("snmp-community", "snmp-v3-key")
                                 for syntax in BY_ID[class_id].syntax if syntax.platform == PLATFORM])
def test_snmp_secret_classes_stay_out_of_auditor_evidence(form, tmp_path, monkeypatch, capsys):
    items = _canary_sources()
    value = "LinuxEvidenceCanary9Q"
    marker = l1_linux.REDACTED
    items["snmpd"]["text"] = "rocommunity FixtureCommunity default\n" + form.replace("{secret}", value) + "\n"
    host = LinuxHost(items)
    snapshot, _ = host.collect()
    assert form.replace("{secret}", marker) in snapshot.text and value not in snapshot.text

    assert _invoke(tmp_path, host, monkeypatch) == cli.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    finding, = (item for item in report["findings"] if item["rule_id"] == RULES["snmp.v1v2c-community"].id)
    assert finding["evidence"] == {"count": 1 if form.startswith("createUser") else 2}
    assert value not in json.dumps(report)
    assert value.encode() not in (tmp_path / "audit.sqlite").read_bytes()
    wal = tmp_path / "audit.sqlite-wal"
    if wal.exists():
        assert value.encode() not in wal.read_bytes()


def _import(tmp_path, monkeypatch, data, name, platform=("--platform", PLATFORM)):
    uid = os.geteuid()
    monkeypatch.setitem(auditor_inputs.UIDS, "auditor", uid)
    monkeypatch.setattr(auditor_inputs.os, "getegid", lambda: uid)
    tmp_path.chmod(0o700)
    return auditor_inputs.main(tmp_path, ["import-snapshot", "--name", name, *platform], io.BytesIO(data))


def test_import_stores_the_bytes_the_collector_stores_and_run_fingerprints_them(tmp_path, monkeypatch, capsys):
    items = _canary_sources()
    items = _changed(items, "group", ("sudo:x:27:", "sudo:$6$%sk$hash:27:" % CANARY))
    collected = LinuxHost(items).collect()[0]
    stored = collected.text.encode()
    assert CANARY not in collected.text and "sudo:NETOPS_REDACTED:27:operator1" in collected.text
    raw = fx.snapshot_text(items)
    assert CANARY in raw
    # The same sources in another order, with CRLF line ends and without the last newline.
    shuffled = fx.snapshot_text(dict(reversed(items.items()))).replace("\n", "\n\n", 1).replace("\n", "\r\n")
    for number, (data, platform) in enumerate([(raw, ("--platform", PLATFORM)), (raw, ()),
                                               (shuffled.rstrip("\r\n"), ("--platform", PLATFORM))]):
        assert _import(tmp_path, monkeypatch, data.encode(), "host%d" % number, platform) == 0
        imported = (tmp_path / "inputs" / ("host%d.conf" % number)).read_bytes()
        assert imported == stored, number
    assert l1_linux.canonical(collected.text) == collected.text
    capsys.readouterr()

    path = tmp_path / "inputs/host0.conf"
    assert cli.main(["run", "--platform", PLATFORM, "--tenant", TENANT, "--device", DEVICE, "--config", str(path),
                     "--json"]) == cli.EXIT_OK
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err
    report = json.loads(output.out)
    assert report["snapshot_sha256"] == hashlib.sha256(stored).hexdigest() == collected.sha256
    assert report["snapshot_sha256"] != hashlib.sha256(raw.encode()).hexdigest()
    assert RULES["snmp.v1v2c-community"].id in {item["rule_id"] for item in report["findings"]}


@pytest.mark.parametrize("platform", [("--platform", PLATFORM), ()])
def test_invalid_linux_import_is_refused_without_storing(tmp_path, monkeypatch, capsys, platform):
    items = _canary_sources()
    items["sshd"] = {"rc": 1, "stderr": "denied", "text": ""}
    invalid = [fx.snapshot_text(items), fx.snapshot_text(_canary_sources()) + "### netops-linux unknown rc=0 stderr=none\n"]
    if platform:
        invalid.append("config system global\n set hostname %s\nend\n" % CANARY)
    for number, text in enumerate(invalid):
        assert _import(tmp_path, monkeypatch, text.encode(), "bad%d" % number, platform) == 2
        output = capsys.readouterr()
        assert "Invalid Linux audit snapshot" in output.err
        assert CANARY not in output.out + output.err
    assert sorted(path.name for path in (tmp_path / "inputs").iterdir()) == []


# --- packet filter and sudoers details -----------------------------------------------------------

SCOPE = {"management_prefixes": ["192.0.2.0/24", "2001:db8::/32"]}


def _scope(nft_text, **extra):
    items = {**fx.sources(), "nft": {"rc": 0, "stderr": "none", "text": nft_text}, **extra}
    return _evaluate(l1_linux.parse(fx.snapshot_text(items)), "mgmt.ssh-listen-scope", SCOPE)


def _table(*rules, policy="accept", family="inet", chain="input"):
    body = "".join("\t\t%s\n" % rule for rule in rules)
    return ("table %s filter {\n\tchain %s {\n\t\ttype filter hook input priority filter; policy %s;\n%s\t}\n}\n"
            % (family, chain, policy, body))


def test_listen_scope_follows_rule_order_and_all_base_chains():
    # A negated admin source dropped before a broad accept protects the SSH port.
    assert _scope(_table("ip saddr != 192.0.2.0/24 tcp dport 22 drop", "ip6 saddr != 2001:db8::/32 tcp dport 22 drop",
                         "tcp dport 22 accept")) == ((), (engine.EVALUATED, ""))
    hits, state = _scope(_table("meta l4proto tcp tcp dport 22 counter packets 5 bytes 300 accept", family="ip",
                                chain="INPUT"))
    assert state == (engine.EVALUATED, "") and [item.object_key for item in hits] == ["ipv4/22", "ipv6/22"]
    # Another base chain that drops the probe protects it even when the first one accepts.
    two = _table("tcp dport 22 accept") + _table("tcp dport { 22, 443 } drop", chain="second")
    assert _scope(two) == ((), (engine.EVALUATED, ""))
    assert _scope(_table("jump admin", "tcp dport 22 accept"))[1] == (
        engine.NOT_EVALUATED, "unproven: firewall rules for the SSH port")
    assert _scope(_table("ip saddr 192.0.2.0/33 tcp dport 22 accept")) == (
        (), (engine.NOT_EVALUATED, "unproven: firewall rules for the SSH port"))
    assert _scope(_table("ip saddr 198.51.100.0/24 tcp dport 22 drop"))[1] == (
        engine.NOT_EVALUATED, "unproven: firewall rules for the SSH port")
    assert _scope(_table("tcp dport 22 limit rate 10/minute accept"))[0]
    assert _scope(_table("tcp dport 22 log prefix \"ssh \" level info drop")) == ((), (engine.EVALUATED, ""))
    legacy = {"iptables-legacy": {"rc": 0, "stderr": "none", "text": "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"}}
    assert _scope(_table("tcp dport 22 accept"), **legacy)[1] == (
        engine.NOT_EVALUATED, "unproven: firewall rules outside nftables")


def test_firewall_rules_see_legacy_iptables_and_default_deny():
    legacy = {"iptables-legacy": {"rc": 0, "stderr": "none",
                                  "text": "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"}}
    items = {**fx.sources(), "nft": {"rc": 0, "stderr": "none", "text": ""}, **legacy}
    tree = l1_linux.parse(fx.snapshot_text(items))
    assert _evaluate(tree, "l3.firewall-none", {}) == ((), (engine.EVALUATED, ""))
    assert _evaluate(tree, "l3.input-accept-any", {}) == ((), (engine.EVALUATED, ""))
    unknown = {**items, "iptables-legacy": {"rc": 1, "stderr": "denied", "text": ""}}
    assert _evaluate(l1_linux.parse(fx.snapshot_text(unknown)), "l3.firewall-none", {})[1] == (
        engine.NOT_EVALUATED, "access-denied: iptables-legacy")


@pytest.mark.parametrize(("lines", "expected"), [
    ("Cmnd_Alias EVERYTHING = ALL\noperator1 ALL = (root) NOPASSWD: EVERYTHING", ["operator1"]),
    ("Defaults:operator1 !authenticate\noperator1 ALL = (ALL : ALL) ALL", ["operator1"]),
    ("operator1 ALL = (root) NOPASSWD: /usr/bin/ls, PASSWD: ALL", []),
    ("User_Alias OPS = operator1\nOPS, %wheel ALL = (ALL) NOPASSWD:ALL", ["%wheel", "OPS"]),
])
def test_sudoers_tags_aliases_and_defaults(lines, expected):
    items = _changed(fx.sources(), "sudoers", ("%sudo ALL", lines + "\n%sudo ALL"))
    hits, state = _evaluate(l1_linux.parse(fx.snapshot_text(items)), "aaa.sudo-nopasswd-all", {})
    assert state == (engine.EVALUATED, "")
    assert sorted(item.object_key for item in hits) == expected


def test_sudoers_left_with_include_is_not_evaluated():
    items = _changed(fx.sources(), "sudoers", ("%sudo ALL", "@includedir /etc/sudoers.d\n%sudo ALL"))
    assert _evaluate(l1_linux.parse(fx.snapshot_text(items)), "aaa.sudo-nopasswd-all", {})[1] == (
        engine.NOT_EVALUATED, "unproven: sudoers includes")


# --- documentation --------------------------------------------------------------------------------

# --- live captures (tests/fixtures/linux/live, see PROVENANCE.md) --------------------------------

LIVE = fx.FIXTURES / "live"
REDIRECTS = sorted(["net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects",
                    "net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects",
                    "net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects"])
SSH_DEFAULTS = {"mgmt.ssh-max-auth-tries": ["maxauthtries"], "mgmt.ssh-root-login": ["permitrootlogin"],
                "mgmt.ssh-weak-crypto": ["macs"], "l3.redirects": REDIRECTS}
# Both captures list services only, so neither proves the state of the APT timer.
UPDATE_GAPS = {
    "services.security-updates": "unproven: package lists older than 7 days",
    "services.no-auto-updates": "unproven: unit-files timers",
}
# The live captures predate the rp-filter source; on the Debian capture `all` is 0, so the rule needs it.
NO_RP_FILTER = {"l3.rp-filter": engine.section_missing("rp-filter")}
# Without intent these rules read nothing: not evaluated (policy-not-configured), never a pass.
NOT_REQUESTED = {rule: "policy-not-configured" for rule in ("mgmt.ssh-listen-scope", "aaa.baseline-drift",
                                                            "time.unexpected-server", "services.unexpected-listener")}
# Per capture: intent, findings (rule -> object keys) and not-evaluated rules (rule -> reason). The
# expectations account for sources that the collector did not read at the time.
LIVE_CASES = {
    "debian-13.7.snapshot": [
        ({}, {**SSH_DEFAULTS, "aaa.sudo-nopasswd-all": ["installer"], "logging.no-remote": ["syslog"]},
         {"l3.firewall-none": "command-unavailable: nft", "l3.input-accept-any": "command-unavailable: nft",
          **UPDATE_GAPS, **NO_RP_FILTER, **NOT_REQUESTED}),
        ({"management_prefixes": ["192.0.2.0/24"],
          "account_baseline": {"login_accounts": ["root", "installer"], "sudo_accounts": ["installer"]},
          "ntp_servers": ["0.pool.example.org", "1.pool.example.org", "2.pool.example.org",
                          "3.pool.example.org"],
          "allowed_listeners": ["tcp/22"]},
         {**SSH_DEFAULTS, "aaa.sudo-nopasswd-all": ["installer"], "logging.no-remote": ["syslog"],
          "aaa.baseline-drift": ["login/netops-audit"], "services.unexpected-listener": ["tcp/5355", "udp/5355"]},
         {"l3.firewall-none": "command-unavailable: nft", "l3.input-accept-any": "command-unavailable: nft",
          "mgmt.ssh-listen-scope": "command-unavailable: nft", **UPDATE_GAPS, **NO_RP_FILTER}),
    ],
    "ubuntu-26.04.1.snapshot": [
        ({}, {**SSH_DEFAULTS, "l3.firewall-none": ["input"], "logging.no-remote": ["rsyslog"],
              "mgmt.ssh-client-alive": ["clientalive"]},
         {"aaa.sudo-nopasswd-all": "command-unavailable: sudoers", **UPDATE_GAPS, **NOT_REQUESTED}),
        ({"management_prefixes": ["192.0.2.0/24"],
          "account_baseline": {"login_accounts": ["root", "installer"], "sudo_accounts": ["installer"]},
          "ntp_servers": ["198.51.100.122", "198.51.100.123", "203.0.113.112", "203.0.113.113"],
          "allowed_listeners": ["tcp/22"]},
         {**SSH_DEFAULTS, "l3.firewall-none": ["input"], "logging.no-remote": ["rsyslog"],
          "mgmt.ssh-client-alive": ["clientalive"], "aaa.baseline-drift": ["login/netops-audit"],
          "mgmt.ssh-listen-scope": ["ipv4/22", "ipv6/22"], "time.unexpected-server": ["203.0.113.111"]},
         {"aaa.sudo-nopasswd-all": "command-unavailable: sudoers", **UPDATE_GAPS}),
    ],
}


def _live(name):
    return l1_linux.parse((LIVE / name).read_text(encoding="utf-8"))


def _outcome(findings, states):
    keys = {}
    for item in findings:
        keys.setdefault(item.rule_id.removeprefix(PLATFORM + "."), []).append(item.object_key)
    gaps = {rule.removeprefix(PLATFORM + "."): reason for rule, (state, reason) in states.items()
            if state == engine.NOT_EVALUATED}
    return {rule: sorted(values) for rule, values in keys.items()}, gaps


@pytest.mark.parametrize("name", sorted(LIVE_CASES))
def test_live_capture_matches_the_live_run_and_the_manual_reading(name):
    tree = _live(name)
    for intent, findings, gaps in LIVE_CASES[name]:
        assert _outcome(*_all(tree, intent)) == ({rule: sorted(keys) for rule, keys in findings.items()}, gaps)


def test_live_capture_through_the_ssh_collector_and_cli(tmp_path, monkeypatch, capsys):
    tree = _live("debian-13.7.snapshot")
    items = {name: {"rc": item.rc, "stderr": item.stderr, "text": item.text} for name, item in tree.sources.items()}
    host = LinuxHost(items)
    # The answers of the live host for programs that are not installed there.
    host.answers[l1_linux.SOURCES["nft"][0]] = (1, b"", b"sudo: /usr/sbin/nft: command not found\n")
    host.answers[l1_linux.SOURCES["chrony"][0]] = (127, b"", b"bash: line 1: chronyc: command not found\n")
    assert _invoke(tmp_path, host, monkeypatch, policy=LIVE_CASES["debian-13.7.snapshot"][1][0]) == cli.EXIT_INCOMPLETE
    report = json.loads(capsys.readouterr().out)
    assert report["collection"]["distribution"] == "debian" and report["collection"]["version"] == "13.7"
    findings, gaps = LIVE_CASES["debian-13.7.snapshot"][1][1:]
    # The capture has no rp-filter block; the fake transport answers it as an unknown failure.
    gaps = {**gaps, "l3.rp-filter": "unproven: rp-filter"}
    assert sorted((item["rule_id"], item["object_key"]) for item in report["findings"]) == sorted(
        (PLATFORM + "." + rule, key) for rule, keys in findings.items() for key in keys)
    assert {rule: state["reason"] for rule, state in report["rule_status"].items()
            if state["status"] == engine.NOT_EVALUATED} == {PLATFORM + "." + rule: reason for rule, reason in gaps.items()}


# Fedora 44, chrony 4 (2026-12-23), addresses moved to RFC 5737: SELinux lets chronyc write to the pipe of a shell and
# not to the one sshd gives a command. There the answer was empty, with exit status 0 and no standard error.
CHRONY_HEADER = "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n" + "=" * 79 + "\n"
CHRONY_SOURCE = "^* 192.0.2.123                   2   6   377    12   +23us[  +45us] +/-   10ms\n"
# SELinux also logs a denial for each of the pipes of sshd that chronyc inherits as input or standard error.
CHRONY_WARNING = "MS Name/IP address (warning)\n^* 198.51.100.9 a warning in the shape of a source\n"
CHRONYC = """#!{python}
import os, sys
assert sys.argv[1:] == ["-n", "sources"]
inherited = [fd for fd in (0, 1, 2) if str(os.fstat(fd).st_ino) in os.environ["SSHD_PIPES"].split()]
with open({record!r}, "w") as record:
    record.write(repr(inherited))
if 1 not in inherited:
    sys.stdout.write({text!r})
if 2 not in inherited:
    sys.stderr.write({warning!r})
sys.exit({rc})
"""


def _chrony_outcomes(rc, stdout, stderr):
    items = _changed(fx.sources(), "running", ("systemd-timesyncd.service ", "chronyd.service "))
    host = LinuxHost(items)
    host.answers[l1_linux.SOURCES["chrony"][0]] = (rc, stdout, stderr)
    tree = host.collect()[0].metadata.tree
    results = (_evaluate(tree, "time.no-ntp-source", {}),
               _evaluate(tree, "time.unexpected-server", {"ntp_servers": ["192.0.2.123"]}))
    return [([dict(item.evidence)["state"] for item in hits], state) for hits, state in results]


@pytest.mark.parametrize("text,warning,rc,hits,state", [
    (CHRONY_HEADER + CHRONY_SOURCE, "", 0, [], (engine.EVALUATED, "")),
    (CHRONY_HEADER, "", 0, ["no-source"], (engine.EVALUATED, "")),
    (CHRONY_HEADER + CHRONY_SOURCE, CHRONY_WARNING, 0, [], (engine.EVALUATED, "")),
    (CHRONY_HEADER, CHRONY_WARNING, 0, ["no-source"], (engine.EVALUATED, "")),
    ("", CHRONY_WARNING, 0, [], (engine.NOT_EVALUATED, "unproven: chronyc sources")),
    ("506 Cannot talk to daemon\n", "", 1, [], (engine.NOT_EVALUATED, "unproven: chrony")),
    ("", CHRONY_WARNING, 1, [], (engine.NOT_EVALUATED, "unproven: chrony")),
    (None, "", 127, [], (engine.NOT_EVALUATED, "command-unavailable: chrony"))],
    ids=("sources", "header-only", "sources-warning", "header-only-warning", "warning-only", "failed",
         "failed-stderr", "not-installed"))
def test_chronyc_inherits_no_pipe_of_sshd_and_keeps_its_answer_and_status(tmp_path, text, warning, rc, hits, state):
    record = tmp_path / "inherited"
    if text is not None:
        (tmp_path / "chronyc").write_text(CHRONYC.format(python=sys.executable, record=str(record), text=text,
                                                         warning=warning, rc=rc))
        (tmp_path / "chronyc").chmod(0o755)
    (tmp_path / "sh").symlink_to("/bin/sh")
    (tmp_path / "env").symlink_to(shutil.which("env"))
    # The three pipes that sshd gives a command: input, output, standard error.
    pipes = [os.pipe() for _ in range(3)]
    ends = pipes[0][0], pipes[1][1], pipes[2][1]
    os.close(pipes[0][1])
    with open(pipes[1][0], "rb") as answer, open(pipes[2][0], "rb") as errors:
        done = subprocess.run(["/bin/sh", "-c", l1_linux.remote_command("chrony")], stdin=ends[0], stdout=ends[1],
                              stderr=ends[2], timeout=30,
                              env={"PATH": str(tmp_path),
                                   "SSHD_PIPES": " ".join(str(os.fstat(fd).st_ino) for fd in ends)})
        for fd in ends:
            os.close(fd)
        stdout, stderr = answer.read(), errors.read()
    assert done.returncode == rc
    assert b"warning" not in stdout
    assert _chrony_outcomes(done.returncode, stdout, stderr) == [(hits, state), ([], state)]
    if text is not None:
        assert record.read_text() == "[]"


@pytest.mark.parametrize("stdout", (b"", b"\n"))
def test_an_empty_chrony_answer_is_not_a_missing_source(stdout):
    gap = ([], (engine.NOT_EVALUATED, "unproven: chronyc sources"))
    assert _chrony_outcomes(0, stdout, b"") == [gap, gap]


def test_sources_read_files_and_name_programs_by_path():
    # cvtsudoers without an input file reads standard input: the live answer was an empty policy.
    assert l1_linux.SOURCES["sudoers"][0].endswith("exec sudo -n \"$p\" -f sudoers /etc/sudoers'")
    # sudo answers "a password is required" for a program it cannot find by name, which hid a
    # missing nft as a refusal; a path makes it "command not found". sbin is not on every PATH.
    for name, (command, _) in l1_linux.SOURCES.items():
        words = command.split()
        program = words[2] if words[:2] == ["sudo", "-n"] else words[0]
        assert program.startswith("/") or "/" not in program and words[0] != "sudo", name
        assert "sbin" not in program or program.startswith("/usr/sbin/"), name
    assert l1_linux.SOURCES["sysctl"][0].startswith("/usr/sbin/sysctl ")
    # timedatectl leaves out empty properties unless --all: SystemNTPServers= went missing.
    assert l1_linux.SOURCES["timesync"][0] == "timedatectl show-timesync --all"


def _pve(legacy, status=None):
    items = {**fx.sources(identity="pve-debian-13.7"), "nft": {"rc": 0, "stderr": "none", "text": ""},
             "iptables-legacy": {"rc": 0, "stderr": "none", "text": legacy},
             "pve-firewall": {"rc": 0, "stderr": "none",
                              "text": status or (LIVE / "pve-firewall.txt").read_text(encoding="utf-8")}}
    tree = l1_linux.parse(fx.snapshot_text(items))
    return (_evaluate(tree, "l3.firewall-none", {}), _evaluate(tree, "l3.input-accept-any", {}),
            _evaluate(tree, "mgmt.ssh-listen-scope", SCOPE))


def test_proxmox_firewall_service_without_host_rules_is_no_input_filter():
    # Live Proxmox VE host: the firewall service runs, the host firewall is off, PVEFW-INPUT is empty;
    # the DROP rules of the VM chains are reachable only from FORWARD.
    legacy = (LIVE / "pve-iptables-legacy.txt").read_text(encoding="utf-8")
    none, accept_any, scope = _pve(legacy)
    assert [item.object_key for item in none[0]] == ["input"] and none[1] == (engine.EVALUATED, "")
    assert accept_any == ((), (engine.EVALUATED, ""))
    assert scope[1] == (engine.NOT_EVALUATED, "unproven: firewall rules outside nftables")
    # Derived: host rules that drop behind PVEFW-INPUT filter; their input policy is not read.
    host = legacy.replace('-A PVEFW-INPUT -m comment', '-A PVEFW-INPUT -p tcp -m tcp --dport 23 -j DROP\n'
                                                       '-A PVEFW-INPUT -m comment')
    none, accept_any, _ = _pve(host)
    assert none == ((), (engine.EVALUATED, ""))
    assert accept_any == ((), (engine.NOT_EVALUATED, "unproven: Proxmox VE firewall policy"))


def test_legacy_iptables_reads_only_the_filter_table_reachable_from_input():
    def state(text):
        items = {**fx.sources(), "nft": {"rc": 0, "stderr": "none", "text": ""},
                 "iptables-legacy": {"rc": 0, "stderr": "none", "text": text}}
        return _evaluate(l1_linux.parse(fx.snapshot_text(items)), "l3.firewall-none", {})
    assert state("*mangle\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 23 -j DROP\nCOMMIT\n"
                 "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")[0]
    assert state("*filter\n:INPUT ACCEPT [0:0]\n:guard - [0:0]\n-A INPUT -j guard\n"
                 "-A guard -p tcp --dport 23 -j DROP\nCOMMIT\n") == ((), (engine.EVALUATED, ""))
    assert state("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:vm - [0:0]\n-A FORWARD -j vm\n"
                 "-A vm -j DROP\nCOMMIT\n")[0]


# --- second review (r2): tool answers in tests/fixtures/linux/live/tools, see PROVENANCE.md ------------

TOOLS = LIVE / "tools"
# iptables-save format (synthetic): a legacy filter table that denies by default.
LEGACY_DENY = ("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n"
               "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n")
NFT_MISSING = {"rc": 1, "stderr": "command-missing", "text": ""}
SUDOERS = re.compile(r"Cmnd_Alias NETOPS_AUDIT = (.*?)\nnetops-audit ", re.S)


def _tool(name):
    return (TOOLS / name).read_text(encoding="utf-8")


def _source(text):
    return {"rc": 0, "stderr": "none", "text": text}


def _tree(**changes):
    return l1_linux.parse(fx.snapshot_text({**fx.sources(), **changes}))


def _sshd_lines(captured):
    """The clean sshd -T answer with the keys of captured answers replaced by their (last) captured values."""
    wanted = {line.split(" ", 1)[0]: line for line in captured.splitlines() if line}
    merged = [wanted.pop(line.split(" ", 1)[0], line) for line in fx.sources()["sshd"]["text"].splitlines()]
    return "\n".join(merged + list(wanted.values())) + "\n"


def test_documented_sudoers_entry_allows_exactly_the_collector_commands():
    # sudoers(5): a command listed without arguments may run with any arguments, and
    # iptables-legacy-save --file writes as root; "" allows only the call without arguments.
    # Checked in Debian 13 and Ubuntu 26.04.1 containers: with "" sudo 1.9.16 and sudo-rs 0.2.13 refuse
    # --file, without it both run it.
    guide = (DOCS / "linux.md").read_text(encoding="utf-8")
    listed = [" ".join(item.split()) for item in SUDOERS.search(guide)[1].replace("\\\n", " ").split(",")]
    collected = [command.removeprefix("sudo -n ") for command, _ in l1_linux.SOURCES.values()
                 if command.startswith("sudo -n ")]
    # The sudoers source finds its program first; the entry names the path, on Ubuntu 26.04 in a line of its own.
    assert [name for name, (command, _) in l1_linux.SOURCES.items() if "sudo -n" in command
            and not command.startswith("sudo -n ")] == ["sudoers"]
    collected.append("/usr/bin/cvtsudoers -f sudoers /etc/sudoers")
    assert "\nnetops-audit ALL = (root) NOPASSWD: /usr/bin/cvtsudoers.ws -f sudoers /etc/sudoers\n" in guide
    assert all(len(item.split()) > 1 for item in listed), listed
    assert sorted(item.removesuffix(' ""') for item in listed) == sorted(collected)


def test_password_auth_follows_the_authentication_methods():
    publickey = _tool("debian-13-sshd-publickey-only.txt")
    assert "passwordauthentication yes" in publickey and "authenticationmethods publickey" in publickey
    # PasswordAuthentication yes with AuthenticationMethods publickey: sshd accepts no password.
    assert _evaluate(_tree(sshd=_source(_sshd_lines(publickey))), "mgmt.ssh-password-auth", {}) == (
        (), (engine.EVALUATED, ""))
    # Lists: a password alone (third list) is accepted; after a key it is a second factor.
    lists = _sshd_lines(publickey + _tool("debian-13-sshd-method-lists.txt"))
    hits, state = _evaluate(_tree(sshd=_source(lists)), "mgmt.ssh-password-auth", {})
    assert [item.object_key for item in hits] == ["passwordauthentication"] and state == (engine.EVALUATED, "")
    second = lists.replace(" publickey,keyboard-interactive:pam password\n", " publickey,keyboard-interactive:pam\n")
    second = second.replace("kbdinteractiveauthentication no", "kbdinteractiveauthentication yes")
    assert _evaluate(_tree(sshd=_source(second)), "mgmt.ssh-password-auth", {}) == ((), (engine.EVALUATED, ""))
    first = second.replace(" publickey,keyboard-interactive:pam\n", " keyboard-interactive:pam,publickey\n")
    assert [item.object_key for item in _evaluate(_tree(sshd=_source(first)), "mgmt.ssh-password-auth", {})[0]] == [
        "kbdinteractiveauthentication"]
    # sshd -T always prints the line; without it the answer is not an sshd -T answer.
    missing = _changed(fx.sources(), "sshd", ("authenticationmethods any\n", ""))
    assert _evaluate(l1_linux.parse(fx.snapshot_text(missing)), "mgmt.ssh-password-auth", {})[1] == (
        engine.NOT_EVALUATED, "unproven: sshd password authentication")


def test_client_alive_rule_claims_no_idle_limit():
    rule = RULES["mgmt.ssh-client-alive"]
    assert "idle" not in rule.title.lower() and "unresponsive" in rule.title
    assert not any(item.endswith("idle-timeout") for item in RULES)
    # A ChannelTimeout (an idle limit) is not what this rule reads; with keepalives off it still reports.
    captured = _sshd_lines(_tool("debian-13-sshd-publickey-only.txt") + _tool("debian-13-sshd-method-lists.txt"))
    assert "channeltimeout session=10m" in captured
    hits, _ = _evaluate(_tree(sshd=_source(captured)), "mgmt.ssh-client-alive", {})
    assert [dict(item.evidence) for item in hits] == [{"seconds": 0, "state": "disabled"}]


def test_legacy_firewall_evidence_stands_when_nft_is_not_installed():
    tree = _tree(nft=NFT_MISSING, **{"iptables-legacy": _source(LEGACY_DENY)})
    assert _evaluate(tree, "l3.firewall-none", {}) == ((), (engine.EVALUATED, ""))
    assert _evaluate(tree, "l3.input-accept-any", {}) == ((), (engine.EVALUATED, ""))
    # Legacy filtering without a default deny: an nft input chain could still deny everything.
    some = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 23 -j DROP\nCOMMIT\n"
    tree = _tree(nft=NFT_MISSING, **{"iptables-legacy": _source(some)})
    assert _evaluate(tree, "l3.firewall-none", {}) == ((), (engine.EVALUATED, ""))
    assert _evaluate(tree, "l3.input-accept-any", {})[1] == (engine.NOT_EVALUATED, "command-unavailable: nft")
    # No legacy filtering: a missing nft proves nothing.
    tree = _tree(nft=NFT_MISSING, **{"iptables-legacy": _source("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")})
    assert _evaluate(tree, "l3.firewall-none", {})[1] == (engine.NOT_EVALUATED, "command-unavailable: nft")
    # The other way round: an nft default deny stands while legacy iptables is unreadable.
    tree = _tree(**{"iptables-legacy": {"rc": 1, "stderr": "denied", "text": ""}})
    assert _evaluate(tree, "l3.input-accept-any", {}) == ((), (engine.EVALUATED, ""))
    assert _evaluate(tree, "l3.firewall-none", {}) == ((), (engine.EVALUATED, ""))


@pytest.mark.parametrize("capture", ["debian-13-rsyslog-disabled-dropin.txt", "ubuntu-26.04-rsyslog-disabled-dropin.txt"])
def test_disabled_rsyslog_dropin_does_not_count_as_forwarding(capture):
    text = _tool(capture)

    def state(body):
        return _evaluate(_tree(rsyslog=_source(body)), "logging.no-remote", {})

    # rsyslogd -N1 loaded no remote action from 50-remote.conf.disabled (container check).
    hits, status = state(text)
    assert [item.object_key for item in hits] == ["rsyslog"] and status == (engine.EVALUATED, "")
    # Derived: renamed back to .conf the include loads it (rsyslogd -N1 then loaded the action).
    assert state(text.replace("50-remote.conf.disabled:", "50-remote.conf:")) == ((), (engine.EVALUATED, ""))
    # An include of the directory loads all its files; a subdirectory is not matched by *.conf.
    assert state(text.replace("$IncludeConfig /etc/rsyslog.d/*.conf", "$IncludeConfig /etc/rsyslog.d/")) == (
        (), (engine.EVALUATED, ""))
    assert state(text.replace("50-remote.conf.disabled:", "old/50-remote.conf:"))[0]
    assert state(text.replace("$IncludeConfig /etc/rsyslog.d/*.conf", "$IncludeConfig /srv/rsyslog/*.conf"))[1] == (
        engine.NOT_EVALUATED, "unproven: rsyslog include outside /etc/rsyslog.d")
    # Without file names a remote action cannot be placed; no remote action anywhere stays a finding.
    unnamed = re.sub(r"(?m)^/etc/rsyslog[^:]*:", "", text)
    assert state(unnamed)[1] == (engine.NOT_EVALUATED, "unproven: rsyslog file names")
    assert state(unnamed.replace("*.* @@192.0.2.50:514\n", ""))[0]


def test_rp_filter_uses_the_value_in_effect_on_each_interface():
    captured = _tool("debian-13-rp-filter.txt")

    def state(common, default, **interfaces):
        sysctl = (("net.ipv4.conf.all.rp_filter = 2", "net.ipv4.conf.all.rp_filter = %s" % common),
                  ("net.ipv4.conf.default.rp_filter = 2", "net.ipv4.conf.default.rp_filter = %s" % default))
        text = captured
        for old, new in sysctl:
            text = text.replace(old, new)
        for name, value in interfaces.items():
            text = text.replace("%s.rp_filter = 2" % name, "%s.rp_filter = %s" % (name, value))
        items = _changed(fx.sources(), "sysctl", *sysctl)
        tree = l1_linux.parse(fx.snapshot_text({**items, "rp-filter": _source(text)}))
        return _evaluate(tree, "l3.rp-filter", {})

    # The review case: all 0, default 2, the existing uplink keeps 0 -> its check is off.
    hits, status = state("0", "2", eth0="0")
    assert [(item.object_key, dict(item.evidence)) for item in hits] == [("eth0", {"value": 0})]
    assert status == (engine.EVALUATED, "")
    # all and default 0, but every interface has its own check on: no finding; lo is not reported.
    assert state("0", "0", eth0="1", lo="0") == ((), (engine.EVALUATED, ""))
    # all 1 or 2 applies to every interface; their own values do not matter.
    tree = _tree(**{"rp-filter": {"rc": 1, "stderr": "denied", "text": ""}})
    assert _evaluate(tree, "l3.rp-filter", {}) == ((), (engine.EVALUATED, ""))
    items = _changed(fx.sources(), "sysctl", ("net.ipv4.conf.all.rp_filter = 2", "net.ipv4.conf.all.rp_filter = 0"))
    items["rp-filter"] = {"rc": 1, "stderr": "denied", "text": ""}
    assert _evaluate(l1_linux.parse(fx.snapshot_text(items)), "l3.rp-filter", {})[1] == (
        engine.NOT_EVALUATED, "access-denied: rp-filter")


def test_periodic_apt_switched_off_is_a_finding():
    captured = _tool("debian-13-apt-periodic.txt")
    assert 'APT::Periodic::Unattended-Upgrade "1";' in captured and 'APT::Periodic::Enable "0";' in captured
    hits, status = _evaluate(_tree(**{"apt-config": _source(captured)}), "services.no-auto-updates", {})
    assert [(item.object_key, dict(item.evidence)) for item in hits] == [("periodic", {"state": "disabled"})]
    assert status == (engine.EVALUATED, "")
    enabled = captured.replace('Enable "0"', 'Enable "1"')
    assert _evaluate(_tree(**{"apt-config": _source(enabled)}), "services.no-auto-updates", {}) == (
        (), (engine.EVALUATED, ""))


def test_ntp_servers_accept_address_literals():
    validate_intent({"ntp_servers": ["::1", "2001:DB8::123", "192.0.2.123", "ntp.example.org"]}, PLATFORM)
    for bad in (":", "::g", ":ntp", "-ntp.example.org", "ntp:example"):
        with pytest.raises(PolicyError):
            validate_intent({"ntp_servers": [bad]}, PLATFORM)
    # timesyncd prints the configured text; the same address in another notation is the same server.
    items = _changed(fx.sources(), "timesync",
                     ("SystemNTPServers=192.0.2.123", "SystemNTPServers=2001:db8::123 ::1"),
                     ("ServerName=192.0.2.123", "ServerName=2001:db8::123"),
                     ("ServerAddress=192.0.2.123", "ServerAddress=2001:db8::123"))
    tree = l1_linux.parse(fx.snapshot_text(items))
    assert _evaluate(tree, "time.unexpected-server", {"ntp_servers": ["2001:DB8:0::123", "::1"]}) == (
        (), (engine.EVALUATED, ""))
    hits, _ = _evaluate(tree, "time.unexpected-server", {"ntp_servers": ["::1"]})
    assert [item.object_key for item in hits] == ["2001:db8::123"]


def test_review_fixes_through_the_ssh_collector_and_cli(tmp_path, monkeypatch, capsys):
    items = {**fx.sources(), "sshd": _source(_sshd_lines(_tool("debian-13-sshd-publickey-only.txt"))),
             "iptables-legacy": _source(LEGACY_DENY), "rsyslog": _source(_tool("debian-13-rsyslog-disabled-dropin.txt")),
             "apt-config": _source(_tool("debian-13-apt-periodic.txt"))}
    items = _changed(items, "sysctl", ("net.ipv4.conf.all.rp_filter = 2", "net.ipv4.conf.all.rp_filter = 0"))
    items["rp-filter"] = _source(_tool("debian-13-rp-filter.txt").replace("all.rp_filter = 2", "all.rp_filter = 0")
                                 .replace("eth0.rp_filter = 2", "eth0.rp_filter = 0"))
    host = LinuxHost(items)
    # The live answer of sudo for a program that is not installed (see the stderr cases above).
    host.answers[l1_linux.SOURCES["nft"][0]] = (1, b"", b"sudo: /usr/sbin/nft: command not found\n")
    assert _invoke(tmp_path, host, monkeypatch, policy=fx.merged_intent()) == cli.EXIT_INCOMPLETE
    assert "/usr/sbin/sysctl -a -r '[./]rp_filter$'" in host.commands
    report = json.loads(capsys.readouterr().out)
    assert sorted((item["rule_id"].removeprefix(PLATFORM + "."), item["object_key"]) for item in report["findings"]) == [
        ("l3.rp-filter", "eth0"), ("logging.no-remote", "rsyslog"), ("mgmt.ssh-client-alive", "clientalive"),
        ("services.no-auto-updates", "periodic")]
    assert {rule: state["reason"] for rule, state in report["rule_status"].items()
            if state["status"] == engine.NOT_EVALUATED} == {RULES["mgmt.ssh-listen-scope"].id: "command-unavailable: nft"}


# --- delta review (r3): tool answers in tests/fixtures/linux/live/tools, see PROVENANCE.md ---------

# stat on a missing file in a Czech locale (Debian 13 container, coreutils 9.7); its class is file-missing.
STAT_MISSING_CS = "stat: nelze získat informace o '/var/run/reboot-required' pomocí volání statx(): Adresář nebo soubor neexistuje\n"


# Real `systemctl list-unit-files --type=service,timer` lines (Debian 13 container, systemd 257.13).
UPGRADE_TIMER_LINES = ("apt-daily-upgrade.service                    static   -\n"
                       "unattended-upgrades.service                  enabled  enabled\n"
                       "apt-daily-upgrade.timer                      enabled  enabled\n")


def _rules(tree, *suffixes, intent=None):
    return {suffix: _evaluate(tree, suffix, intent or {}) for suffix in suffixes}


def test_collector_reads_a_translated_host_in_the_c_locale(tmp_path, monkeypatch, capsys):
    english, czech = _tool("debian-13-apt-upgradable-c.txt"), _tool("debian-13-apt-upgradable-cs.txt")
    assert "[aktualizovatelný z: " in czech and "[upgradable from: " in english
    items = {**fx.sources(), "apt-upgradable": _source(english)}
    host = LinuxHost(items)
    # A Czech installation answers apt and stat in Czech unless the command sets LC_ALL=C.
    host.translated[l1_linux.SOURCES["apt-upgradable"][0]] = (0, czech.encode(), b"")
    host.translated[l1_linux.SOURCES["reboot-required"][0]] = (1, b"", STAT_MISSING_CS.encode())
    snapshot, _ = host.collect()
    assert host.c_locale and all(host.c_locale)
    assert all(step.command == LOCALE + l1_linux.SOURCES[step.section][0] for step in collect.SSH_STEPS[PLATFORM])
    tree = snapshot.metadata.tree
    states = _rules(tree, "services.security-updates", "services.reboot-required")
    hits, status = states["services.security-updates"]
    assert [(item.object_key, dict(item.evidence)) for item in hits] == [("security", {"count": 2})]
    assert status == (engine.EVALUATED, "")
    assert states["services.reboot-required"] == ((), (engine.EVALUATED, ""))

    host = LinuxHost(items)
    host.translated[l1_linux.SOURCES["apt-upgradable"][0]] = (0, czech.encode(), b"")
    assert _invoke(tmp_path, host, monkeypatch) == cli.EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert [(item["rule_id"], item["object_key"]) for item in report["findings"]] == [
        (RULES["services.security-updates"].id, "security")]


def test_unrecognized_apt_output_is_not_evaluated():
    # A snapshot imported from a translated host (or a future apt format) proves nothing about updates.
    czech = _tool("debian-13-apt-upgradable-cs.txt")
    tree = l1_linux.parse(fx.snapshot_text({**fx.sources(), "apt-upgradable": _source(czech)}))
    assert _evaluate(tree, "services.security-updates", {}) == (
        (), (engine.NOT_EVALUATED, "unproven: apt-upgradable format"))
    for heading in ("Listing...\n", "Listing... Done\n", ""):
        tree = l1_linux.parse(fx.snapshot_text({**fx.sources(), "apt-upgradable": _source(heading)}))
        assert _evaluate(tree, "services.security-updates", {}) == ((), (engine.EVALUATED, ""))


def test_syslog_receiver_on_port_514_is_not_rsh():
    # Real ss answer: rsyslogd with input(type="imtcp" port="514") (Debian 13, rsyslog 8.2504).
    captured = _tool("debian-13-ss-rsyslog-imtcp.txt")
    assert '0.0.0.0:514 0.0.0.0:* users:(("rsyslogd"' in captured
    items = {**fx.sources(), "listeners": _source(fx.sources()["listeners"]["text"] + captured)}
    snapshot, _ = LinuxHost(items).collect()
    assert _evaluate(snapshot.metadata.tree, "services.cleartext", {}) == ((), (engine.EVALUATED, ""))
    hits, _ = _evaluate(snapshot.metadata.tree, "services.unexpected-listener", {"allowed_listeners": ["tcp/22"]})
    assert "tcp/514" in [item.object_key for item in hits]

    def cleartext(process):
        # Derived from the capture: the same socket held by another process or by none.
        line = "tcp LISTEN 0      25       0.0.0.0:514 0.0.0.0:*" + (' users:(("%s",pid=7,fd=4))' % process if process else "")
        tree = l1_linux.parse(fx.snapshot_text({**fx.sources(), "listeners": _source(line + "\n")}))
        return [(item.object_key, dict(item.evidence)) for item in _evaluate(tree, "services.cleartext", {})[0]]

    assert cleartext("in.rshd") == [("tcp/514", {"service": "rsh"})]
    assert cleartext("inetd") == cleartext("xinetd") == cleartext("systemd") == [("tcp/514", {"service": "rsh"})]
    assert cleartext("") == [("tcp/514", {"service": "rsh"})]
    assert cleartext("syslog-ng") == []


@pytest.mark.parametrize(("state", "expected"), [("enabled", None), ("disabled", "timer-disabled"),
                                                 ("masked", "timer-masked")])
def test_switched_off_upgrade_timer_is_a_finding(state, expected):
    # Real systemctl answers: apt-daily-upgrade.timer enabled, then after `systemctl disable` and `mask`.
    captured = UPGRADE_TIMER_LINES
    assert "apt-daily-upgrade.timer                      enabled  enabled" in captured
    text = captured.replace("timer                      enabled  enabled", "timer                      %-8s enabled" % state)
    snapshot, _ = LinuxHost({**fx.sources(), "unit-files": _source(text)}).collect()
    hits, status = _evaluate(snapshot.metadata.tree, "services.no-auto-updates", {})
    assert [(item.object_key, dict(item.evidence)) for item in hits] == (
        [("timer", {"state": expected})] if expected else [])
    assert status == (engine.EVALUATED, "")


def test_quoted_snmp_values_are_masked_whole():
    # snmpd reads "my secret" as one community (checked against snmpd 5.9.4: the first word alone is refused).
    text = ('rocommunity "public %s1" 127.0.0.1\ncom2sec -Cn ctx name default "a %s2 b"\n'
            "trap2sink 192.0.2.9 'trap %s3' 162\ndefPrivPassphrase %s4 word\nrouser monitor priv\n" % ((CANARY,) * 4))
    redacted = l1_linux.redact("snmpd", text)
    assert CANARY not in redacted
    assert redacted.split("\n")[:5] == [
        "rocommunity NETOPS_REDACTED 127.0.0.1", "com2sec -Cn ctx name default NETOPS_REDACTED",
        "trap2sink 192.0.2.9 NETOPS_REDACTED 162", "defPrivPassphrase NETOPS_REDACTED NETOPS_REDACTED",
        "rouser monitor priv"]


def test_docs_name_every_rule_and_the_registry():
    guide = (DOCS / "linux.md").read_text(encoding="utf-8")
    mapping = (DOCS / "cis-mapping.md").read_text(encoding="utf-8")
    for rule in RULES.values():
        assert "`%s`" % rule.id.removeprefix("linux.") in guide, rule.id
        assert rule.id in mapping, rule.id
    for name, (command, _) in l1_linux.SOURCES.items():
        assert "`%s`" % command in guide, name
    assert "`linux`" in (DOCS / "configuration.md").read_text(encoding="utf-8")
    # The guide states the live reading, the releases of the live captures and what stays synthetic.
    assert "verified by live reading" in guide and "**synthetic**" in guide
    assert "`env LC_ALL=C`" in guide and "\nLC_ALL=C\nexport LC_ALL\n" in RECIPE.search(guide)[1]
    for release in ("Debian 13.7", "Ubuntu 26.04.1", "Ubuntu 24.04.5", "Proxmox VE"):
        assert release in guide, release


RECIPE = re.compile(r"<!-- linux-snapshot-recipe -->\s*```sh\n(.*?)```", re.S)
STUB = """#!{python}
import json, os, shlex, sys
name = os.path.basename(sys.argv[0])
key = " ".join([name] + sys.argv[1:])
answers = json.load(open(os.environ["LINUX_ANSWERS"]))
# A host installed in another language translates a command that runs outside the C locale.
translated = json.load(open(os.environ["LINUX_TRANSLATED"]))
if os.environ.get("LC_ALL") != "C" and key in translated:
    answers = translated
if key in answers:
    rc, stdout, stderr = answers[key]
    sys.stdout.buffer.write(stdout.encode("utf-8", "surrogateescape"))
    sys.stderr.write(stderr)
    sys.exit(rc)
if name == "sudo" and sys.argv[1:2] == ["-n"]:
    os.execvp(sys.argv[2], sys.argv[2:])
os.execv(os.environ["LINUX_REAL_" + name.upper().replace("-", "_")], sys.argv)
"""


def _stub_key(command):
    """The key the stub sees: a program named by its path is run as its base name from the stub directory."""
    words = shlex.split(command)
    return " ".join([os.path.basename(words[0])] + words[1:])


def test_documented_import_recipe_builds_a_redacted_snapshot(tmp_path):
    script = RECIPE.search((DOCS / "linux.md").read_text(encoding="utf-8"))[1]
    for command, _ in l1_linux.SOURCES.values():
        # A program named by its path (/usr/sbin/sysctl) bypasses PATH; the stub replaces it by name.
        if command.startswith("/"):
            assert script.count("|" + command + "\n") == 1, command
            script = script.replace("|" + command + "\n", "|" + _stub_key(command) + "\n")
    items = _canary_sources()
    path = "/etc/rsyslog.conf:"
    items["rsyslog"]["text"] += f"{path}# {CANARY} *\\\n{path}/ {CANARY}\n"
    items["chrony"] = {"rc": 1, "stderr": "denied", "text": ""}
    items["apt-upgradable"] = _source(_tool("debian-13-apt-upgradable-c.txt"))
    translated = {_stub_key(l1_linux.SOURCES["apt-upgradable"][0]): [0, _tool("debian-13-apt-upgradable-cs.txt"), ""]}
    (tmp_path / "translated.json").write_text(json.dumps(translated))
    answers = {_stub_key(command): [items[name]["rc"], items[name]["text"], fx.STDERR_TEXT[items[name]["stderr"]]]
               for name, (command, _) in l1_linux.SOURCES.items() if name in items}
    backup = "/etc/rsyslog.d/50-remote.conf.1234.2026-12-28@10:15:30~"
    wire = _grep_answer(items["rsyslog"]["text"]) + f"{backup}\0# {CANARY}\udcff\n"
    answers[_stub_key(l1_linux.SOURCES["rsyslog"][0])][1] = wire
    items["rsyslog"]["text"] += "//etc/rsyslog.d/50-remote.conf.1234.2026-12-28%4010%3A15%3A30~:#\n"
    # sudo-rs refuses with its own text (live answer, see the stderr cases); the recipe classes it as denied.
    answers[_stub_key(l1_linux.SOURCES["chrony"][0])][2] = "sudo: I'm sorry netops-audit. I'm afraid I can't do that\n"
    (tmp_path / "answers.json").write_text(json.dumps(answers))
    stubs = tmp_path / "bin"
    stubs.mkdir()
    environment = {"PATH": "%s:%s" % (stubs, os.environ.get("PATH", "/usr/bin:/bin")),
                   "LINUX_ANSWERS": str(tmp_path / "answers.json"), "LANG": "C", "TMPDIR": str(tmp_path),
                   "LINUX_TRANSLATED": str(tmp_path / "translated.json")}
    names = {_stub_key(command).split()[0] for command, _ in l1_linux.SOURCES.values()}
    names |= {os.path.basename(fx.command_key(command).split()[2]) for command, _ in l1_linux.SOURCES.values()
              if command.startswith("sudo -n ")}
    for name in sorted(names):
        real = shutil.which(name)
        if real:
            environment["LINUX_REAL_" + name.upper().replace("-", "_")] = real
        stub = stubs / name
        stub.write_text(STUB.format(python=sys.executable))
        stub.chmod(0o755)
    (tmp_path / "recipe.sh").write_text(script)
    result = subprocess.run(["sh", str(tmp_path / "recipe.sh")], capture_output=True, env=environment, timeout=60,
                            cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    text = result.stdout.decode()
    # The file that leaves the host, before the Auditor masks it again on import.
    assert CANARY not in text
    assert "-c NETOPS_REDACTED 192.0.2.9:162" in text and "netops-audit:NETOPS_REDACTED:1001" in text
    assert "### netops-linux chrony rc=1 stderr=denied" in text
    # apt-config: the recipe keeps the lines the collector keeps (APT::Periodic:: and the proxy lines) and masks the
    # proxy userinfo the same way
    assert 'Acquire::http::Proxy "http://NETOPS_REDACTED@proxy.example.org:3128";' in text
    # (the raw block the recipe prints; parse() would mask it again)
    rsyslog = "\n".join(next(body for name, *_, body in l1_linux._sections(text) if name == "rsyslog"))
    assert rsyslog == l1_linux.redact("rsyslog", items["rsyslog"]["text"]).rstrip("\n")
    recipe_apt = "\n".join(next(body for name, *_, body in l1_linux._sections(text) if name == "apt-config"))
    assert recipe_apt.strip("\n") == l1_linux.redact("apt-config", items["apt-config"]["text"]).strip("\n")
    parsed = l1_linux.parse(text)
    reference = l1_linux.parse(fx.snapshot_text(items))
    assert {name: (item.rc, item.stderr) for name, item in parsed.sources.items()} == {
        name: (item.rc, item.stderr) for name, item in reference.sources.items()}
    findings, states = _all(parsed, fx.merged_intent())
    expected = _all(reference, fx.merged_intent())
    assert RULES["services.security-updates"].id in {item.rule_id for item in expected[0]}
    assert [item.as_dict() for item in findings] == [item.as_dict() for item in expected[0]]
    assert states == expected[1]


@pytest.mark.parametrize("found,program", [
    (("cvtsudoers",), "cvtsudoers"), (("cvtsudoers.ws",), "cvtsudoers.ws"),
    (("cvtsudoers", "cvtsudoers.ws"), "cvtsudoers"), ((), None)])
def test_the_sudoers_source_runs_the_installed_program_by_its_path(tmp_path, found, program):
    for name in found:
        (tmp_path / name).write_text("#!/bin/sh\n")
    (tmp_path / "sudo").write_text('#!/bin/sh\nprintf "%s\\n" "$*"\n')
    for path in tmp_path.iterdir():
        path.chmod(0o755)
    command = l1_linux.SOURCES["sudoers"][0]
    # The shell is named by its path: PATH holds only the stand-ins.
    done = subprocess.run(["/bin/sh", "-c", command.replace("sh -c", "/bin/sh -c", 1)], capture_output=True,
                          env={"PATH": str(tmp_path)}, timeout=30)
    if program is not None:
        assert (done.returncode, done.stdout.decode()) == (0, "-n %s/%s -f sudoers /etc/sudoers\n" % (tmp_path, program))
        return
    host = LinuxHost(fx.sources())
    host.answers[command] = (done.returncode, done.stdout, done.stderr)
    snapshot, _ = host.collect()
    assert _evaluate(snapshot.metadata.tree, "aaa.sudo-nopasswd-all", {}) == (
        (), (engine.NOT_EVALUATED, "command-unavailable: sudoers"))


def test_canonical_keeps_the_body_the_collector_keeps():
    # The collector turns each CRLF of a source's output into LF and keeps any other carriage return;
    # canonical() does the same, splitting at the headers with the helper that parse() uses.
    outputs = {"os-release": "ID=debian\nVERSION_ID=12\n", "kernel": "6.1.0\r\r\n6.1.1\r\n", "sshd": "port 22\n"}
    stored = l1_linux.compose(l1_linux.block(name, 0, "none", text.replace("\r\n", "\n"))
                              for name, text in outputs.items())
    assert "6.1.0\r\n6.1.1\n" in stored
    lf = "# netops-linux-snapshot 1\n" + "".join(
        "### netops-linux %s rc=0 stderr=none\n%s" % (name, text.replace("\r", "")) for name, text in outputs.items())
    assert l1_linux.canonical(lf.replace("\n", "\r\n")) == l1_linux.canonical(lf)
    raw = lf.replace("6.1.0\n6.1.1\n", "6.1.0\r\r\n6.1.1\r\n")
    assert l1_linux.canonical(raw) == stored
    assert [s[:4] for s in l1_linux._sections(lf)] == [s[:4] for s in l1_linux._sections(lf.replace("\n", "\r\n"))]
    with pytest.raises(l1_linux.ParseError):
        l1_linux.canonical("# netops-linux-snapshot 1\ngarbage\n")
