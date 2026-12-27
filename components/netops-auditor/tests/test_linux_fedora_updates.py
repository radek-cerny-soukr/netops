"""The three package rules on Fedora: the sources through the real SSH collector, the shell scripts and the rules."""
import json
import os
import subprocess

import pytest

from netops_auditor import cli, engine
from support import linux_fixtures as fx
from test_linux_auditor import LinuxHost, PLATFORM, RULES, _evaluate, _invoke, l1_linux

SECURITY, AUTOMATIC, REBOOT = "services.security-updates", "services.no-auto-updates", "services.reboot-required"
CLEAN = ((), (engine.EVALUATED, ""))
CAPTURES = {version: (fx.FIXTURES / "fedora" / ("fedora-%s-security.json" % version)).read_text(encoding="utf-8")
            for version in ("45", "44")}
FAILED = {"rc": 1, "stderr": "other", "text": ""}
NOW = int(fx.fedora_sources()["clock"]["text"])
SERVICES = "ssh.service enabled enabled\n"


def outcome(suffix, version="45", **changes):
    """(evidence of the only finding or (), state) from a live collection; the stored text gives the same."""
    snapshot, _ = LinuxHost(fx.fedora_sources(version, **changes)).collect()
    findings, state = _evaluate(snapshot.metadata.tree, suffix, {}, snapshot.metadata, live=True)
    again = _evaluate(l1_linux.parse(snapshot.text), suffix, {})
    assert ([item.as_dict() for item in findings], state) == ([item.as_dict() for item in again[0]], again[1])
    assert len(findings) <= 1
    return (dict(findings[0].evidence) if findings else ()), state


def gap(reason):
    return (), (engine.NOT_EVALUATED, reason)


def hit(**evidence):
    return {key: str(value) for key, value in evidence.items()}, (engine.EVALUATED, "")


def found(result):
    evidence, state = result
    return ({key: str(value) for key, value in evidence.items()} if evidence else ()), state


def advisory(name="FEDORA-2026-0000000001", nevra="tar-2:1.35-9.fc45.x86_64", **changes):
    return {"name": name, "type": "security", "severity": "Low", "nevra": nevra, "buildtime": 1, **changes}


# --- collection -----------------------------------------------------------------------------------------------------

def test_fedora_is_read_with_every_source_and_has_no_finding():
    host = LinuxHost(fx.fedora_sources())
    snapshot, _ = host.collect()
    order = list(fx.COMMANDS)
    order.remove("clock")
    order.insert(order.index("dnf-lists") + 1, "clock")
    assert host.commands == [fx.COMMANDS[name] for name in order] and all(host.c_locale)
    assert not any("sudo" in l1_linux.SOURCES[name][0] for name in fx.FEDORA_ONLY)
    for suffix in (SECURITY, AUTOMATIC, REBOOT):
        assert _evaluate(snapshot.metadata.tree, suffix, {}) == CLEAN
    assert l1_linux.canonical(snapshot.text) == snapshot.text


@pytest.mark.parametrize("release", ['ID=rhel\nID_LIKE="fedora"\nVERSION_ID=10.1\n',
                                     'ID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID=10\n'])
def test_only_the_exact_id_is_fedora(release):
    host = LinuxHost(fx.fedora_sources(os_release=release))
    snapshot, _ = host.collect()
    assert not any("dnf" in command for command in host.commands) and "netops-linux dnf-" not in snapshot.text
    # Not even dnf sources in an imported snapshot change the result of another distribution.
    imported = l1_linux.parse(fx.snapshot_text(fx.fedora_sources(os_release=release)))
    for tree in (snapshot.metadata.tree, imported):
        for suffix in (SECURITY, AUTOMATIC, REBOOT):
            assert _evaluate(tree, suffix, {}) == gap("unproven: distribution family")


def test_a_fedora_snapshot_without_the_sources_has_no_finding():
    old = fx.fedora_sources(**{name.replace("-", "_"): None for name in fx.FEDORA_ONLY})
    tree = l1_linux.parse(fx.snapshot_text(old))
    for suffix in (SECURITY, AUTOMATIC, REBOOT):
        findings, (status, reason) = _evaluate(tree, suffix, {})
        assert findings == () and status == engine.NOT_EVALUATED and "dnf-" in reason


# --- security updates -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("version,count", [("45", 119), ("44", 185)])
def test_measured_security_updates(version, count):
    assert found(outcome(SECURITY, version, dnf_security=CAPTURES[version])) == hit(count=count)


def test_two_advisories_of_one_package_count_once():
    rows = [advisory(), advisory("FEDORA-2026-0000000002")]
    assert found(outcome(SECURITY, dnf_security=json.dumps(rows))) == hit(count=1)


@pytest.mark.parametrize("lists,expected", [
    ("%d\n" % (NOW - 7 * 86400), CLEAN),
    ("%d\n" % (NOW - 7 * 86400 - 1), gap("unproven: package lists older than 7 days")),
    ("%d\n%d\n" % (NOW - 90 * 86400, NOW - 60), CLEAN),
    ("", gap("unproven: package list age")), ("yesterday\n", gap("unproven: package list age")),
    ({"rc": 1, "stderr": "file-missing", "text": ""}, gap("file-missing: dnf-lists")),
])
def test_age_of_the_metadata(lists, expected):
    assert outcome(SECURITY, dnf_lists=lists) == expected


@pytest.mark.parametrize("answer,reason", [
    (FAILED, "unproven: dnf-security"), ({"rc": 127, "stderr": "command-missing", "text": ""},
                                          "command-unavailable: dnf-security"),
    *((text, "unproven: dnf-security format") for text in (
        "", "No security updates needed\n", "{}", "null", "[1]", '[{"name": "x"}]', "[", json.dumps([advisory()])[:-1],
        json.dumps([advisory(), advisory(type="bugfix")]), json.dumps([advisory(nevra="")]),
        json.dumps([advisory(nevra=None)]))),
])
def test_an_unproven_list_is_not_clean(answer, reason):
    assert outcome(SECURITY, dnf_security=answer) == gap(reason)


# --- automatic updates ---------------------------------------------------------------------------------------------

def timers(new=None, old=None):
    lines = [("dnf5-automatic.timer", new), ("dnf-automatic.timer", old), ("dnf-makecache.timer", "enabled")]
    return SERVICES + "".join("%s %s disabled\n" % line for line in lines if line[1])


@pytest.mark.parametrize("units,config,expected", [
    (SERVICES, "apply_updates = yes\nread=1\n", gap("unproven: unit-files timers")),
    (timers(), "read=0\n", hit(state="not-installed")),
    (timers(), FAILED, hit(state="not-installed")),
    (timers("enabled", "alias"), "read=0\n", gap("unproven: dnf-automatic")),
    (timers("enabled", "alias"), FAILED, gap("unproven: dnf-automatic")),
    (timers("enabled", "alias"), "", gap("unproven: dnf-automatic")),
    (timers("enabled", "alias"), "apply_updates = yes\n", gap("unproven: dnf-automatic")),
    (timers("disabled", "alias"), FAILED, gap("unproven: dnf-automatic")),
    (timers("disabled", "alias"), "apply_updates = yes\nread=1\n", hit(state="timer-disabled")),
    (timers("alias", "masked"), "apply_updates = yes\nread=1\n", hit(state="timer-masked")),
    (timers("enabled", "alias"), "read=1\n", hit(state="disabled")),
    (timers("enabled", "alias"), "apply_updates = maybe\nread=1\n", gap("unproven: dnf-automatic format")),
    (timers("enabled", "alias"), "apply_updates = yes\napply_updates = no\nread=2\n", hit(state="disabled")),
    (timers("alias", "enabled"), "apply_updates = no\napply_updates=yes\nread=2\n", CLEAN),
    *((timers("enabled"), "apply_updates = %s\nread=1\n" % value, hit(state="disabled"))
      for value in ("no", "false", "0", "off", "No")),
    *((timers("enabled"), "apply_updates = %s\nread=1\n" % value, CLEAN) for value in ("yes", "true", "1", "on", "True")),
])
def test_automatic_updates(units, config, expected):
    assert found(outcome(AUTOMATIC, unit_files=units, dnf_automatic=config)) == expected


def test_missing_unit_files_are_not_a_missing_package():
    assert outcome(AUTOMATIC, unit_files=FAILED) == gap("unproven: unit-files")


# --- the configuration script in a real shell -----------------------------------------------------------------------

DEFAULT, HOST = "usr/share/dnf5/dnf5-plugins/automatic.conf", "etc/dnf/automatic.conf"
MAIL = "MailCanary" + "7Q"


def script(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    command = l1_linux.remote_command("dnf-automatic")
    for top in ("/usr/share/", "/etc/"):
        command = command.replace(" " + top, " %s%s" % (root, top))
    done = subprocess.run(["/bin/sh", "-c", command], capture_output=True, timeout=30,
                          env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    return done.returncode, done.stdout.decode(), done.stderr


@pytest.mark.parametrize("files,text", [
    ({}, "read=0\n"),
    ({DEFAULT: "# apply_updates = yes\n[commands]\napply_updates = no\n[email]\nemail_host = localhost\n"},
     "apply_updates = no\nread=1\n"),
    ({DEFAULT: "[commands]\n", HOST: "[base]\napply_updates = yes\n"}, "read=2\n"),
    # dnf5-automatic(8), Configuration Precedence
    ({HOST + ".d/50-site.conf": "[commands]\napply_updates=5\n", HOST: "[commands]\napply_updates=4\n",
      "etc/dnf/dnf5-plugins/automatic.conf": "[commands]\napply_updates=3\n", HOST + ".d/60-x.rpmsave": "[commands]\n",
      DEFAULT + ".d/10-vendor.conf": "[commands]\napply_updates=2\n", DEFAULT: "[commands]\napply_updates=1\n"},
     "".join("apply_updates=%d\n" % number for number in range(1, 6)) + "read=5\n"),
], ids=["none", "default", "other-section", "precedence"])
def test_the_script_prints_one_key_in_the_order_of_dnf(tmp_path, files, text):
    assert script(tmp_path, files) == (0, text, b"")


def test_an_existing_file_that_cannot_be_read_is_a_failed_read(tmp_path):
    (tmp_path / "etc/dnf").mkdir(parents=True)
    os.symlink(tmp_path / "absent", tmp_path / HOST)
    rc, text, _ = script(tmp_path, {DEFAULT: "[commands]\napply_updates = yes\n"})
    assert rc == 1 and "read=" not in text


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("name", [HOST, HOST + ".d/50-site.conf", HOST + ".d"])
def test_an_unreadable_file_or_directory_is_a_failed_read(tmp_path, name):
    files = {DEFAULT: "[commands]\napply_updates = no\n", HOST: "", HOST + ".d/50-site.conf": ""}
    assert script(tmp_path, files)[0] == 0
    (tmp_path / name).chmod(0)
    try:
        rc, text, _ = script(tmp_path, {})
    finally:
        (tmp_path / name).chmod(0o700)
    assert rc == 1 and "read=" not in text


def test_mail_credentials_stay_on_the_host(tmp_path, monkeypatch, capsys):
    text = "[commands]\napply_updates = no\n[email]\nemail_to = root\napply_updates = %s\nemail_password = %s\n" % (
        MAIL, MAIL)
    rc, printed, _ = script(tmp_path / "host", {HOST: text})
    assert (rc, printed) == (0, "apply_updates = no\nread=1\n")
    host = LinuxHost(fx.fedora_sources(dnf_automatic=printed))
    assert _invoke(tmp_path, host, monkeypatch, policy={}) in (cli.EXIT_OK, cli.EXIT_INCOMPLETE)
    report = capsys.readouterr().out
    assert PLATFORM + "." + AUTOMATIC in {item["rule_id"] for item in json.loads(report)["findings"]}
    assert MAIL not in report and MAIL.encode() not in (tmp_path / "audit.sqlite").read_bytes()
    # A snapshot file made by hand may hold the whole configuration: the parser keeps only the two known lines.
    imported = l1_linux.canonical(fx.snapshot_text(fx.fedora_sources(
        dnf_automatic=text.replace("apply_updates = %s\n" % MAIL, "") + "read=1\n")))
    assert MAIL not in imported and "apply_updates = no\nread=1\n" in imported


# --- reboot --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("answer,expected", [
    (fx.REBOOT_NONE, CLEAN), (fx.REBOOT_PENDING, hit(state="pending")),
    *((text, gap("unproven: dnf needs-restarting")) for text in (
        "", "\nrc=0\n", "\nrc=1\n", "\nrc=127\n", 'Unknown argument "needs-restarting" for command "dnf5".\n\nrc=2\n',
        fx.REBOOT_NONE.replace("rc=0", "rc=1"), fx.REBOOT_PENDING.replace("rc=1", "rc=0"),
        fx.REBOOT_NONE.replace("\nrc=0\n", ""))),
    (FAILED, gap("unproven: dnf-reboot")),
])
def test_reboot(answer, expected):
    assert found(outcome(REBOOT, dnf_reboot=answer)) == expected


@pytest.mark.parametrize("name", ["dnf-security", "dnf-reboot"])
@pytest.mark.parametrize("rc", [0, 1])
def test_the_dnf_commands_leave_nothing_behind(tmp_path, name, rc):
    tools, scratch, home = (tmp_path / part for part in ("bin", "scratch", "home"))
    for path in (tools, scratch, home):
        path.mkdir()
    (tools / "dnf").write_text('#!/bin/sh\nmkdir -p "$XDG_CACHE_HOME" "$XDG_STATE_HOME" && : > "$HOME/used" || exit 9\n'
                               'echo "$*|$LC_ALL"; exit %d\n' % rc)
    (tools / "dnf").chmod(0o755)
    done = subprocess.run(["/bin/sh", "-c", l1_linux.remote_command(name)], capture_output=True, text=True, timeout=30,
                          env={"PATH": "%s:/usr/bin:/bin" % tools, "TMPDIR": str(scratch), "HOME": str(home)})
    assert list(scratch.iterdir()) == list(home.iterdir()) == [] and done.stderr == ""
    arguments = {"dnf-security": "-q --cacheonly updateinfo list --security --json|C\n",
                 "dnf-reboot": "--cacheonly --disablerepo=* needs-restarting -r|C\n\nrc=%d\n" % rc}[name]
    assert (done.stdout, done.returncode) == (arguments, rc if name == "dnf-security" else 0)


def test_the_rules_are_the_existing_ones():
    assert {RULES[suffix].version for suffix in (SECURITY, AUTOMATIC, REBOOT)} == {1}
