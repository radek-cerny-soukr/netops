import json
import re
from pathlib import Path

import pytest

from netops_core import failed_login, pseudonym
from netops_core.plugins.ar.identity import ksys as eos
from netops_core.plugins.cs.identity import ksys as cisco
from netops_core.plugins.ft.disclosure import failed_login_fortios
from netops_core.plugins.ju.identity import ksys as junos
from netops_core.plugins.xt.disclosure import failed_login_exos

COMPONENTS = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).with_name("fixtures") / "failed-login-decisions.json"
EXOS_FIXTURES = COMPONENTS / "netops-helper/tests/fixtures/real/exos"
KEY = pseudonym.PseudonymKey(bytes(range(32)), pseudonym.ROOT_FILE_SOURCE)
FAILED_LOGIN = Path(__file__).with_name("fixtures") / "failed-login"
# Inputs of the golden scenarios that are not fixtures: NetOps logins of the target.
NETOPS_LOGINS = {
    "4220-nvram-netops-login": ("USER02",),
    "linux-sshd-key-only-netops-login": ("netops-check",),
    # IOS logs the first 15 characters of the name; the comparison is casefolded.
    "ios-truncated-netops-logins": ("NETOPS-NOUSER-1019", "netops-check"),
    "xe-netops-login": ("netops-check",),
}
# The non-existent account of every captured failed-login fixture (IOS logs its first 15 characters).
MISSING_ACCOUNT = "netops-nouser-1"


def read(relative):
    return (COMPONENTS / relative).read_text(encoding="utf-8")


def scenario_run(scenario, text):
    accounts = ()
    if "accounts_from" in scenario:
        accounts = failed_login.account_names(scenario["platform"], read(scenario["accounts_from"]))
    return failed_login.pseudonymize_failed_logins(
        text, scenario["platform"], pseudonym=KEY.user, known_accounts=accounts,
        netops_logins=NETOPS_LOGINS.get(scenario["id"], ()))


def scenario_result(scenario):
    text = "".join(read(name) for name in scenario["fixtures"])
    return text, scenario_run(scenario, text)


def pattern_of(platform, identifier):
    return {pattern.id: pattern for pattern in failed_login.patterns(platform)}[identifier]


def line_names(platform, text):
    """Every name that a failed or successful login line of ``text`` carries."""
    names = set()
    for line in text.splitlines():
        for pattern in failed_login.patterns(platform):
            found = pattern.regex.search(line)
            if found:
                names.add(found.group("name"))
                break
    return names


def golden_scenarios():
    document = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert document["version"] == 1
    return document["scenarios"]


@pytest.mark.parametrize("scenario", golden_scenarios(), ids=lambda scenario: scenario["id"])
def test_real_fixtures_match_the_golden_decisions(scenario):
    text, result = scenario_result(scenario)
    assert [[item.line, item.pattern, item.decision, item.reason] for item in result.decisions] == scenario["decisions"]
    before, after = text.splitlines(keepends=True), result.text.splitlines(keepends=True)
    assert len(before) == len(after)
    pseudonymized = {line for line, _, decision, _ in scenario["decisions"] if decision == "pseudonym"}
    for number, (old, new) in enumerate(zip(before, after), 1):
        if number not in pseudonymized:
            assert new == old, number
            continue
        pattern = next(item for line, item, _, _ in scenario["decisions"] if line == number)
        name = pattern_of(scenario["platform"], pattern).regex.search(old).group("name")
        # Every place of the line that carries the name (FortiOS: user= and msg) gets the pseudonym.
        assert new == old.replace(name, KEY.user(name))
        assert name not in new and re.search(r"user#[0-9a-f]{8}", new)
    # Idempotent: a second pass leaves the text as it is and processes no pseudonym again.
    again = scenario_run(scenario, result.text)
    assert again.text == result.text
    assert [(item.line, item.reason) for item in again.decisions] == [
        (line, "placeholder" if line in pseudonymized else reason) for line, _, _, reason in scenario["decisions"]]


def test_golden_records_no_account_names():
    # Everything except the fixture paths (a component directory is called netops-admin).
    recorded = json.dumps([{key: value for key, value in scenario.items() if key not in ("fixtures", "accounts_from")}
                           for scenario in golden_scenarios()]) + json.loads(GOLDEN.read_text(encoding="utf-8"))["comment"]
    for scenario in golden_scenarios():
        names = set()
        for name in scenario["fixtures"]:
            names |= line_names(scenario["platform"], read(name))
        assert names
        for name in names - {"******"}:
            assert name not in recorded


def test_decisions_carry_only_reasons_of_the_closed_list():
    for scenario in golden_scenarios():
        _, result = scenario_result(scenario)
        for item in result.decisions:
            assert item.reason in failed_login.REASONS
            assert set(vars(item)) == {"line", "pattern", "decision", "reason"}


def test_names_are_compared_with_casefold():
    text = read("netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32/4220-log-nvram-warning.out")
    result = failed_login.pseudonymize_failed_logins(text, "EXOS", pseudonym=KEY.user,
                                                     known_accounts=("USER01", "User02"))
    assert result.text == text
    assert {item.reason for item in result.decisions} == {"snapshot-account"}


def test_common_names_and_existence_signal_stay_visible(monkeypatch):
    # Derived from the real 4220 line by replacing its account name.
    line = read("netops-helper/tests/fixtures/real/exos/switch-engine_33.7.1.6-patch1-32/4220-log-nvram-warning.out")
    line = line.splitlines(keepends=True)[0]
    common = line.replace("user01", "Admin")
    result = failed_login.pseudonymize_failed_logins(common, "exos", pseudonym=KEY.user)
    assert (result.text, [item.reason for item in result.decisions]) == (common, ["common"])
    signalled = failed_login.LinePattern("derived-exists", "failed", failed_login_exos._EXOS[0].regex,
                                          account_exists=True)
    monkeypatch.setitem(failed_login_exos.LOGIN_PATTERNS, "exos",
                        ((signalled,), failed_login_exos.LOGIN_PATTERNS["exos"][1]))
    result = failed_login.pseudonymize_failed_logins(line, "exos", pseudonym=KEY.user)
    assert (result.text, [item.reason for item in result.decisions]) == (line, ["existing-by-log"])


@pytest.mark.parametrize("name", ["", "-", "N/A", "Unknown", "******", "<redacted>", "user#0123abcd"])
def test_placeholders_stay(name):
    assert failed_login.is_placeholder(name)


def test_platforms_without_a_failed_login_fixture_are_unchanged():
    helper = COMPONENTS / "netops-helper/tests/fixtures"
    samples = {
        "fortiadc": helper / "fortiadc_adc_logs/admin.out",
        "fabric_engine": helper / "real/exos/switch-engine_33.7.1.6-patch1-32/4220-log-nvram-warning.out",
        "no-such-platform": helper / "real/exos/switch-engine_33.7.1.6-patch1-32/4220-log-nvram-warning.out",
    }
    for platform, path in samples.items():
        text = path.read_text(encoding="utf-8")
        result = failed_login.pseudonymize_failed_logins(text, platform, pseudonym=KEY.user)
        assert (result.text, result.decisions) == (text, ()), platform


def test_only_ios_matches_a_15_character_name_by_prefix():
    """IOS cuts the name to 15 characters (prefix match); the IOS XE fixture has the whole name (exact match)."""
    assert pattern_of("cisco_ios", "cisco-sec-login-failed").truncated == cisco.IOS_NAME_LENGTH
    assert pattern_of("cisco_xe", "cisco-sec-login-failed").truncated is None
    # A real line of each fixture, names cut to the length IOS logs; the NetOps login is the whole name.
    for platform, relative in (("cisco_ios", "cisco_ios/show-logging-login.txt"),
                               ("cisco_xe", "cisco_xe/cisco_xe_login.txt")):
        text = (FAILED_LOGIN / relative).read_text(encoding="utf-8")
        line = next(item for item in text.splitlines(keepends=True) if "LOGIN_FAILED" in item)
        name = pattern_of(platform, "cisco-sec-login-failed").regex.search(line).group("name")
        cut = line.replace(name, name[:cisco.IOS_NAME_LENGTH])
        result = failed_login.pseudonymize_failed_logins(
            cut, platform, pseudonym=KEY.user, netops_logins=(name,))
        reasons = [item.reason for item in result.decisions]
        if platform == "cisco_ios":
            assert reasons == ["netops-login"] and result.text == cut
        else:
            assert reasons == ["pseudonym"] and result.text != cut
        # The whole name always matches exactly.
        whole = failed_login.pseudonymize_failed_logins(line, platform, pseudonym=KEY.user, netops_logins=(name,))
        assert [item.reason for item in whole.decisions] == ["netops-login"]


def test_catalog_has_patterns_only_for_platforms_with_a_real_fixture():
    captured = {path.name for path in FAILED_LOGIN.iterdir() if path.is_dir()}
    # vJunos-switch (the captured device) is an ELS platform; both Junos platforms share its lines.
    declared = {platform: rows[0] for module in (failed_login_fortios, failed_login_exos, eos, junos)
                for platform, rows in module.LOGIN_PATTERNS.items()}
    assert set(declared) == {"fortios", "exos", "arista_eos", "juniper_junos", "juniper_junos_els"}
    remaining = failed_login.CATALOG
    assert remaining == {"linux": failed_login._OPENSSH, **{os: row[0] for os, row in cisco.LOGIN_PATTERNS.items()}}
    assert not set(declared) & set(remaining)
    assert set(remaining) | set(declared) == captured | {"exos", "juniper_junos_els"}
    for platform, catalog in {**remaining, **declared}.items():
        assert len({pattern.id for pattern in catalog}) == len(catalog), platform
        assert {pattern.kind for pattern in catalog} <= {"failed", "success"}
        assert any(pattern.kind == "failed" for pattern in catalog), platform


@pytest.mark.parametrize("path", sorted(path for path in FAILED_LOGIN.rglob("*") if path.suffix in (".txt", ".log")),
                         ids=lambda path: path.parent.name + "/" + path.name)
def test_no_line_of_a_captured_fixture_keeps_the_name_of_a_missing_account(path):
    platforms = [path.parent.name] + (["juniper_junos_els"] if path.parent.name == "juniper_junos" else [])
    text = path.read_text(encoding="utf-8")
    assert MISSING_ACCOUNT in text
    for platform in platforms:
        result = failed_login.pseudonymize_failed_logins(text, platform, pseudonym=KEY.user)
        assert MISSING_ACCOUNT not in result.text, platform
        changed = {number for number, (old, new) in enumerate(zip(text.splitlines(), result.text.splitlines(),
                                                                  strict=True), 1) if old != new}
        assert changed == {item.line for item in result.decisions if item.decision == "pseudonym"}
        assert failed_login.pseudonymize_failed_logins(result.text, platform, pseudonym=KEY.user).text == result.text


REAL_HELPER = COMPONENTS / "netops-helper/tests/fixtures/real"
REAL_DIRECTORIES = {
    "arista_eos": ("arista_eos",),
    "cisco_ios": ("cisco_ios",),
    "cisco_xe": ("cisco_xe", "cisco_ios_xe"),
    "cisco_nxos": ("cisco_nxos",),
    "juniper_junos_els": ("juniper_junos_els",),
    "fortios": ("fortios", "fortinet"),
    "linux": ("linux-bond-20261204", "linux-links-routes-20261125", "linux-route-attributes", "linux_history_20261127"),
}


@pytest.mark.parametrize("platform", sorted(REAL_DIRECTORIES))
def test_other_real_fixtures_of_the_platform_stay_unchanged(platform):
    """No line of the other real Helper fixtures is taken for a failed login (no false positive)."""
    files = 0
    successes = set()
    for directory in REAL_DIRECTORIES[platform]:
        for path in sorted((REAL_HELPER / directory).rglob("*")):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            files += 1
            result = failed_login.pseudonymize_failed_logins(text, platform, pseudonym=KEY.user)
            assert (result.text, result.decisions) == (text, ()), path
            successes |= failed_login.successful_logins(platform, text)
    assert files > 0
    if platform in ("cisco_xe", "juniper_junos_els"):
        assert successes  # the read logs of the capture sessions


def test_success_lines_of_the_captured_fixtures():
    expected = {
        ("linux", "linux/sshd-journal.log"): {"ai-login"},
        ("linux", "linux/sshd-journal-password.log"): {"installer"},
        ("arista_eos", "arista_eos/var-log-secure.txt"): {"netops-ro"},
        ("cisco_nxos", "cisco_nxos/nxos-login-excerpt.log"): set(),
        ("cisco_ios", "cisco_ios/show-logging-login.txt"): {"netops-admin", "netops-ro"},
        ("cisco_xe", "cisco_xe/cisco_xe_login.txt"): {"netops-ro"},
        ("juniper_junos", "juniper_junos/messages.log"): {"netops-ro"},
        ("fortios", "fortios/fortios-failed-login.log"): {"netops-test-ro"},
    }
    for (platform, relative), names in expected.items():
        assert failed_login.successful_logins(platform, (FAILED_LOGIN / relative).read_text(encoding="utf-8")) == names


def test_an_existing_account_signalled_on_one_line_stays_visible_on_every_line():
    # Derived from the real EOS capture: its pam_succeed_if line (no existence signal) carries the
    # name of the existing account of the second attempt instead of the missing one.
    lines = (FAILED_LOGIN / "arista_eos/var-log-secure.txt").read_text(encoding="utf-8").splitlines(keepends=True)
    lines[1] = lines[1].replace("netops-nouser-1019", "netops-check")
    text = "".join(lines)
    result = failed_login.pseudonymize_failed_logins(text, "arista_eos", pseudonym=KEY.user)
    assert result.decisions[1] == failed_login.Decision(2, "sshd-pam-succeed-if", "visible", "existing-by-log")
    assert result.text.splitlines(keepends=True)[1] == lines[1]
    assert "netops-nouser-1019" not in result.text


def test_only_management_login_lines_change_in_every_exos_fixture():
    changed = 0
    real = EXOS_FIXTURES.parent
    for path in sorted(real.rglob("*")):
        if not path.is_file() or "exos" not in path.relative_to(real).parts[0]:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        result = failed_login.pseudonymize_failed_logins(text, "exos", pseudonym=KEY.user)
        for old, new in zip(text.splitlines(), result.text.splitlines(), strict=True):
            if old != new:
                changed += 1
                assert re.search(r"<Warn:(?:AAA\.authFail|exsshd\.KeyAuthFail)>", old), path
    assert changed >= 15


def test_successful_logins_of_real_exos_fixtures():
    text = (EXOS_FIXTURES / "x435-8p-4s_33.7.1.6/log_messages.txt").read_text(encoding="utf-8")
    assert failed_login.successful_logins("exos", text) == {"user01"}
    masked = (EXOS_FIXTURES / "exosvm_33.6.1.14/log_messages.txt").read_text(encoding="utf-8")
    assert failed_login.successful_logins("exos", masked) == {"******"}


ADMIN = "netops-admin/tests/fixtures/"
AUDITOR = "netops-auditor/tests/fixtures/"
HELPER = "netops-helper/tests/fixtures/"
ACCOUNTS = [
    ("fortios", ADMIN + "fortios_admin_trusthost/7.6.8/multi-administrators.txt",
     {"noc-operator", "incident-admin", "netops-rw", "rescue-admin", "branch-operator", "netops-check",
      "spare-admin", "audit-reader"}),
    ("fortios", ADMIN + "fortios_admin_trusthost/7.6.8/full.txt", {"fixture-reader"}),
    ("fortios", ADMIN + "fortios_8_0_0.conf", {"admin-example"}),
    ("fortios", AUDITOR + "fortios-taxonomy/ldap-admin-full.conf", {"local-example", "remote-example"}),
    ("cisco_xe", ADMIN + "ios_c45/iolxe/show-running-config__exec.txt", {"netops-admin", "netops-ro"}),
    ("cisco_ios", ADMIN + "ios_c45/iosv/show-running-config__exec.txt", {"netops-admin", "netops-ro"}),
    ("cisco_nxos", ADMIN + "nxos_9_3_12/show-running-config__baseline.txt", {"admin", "user01", "user02"}),
    ("cisco_nxos", AUDITOR + "cisco-nxos-taxonomy/nexus9000v-9.3.12/show-running-config.txt",
     {"admin", "example-admin", "example-ro"}),
    ("arista_eos", ADMIN + "eos_4_36_1F/show-running-config__baseline.txt", {"admin", "netops-admin", "netops-ro"}),
    ("juniper_junos_els", HELPER + "real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_display_set_admin.out",
     {"user01", "user02"}),
    ("juniper_junos_els", HELPER + "real/juniper_junos_els/junos_config_vjunosswitch_26.2R1.7/config_hierarchical_admin.out",
     {"user01", "user02"}),
    ("juniper_junos", ADMIN + "junos_junos_config/config_hierarchical_admin.out", {"user01", "user02"}),
    ("exos", AUDITOR + "exos-switch-engine/4220-12P-4X__show-configuration.conf", {"user01", "user02", "user03", "user04"}),
    ("exos", HELPER + "real/exos/switch-config-20261118/vm-running.out", {"fixture-user"}),
]


@pytest.mark.parametrize(("platform", "relative", "expected"), ACCOUNTS, ids=[item[1].rsplit("/", 2)[-2] + "/" + item[1].rsplit("/", 1)[-1] for item in ACCOUNTS])
def test_account_names_of_real_configurations(platform, relative, expected):
    assert failed_login.account_names(platform, read(relative)) == expected


def test_account_names_skip_nested_fortios_tables_and_unknown_platforms():
    text = read(ADMIN + "fortios_admin_trusthost/7.6.8/full.txt")
    # Derived: a nested table inside the administrator entry, as in a full configuration.
    nested = text.replace('    edit "fixture-reader"\n',
                          '    edit "fixture-reader"\n        config gui-dashboard\n            edit 1\n            next\n        end\n', 1)
    assert "config gui-dashboard" in nested
    assert failed_login.account_names("fortios", nested) == {"fixture-reader"}
    assert failed_login.account_names("fabric_engine", read(AUDITOR + "fabric-engine/running-verbose.conf")) == frozenset()
    assert failed_login.account_names("no-such-platform", text) == frozenset()
