"""Package list freshness, automatic update timers and DNF advisories in Linux snapshots."""
import json

import pytest

from netops_auditor import cli, engine, platforms, state
from netops_auditor.store import Store
from support import linux_fixtures as fx
from test_linux_auditor import LinuxHost, UPGRADE_TIMER_LINES, _evaluate, l1_linux

NOW = 1800000000
SECURITY = "services.security-updates"
AUTOMATIC = "services.no-auto-updates"
CLEAN = ([], (engine.EVALUATED, ""))
ADVISORY = {"name": "FEDORA-2026-0000000001", "type": "security", "severity": "High", "nevra": "p-1-1.x86_64"}


def outcome(distribution, rule, **sources):
    data = {"os-release": "ID=" + distribution, "sshd": "port 22", **sources}
    text = l1_linux.compose(l1_linux.block(key, 0, "none", value) for key, value in data.items())
    findings, status = _evaluate(l1_linux.parse(text), rule, {})
    return [(item.object_key, dict(item.evidence)) for item in findings], status


def gap(reason):
    return [], (engine.NOT_EVALUATED, "unproven: " + reason)


def hit(key, **evidence):
    return [(key, evidence)], (engine.EVALUATED, "")


def updates(distribution, timestamps, clock=NOW, rows=()):
    if distribution == "fedora":
        sources = {"dnf-lists": timestamps, "dnf-security": json.dumps(rows)}
    else:
        sources = {"apt-lists": timestamps, "apt-upgradable": "Listing..."}
    return outcome(distribution, SECURITY, clock=str(clock), **sources)


@pytest.mark.parametrize("distribution", ["debian", "fedora"])
@pytest.mark.parametrize("age,expected", [
    (-1, gap("package list age")), (0, CLEAN), (604800, CLEAN),
    (604801, gap("package lists older than 7 days")),
])
def test_age_boundaries(distribution, age, expected):
    assert updates(distribution, str(NOW - age)) == expected


@pytest.mark.parametrize("distribution", ["debian", "fedora"])
def test_age_after_clock_correction(distribution):
    timestamp = NOW + 31536000
    assert updates(distribution, str(timestamp)) == gap("package list age")
    assert updates(distribution, str(timestamp), clock=timestamp) == CLEAN


@pytest.mark.parametrize("distribution", ["debian", "fedora"])
@pytest.mark.parametrize("lists,clock", [
    ("", NOW), ("invalid", NOW), (str(NOW), ""), (f"{NOW}\ninvalid", NOW),
])
def test_age_missing_or_invalid(distribution, lists, clock):
    assert updates(distribution, lists, clock) == gap("package list age")


def test_age_apt_stat_has_only_one_directory():
    assert updates("debian", f"{NOW}\n{NOW + 1}") == gap("package list age")


@pytest.mark.parametrize("ages,expected", [
    ((0, -1), gap("package list age")), ((-1, 0), gap("package list age")),
    ((604801, 604800), CLEAN), ((604802, 604801), gap("package lists older than 7 days")),
])
def test_age_of_newest_dnf_metadata(ages, expected):
    assert updates("fedora", "\n".join(str(NOW - age) for age in ages)) == expected


def automatic(distribution, *timers):
    units = ["unattended-upgrades.service enabled enabled", *timers]
    config = ({"dnf-automatic": "apply_updates = yes\nread=1"} if distribution == "fedora" else
              {"apt-config": 'APT::Periodic::Unattended-Upgrade "1";'})
    return outcome(distribution, AUTOMATIC, **{"unit-files": "\n".join(units), **config})


TIMERS = [("debian", "apt-daily-upgrade.timer"), ("fedora", "dnf5-automatic.timer")]
UNPROVEN = gap("unit-files timers")


@pytest.mark.parametrize("distribution,timer", TIMERS)
@pytest.mark.parametrize("columns,expected", [
    ("", UNPROVEN), ("alias -", UNPROVEN), ("unknown enabled", UNPROVEN), ("enabled disabled", CLEAN),
    ("disabled enabled", hit("timer", state="timer-disabled")),
    ("masked enabled", hit("timer", state="timer-masked")),
    ("masked-runtime enabled", hit("timer", state="timer-masked-runtime")),
])
def test_timer_state(distribution, timer, columns, expected):
    assert automatic(distribution, timer + " " + columns) == expected


def test_timer_absent_from_snapshot():
    # Older snapshots only listed services. Another timer proves that timers were collected.
    assert automatic("debian") == UNPROVEN
    assert automatic("debian", "fstrim.timer enabled enabled") == hit("timer", state="not-installed")
    assert automatic("fedora") == UNPROVEN
    assert automatic("fedora", "dnf-makecache.timer enabled") == hit("dnf-automatic", state="not-installed")


@pytest.mark.parametrize("distribution,timer", TIMERS)
@pytest.mark.parametrize("other", ["", "disabled", "masked-runtime", "unknown", "alias"])
def test_timer_conflicting_rows(distribution, timer, other):
    rows = (timer + " enabled", timer + " " + other)
    assert automatic(distribution, *rows) == UNPROVEN
    assert automatic(distribution, *reversed(rows)) == UNPROVEN


@pytest.mark.parametrize("first,second,expected", [
    ("enabled", "alias", CLEAN), ("alias", "disabled", hit("timer", state="timer-disabled")),
    ("masked", "alias", hit("timer", state="timer-masked")),
    ("alias", "masked-runtime", hit("timer", state="timer-masked-runtime")),
    ("alias", "alias", UNPROVEN), ("alias", "", UNPROVEN), ("enabled", "", UNPROVEN),
    ("enabled", "disabled", UNPROVEN), ("masked", "disabled", UNPROVEN), ("unknown", "enabled", UNPROVEN),
])
def test_timer_dnf_names_in_either_order(first, second, expected):
    rows = ("dnf5-automatic.timer " + first, "dnf-automatic.timer " + second)
    assert automatic("fedora", *rows) == expected
    assert automatic("fedora", *reversed(rows)) == expected


@pytest.mark.parametrize("field", ADVISORY)
@pytest.mark.parametrize("value", ["", "   ", "\t", None])
def test_advisory_requires_nonblank_fields_even_beside_a_valid_row(field, value):
    bad = dict(ADVISORY)
    if value is None:
        del bad[field]
    else:
        bad[field] = value
    assert updates("fedora", str(NOW), rows=[ADVISORY, bad]) == gap("dnf-security format")


def test_advisory_type_is_exact():
    assert updates("fedora", str(NOW), rows=[dict(ADVISORY, type=" security ")]) == gap("dnf-security format")


@pytest.mark.parametrize("rows,expected", [
    ([], CLEAN),
    ([ADVISORY, dict(ADVISORY, name="FEDORA-2026-0000000002")], hit("security", count=1)),
    ([ADVISORY, dict(ADVISORY, nevra="p-2-1.x86_64")], hit("security", count=2)),
    ([ADVISORY, dict(ADVISORY, nevra=" " + ADVISORY["nevra"])], hit("security", count=2)),
])
def test_advisory_count_uses_distinct_original_nevras(rows, expected):
    assert updates("fedora", str(NOW), rows=rows) == expected


def _check_collected(items, expected, host_class=LinuxHost):
    snapshot, _ = host_class(items).collect()
    tree = l1_linux.parse(snapshot.text)
    rules = engine.load_catalog("linux")
    context = platforms.AuditContext(fx.merged_intent(), None, False)
    findings, states = engine.evaluate(tree, "tenant", "host", rules, context=context)
    statuses = cli._rule_status("linux", rules, states, None, context)
    with Store(":memory:") as db:
        run = db.record_run("tenant", "host", "0" * 64, "file", "linux", findings, rule_status=statuses)
        saved = db.findings_for_run("tenant", run)
        statuses = db.rule_status_for_run("tenant", run)
    report = state.coverage(saved, statuses)
    rule = "linux." + AUTOMATIC
    hits, (status, reason) = expected
    assert statuses[rule]["status"] == status
    if reason:
        assert statuses[rule]["reason"] == reason
    assert [(f["rule_id"], f["object_key"], f["evidence"]) for f in saved] == [
        (rule, key, evidence) for key, evidence in hits]
    gaps = int(status == engine.NOT_EVALUATED)
    assert report["outcomes"] == {"pass": 28 - len(hits) - gaps, "fail": len(hits),
                                  "not_evaluated": gaps, "not_applicable": 0}
    assert report["score"] == (96.43 if hits else 100.0)


@pytest.mark.parametrize("identity", [*fx.IDENTITIES, "raspbian"])
def test_collected_apt_timer(identity):
    items = fx.sources(identity=identity if identity != "raspbian" else fx.DEFAULT_IDENTITY)
    if identity == "raspbian":
        items["os-release"]["text"] = "ID=raspbian\nID_LIKE=debian\nVERSION_ID=12\n"
    items["unit-files"]["text"] = UPGRADE_TIMER_LINES
    _check_collected(items, CLEAN)


@pytest.mark.parametrize("units,expected", [
    ("unattended-upgrades.service enabled enabled", UNPROVEN),
    ("unattended-upgrades.service\napt-daily-upgrade.timer enabled enabled", gap("unattended-upgrades.service")),
    ("unattended-upgrades.service enabled enabled\nfstrim.timer enabled enabled",
     hit("timer", state="not-installed")),
    ("unattended-upgrades.service masked-runtime enabled\napt-daily-upgrade.timer enabled enabled",
     hit("unattended-upgrade", state="not-installed")),
])
def test_collected_apt_evidence(units, expected):
    items = fx.sources(identity="debian-13.7")
    items["unit-files"]["text"] = units
    _check_collected(items, expected)


def test_fedora_metadata_refresh_during_collection():
    class RefreshingHost(LinuxHost):
        def run(self, command, **kwargs):
            if command[-1] == l1_linux.remote_command("dnf-security"):
                self.answers[fx.COMMANDS["clock"]] = (0, str(NOW).encode(), b"")
            return super().run(command, **kwargs)

    items = fx.fedora_sources(clock=str(NOW - 1), dnf_lists=str(NOW))
    _check_collected(items, CLEAN, host_class=RefreshingHost)
