"""Linux time rules on synthetic snapshots, including the persisted audit score."""

import pytest

from netops_auditor import cli, engine, platforms, state
from netops_auditor.plugin_host import lx_layer
from netops_auditor.store import Store
from support import linux_fixtures as fx

SOURCE = "linux.time.no-ntp-source"
SERVER = "linux.time.unexpected-server"
SYNC = "linux.time.not-synchronized"
IP = "192.0.2.123"
OTHER = "203.0.113.17"
NAME = "ntp.example.org"


def _audit(items, allowed):
    items["unit-files"]["text"] += "apt-daily-upgrade.timer enabled enabled\n"
    tree = lx_layer("audit.l1_linux").parse(fx.snapshot_text(items))
    rules = engine.load_catalog("linux")
    context = platforms.AuditContext({**fx.merged_intent(), "ntp_servers": allowed}, None, False)
    findings, states = engine.evaluate(tree, "tenant", "host", rules, context=context)
    statuses = cli._rule_status("linux", rules, states, None, context)
    with Store(":memory:") as db:
        run = db.record_run("tenant", "host", "0" * 64, "file", "linux", findings, rule_status=statuses)
        saved = db.findings_for_run("tenant", run)
        statuses = db.rule_status_for_run("tenant", run)
    return saved, statuses, state.coverage(saved, statuses)


def _timesync(system="", link="", runtime="", fallback="", name="", address=""):
    return (f"SystemNTPServers={system}\nLinkNTPServers={link}\nRuntimeNTPServers={runtime}\n"
            f"FallbackNTPServers={fallback}\nServerName={name}\nServerAddress={address}\n")


def _check(text, allowed, *, missing=False, unexpected=(), unresolved=False):
    items = fx.sources()
    items["timesync"]["text"] = text
    saved, statuses, report = _audit(items, allowed)
    failures = int(missing) + bool(unexpected)
    assert report["outcomes"] == {"pass": 28 - failures - unresolved, "fail": failures,
                                  "not_evaluated": int(unresolved), "not_applicable": 0}
    assert report["score"] == (96.43 if failures else 100.0)
    assert report["complete"] == (not unresolved)
    assert statuses[SOURCE]["status"] == engine.EVALUATED
    assert statuses[SERVER]["status"] == (engine.NOT_EVALUATED if unresolved else engine.EVALUATED)
    if unresolved:
        assert statuses[SERVER]["reason"] == "unproven: timesyncd name and address comparison"
    expected = [(SERVER, server, "unexpected-server") for server in unexpected]
    if missing:
        expected.append((SOURCE, "timesyncd", "no-source"))
    assert sorted((f["rule_id"], f["object_key"], f["evidence"]["state"]) for f in saved) == sorted(expected)


@pytest.mark.parametrize("fields,unexpected", [
    (dict(system=IP, runtime=IP, name=IP, address=IP), ()),
    (dict(system=IP, runtime=OTHER, name=OTHER, address=OTHER), (OTHER,)),
    (dict(system=OTHER, runtime=OTHER, name=OTHER, address=OTHER), (OTHER,)),
    (dict(runtime=IP, name=IP, address=IP), ()),
    (dict(runtime=IP, fallback=OTHER), ()),
    (dict(system=IP, runtime=OTHER), (OTHER,)),
    (dict(link=IP, fallback=OTHER), ()),
    (dict(system=IP, link=OTHER), (OTHER,)),
    (dict(system=OTHER, link=IP, runtime=IP), (OTHER,)),
    (dict(fallback=IP), ()),
    (dict(fallback=OTHER), (OTHER,)),
    (dict(system=IP, fallback=OTHER), ()),
    (dict(system=IP, fallback=OTHER + " 198.51.100.9", name=OTHER, address=OTHER), (OTHER,)),
    (dict(system=IP, name=OTHER), (OTHER,)),
    (dict(system=IP, address=OTHER), (OTHER,)),
    (dict(system=IP, name=IP, address=OTHER), (OTHER,)),
], ids=["allowed", "active-runtime", "active-system", "runtime-only", "runtime-over-fallback",
        "runtime-unselected", "link-only", "link-unselected", "system-unselected", "fallback-only",
        "unexpected-fallback", "inactive-fallback", "selected-fallback", "selected-name",
        "selected-address", "different-literal"])
def test_timesyncd_sources(fields, unexpected):
    _check(_timesync(**fields), [IP], unexpected=unexpected)


def test_timesyncd_no_configured_source():
    _check(_timesync(), [IP], missing=True)


def test_timesyncd_address_literals_with_matching_selection():
    text = ("SystemNTPServers=2001:db8::123 2001:db8::2\nFallbackNTPServers=\n"
            "ServerName=2001:db8::123\nServerAddress=2001:db8::123\n")
    _check(text, ["2001:DB8:0::123", "2001:db8::2"])
    _check(text, ["2001:db8::2"], unexpected=("2001:db8::123",))


@pytest.mark.parametrize("fields,allowed,unexpected,unresolved", [
    (dict(system=NAME, name=NAME.upper(), address=IP), [NAME], (), False),
    (dict(system=NAME, name=NAME, address=IP), [IP], (), False),
    (dict(system=NAME, name=NAME, address=IP), [OTHER], (NAME,), False),
    (dict(system=NAME, name="other.example.org", address=OTHER), [NAME], ("other.example.org",), False),
    (dict(system=NAME, address=IP), [NAME], (), True),
    (dict(system=NAME), [IP], (), True),
    (dict(system=IP, name=NAME), [IP], (), True),
    (dict(system=NAME, runtime=OTHER), [IP], (OTHER,), False),
    (dict(system="2001:db8::1", address="2001:db8:0::1"), ["2001:DB8::1"], (), False),
    (dict(system="2001:db8::1", address="2001:db8:0::1"), [IP], ("2001:db8::1",), False),
], ids=["allowed-name", "resolved-to-allowed-ip", "resolved-to-other-ip", "selected-other-name",
        "unknown-address", "unknown-name", "selected-unresolved", "known-violation", "ipv6", "ipv6-once"])
def test_timesyncd_identity(fields, allowed, unexpected, unresolved):
    _check(_timesync(**fields), allowed, unexpected=unexpected, unresolved=unresolved)


HEADER = "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n" + "=" * 79 + "\n"
GOOD = f"^* {IP} 2 6 377 20 +1us[+1us] +/- 20ms"
GPS = "#* GPS0 0 4 377 5 +1us[+1us] +/- 10us"
PEER = f"=+ {OTHER} 3 6 377 2m -12us[  -13us] +/-   10ms"
IPV6 = "^? 2001:db8::123 0 6 0 - +0ns[   +0ns] +/-    0ns"


def _check_chrony(text, synchronized, *, missing=False, unexpected=(), damaged=False):
    items = fx.sources("time.no-ntp-source", "negative")
    items["chrony"]["text"] = text
    items["timedatectl"]["text"] = f"NTPSynchronized={synchronized}\n"
    saved, statuses, report = _audit(items, [IP, "2001:DB8:0::123"])
    expected = [(SERVER, server, "unexpected-server") for server in unexpected]
    if missing:
        expected.append((SOURCE, "chrony", "no-source"))
    if synchronized == "no":
        expected.append((SYNC, "clock", "not-synchronized"))
    assert sorted((f["rule_id"], f["object_key"], f["evidence"]["state"]) for f in saved) == sorted(expected)
    assert statuses[SYNC]["status"] == engine.EVALUATED
    for rule in (SOURCE, SERVER):
        assert statuses[rule]["status"] == (engine.NOT_EVALUATED if damaged else engine.EVALUATED)
        if damaged:
            assert statuses[rule]["reason"] == "unproven: chronyc sources"
    evaluated = 26 if damaged else 28
    failures = len({rule for rule, _, _ in expected})
    assert report["complete"] == (not damaged)
    assert report["outcomes"] == {"pass": evaluated - failures, "fail": failures,
                                  "not_evaluated": 28 - evaluated, "not_applicable": 0}
    assert report["score"] == round(100 * (evaluated - failures) / evaluated, 2)


@pytest.mark.parametrize("synchronized", ["yes", "no"])
@pytest.mark.parametrize("rows,unexpected", [
    ("", ()),
    (GOOD, ()),
    (IPV6, ()),
    (IPV6.replace("::123", "::2"), ("2001:db8::2",)),
    (GPS, ()),
    ("#? PPS0 0 -2 0 - +0ns[   +0ns] +/-    0ns", ()),
    (GPS + "\n" + GOOD.replace("^*", "^-"), ()),
    (GPS + "\n" + PEER, (OTHER,)),
    (GOOD + "\n" + PEER, (OTHER,)),
], ids=["empty", "server", "ipv6", "other-ipv6", "gps", "unselected-clock", "gps-allowed",
        "gps-unexpected-peer", "server-unexpected-peer"])
def test_chrony_sources(rows, unexpected, synchronized):
    _check_chrony(HEADER + rows, synchronized, missing=not rows, unexpected=unexpected)


@pytest.mark.parametrize("synchronized", ["yes", "no"])
@pytest.mark.parametrize("text", [
    GOOD,
    "warning\n" + HEADER + GOOD,
    HEADER.replace("Last sample", "warning") + GOOD,
    HEADER.splitlines()[0] + "\n" + GOOD,
    HEADER.replace("=" * 79, "==="),
    HEADER + "^* 192.0.",
    HEADER + GOOD.replace(IP, "192.0."),
    HEADER + PEER.replace(OTHER, NAME),
    HEADER + IPV6.replace("::123", ":::123"),
    HEADER + GOOD + "\n^?",
    HEADER + GOOD + "\n" + PEER.replace("377", "389"),
    HEADER + GPS + "\n" + PEER.removesuffix("ms"),
    HEADER + PEER + "\n" + GPS.replace("+1us]", "+1us"),
    HEADER + GOOD + "\n" + GPS.replace("#*", "#!"),
    HEADER + GOOD + " extra",
    HEADER + GPS + "\nwarning",
], ids=["no-header", "preamble", "wrong-columns", "no-divider", "short-divider", "fragment",
        "invalid-address", "named-peer", "bad-ipv6", "second-fragment", "reach", "truncated-error",
        "broken-clock-sample", "bad-state", "extra-field", "trailing-warning"])
def test_chrony_damaged_table(text, synchronized):
    _check_chrony(text, synchronized, damaged=True)


@pytest.mark.parametrize("other,unresolved", [
    ("ntp-b.example.org", True), ("192.0.2.3", True), ("192.0.2.2", False),
])
def test_mixed_allowlist(other, unresolved):
    text = _timesync(system="ntp-a.example.org " + other, name="ntp-a.example.org", address="192.0.2.1")
    _check(text, ["ntp-a.example.org", "192.0.2.2"], unresolved=unresolved)


def test_mixed_allowlist_known_violation():
    text = _timesync(system=NAME, name="other.example.org", address=OTHER)
    _check(text, ["ntp-a.example.org", IP], unexpected=("other.example.org",))


LARGE = "^? 192.0.2.123  2  6  377  20  +12.3s[ +12.3s] +/-   20ms"


def test_chrony_decimal_seconds():
    _check_chrony(HEADER + LARGE, "yes")


@pytest.mark.parametrize("sample", ["12.3s", "1000s", "1667m", "1667h", "4167d", "274y"])
def test_chrony_large_offsets(sample):
    row = LARGE.replace("+12.3s", "-" + sample).replace("20ms", sample)
    _check_chrony(HEADER + row + "\n" + PEER, "yes", unexpected=(OTHER,))


@pytest.mark.parametrize("sample", ["12.34s", "12.3ms", "1.5h", "1w", "1."])
def test_chrony_invalid_offset(sample):
    _check_chrony(HEADER + LARGE.replace("12.3s", sample), "yes", damaged=True)


@pytest.mark.parametrize("count,rows,damaged", [(1, GOOD, False), (0, "", False), (2, GOOD, True)])
def test_chrony_source_count(count, rows, damaged):
    _check_chrony(f"210 Number of sources = {count}\n" + HEADER + rows, "yes",
                  missing=not rows, damaged=damaged)
