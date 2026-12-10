"""config_diff and config_drift in the strict disclosure mode.

Real captures of the configuration platforms (the specs of test_config_backup: ExtremeXOS, IOS, IOS XE, NX-OS, EOS,
Junos, FortiOS with the synthetic FortiGate blocks of the Core port check, FortiADC) go through the real root
``netops.worker.HelperBridge.call`` -> ``Proxy.request`` -> FastMCP ``server.config_read``/``config_backup``/
``config_diff``/``config_drift`` -> ``engine`` -> the platform redactor, snapshot store, configuration archive and
``configuration.compare``; only the physical SSH exec backend is replaced. The changed captures edit one line the
strict view shows and one it hides (DERIVED: the last digit or letter of the line; a capture whose hidden lines
are all anonymized gets one hidden statement inserted, ``strict_diff_support.HIDDEN_LINES``). Backups of the standard
mode are records of 1.0.19 (checked with the 1.0.19 record codec); the records of 1.0.17 (redaction version 1) are
the artefacts 1.0.17 wrote itself (fixtures/fortios_policy_1_0_17).
"""
import calendar
import dataclasses
import hashlib
import json
import time

import pytest

from netops_core import disclosure_strict
from netops_core.platforms import normalize as core_platform
from netops_helper import config_visibility, configuration
from netops_helper.config_indented import EosStreamRedactor, NxosStreamRedactor
from strict_diff_support import (HEADER, HIDDEN_LINES, assert_diff_subset, edited, edits, replaced, side,
                                 with_hidden_line)
from test_config_backup import (CAPTURES, archive_paths, backup, call, capture_specs, drift, restart,  # noqa: F401
                                small_store)
from test_config_backup import env  # noqa: F401
from test_config_fortios_policy_upgrade import FIXTURE as FIXTURE_1_0_17, SCENARIOS, baselines, install  # noqa: F401
from test_config_history_fortios import fortios_spec  # noqa: F401
from test_config_strict import (PLATFORMS, STANDARD, STRICT, _backup_record, _disclosure_file, _in, _meta, _ok,
                                _pages, _sha, _stored, assert_readable_by_1_0_19, fortigate)  # noqa: F401
from test_fortiadc_adc_health import adc_spec  # noqa: F401

STRICT_FIELDS = {"strict_layer", "strict_coverage"}
# Fields that carry or derive from the compared text, or name only the visible change.
TEXT_FIELDS = {"untrusted_device_output", "content_sha256", "total_bytes", "returned_bytes", "next_offset",
               "identical", "findings", "admin_correlation"}
BACKUP_PLATFORMS = [*CAPTURES, "fortios", "juniper_junos_els"]
SECRET_FIELDS = {"secrets_changed", "secret_offset", "next_secret_offset", "secrets_changed_count"}
# DERIVED: an SNMPv3 user with an authentication password, then also with a privacy password, in the same place. The
# standard text masks one and then two values and the strict view hides the line whole, so the strict views are equal.
SNMP_USER = "snmp-server user fixture-user fixture-group v3 auth sha fixture-auth-pass"
HIDDEN_RECORDS = (SNMP_USER, SNMP_USER + " priv aes fixture-priv-pass")


def _diff(env, mode, base, other, **options):
    return _ok(_in(mode, call, env, "config_diff", base_snapshot=base, other_snapshot=other, **options))


def _paged(fetch, limit):
    """The first page and the whole text of a comparison, paged with ``limit``."""
    first = page = fetch(offset=0, limit=limit)
    parts = [page["untrusted_device_output"]]
    while page["next_offset"] is not None:
        page = fetch(offset=page["next_offset"], limit=limit)
        assert page["content_sha256"] == first["content_sha256"]
        parts.append(page["untrusted_device_output"])
    text = "".join(parts)
    assert _sha(text) == first["content_sha256"] and len(text.encode()) == first["total_bytes"]
    return first, text


def _diff_text(env, mode, base, other, limit=48000):
    return _paged(lambda **page: _diff(env, mode, base, other, **page), limit)


def _drift_text(env, mode, limit=48000, **arguments):
    first = _in(mode, drift, env, limit=limit, **arguments)
    pair = {"base_snapshot": first["base_snapshot"], "other_snapshot": first["other_snapshot"]}
    return _paged(lambda offset, limit: first if not offset else _in(mode, drift, env, offset=offset, limit=limit,
                                                                       **pair), limit)


def _assert_strict_result(strict, standard, platform):
    """The strict result is the standard result with the strict fields and its own text."""
    assert not STRICT_FIELDS & set(standard) and "strict_refused" not in strict
    assert strict["strict_layer"] == disclosure_strict.strict_layer() and strict["strict_coverage"] == "allowlist"
    # The hidden records are not compared: no identifiers, pages or count of them.
    assert not SECRET_FIELDS & set(strict)
    assert (set(strict) - STRICT_FIELDS - {"hidden_lines_compared"}
            == set(standard) - SECRET_FIELDS - {"hidden_lines_compared"})
    assert strict["hidden_lines_compared"] is False
    for key in set(standard) - TEXT_FIELDS - SECRET_FIELDS - {"base_capture", "other_capture", "hidden_lines_compared"}:
        assert strict[key] == standard[key], key
    for name in ("base_capture", "other_capture"):
        if name in standard:
            assert "unverified_fields" not in strict[name]
            assert strict[name] == {key: value for key, value in standard[name].items() if key != "unverified_fields"}
    assert strict["platform"] == platform


def _sides(platform, base_text, base_meta, other_text, other_meta):
    return side(platform, base_text, base_meta), side(platform, other_text, other_meta)


@pytest.mark.parametrize("env", PLATFORMS, indirect=True)
def test_strict_diff_compares_the_strict_views_of_both_captures(env, request):
    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")
    raw = env["wire"].config = with_hidden_line(env["platform"], env["wire"].config)
    platform = core_platform(env["platform"])
    base, base_text = _pages(env, STANDARD)
    meta = _meta(_stored(base["snapshot_id"])[0])
    visible, hidden = edits(raw, base_text, platform, meta)
    assert visible is not None
    # The FortiADC spec capture holds only public fields: nothing hidden can change.
    assert (hidden is None) is (env["platform"] == "fortiadc")
    env["wire"].config = edited(raw, visible, hidden)
    other, other_text = _pages(env, STANDARD)
    expected_other = replaced(base_text, visible[0], visible[2])
    if hidden is not None:
        expected_other = replaced(expected_other, hidden[0], hidden[2])
    assert other_text == expected_other
    identities = base["snapshot_id"], other["snapshot_id"]

    standard, standard_diff = _diff_text(env, STANDARD, *identities)
    unchanged = standard_diff
    for _, old, new in filter(None, (visible, hidden)):
        assert f"-{old}\n" in standard_diff and f"+{new}\n" in standard_diff
    strict, strict_diff = _diff_text(env, STRICT, *identities)
    _, old, new = visible
    assert strict_diff == f"{HEADER}-{old}\n+{new}\n"
    assert standard["identical"] is strict["identical"] is False
    _assert_strict_result(strict, standard, env["platform"])
    assert_diff_subset(platform, *_sides(platform, base_text, meta, other_text, meta), strict_diff)
    # Pages of a small limit join to the same text with the same fingerprint.
    first, paged = _diff_text(env, STRICT, *identities, limit=60)
    assert paged == strict_diff and first["content_sha256"] == strict["content_sha256"]
    assert env["spec"]["b_secret"] not in json.dumps([strict, strict_diff])

    # A change in a hidden line only: standard shows it, strict compares equal views.
    env["wire"].config = edited(raw, visible)
    third, _ = _pages(env, STANDARD)
    if hidden is not None:
        standard, standard_diff = _diff_text(env, STANDARD, third["snapshot_id"], other["snapshot_id"])
        assert standard["identical"] is False and standard_diff == f"{HEADER}-{hidden[1]}\n+{hidden[2]}\n"
        strict, strict_diff = _diff_text(env, STRICT, third["snapshot_id"], other["snapshot_id"])
        assert strict["identical"] is True and strict_diff == "" and strict["hidden_lines_compared"] is False
        _assert_strict_result(strict, standard, env["platform"])
    # The same configuration again: identical in both modes.
    env["wire"].config = raw
    again, _ = _pages(env, STANDARD)
    for mode in (STANDARD, STRICT):
        same = _diff(env, mode, base["snapshot_id"], again["snapshot_id"])
        assert same["identical"] is True and same["untrusted_device_output"] == ""
    # The strict views held for the next page do not change the standard diff.
    configuration._DIFFS.clear()
    assert _diff_text(env, STANDARD, *identities)[1] == unchanged


def _with_capture_records(platform, identity, device_text):
    """The stored snapshot with the hidden records (one per masked value) of its capture consumer. The engine keeps
    none for the captures of 1.0.19, so ``secrets_changed`` stays empty there; the comparison still reads the records
    a snapshot carries."""
    redactor = {"arista_eos": EosStreamRedactor, "cisco_nxos": NxosStreamRedactor}[platform]((), "all")
    redactor.feed(device_text[device_text.index("! Command" if platform == "arista_eos" else "!Command"):].encode())
    _, hidden, _ = redactor.finish()
    configuration._SNAPSHOTS[identity] = dataclasses.replace(configuration._SNAPSHOTS[identity], hidden=hidden)
    return len(hidden)


@pytest.mark.parametrize("env", ["arista_eos", "cisco_nxos"], indirect=True)
def test_strict_diff_of_a_changed_hidden_record_names_no_hidden_record(env):
    raw = env["wire"].config
    anchor = HIDDEN_LINES[env["platform"]][0]
    assert ("\n" + raw).count("\n" + anchor + "\n") == 1
    identities, texts, records = [], [], []
    for line in HIDDEN_RECORDS:
        env["wire"].config = ("\n" + raw).replace("\n" + anchor + "\n", "\n" + anchor + "\n" + line + "\n", 1)[1:]
        first, text = _pages(env, STANDARD)
        identities.append(first["snapshot_id"])
        texts.append(text)
        records.append(_with_capture_records(env["platform"], first["snapshot_id"], env["wire"].config))
    assert not any(value in "".join(texts) for value in ("fixture-auth-pass", "fixture-priv-pass"))
    assert records[1] == records[0] + 1
    # The standard diff shows the masked line and names the added hidden record.
    standard = _diff(env, STANDARD, *identities)
    assert standard["identical"] is False and "<REDACTED>" in standard["untrusted_device_output"]
    assert standard["secrets_changed_count"] == 1 and len(standard["secrets_changed"]) == 1
    record = standard["secrets_changed"][0]
    assert record.startswith("record:")
    # The strict views are equal, and the strict diff has no identifier, page or count of hidden records.
    strict = _diff(env, STRICT, *identities)
    assert strict["identical"] is True and strict["untrusted_device_output"] == ""
    assert strict["hidden_lines_compared"] is False and record.removeprefix("record:") not in json.dumps(strict)
    _assert_strict_result(strict, standard, env["platform"])
    # The standard diff is unchanged, from the cache and computed again.
    assert _diff(env, STANDARD, *identities) == standard
    configuration._DIFFS.clear()
    assert _diff(env, STANDARD, *identities) == standard


@pytest.mark.parametrize("env", BACKUP_PLATFORMS, indirect=True)
def test_strict_drift_of_backups_of_1_0_19_and_of_the_strict_mode(env, archive_paths, monkeypatch, request):
    from netops_helper import server

    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")
    authorized = []
    original = server._paged_auth
    monkeypatch.setattr(server, "_paged_auth", lambda *arguments: authorized.append(original(*arguments))
                        or authorized[-1])
    raw = env["wire"].config = with_hidden_line(env["platform"], env["wire"].config)
    platform = core_platform(env["platform"])
    # A backup of the standard mode is the record of 1.0.19.
    first = _in(STANDARD, backup, env)
    first_path, first_record = _backup_record(archive_paths, first["snapshot_id"])
    assert assert_readable_by_1_0_19(authorized[-1], first_path, first["platform"]) == first_record
    assert not _disclosure_file(first_path, first["snapshot_id"]).exists()
    meta = {"firmware": first_record["firmware"], "origin": "backup"}
    visible, hidden = edits(raw, first_record["text"], platform, meta)
    assert visible is not None and hidden is not None
    env["wire"].config = edited(raw, visible, hidden)
    second = _in(STRICT, backup, env)
    second_path, second_record = _backup_record(archive_paths, second["snapshot_id"])
    assert _disclosure_file(second_path, second["snapshot_id"]).exists()
    assert second_record["text"] == replaced(replaced(first_record["text"], visible[0], visible[2]),
                                             hidden[0], hidden[2])
    env["bridge"] = restart(monkeypatch)
    configuration._STRICT_VIEWS.clear()

    standard, standard_diff = _drift_text(env, STANDARD)
    assert (standard["base_snapshot"], standard["other_snapshot"]) == (first["snapshot_id"], second["snapshot_id"])
    for _, old, new in (visible, hidden):
        assert f"-{old}\n" in standard_diff and f"+{new}\n" in standard_diff
    strict, strict_diff = _drift_text(env, STRICT, limit=1000)
    assert strict_diff == f"{HEADER}-{visible[1]}\n+{visible[2]}\n"
    _assert_strict_result(strict, standard, first["platform"])
    assert strict.get("findings") == standard.get("findings")
    assert_diff_subset(platform, *_sides(platform, first_record["text"], meta, second_record["text"], meta),
                       strict_diff)
    # The same pair named explicitly, after another restart, and in the other order.
    env["bridge"] = restart(monkeypatch)
    configuration._STRICT_VIEWS.clear()
    explicit = _in(STRICT, drift, env, base_snapshot=first["snapshot_id"], other_snapshot=second["snapshot_id"])
    assert explicit["untrusted_device_output"] == strict_diff and explicit["strict_layer"] == strict["strict_layer"]
    reverse = _in(STRICT, drift, env, base_snapshot=second["snapshot_id"], other_snapshot=first["snapshot_id"])
    assert reverse["untrusted_device_output"] == f"{HEADER}-{visible[2]}\n+{visible[1]}\n"
    # The same backups compared with config_diff by their snapshot IDs.
    by_id = _diff(env, STRICT, first["snapshot_id"], second["snapshot_id"])
    assert by_id["untrusted_device_output"] == strict_diff and by_id["hidden_lines_compared"] is False
    assert env["spec"]["b_secret"] not in json.dumps([strict, explicit, reverse, by_id])
    # A drift without a comparable pair names the strict layer as well.
    for path in archive_paths[0].glob("*/*.json"):
        if path != first_path:
            path.unlink()
    env["bridge"] = restart(monkeypatch)
    missing = _in(STRICT, drift, env)
    assert missing["error_code"] == "no_comparable_pair" and missing["strict_layer"] == strict["strict_layer"]
    assert "strict_layer" not in _in(STANDARD, drift, env)


@pytest.mark.parametrize("env", ["cisco_ios", "fortios"], indirect=True)
def test_strict_diff_against_a_baseline_approved_in_the_standard_mode(env, tmp_path, monkeypatch, request):
    if env["platform"] == "fortios":
        request.getfixturevalue("fortigate")
    monkeypatch.setenv("NETOPS_CONFIG_BASELINE_DIR", str(tmp_path / "baselines"))
    raw = env["wire"].config = with_hidden_line(env["platform"], env["wire"].config)
    platform = core_platform(env["platform"])
    base, base_text = _pages(env, STANDARD)
    meta = _meta(_stored(base["snapshot_id"])[0])
    approved = _ok(_in(STANDARD, call, env, "config_read", section="all", include_all=True, redaction="full",
                       snapshot_id=base["snapshot_id"], content_sha256=base["content_sha256"], approve_baseline=True))
    assert approved["baseline_approved"] is True
    visible, hidden = edits(raw, base_text, platform, meta)
    env["wire"].config = edited(raw, visible, hidden)
    other, other_text = _pages(env, STANDARD)
    configuration._SNAPSHOTS.pop(base["snapshot_id"])
    configuration._STRICT_VIEWS.clear()
    standard = _diff(env, STANDARD, "baseline", other["snapshot_id"])
    strict = _diff(env, STRICT, "baseline", other["snapshot_id"])
    assert f"-{hidden[1]}\n" in standard["untrusted_device_output"]
    assert strict["untrusted_device_output"] == f"{HEADER}-{visible[1]}\n+{visible[2]}\n"
    assert strict["baseline_snapshot"] == standard["baseline_snapshot"] == base["snapshot_id"]
    _assert_strict_result(strict, standard, env["platform"])
    assert_diff_subset(platform, *_sides(platform, base_text, meta, other_text, meta),
                       strict["untrusted_device_output"])


def _derived_backup(path, identity, text):
    """DERIVED: a second backup record of 1.0.17, one hour later, with another snapshot ID and text (content hash
    updated)."""
    record = json.loads(path.read_bytes())
    approved_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(
        calendar.timegm(time.strptime(record["approved_at"], "%Y-%m-%dT%H:%M:%SZ")) + 3600))
    record.update(snapshot_id=identity, approved_at=approved_at, started_at=approved_at, text=text,
                  content_sha256=hashlib.sha256(text.encode()).hexdigest())
    shape = path.name.split("-", 1)[1]
    target = path.parent / f"{identity}-{shape}"
    target.write_text(json.dumps(record))
    target.chmod(0o600)
    return record


@pytest.mark.parametrize("env", ["fortios"], indirect=True)
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_records_of_1_0_17_compare_in_both_modes(env, archive_paths, baselines, monkeypatch, scenario):
    ids, installed = install(scenario, archive_paths, baselines)
    env["wire"].config += SCENARIOS[scenario]
    env["bridge"] = restart(monkeypatch)
    configuration._STRICT_VIEWS.clear()
    # The ordinary read of 1.0.17 compared with itself from disk: identical in both modes, and the strict view of
    # the record of version 1 is the stored text.
    for mode in (STANDARD, STRICT):
        result = _diff(env, mode, ids["read"], ids["read"])
        assert result["identical"] is True and result["untrusted_device_output"] == ""
        assert result["redaction_version"] == 1
    assert result["strict_layer"] == disclosure_strict.strict_layer() and result["hidden_lines_compared"] is False
    view = configuration._STRICT_VIEWS[ids["read"]]
    read_path = next(path for path in installed if path.name.startswith(ids["read"]))
    stored = json.loads(read_path.read_bytes())["text"]
    assert view.text.page(0, view.text.total)[0] == stored
    # Two backups of 1.0.17 (the second DERIVED from the first with a changed public value) compared by drift.
    backup_path = next(path for path in installed if path.name.startswith(ids["backup"]))
    old_record = json.loads(backup_path.read_bytes())
    assert "    set snmp-index 2\n" in old_record["text"]
    text = old_record["text"].replace("    set snmp-index 2\n", "    set snmp-index 3\n", 1)
    other = "cfg_" + "e" * 32
    _derived_backup(backup_path, other, text)
    env["bridge"] = restart(monkeypatch)
    meta = {"firmware": old_record["firmware"], "origin": "backup"}
    for mode in (STANDARD, STRICT):
        result, diff = _drift_text(env, mode)
        assert (result["base_snapshot"], result["other_snapshot"]) == (ids["backup"], other)
        assert diff == f"{HEADER}-    set snmp-index 2\n+    set snmp-index 3\n"
    assert result["strict_coverage"] == "allowlist" and result["redaction_version"] == 1
    base_side, other_side = _sides("fortios", old_record["text"], meta, text, meta)
    assert_diff_subset("fortios", base_side, other_side, diff)
    if scenario == "tlvs":
        # 1.0.17 hid the two fields with its marker; the strict view keeps the record as stored.
        assert "set 802.1-tlvs <UNVERIFIED:unclassified-field>" in base_side.view
    assert all(path.read_bytes() == data for path, data in installed.items())


@pytest.mark.parametrize("env", ["cisco_ios"], indirect=True)
def test_strict_view_of_a_refused_side_is_named(env, monkeypatch):
    base, _ = _pages(env, STANDARD)
    other, _ = _pages(env, STANDARD)
    real = config_visibility._project

    def refused(platform, text, firmware, origin):
        projection = real(platform, text, firmware, origin)
        return disclosure_strict.Projection(
            "".join(disclosure_strict.marker_line(platform, line) + "\n" for line in text.splitlines()),
            projection.provenance, (), projection.strict_layer, projection.coverage, "stream-incomplete")
    monkeypatch.setattr(config_visibility, "_project", refused)
    configuration._STRICT_VIEWS.clear()
    result = _diff(env, STRICT, base["snapshot_id"], other["snapshot_id"])
    assert result["strict_refused"] == "stream-incomplete" and result["identical"] is True
    assert result["hidden_lines_compared"] is False and result["untrusted_device_output"] == ""
