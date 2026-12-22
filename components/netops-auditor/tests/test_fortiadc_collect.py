"""Live FortiADC collection through the actual Core session and a fake OpenSSH terminal (U1a).

Inputs: real captures (fixtures/fortiadc-collect/PROVENANCE.md) and variants derived from them.
"""
import base64
import hashlib
import json
import re
import ssl
import sqlite3
from contextlib import closing
from dataclasses import replace
from functools import partial

import pytest

from netops_core import transport_rest

from netops_core.session import fortinet_session

import fortiadc_fake as fake
from netops_auditor import cli, collect, platforms
from support.fortinet import fortiadc_audit

STATUS = fake.status_body()
EXPORT = fake.with_account(fake.export_text())


def answers(status=STATUS, export=EXPORT):
    return {"get system status": status, "show full-configuration": export}


def run_collect(tmp_path, capsys, *, extra=(), **inputs):
    inv, vault = fake.write_inputs(tmp_path, **inputs)
    database = tmp_path / "audit.sqlite"
    code = cli.main(["collect", "--inventory", str(inv), "--vault", str(vault), "--device", "adc-a",
                     "--tenant", "t1", "--store", str(database), "--json", *extra])
    out, err = capsys.readouterr()
    runs = events = []
    if database.exists():
        with closing(sqlite3.connect(database)) as connection:
            runs = connection.execute("SELECT rules_version FROM runs").fetchall()
            events = connection.execute("SELECT request, outcome, response_sha256, response_bytes FROM channel_events "
                                        "ORDER BY id").fetchall()
    return code, out, err, runs, events


def test_collect_reads_identity_then_export_in_one_session(tmp_path, monkeypatch, capsys):
    log = fake.install(tmp_path, monkeypatch, answers())
    code, out, err, runs, events = run_collect(tmp_path, capsys)
    report = json.loads(out)
    assert fake.commands(log) == ["get system status", "show full-configuration"]
    assert open(log).read().count("ssh\n") == 1
    # netops-audit has an access profile: FortiADC filters system admin rows, the rule stays an action gap.
    assert code == cli.EXIT_INCOMPLETE
    assert "warnings" not in report
    status = report["rule_status"]
    assert status["fortiadc.mgmt.trusted-hosts-open"] == {
        "status": "not-evaluated", "reason": "visibility:admin-rows-unverified", "required": True}
    assert status["fortiadc.lb.pool-no-health-check"]["status"] == "evaluated"
    assert status["fortiadc.tls.factory-certificate"]["reason"].startswith("factory-provenance-unproven")
    digest = hashlib.sha256(EXPORT.encode()).hexdigest()
    assert report["snapshot_sha256"] == report["collection"]["snapshot_sha256"] == digest
    assert [row[:2] for row in events] == [
        ("netops-audit@%s get system status" % fake.HOST, "ok"),
        ("netops-audit@%s show full-configuration" % fake.HOST, "ok")]
    assert events[1][2:] == (digest, len(EXPORT.encode()))
    assert len(runs) == 1


def test_rules_version_and_context_digest_equal_those_of_run(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers())
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    config = tmp_path / "export.conf"
    config.write_text(EXPORT)
    assert cli.main(["run", "--config", str(config), "--platform", "fortiadc", "--tenant", "t1",
                     "--device", "adc-a", "--json"]) in (cli.EXIT_OK, cli.EXIT_INCOMPLETE, cli.EXIT_STALE)
    offline = json.loads(capsys.readouterr().out)
    assert json.loads(out)["rules_version"] == offline["rules_version"]
    # The live context is the digest of exactly the audited text.
    transport_target = fake.target()
    with fortinet_session(transport_target, fake.Credential()) as session:
        snapshot, _ = collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                          session=session)
    assert snapshot.metadata.audit_context.sha256 == hashlib.sha256(snapshot.text.encode()).hexdigest()
    assert snapshot.metadata.audit_context.live is True


def test_incomplete_legacy_snapshot_without_metadata_skips_policy_parsing(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers())
    collected = cli._collected
    policy = cli._policy

    def legacy_snapshot(*args, **kwargs):
        snapshot, events = collected(*args, **kwargs)
        return replace(snapshot, metadata=None), events

    def gated_policy(*args, **kwargs):
        assert "tree" in kwargs and kwargs["tree"] is None
        return policy(*args, **kwargs)

    monkeypatch.setattr(cli, "_collected", legacy_snapshot)
    monkeypatch.setattr(cli, "_policy", gated_policy)
    code, out, _err, runs, _events = run_collect(tmp_path, capsys, required=("unavailable section",))
    assert code == cli.EXIT_INCOMPLETE and runs
    assert {item["rule_id"] for item in json.loads(out)["findings"]} == {cli.COMPLETENESS_RULE % "fortiadc"}


def test_system_administrator_has_the_full_scope(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers(export=fake.with_account(fake.export_text(), system_admin=True)))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    report = json.loads(out)
    assert code == cli.EXIT_OK
    assert report["coverage"]["actionable_gaps"] == []
    finding = next(item for item in report["findings"] if item["rule_id"] == "fortiadc.mgmt.trusted-hosts-open")
    assert finding["object_key"].startswith("system admin/id-")
    assert finding["evidence"]["trusted_hosts"] == "0.0.0.0/0 ::/0"


@pytest.mark.parametrize(("status", "code"), [
    (fake.ADMIN_STATUS.read_bytes(), "prompt-in-data"),
    (b"Version: FortiGate-60F v7.6.8,build3744,250101 (GA.F)\n", "not-fortiadc"),
    (STATUS + STATUS.split(b"\n", 1)[0] + b"\n", "ambiguous-version"),
    (b"Hostname: adc\n", "no-version"),
    (b"Version: FortiADC-KVM v7.6,build0676\n", "malformed-version"),
    (STATUS.replace(b"Hostname", b"Host\x07name"), "control-character"),
    (b"Version: \xff\n", "invalid-utf8"),
])
def test_unverified_identity_stops_before_the_export(tmp_path, monkeypatch, capsys, status, code):
    log = fake.install(tmp_path, monkeypatch, answers(status=status))
    result, out, err, runs, events = run_collect(tmp_path, capsys)
    assert (result, out) == (cli.EXIT_ERROR, "")
    assert "device identity not verified (%s)" % code in err
    assert fake.commands(log) == ["get system status"]
    assert runs == []
    assert [row[1] for row in events] == ["failed"]


def test_admin_capture_without_its_exec_framing_gives_the_same_identity():
    framed = fake.ADMIN_STATUS.read_bytes()
    with pytest.raises(fortiadc_audit.IdentityError):
        fortiadc_audit.check_identity(framed)
    assert fortiadc_audit.check_identity(fake.status_body(fake.ADMIN_STATUS)) == \
        fortiadc_audit.check_identity(STATUS) == ("FortiADC-KVM", "7.6.7", "0676")


def test_another_build_is_evaluated_without_a_scope_finding(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers(status=STATUS.replace(b"v7.6.7,build0676", b"v7.6.8,build0700")))
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    report = json.loads(out)
    [warning] = report["warnings"]
    assert warning["code"] == "firmware_untested"
    assert (warning["target"], warning["device_version"]) == ("adc-a", "7.6.8 build0700")
    assert not any(item["rule_id"].startswith("fortiadc.scope.") for item in report["findings"])
    # The read scope of an access profile is proven only on the measured build.
    assert report["rule_status"]["fortiadc.lb.pool-no-health-check"]["reason"] == "visibility:access-profile-unverified"


@pytest.mark.parametrize(("profile", "limitation"), [
    (fake.ALL_READ, None),
    # The omission of hidden areas was measured on 7.6.7 build0676 only.
    (fake.L2_PROFILE, "visibility:access-profile-unverified"),
])
def test_full_read_profile_is_verified_on_7_6_8_build0711(tmp_path, monkeypatch, capsys, profile, limitation):
    fake.install(tmp_path, monkeypatch, answers(
        status=STATUS.replace(b"v7.6.7,build0676", b"v7.6.8,build0711"),
        export=fake.with_account(fake.export_text(), profile_body=profile)))
    calls = []
    monkeypatch.setattr("netops_core.plugins.ft.audit.fortiadc_certificates.read",
                        lambda address, pin, credential, identity: calls.append(identity) or ())
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys, tls_fingerprint="ab" * 32)
    status = json.loads(out)["rule_status"]
    if limitation:
        assert status["fortiadc.lb.pool-no-health-check"]["reason"] == limitation and not calls
        return
    assert status["fortiadc.lb.pool-no-health-check"]["status"] == "evaluated"
    assert status["fortiadc.tls.certificate-expiry"]["status"] == "evaluated"
    assert calls == [("FortiADC-KVM", "7.6.8", "0711")]


def test_connection_warning_leaves_fortiadc_findings_and_scoring_unchanged(tmp_path, monkeypatch, capsys):
    export = fake.with_account(fake.export_text(), system_admin=True)
    reports = []
    for case, status in (("verified", STATUS), ("other", STATUS.replace(b"build0676", b"build0700"))):
        path = tmp_path / case
        path.mkdir()
        fake.install(path, monkeypatch, answers(status=status, export=export))
        _, out, _, _, _ = run_collect(path, capsys)
        reports.append(json.loads(out))
    verified, other = reports
    assert "warnings" not in verified and other["warnings"][0]["code"] == "firmware_untested"
    for field in ("summary", "states", "coverage", "rule_status"):
        assert other[field] == verified[field]
    assert [item["fingerprint"] for item in other["findings"]] == [
        item["fingerprint"] for item in verified["findings"]
    ]


def test_missing_audit_module_is_a_collect_error(monkeypatch):
    monkeypatch.setattr(platforms, "has_collector", lambda platform: False)
    with pytest.raises(collect.CollectError, match="needs its audit module"):
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                            host_key=fake.PUBLIC_KEY)


TAIL = "config security web-vulnerability-scanner integration\nend\n"
# Inserted blocks go before a middle block so the export keeps its first and last blocks.
ANCHOR = "config load-balance pool\n"


def fortiadc_rule_ids():
    """The rule identifiers of the shipped FortiADC rule set: the expected keys of every rule_status."""
    return {rule.id for rule in cli._load_rules(collect.PLATFORM_FORTIADC)[0]}


def check_all_not_evaluated(rule_status, expected_ids):
    """First the identifiers, then their states: all() over an empty or short mapping proves nothing."""
    assert expected_ids, "the rule set must not be empty"
    assert set(rule_status) == expected_ids, (sorted(expected_ids - set(rule_status)), sorted(set(rule_status) - expected_ids))
    assert {rule_id: item["status"] for rule_id, item in rule_status.items() if item["status"] != "not-evaluated"} == {}


def test_rule_status_check_needs_every_identifier_and_every_state():
    ids = fortiadc_rule_ids()
    assert len(ids) > 1
    complete = {rule_id: {"status": "not-evaluated"} for rule_id in sorted(ids)}
    check_all_not_evaluated(complete, ids)
    check_all_not_evaluated(dict(reversed(list(complete.items()))), ids)
    one_missing = dict(complete)
    one_missing.pop(sorted(ids)[0])
    one_wrong = {**complete, sorted(ids)[0]: {"status": "pass"}}
    one_extra = {**complete, "fortiadc.unknown": {"status": "not-evaluated"}}
    for damaged in ({}, one_missing, one_wrong, one_extra):
        with pytest.raises(AssertionError):
            check_all_not_evaluated(damaged, ids)
    with pytest.raises(AssertionError):
        check_all_not_evaluated({}, set())


@pytest.mark.parametrize(("body", "reason"), [
    (b"", "truncated"),
    (EXPORT.encode().replace(b"set default-certificate Factory", b"set default-certificate \xff"), "invalid-utf8"),
    (EXPORT.replace("    set default-certificate Factory\n", "    set default-certificate --More-- x\n"), "pager"),
    (EXPORT.replace("    set default-certificate Factory\n", "    set default-certificate Fac\rtory\n"), "truncated"),
    (EXPORT[:len(EXPORT) // 2], "truncated"),
    (EXPORT.replace(TAIL, ""), "truncated"),
    (EXPORT.replace("config load-balance pool\n", "config load-balance pool-x\n"), "truncated"),
    (EXPORT.replace(ANCHOR, "diagnose debug enable\n" + ANCHOR), "truncated"),
    (EXPORT.replace("    set default-certificate Factory\n", '    set default-certificate "Fac\ntory\n'), "truncated"),
])
def test_invalid_body_keeps_a_marker_run_even_with_required_sections(tmp_path, monkeypatch, capsys, body, reason):
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, err, runs, events = run_collect(tmp_path, capsys, required=("system admin", "load-balance pool"))
    report = json.loads(out)
    assert code == cli.EXIT_INCOMPLETE
    marker = [item for item in report["findings"] if item["rule_id"] == "fortiadc.snapshot.incomplete"]
    assert len(marker) == 1 and marker[0]["evidence"]["reason"] == reason
    assert "unterminated_line" not in marker[0]["evidence"]
    check_all_not_evaluated(report["rule_status"], fortiadc_rule_ids())
    assert len(runs) == 1
    assert events[-1][1] == "failed"
    if reason == "invalid-utf8":
        # The event keeps the digest of the captured bytes, the snapshot that of its (empty) text.
        raw = body if isinstance(body, bytes) else body.encode()
        assert events[-1][2] == hashlib.sha256(raw).hexdigest()
        assert report["snapshot_sha256"] == hashlib.sha256(b"").hexdigest()


def test_valid_multiline_value_is_accepted(tmp_path, monkeypatch, capsys):
    body = EXPORT.replace("    set default-certificate Factory\n", '    set default-certificate Factory\n'
                          '    set comments "first\nsecond"\n')
    fake.install(tmp_path, monkeypatch, answers(export=body))
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    assert not any(item["rule_id"] == "fortiadc.snapshot.incomplete" for item in json.loads(out)["findings"])


def test_required_section_absent_from_a_valid_export_gives_the_marker(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers())
    code, out, _err, runs, _events = run_collect(tmp_path, capsys, required=("system admin", "system no-such-table"))
    marker = [item for item in json.loads(out)["findings"] if item["rule_id"] == "fortiadc.snapshot.incomplete"]
    assert code == cli.EXIT_INCOMPLETE and marker[0]["evidence"]["missing_sections"] == "system no-such-table"
    assert len(runs) == 1


def wrapped(text, *, separate_next=True):
    inner = text.replace(TAIL, TAIL)
    vdom = "config vdom\nedit root\n" + inner + ("next\nend\n" if separate_next else "end\n")
    return "config global\nconfig system global\n    set hostname adc\nend\nend\n" + vdom


@pytest.mark.parametrize("separate_next", (True, False))
def test_shape_b_reaches_the_vdom_gate_with_required_sections_under_vdom(tmp_path, monkeypatch, capsys,
                                                                       separate_next):
    fake.install(tmp_path, monkeypatch, answers(export=wrapped(EXPORT, separate_next=separate_next)))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys, required=("system admin", "load-balance pool"))
    report = json.loads(out)
    assert [item["rule_id"] for item in report["findings"]] == ["fortiadc.scope.vdom-unsupported"]
    assert report["rule_status"]["fortiadc.lb.pool-no-health-check"]["status"] == "unsupported"
    # Unsupported rules remain a coverage gap of the run, as for every scope gate.
    assert code == cli.EXIT_INCOMPLETE


def test_shape_b_truncated_gives_only_the_marker(tmp_path, monkeypatch, capsys):
    body = wrapped(EXPORT)[:-len("next\nend\n")]
    fake.install(tmp_path, monkeypatch, answers(export=body))
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    assert [item["rule_id"] for item in json.loads(out)["findings"]] == ["fortiadc.snapshot.incomplete"]


def test_shape_b_missing_required_section_gives_the_marker(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers(export=wrapped(EXPORT)))
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys, required=("system no-such-table",))
    assert [item["rule_id"] for item in json.loads(out)["findings"]] == ["fortiadc.snapshot.incomplete"]


def other_key():
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
    pin = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "ssh-ed25519 " + base64.b64encode(blob).decode(), pin


def test_host_key_rejected_by_the_client_sends_no_password_and_no_command(tmp_path, monkeypatch, capsys):
    log = fake.install(tmp_path, monkeypatch, answers())
    key, pin = other_key()
    code, out, err, runs, events = run_collect(tmp_path, capsys, host_key=key, pin=pin)
    assert (code, out) == (cli.EXIT_ERROR, "")
    assert "login: host-key-mismatch" in err
    assert log.read_text().splitlines() == ["ssh"]
    assert runs == [] and [row[1] for row in events] == ["failed"]


def test_local_pin_mismatch_starts_no_client():
    key, _pin = other_key()
    with pytest.raises(collect.CollectError, match="login: host-key-pin"):
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN, host_key=key)


@pytest.mark.parametrize(("host_key", "code"), [(None, "pin-required"), ("other", "ssh-public-key")])
def test_inventory_refuses_a_missing_or_foreign_host_key_before_any_client(tmp_path, monkeypatch, capsys,
                                                                         host_key, code):
    log = fake.install(tmp_path, monkeypatch, answers())
    key = other_key()[0] if host_key == "other" else None
    result, out, err, _runs, _events = run_collect(tmp_path, capsys, host_key=key)
    assert (result, out) == (cli.EXIT_ERROR, "")
    assert "host_key" in err
    assert not log.exists()


@pytest.mark.parametrize(("behaviour", "mode", "password", "expected"), [
    ({}, "", "wrong", "login: authentication-failed"),
    ({}, "login-disconnect", fake.PASSWORD, "login: transport-error"),
    ({"show full-configuration": "refuse"}, "", fake.PASSWORD, "show full-configuration: command-refused"),
    ({"show full-configuration": "disconnect"}, "", fake.PASSWORD, "show full-configuration: transport-error"),
    ({"get system status": "disconnect"}, "", fake.PASSWORD, "get system status: transport-error"),
])
def test_transport_failures_map_to_fixed_classes_without_a_run(tmp_path, monkeypatch, capsys, behaviour, mode,
                                                               password, expected):
    fake.install(tmp_path, monkeypatch, answers(), behaviour=behaviour, mode=mode)
    code, out, err, runs, events = run_collect(tmp_path, capsys, password=password)
    assert (code, out) == (cli.EXIT_ERROR, "")
    assert expected in err
    assert fake.PASSWORD not in err and "Parsing error" not in err and "Permission denied" not in err
    assert runs == []
    assert events and events[-1][1] == "failed"


def test_idle_export_is_a_timeout(tmp_path, monkeypatch):
    fake.install(tmp_path, monkeypatch, answers(), behaviour={"show full-configuration": "stall"})
    with pytest.raises(collect.CollectError, match="show full-configuration: timeout") as caught:
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                            host_key=fake.PUBLIC_KEY, timeout=3)
    assert [event.outcome for event in caught.value.events] == ["ok", "failed"]


def test_pager_limit_and_output_limit_classes(tmp_path, monkeypatch):
    fake.install(tmp_path, monkeypatch, answers(), page_lines=5)
    monkeypatch.setattr(fortiadc_audit, "MAX_PAGES", 3)
    with pytest.raises(collect.CollectError, match="get system status: pager"):
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                            host_key=fake.PUBLIC_KEY)
    fake.install(tmp_path, monkeypatch, answers())
    with pytest.raises(collect.CollectError, match="show full-configuration: output-limit"):
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                            host_key=fake.PUBLIC_KEY, max_response_bytes=len(STATUS) + 4096)


def test_output_limit_during_login(tmp_path, monkeypatch):
    fake.install(tmp_path, monkeypatch, answers(), mode="login-flood")
    with pytest.raises(collect.CollectError, match="login: output-limit"):
        collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                            host_key=fake.PUBLIC_KEY, max_response_bytes=1024)


def test_paged_export_is_read_completely(tmp_path, monkeypatch, capsys):
    fake.install(tmp_path, monkeypatch, answers(status=STATUS, export=EXPORT), page_lines=4000)
    _code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    assert json.loads(out)["snapshot_sha256"] == hashlib.sha256(EXPORT.encode()).hexdigest()


class Spy:
    """Records the per-call limits the collector hands to the Core session (the boundary, not the code under test)."""

    def __init__(self, session):
        self._session = session
        self.calls = []

    @property
    def seen_bytes(self):
        return self._session.seen_bytes

    def run(self, command, **limits):
        self.calls.append((command, limits, self._session.seen_bytes))
        return self._session.run(command, **limits)


def test_borrowed_session_counts_only_its_own_bytes_and_passes_the_remaining_budget(tmp_path, monkeypatch):
    fake.install(tmp_path, monkeypatch, answers())
    with fortinet_session(fake.target(), fake.Credential()) as session:
        session.run("get system status")  # the owner used the session before the collection
        spent_before = session.seen_bytes
        spy = Spy(session)
        budget = 4 * 1024 * 1024
        snapshot, events = collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                               session=spy, max_response_bytes=budget, timeout=60)
        assert [event.outcome for event in events] == ["ok", "ok"]
        (first, first_limits, first_seen), (second, second_limits, second_seen) = spy.calls
        assert (first, second) == ("get system status", "show full-configuration")
        assert first_limits["capture_max_bytes"] == budget
        assert first_limits["max_pages"] == 0 and second_limits["max_pages"] == fortiadc_audit.MAX_PAGES
        assert second_limits["capture_max_bytes"] == budget - (second_seen - spent_before)
        assert second_limits["timeout_seconds"] < first_limits["timeout_seconds"] <= 60
        assert first_limits["idle_timeout_seconds"] == min(fortiadc_audit.IDLE_SECONDS, first_limits["timeout_seconds"])
        assert "respect_session_limits" not in second_limits
        # The borrowed session stays open for its owner.
        assert session.run("get system status").rc == 0


def test_slow_identity_exhausts_the_collection_deadline_before_the_export(tmp_path, monkeypatch):
    log = fake.install(tmp_path, monkeypatch, answers())
    elapsed = 0.0
    deadline = 3.0
    monkeypatch.setattr(fortiadc_audit, "Budget", partial(fortiadc_audit.Budget, clock=lambda: elapsed))

    class SlowIdentity(Spy):
        def run(self, command, **limits):
            nonlocal elapsed
            result = super().run(command, **limits)
            elapsed = deadline
            return result

    with fortinet_session(fake.target(), fake.Credential()) as session:
        with pytest.raises(collect.CollectError, match="show full-configuration: timeout") as caught:
            collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                session=SlowIdentity(session), timeout=deadline)

    assert fake.commands(log) == ["get system status"]
    identity, export = caught.value.events
    assert (identity.outcome, export.outcome, export.response_bytes) == ("ok", "failed", 0)


def test_history_keeps_live_identities_across_a_marker_run(tmp_path, monkeypatch, capsys):
    """Fingerprints of live runs are stable; an incomplete run in between resolves nothing (2.7, U1-6)."""
    full = fake.with_account(fake.export_text(), system_admin=True)
    reports = []
    for body in (full, full[:len(full) // 2], full):
        fake.install(tmp_path, monkeypatch, answers(export=body))
        code, out, _err, runs, _events = run_collect(tmp_path, capsys)
        reports.append((code, json.loads(out)))
    (first_code, first), (marker_code, marker), (last_code, last) = reports
    assert (first_code, marker_code, last_code) == (cli.EXIT_OK, cli.EXIT_INCOMPLETE, cli.EXIT_OK)
    assert first["states"]["new"] == len(first["findings"]) > 0
    assert marker["states"]["gone"] == 0
    # Without an accepted baseline every present finding stays "new"; nothing was resolved in between.
    assert last["states"]["gone"] == 0 and last["states"]["new"] == len(first["findings"])
    assert {item["fingerprint"] for item in last["findings"]} == {item["fingerprint"] for item in first["findings"]}
    assert len(runs) == 3
    # The inherent factory gap keeps the run incomplete in status (exit 1 = stale or incomplete).
    database = tmp_path / "audit.sqlite"
    assert cli.main(["status", "--tenant", "t1", "--device", "adc-a", "--store", str(database), "--json"]) == cli.EXIT_STALE
    assert json.loads(capsys.readouterr().out)["state"] == "incomplete"


@pytest.mark.parametrize("variant", ["nested-interface", "empty-edit", "mixed-wrapper", "missing-pool"])
def test_review_invalid_structure_is_marker_only(tmp_path, monkeypatch, capsys, variant):
    full = fake.with_account(fake.export_text(), system_admin=True)
    if variant == "nested-interface":
        start, end = fake.top_block(full, "system interface")
        insert = 'config unexpected\nedit hidden\nset allowaccess http\nnext\nend\n'
        body = full[:start] + "config system interface\n" + insert + "end\n" + full[end:]
    elif variant == "empty-edit":
        body = full.replace("edit " + fake.LOGIN + "\n", 'edit ""\n', 1)
    elif variant == "mixed-wrapper":
        body = wrapped(full, separate_next=False) + "config unexpected\nend\n"
    else:
        body = fake.without_block(fake.export_text(), "load-balance pool")
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, _err, runs, _events = run_collect(
        tmp_path, capsys,
        required=("system admin",),
    )
    assert code == cli.EXIT_INCOMPLETE and len(runs) == 1
    assert [item["rule_id"] for item in json.loads(out)["findings"]] == ["fortiadc.snapshot.incomplete"]


def test_review_absent_member_table_leaves_actionable_gap(tmp_path, monkeypatch, capsys):
    body = fake.with_account(fake.export_text(), system_admin=True)
    body, removed = re.subn(r"(?ms)^ *config pool_member\n.*?^ *end\n", "", body)
    assert removed
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    rule = "fortiadc.lb.pool-single-member"
    assert code == cli.EXIT_INCOMPLETE
    assert json.loads(out)["rule_status"][rule]["status"] == "not-evaluated"


def test_review_unmeasured_profile_level_does_not_prove_visibility(tmp_path, monkeypatch, capsys):
    body = EXPORT.replace("    set load-balance read\n", "    set load-balance read-write\n", 1)
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    assert code == cli.EXIT_INCOMPLETE
    assert json.loads(out)["rule_status"]["fortiadc.lb.pool-no-health-check"]["reason"] == (
        "visibility:access-profile-unverified"
    )


@pytest.mark.parametrize(("hosts", "expected"), [
    ("0:0:0:0:0:0:0:0/0", "::/0"),
    ("192.0.2.10/32 0.0.0.0 0.0.0.0", "0.0.0.0/0"),
    ("0.0.0.0/0 fe80::1%ZoneCanary/128", None),
])
def test_review_trusted_hosts_uses_only_canonical_open_networks(tmp_path, monkeypatch, capsys, hosts, expected):
    body = fake.with_account(fake.export_text(), system_admin=True)
    body = re.sub(r"(?m)^(\s*set trusted-hosts) .*", lambda match: match[1] + " " + hosts, body)
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    report = json.loads(out)
    rule = "fortiadc.mgmt.trusted-hosts-open"
    assert "ZoneCanary" not in out
    hits = [item for item in report["findings"] if item["rule_id"] == rule]
    if expected is None:
        assert code == cli.EXIT_INCOMPLETE and not hits
        assert report["rule_status"][rule]["reason"] == "redacted-or-unverified-value"
    else:
        assert hits and all(item["evidence"]["trusted_hosts"] == expected for item in hits)


def test_review_factory_multi_token_binding_is_actionable(tmp_path, monkeypatch, capsys):
    body = fake.with_account(fake.export_text(), system_admin=True)
    body, count = re.subn(r"(?m)^\s*set local-certificate-group .*", "    set local-cert-group GroupA GroupB", body, count=1)
    assert count
    fake.install(tmp_path, monkeypatch, answers(export=body))
    code, out, _err, _runs, _events = run_collect(tmp_path, capsys)
    assert code == cli.EXIT_INCOMPLETE
    assert json.loads(out)["rule_status"]["fortiadc.tls.factory-certificate"]["reason"] == "redacted-or-unverified-value"


@pytest.mark.parametrize("complete", [True, False])
def test_review_live_export_is_parsed_once(tmp_path, monkeypatch, capsys, complete):
    from support.fortinet import l1_fortios

    body = EXPORT if complete else EXPORT.removesuffix(TAIL)
    fake.install(tmp_path, monkeypatch, answers(export=body))
    seen = []
    logical_lines = l1_fortios.logical_lines
    parse = l1_fortios.parse

    def track_lines(text):
        seen.append(text)
        return logical_lines(text)

    def track_parse(text):
        seen.append(text)
        return parse(text)

    monkeypatch.setattr(l1_fortios, "logical_lines", track_lines)
    monkeypatch.setattr(l1_fortios, "parse", track_parse)
    run_collect(tmp_path, capsys, required=("system admin",))
    assert seen == [body]


def test_review_missing_module_at_cli_start_does_not_open_ssh(tmp_path, monkeypatch):
    from subprocess import run
    import sys

    log = fake.install(tmp_path, monkeypatch, answers())
    inv, vault = fake.write_inputs(tmp_path)
    child = """
import importlib.abc
import sys

class BlockCollector(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, *args):
        if fullname == "netops_core.plugins.ft.audit.fortiadc_audit":
            raise ModuleNotFoundError(name=fullname)

sys.meta_path.insert(0, BlockCollector())
from netops_auditor.cli import main
raise SystemExit(main(sys.argv[1:]))
"""
    result = run([sys.executable, "-B", "-c", child, "collect", "--inventory", str(inv), "--vault", str(vault),
                  "--device", "adc-a", "--tenant", "t1", "--json"], capture_output=True, text=True, check=False)
    assert result.returncode == cli.EXIT_ERROR
    assert "needs its audit module" in result.stderr and "Traceback" not in result.stderr
    assert not log.exists()


def test_review_offline_fingerprints_and_suppression_survive_live_collect(tmp_path, monkeypatch, capsys):
    from netops_auditor.engine import load_catalog
    from netops_auditor.findings import Finding, fingerprint_of
    from netops_auditor.store import Store

    full = fake.with_account(fake.export_text(), system_admin=True)
    config = tmp_path / "export.conf"
    config.write_text(full)
    metadata = tmp_path / "metadata.json"
    metadata.write_text(json.dumps({
        "version": 1, "sha256": hashlib.sha256(full.encode()).hexdigest(),
        "identity": dict(zip(("platform", "version", "build"), ("FortiADC-KVM", "7.6.7", "0676"))),
        "configuration_complete": True, "visibility_limitations": [],
    }))
    database = tmp_path / "audit.sqlite"
    assert cli.main(["run", "--platform", "fortiadc", "--tenant", "t1", "--device", "adc-a", "--config", str(config),
                     "--snapshot-meta", str(metadata), "--store", str(database), "--json"]) == cli.EXIT_OK
    offline = json.loads(capsys.readouterr().out)
    rule = "fortiadc.mgmt.trusted-hosts-open"
    hit = next(item for item in offline["findings"] if item["rule_id"] == rule)
    versions = {entry.id: entry.version for entry in load_catalog("fortiadc")}
    legacy = fingerprint_of(rule, versions[rule], "t1", "adc-a", hit["object_key"])
    assert hit["fingerprint"] == legacy
    # An accepted offline run from a store written before per-rule coverage was persisted.
    with Store(database) as store:
        store.record_accepted_run("t1", "adc-a", offline["snapshot_sha256"], str(config), offline["rules_version"],
                                  tuple(Finding(
                                      item["rule_id"], versions[item["rule_id"]], "t1", "adc-a", item["object_key"],
                                      item["severity"], item["class"], item["section"], item["line"],
                                  ) for item in offline["findings"]), "operator", "legacy baseline")
    document = tmp_path / "suppressions.json"
    document.write_text(json.dumps({"version": 2, "tenant": "t1", "suppressions": [{
        "fingerprint": legacy, "rule_id": rule, "rule_version": versions[rule], "device": "adc-a",
        "object_key": hit["object_key"], "reason": "reviewed", "author": "operator",
        "created": "2000-01-01T00:00:00Z", "expires": "2099-01-01T00:00:00Z",
    }]}))
    fake.install(tmp_path, monkeypatch, answers(export=full))
    code, out, _err, runs, _events = run_collect(tmp_path, capsys, extra=("--suppressions", str(document)))
    live = json.loads(out)
    assert code == cli.EXIT_OK and len(runs) == 3
    assert {item["fingerprint"] for item in live["findings"]} == {item["fingerprint"] for item in offline["findings"]}
    matched = next(item for item in live["findings"] if item["fingerprint"] == legacy)
    assert matched["state"] == "suppressed" and matched["object_key"].startswith("system admin/id-")
    assert any(item["state"] == "open-known" for item in live["findings"])


def test_review_ssh_commands_come_from_the_ordered_step_table(tmp_path, monkeypatch, capsys):
    from dataclasses import replace

    status, export = fortiadc_audit.SSH_STEPS
    status = replace(status, command="get system status terse")
    export = replace(export, command="show full-configuration system")
    monkeypatch.setattr(fortiadc_audit, "SSH_STEPS", (status, export))
    log = fake.install(tmp_path, monkeypatch, {status.command: STATUS, export.command: EXPORT})
    _code, out, _err, runs, _events = run_collect(tmp_path, capsys)
    assert fake.commands(log) == [status.command, export.command]
    assert len(runs) == 1 and json.loads(out)["platform"] == "fortiadc"


@pytest.mark.parametrize("scenario", [
    "within-window", "outside-window", "expired", "invalid-date", "group-count",
    "wrong-pin", "identity-mismatch", "unavailable", "default-window", "connection-refused",
    "tls-error", "printable-names", "missing-certificate", "missing-profile",
])
def test_certificate_expiry_collection(tmp_path, monkeypatch, capsys, scenario):
    from datetime import datetime, timezone
    from io import BytesIO
    from pathlib import Path
    from types import SimpleNamespace
    from urllib.parse import parse_qs, urlsplit

    from netops_core.plugins.ft.identity import fortiadc_https
    from support.fortinet import checks_fortiadc

    fixture = Path(__file__).with_name("fixtures") / "rules" / checks_fortiadc.CERTIFICATE_RULE / "rest-projection.json"
    replies = json.loads(fixture.read_text())
    firmware = "FortiADC-KVM v7.6.7,build0676,250101 (GA.F)"
    if scenario == "identity-mismatch":
        firmware = firmware.replace("build0676", "build0677")
    replies["platform/info"] = {"payload": {"firmwareVersion": firmware}}
    replies["user/login"] = {"token": "canary-session-token"}
    replies["user/logout"] = {}
    local = replies["system_certificate_local"]["payload"]
    # Derived cases keep the capture's service bindings and exercise exact policy boundaries.
    if scenario == "expired":
        local[4]["validto"] = "2027-03-10 11:14:27 PST"
    if scenario == "invalid-date":
        local[0]["validto"] = "unrecognized date"
    if scenario == "group-count":
        replies["system_certificate_local_cert_group"]["payload"][0]["member_count"] += 1
    member_endpoint = "system_certificate_local_cert_group_child_group_member?pkey="
    member = replies[member_endpoint + "object-08"]["payload"][0]
    profile = replies["load_balance_client_ssl_profile"]["payload"][3]
    if scenario == "printable-names":
        local[3]["mkey"] = member["local_cert"] = ".certifikát 04"
        group_name = ".group &+08"
        replies["system_certificate_local_cert_group"]["payload"][1]["mkey"] = group_name
        profile["local_certificate_group"] = group_name
        replies[member_endpoint + group_name] = replies.pop(member_endpoint + "object-08")
    if scenario == "missing-certificate":
        member["extra_local_cert"] = "missing-certificate"
    if scenario == "missing-profile":
        replies["load_balance_virtual_server"]["payload"].append(
            {"mkey": "unresolved-virtual-server", "client_ssl_profile": "missing-profile"})
    evidence = b"fixture-management-certificate"
    pin = hashlib.sha256(evidence).hexdigest()
    calls = []

    class Response(BytesIO):
        msg = fortiadc_https.http.client.HTTPMessage()
        status = 200
        length = 0

        def getheaders(self):
            return []

    class Connection:
        sock = None

        def __init__(self, address, port, **_kwargs):
            assert (address, port) == (fake.HOST, 443)

        def connect(self):
            if scenario == "connection-refused":
                raise ConnectionRefusedError("fixture port 443 unavailable")
            if scenario == "tls-error":
                raise ssl.SSLError("fixture TLS handshake error")
            self.sock = SimpleNamespace(getpeercert=lambda binary_form: evidence)

        def close(self):
            self.sock = None

        def request(self, method, path, body, headers):
            route = urlsplit(path)
            endpoint = route.path.removeprefix("/api/")
            if endpoint == "user/login":
                assert method == "POST"
                assert json.loads(body) == {"username": fake.LOGIN, "password": fake.PASSWORD}
            else:
                assert method == "GET"
                assert headers["Authorization"] == "Bearer canary-session-token"
            parameters = parse_qs(route.query)
            if endpoint not in {"user/login", "user/logout"}:
                assert parameters["vdom"] == ["global"]
            key = endpoint + "?pkey=" + parameters["pkey"][0] if "pkey" in parameters else endpoint
            self.reply = replies[key]
            calls.append(endpoint)

        def getresponse(self):
            return Response(json.dumps(self.reply).encode())

    monkeypatch.setattr(fortiadc_https.http.client, "HTTPSConnection", Connection)
    observed = datetime(2027, 3, 10, 19, 14, 27, tzinfo=timezone.utc)
    monkeypatch.setattr(transport_rest, "clock", lambda _now: lambda: observed)
    log = fake.install(tmp_path, monkeypatch, answers())
    days = 1 if scenario == "outside-window" else 2
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"version": 1, "platform": "fortiadc",
                                  "certificate_expiry_warning_days": days}))
    extra = () if scenario in ("default-window", "unavailable") else ("--policy", str(policy))
    pin = "0" * 64 if scenario == "wrong-pin" else None if scenario == "unavailable" else pin
    code, out, err, runs, _ = run_collect(tmp_path, capsys, extra=extra, tls_fingerprint=pin)
    report = json.loads(out)
    rule_id = checks_fortiadc.CERTIFICATE_RULE
    status = report["rule_status"][rule_id]
    findings = [item for item in report["findings"] if item["rule_id"] == rule_id]
    assert fake.commands(log) == ["get system status", "show full-configuration"]
    assert fake.PASSWORD not in out + err and "canary-session-token" not in out + err
    assert "object-04" not in out + err

    if scenario in ("connection-refused", "tls-error"):
        assert code == cli.EXIT_INCOMPLETE
        assert len(runs) == 1
        assert report["rule_status"]["fortiadc.lb.pool-no-health-check"]["status"] == "evaluated"
        assert "fixture port 443 unavailable" not in out + err and "fixture TLS handshake error" not in out + err
    if scenario in ("invalid-date", "group-count", "wrong-pin", "identity-mismatch", "unavailable",
                    "connection-refused", "tls-error"):
        reason = "certificate-validity-unavailable" if scenario == "unavailable" else "certificate-inventory-unverified"
        assert status == {"status": "not-evaluated", "reason": reason, "required": scenario != "unavailable"}
        assert not findings
        if scenario in ("wrong-pin", "unavailable", "connection-refused", "tls-error"):
            assert calls == []
        return

    assert status == {"status": "evaluated", "reason": "", "required": True}
    assert (calls[0], calls[-1]) == ("user/login", "user/logout")
    if scenario == "outside-window":
        assert findings == []
        return
    by_expired = {item["evidence"]["expired"]: item["evidence"] for item in findings}
    near = by_expired[False]
    assert near["expires_at"] == "2027-03-12T19:14:27+00:00"
    assert near["warning_days"] == (30 if scenario == "default-window" else days)
    assert near["binding_count"] == 2
    assert "client-ssl-profile/id-" in near["bindings"]
    if scenario == "printable-names":
        assert ".certifikát 04" not in out + err and ".group &+08" not in out + err
        assert checks_fortiadc.object_id("local-cert-group", group_name) in near["bindings"]
    if scenario == "expired":
        expired = by_expired[True]
        assert expired["expires_at"] == observed.isoformat()
        assert expired["binding_count"] == 3
        assert "virtual-server/id-" in expired["bindings"]


@pytest.mark.parametrize("days", [True, -1, 3651, "30"])
def test_certificate_warning_policy_refuses_invalid_threshold(days):
    from netops_auditor.management import PolicyError, validate_policy

    with pytest.raises(PolicyError, match="certificate_expiry_warning_days"):
        validate_policy({"version": 1, "platform": "fortiadc",
                         "certificate_expiry_warning_days": days}, "fortiadc")

@pytest.mark.parametrize("rows", [None, ()])
def test_certificate_observation_preserves_unavailable_and_empty(tmp_path, monkeypatch, rows):
    from datetime import datetime, timezone
    from support.fortinet import fortiadc_certificates
    from support.fortinet import checks_fortiadc

    when = datetime(2026, 1, 1, tzinfo=timezone.utc)
    fake.install(tmp_path, monkeypatch, answers())
    called = []

    def read(address, tls_fingerprint, credential, identity):
        called.append(address)
        return rows

    monkeypatch.setattr(fortiadc_certificates, "read", read)
    snapshot, _ = collect.collect_ssh("adc-a", "fortiadc", fake.HOST, 22, fake.Credential(), fake.KEY_PIN,
                                      host_key=fake.PUBLIC_KEY, now=lambda: when, fortiadc_tls_fingerprint="a" * 64)
    assert called == [fake.HOST]
    assert snapshot.metadata.auxiliary[checks_fortiadc.CERTIFICATE_AUXILIARY] == (
        None if rows is None else (when, rows)
    )
