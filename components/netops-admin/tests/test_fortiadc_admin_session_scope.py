from pathlib import Path

import pytest

from fake_fortiadc import DeviceRefused
from netops_admin import audit_gate, execute, plugin_host
from netops_admin.fortinet_execution import exec_fortiadc
from netops_admin.access import fortiadc_audit_rejected
from netops_admin.errors import Rejected
from test_fortiadc_admin_runtime import FakeADC, make_runtime, request, steps

fortiadc_admin_session_scope = plugin_host.exports("fortiadc_admin_session_scope", "fortiadc")
SESSIONS = Path(__file__).with_name("fixtures") / "fortiadc_admin_session_scope" / "sessions.out"


class SessionCapture(FakeADC):
    def __init__(self):
        super().__init__()
        self.processes = SESSIONS.read_text()
        self.own = ("admin",)

    def fortiadc_session_logins(self):
        return self.own

    def query(self, command):
        if command == "diagnose system ps":
            self.queries.append(command)
            return self.processes
        return super().query(command)


def test_same_login_on_another_terminal_is_counted():
    device = SessionCapture()
    peer = next(line.rsplit(": ", 1)[1].split("@")[0] for line in device.processes.splitlines()
                if "@pts/1" in line)
    device.processes = device.processes.replace(peer, "admin")
    assert exec_fortiadc.foreign_sessions(device, None) == 1
    assert device.queries[-1] == "diagnose system ps"


def test_session_sight_requires_the_own_login():
    device = SessionCapture()
    device.processes = "\n".join(line for line in device.processes.splitlines() if "@pts/0" not in line)
    with pytest.raises(Rejected, match="Admin logins"):
        exec_fortiadc.foreign_sessions(device, None)


def test_counts_authenticated_exec_channels_but_requires_admin_own_terminal():
    device = SessionCapture()
    # Derive exec and preauthentication titles from a captured process-list row.
    device.processes = device.processes.replace("@pts/1", "@notty") + (
        "\n6500 root 30156 S sshd-session: observer [preauth]\n"
        "6501 root 30156 S sshd-session: admin@notty\n"
    )
    assert exec_fortiadc.foreign_sessions(device, None) == 2
    device.processes = device.processes.replace("@pts/0", "@notty")
    with pytest.raises(Rejected, match="Admin logins"):
        exec_fortiadc.foreign_sessions(device, None)


def test_process_title_cut_before_login_keeps_count_unverified():
    device = SessionCapture()
    device.processes += "\n6500 root 30156 S {sshd-session} sshd-session:\n"
    with pytest.raises(Rejected, match="sessions are unreadable"):
        exec_fortiadc.foreign_sessions(device, None)


def test_duplicate_outside_target_prevents_scope_confirmation(tmp_path):
    import fortiadc_audit_fixture

    device = SessionCapture()
    export = fortiadc_audit_fixture.export(device.credential.login)
    # The export tree would otherwise keep only the final value.
    device.audit_text = export.replace("config system dns\n", "config system dns\n"
                                       "    set measurement first\n    set measurement last\n", 1)
    runtime = make_runtime(tmp_path, device)
    result = execute.preview(runtime, "adc", request())
    assert result["result"] == "rejected"
    assert "fortiadc_audit_unreadable" in result["reason_codes"]


def test_unrelated_export_change_compensates_only_the_approved_target(tmp_path):
    import fortiadc_audit_fixture

    device = SessionCapture()
    device.audit_text_after_apply = fortiadc_audit_fixture.export(device.credential.login).replace(
        "config system dns\n", "config system dns\n  set e17-test-marker 192.0.2.53\n", 1)
    runtime = make_runtime(tmp_path, device)
    change = request()
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["foreign_sessions"] == 1
    assert record["result"] == "reverted", steps(record)
    assert "audit_configuration_changed" in steps(record)
    assert device.pools["pool-a"][1]["status"] == "enable"
    assert "set e17-test-marker 192.0.2.53" in device.audit_export()


def test_rotating_ciphertext_is_unverified_and_removing_a_secret_changes_the_scope():
    import fortiadc_audit_fixture

    original = fortiadc_audit_fixture.export("admin")
    marker = "config system dns\n"
    export = original.replace(marker, marker + "    set measurement ENC value-a\n", 1)
    rotated = export.replace("ENC value-a", "ENC value-b")
    removed = export.replace("    set measurement ENC value-a\n", "")
    plan = {"table": "system health-check", "key": "new", "predicted": {"before": None, "after": {}}}

    def fingerprint(text):
        captured = fortiadc_audit_fixture.read("admin", text)
        return fortiadc_admin_session_scope.fingerprint(captured, plan)

    before_digest, before = fingerprint(export)
    rotated_digest, after = fingerprint(rotated)
    assert before_digest == rotated_digest
    assert before_digest != fingerprint(removed)[0]
    assert fortiadc_admin_session_scope.unverified_fields(before, after) == ["measurement"]
    assert fortiadc_admin_session_scope.unverified_fields(before, before) == []


def test_rotating_ciphertext_is_reported_in_operation_coverage(tmp_path):
    import fortiadc_audit_fixture

    device = SessionCapture()
    baseline = fortiadc_audit_fixture.export(device.credential.login)
    device.audit_text = baseline.replace("config system dns\n", "config system dns\n    set measurement ENC value-a\n", 1)
    device.audit_text_after_apply = device.audit_text.replace("ENC value-a", "ENC value-b")
    runtime = make_runtime(tmp_path, device)
    change = request()
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "confirmed"
    assert record["audit_coverage"]["fortiadc.configuration-scope.enc/measurement"] == audit_gate.NOT_EVALUATED
    assert "value-a" not in str(record) and "value-b" not in str(record)


@pytest.mark.parametrize(("baseline", "coverage"), [
    ("same", None), ("rotated", "preview-changed"), ("withdrawn", "preview-unavailable"),
])
def test_preview_ciphertext_coverage_survives_apply_and_readback(tmp_path, baseline, coverage):
    import fortiadc_audit_fixture

    device = SessionCapture()
    export = fortiadc_audit_fixture.export(device.credential.login)
    device.audit_text = export.replace("config system dns\n", "config system dns\n    set measurement ENC value-a\n", 1)
    runtime = make_runtime(tmp_path, device)
    change = request()
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    ticket = tmp_path / "state" / "previews" / "adc.fortiadc-enc.json"
    if baseline == "same":
        assert "value-a" not in ticket.read_text()
    if baseline == "rotated":
        device.audit_text = device.audit_text.replace("ENC value-a", "ENC value-b")
    elif baseline == "withdrawn":
        runtime.store.withdraw_preview("adc", plugin_host.exports("meta").ADC_ENC_PREVIEW)
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "confirmed", steps(record)
    prefix = "fortiadc.configuration-scope.enc/"
    coverage_keys = {key for key in record["audit_coverage"] if key.startswith(prefix)}
    assert coverage_keys == ({prefix + coverage} if coverage else set())
    if coverage:
        assert record["audit_coverage"][coverage_keys.pop()] == audit_gate.NOT_EVALUATED
    for path in (tmp_path / "state").rglob("*.json"):
        assert "value-a" not in path.read_text() and "value-b" not in path.read_text()


def test_enabling_a_pool_health_check_accepts_only_its_printed_defaults():
    import fortiadc_audit_fixture as fixture

    # Lines printed by 7.6.8 build0711 for a new pool, before and after its health check is enabled.
    disabled = ("edit fixture-pool\nset type static\nset addr-type ipv4\nset health-check-ctrl disable\n"
                "unset health-check-list\nconfig pool_member\nend\nnext\n")
    enabled = disabled.replace("ctrl disable", "ctrl enable").replace(
        "unset health-check-list\n", "set health-check-list HC\nset health-check-relation AND\nset direct-route-mode disable\n")
    plan = {"table": "load-balance pool", "key": "fixture-pool", "op": "update", "predicted": {
        "before": {}, "after": {"health-check-ctrl": "enable", "health-check-list": "HC"}}}

    def digest(pool):
        text = fixture._insert(fixture.export("admin"), "load-balance pool", pool)
        return fortiadc_admin_session_scope.fingerprint(fixture.read("admin", text), plan)[0]

    assert digest(disabled) == digest(enabled)
    assert digest(disabled) != digest(enabled.replace("relation AND", "relation OR"))
    assert digest(disabled) != digest(enabled.replace("route-mode disable", "route-mode enable"))
    assert digest(disabled) != digest(enabled.replace("type static", "type dynamic"))


def test_pool_health_check_target_refuses_a_write_that_did_not_happen():
    import fortiadc_audit_fixture as fixture
    from netops_admin import plugin_host

    disabled = ("edit fixture-pool\nset type static\nset addr-type ipv4\nset health-check-ctrl disable\n"
                "unset health-check-list\nconfig pool_member\nend\nnext\n")
    enabled = disabled.replace("ctrl disable", "ctrl enable").replace(
        "unset health-check-list\n", "set health-check-list HC\nset health-check-relation AND\nset direct-route-mode disable\n")
    before = {"health-check-ctrl": "disable"}
    after = {"health-check-ctrl": "enable", "health-check-list": "HC"}
    plan = {"platform": "fortiadc", "firmware": "7.6.8", "table": "load-balance pool", "key": "fixture-pool",
            "op": "update", "attributes": after, "predicted": {"before": before, "after": after}}

    def matches(pool):
        audited = fixture.read("admin", fixture._insert(fixture.export("admin"), "load-balance pool", pool))
        return fortiadc_admin_session_scope.target_matches(audited, plan, host=plugin_host.host())

    # The accepted defaults exempt only the scope comparison: the approved values must still be on the device.
    assert matches(enabled)
    assert not matches(disabled)
    assert not matches(enabled.replace("check-list HC", "check-list OTHER"))


def test_staged_virtual_server_scope_verifies_only_its_exact_local_mirror():
    import fortiadc_audit_fixture as fixture

    original = fixture.export("admin")
    start, section, tail = original.partition("config global-load-balance servers\n")
    mirror = ('edit fixture-stage\nset address-type ipv4\nset ip 192.0.2.90\nunset gateway\nunset instance\n'
              'unset description\nset health-check-inherit enable\nnext\n')
    staged = start + section + tail.replace("config virtual-server-list\n", "config virtual-server-list\n" + mirror, 1)
    plan = {"table": "load-balance virtual-server/rollout", "key": "fixture-stage", "op": "create",
            "predicted": {"before": None, "after": {"ip": "192.0.2.90"}}}

    before = fortiadc_admin_session_scope.fingerprint(fixture.read("admin", original), plan)
    assert before == fortiadc_admin_session_scope.fingerprint(fixture.read("admin", staged), plan, side="after")
    wrong = staged.replace(mirror, mirror.replace("unset gateway", "set gateway 192.0.2.1"))
    with pytest.raises(Rejected, match="mirror differs"):
        fortiadc_admin_session_scope.fingerprint(fixture.read("admin", wrong), plan, side="after")
    with pytest.raises(Rejected, match="mirror still exists"):
        fortiadc_admin_session_scope.fingerprint(fixture.read("admin", staged), plan)


def test_concurrent_change_to_approved_attribute_is_not_overwritten(tmp_path):
    class CompetingWrite(SessionCapture):
        compensating = False

        def fortiadc_audit_read(self):
            if self.applied_blocks:
                self.compensating = True
                raise fortiadc_audit_rejected("truncated")
            return super().fortiadc_audit_read()

        def query(self, command):
            if self.compensating and command == "get system ha-status":
                self.pools["pool-a"][1]["status"] = "maintain"
            return super().query(command)

    device = CompetingWrite()
    runtime = make_runtime(tmp_path, device)
    change = request()
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "unknown"
    assert record["reason"].startswith("compensation requires intervention")
    assert "compensation_conflict" in steps(record)
    assert len(device.applied_blocks) == 1
    assert device.pools["pool-a"][1]["status"] == "maintain"


@pytest.mark.parametrize("op", ["update", "delete"])
def test_final_audit_must_show_the_approved_target(tmp_path, op):
    class StaleExport(SessionCapture):
        def audit_export(self):
            return self.initial_export if self.applied_blocks else super().audit_export()

    device = StaleExport()
    device.initial_export = device.audit_export()
    runtime = make_runtime(tmp_path, device)
    change = request(op=op, key="pool-a:2", changes={"status": "maintain"} if op == "update" else {})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "reverted"
    assert record["reason"] == "audit target mismatch"
    assert "audit_target_mismatch" in steps(record)
    assert "confirm_start" not in steps(record)


def test_create_refuses_a_member_added_after_the_check_account_read(tmp_path):
    class CompetingCreate(SessionCapture):
        def check_query(self, command):
            answer = super().check_query(command)
            if self.race and command == "show load-balance pool pool-a":
                self.pools["pool-a"][9] = {"real-server": "rs-4", "status": "disable"}
            return answer

    device = CompetingCreate()
    device.race = False
    runtime = make_runtime(tmp_path, device)
    change = request(op="create", key="pool-a:9", changes={"real-server": "rs-new", "status": "disable"})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    device.race = True
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "rejected" and "already exists" in record["reason"]
    assert device.applied_blocks == []
    assert device.pools["pool-a"][9]["real-server"] == "rs-4"


def test_compensation_does_not_change_a_health_check_with_a_new_pool_reference(tmp_path):
    class LateBinding(SessionCapture):
        interval = 8
        return_reads = None

        def query(self, command):
            if command == "show system health-check":
                return (f'config system health-check\nedit "test-check"\nset type tcp\nset interval {self.interval}'
                        '\nnext\nend\n')
            answer = super().query(command)
            if command == "show load-balance pool" and self.return_reads is not None:
                self.return_reads += 1
                if self.return_reads >= 2:
                    return answer.replace('edit "pool-b"\n', 'edit "pool-b"\n    set health-check-list test-check\n')
            return answer

        def check_query(self, command):
            return self.query(command) if command == "show system health-check" else super().check_query(command)

        def apply(self, commands, spec):
            self.applied_blocks.append(commands)
            self.interval = 9 if "set interval 9" in commands else 8

        def fortiadc_audit_read(self):
            if self.applied_blocks:
                self.return_reads = 0
                raise fortiadc_audit_rejected("truncated")
            return super().fortiadc_audit_read()

    device = LateBinding()
    runtime = make_runtime(tmp_path, device)
    change = request(table="system health-check", key="test-check", changes={"interval": 9})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "unknown"
    assert record["reason"] == "compensation requires intervention: the health check gained a pool reference"
    assert device.interval == 9 and len(device.applied_blocks) == 1


class PoolBindingCapture(SessionCapture):
    def __init__(self):
        super().__init__()
        self.pools["fixture-pool"] = {}

    def bind(self, binding):
        if binding == "static":
            self.virtual_servers["vs-a"]["load-balance-pool"] = "fixture-pool"
        else:
            self.virtual_servers["vs-a"].update({"content-routing": "enable", "content-routing-list": "fixture-rule"})

    def query(self, command):
        if command == "show full-configuration load-balance content-routing fixture-rule":
            self.queries.append(command)
            # Derived from the measured content-routing entry in the pool member fixtures.
            return "config load-balance content-routing\nedit fixture-rule\nset load-balance-pool fixture-pool\nnext\nend\n"
        return super().query(command)


@pytest.mark.parametrize(("binding", "reason"), [
    ("static", "can only be removed by undo while the pool is unused"),
    ("dynamic", "used by dynamic routing cannot be removed"),
    (None, None),
])
def test_compensation_rechecks_last_created_member_dependencies(tmp_path, binding, reason):
    class LateBinding(PoolBindingCapture):
        def fortiadc_audit_read(self):
            if self.applied_blocks:
                if binding:
                    self.bind(binding)
                raise fortiadc_audit_rejected("truncated")
            return super().fortiadc_audit_read()

    device = LateBinding()
    runtime = make_runtime(tmp_path, device)
    change = request(op="create", key="fixture-pool:9", changes={"real-server": "rs-new", "status": "disable"})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == ("unknown" if reason else "reverted"), steps(record)
    if reason:
        assert reason in record["reason"] and "compensation_conflict" in steps(record)
    assert len(device.applied_blocks) == (1 if reason else 2)
    assert (9 in device.pools["fixture-pool"]) == bool(reason)


def test_undo_preview_rejects_last_member_when_dynamic_route_selects_pool(tmp_path):
    device = PoolBindingCapture()
    runtime = make_runtime(tmp_path, device)
    change = request(op="create", key="fixture-pool:9", changes={"real-server": "rs-new", "status": "disable"})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "confirmed", steps(record)
    device.bind("dynamic")
    undo = execute.preview_undo(runtime, record["change_id"], "return the member")
    assert undo["result"] == "rejected"
    assert "used by dynamic routing cannot be removed" in undo["reasons"][0]
    assert len(device.applied_blocks) == 1


def test_partial_write_without_matching_readback_stays_unknown(tmp_path):
    class PartialWrite(SessionCapture):
        def apply(self, commands, spec):
            self.applied_blocks.append(commands)
            self.pools["pool-a"][1]["pool_member_weight"] = "7"
            raise DeviceRefused(commands.index("set pool_member_weight 7") + 1)

    device = PartialWrite()
    runtime = make_runtime(tmp_path, device)
    change = request(changes={"pool-member-weight": 7, "status": "disable"})
    approved = execute.preview(runtime, "adc", change)["plan_sha256"]
    record = execute.apply(runtime, "adc", change, expected_plan_sha256=approved)
    assert record["result"] == "unknown"
    assert "change_failed" in steps(record) and "compensation_conflict" in steps(record)
    assert len(device.applied_blocks) == 1 and device.pools["pool-a"][1]["status"] == "enable"
