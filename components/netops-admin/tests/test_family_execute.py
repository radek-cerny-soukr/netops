"""The change under the safeguard asks the module of the family; the role keeps the journal and the order of the steps."""

import ast
import datetime
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import execute, plugin_host
from netops_admin.errors import Rejected
from netops_core.host import role_callback
from netops_core.plugins.ju.plan import junos_aaa

SOURCE = Path(execute.__file__).with_name("execute_change.py")
CYCLE = ("runs_cycle", "run_cycle")
# The decisions and steps that each family holds.
OWNED = {
    "ft": (*CYCLE, "management_readback", "wait_for_readback", "check_created_uuid", "community_readback",
           "readback_codes", "journal_identity", "expected_identity", "journal_new_identity", "return_arguments",
           "checked_policy_return", "trusthost_refusal", "trusthost_write_refusal", "proves_trusthost", "new_login",
           "trusthost_too_late", "check_trusthost_removal", "ntp_safeguard", "ntp_checkpoint", "settle_ntp",
           "log_access", "switch_port_changed", "api_prewrite", "phase2_prewrite", "write_commands",
           "audited_snapshot", "bind_generated", "audit_source", "transaction_audit", "public_findings",
           "verify_api_change", "check_api_removal"),
    "xt": (*CYCLE, "write_spec", "new_login", "separate_save_refusal"),
    "cisco": (*CYCLE, "observe_link", "bounce_refusal", "identity_recheck_failure", "recheck_before_write",
              "write_spec", "require_accepted", "accounts_after", "new_login", "left_to_safeguard",
              "require_identity"),
    "eos": (*CYCLE, "polls_readback", "changes_in_session", "session_returned"),
    "junos": (*CYCLE, "observe_arguments", "commits_batch", "install_batch", "candidate_discarded", "write_spec",
              "restarted_timer", "bind_committed_secret", "check_plans", "verifies_step"),
}


def family(name):
    if name in ("eos", "junos"):
        return plugin_host.family_layer(name, f"adapter.family_{name}_change")
    if name == "ft":
        return plugin_host.family_layer("fortios", "adapter.change_fortinet")
    if name == "xt":
        return plugin_host.xt_layer("adapter.change_extreme")
    return plugin_host.cisco_layer(f"adapter.family_{name}_change")


def raises(error):
    def call(*_arguments, **_options):
        raise error
    return call


@pytest.mark.parametrize("name", OWNED)
def test_the_family_holds_its_part_of_the_change(name):
    module = family(name)
    assert [each for each in OWNED[name] if not callable(getattr(module, each, None))] == []


def test_the_shared_change_compares_no_platform_and_only_selects_the_fortios_adapter():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    platforms = plugin_host.registry().aliases.keys() | plugin_host.registry().systems | {"iosxe", "nxos", "junos"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            values = {each.value for each in ast.walk(node) if isinstance(each, ast.Constant)}
            assert not values & platforms, node.lineno
            if isinstance(node.ops[0], (ast.Is, ast.IsNot)) and ast.unparse(node.left) == "adapter":
                assert ast.unparse(node.comparators[0]) == "exec_fortios", node.lineno


@pytest.mark.parametrize("platform, kind, owner", [
    ("fortios", "poe-cycle", "ft"), ("exos", "port-bounce", "xt"), ("eos", "poe-cycle", "eos"),
    ("junos", "port-bounce", "junos"), ("iosxe", "poe-cycle", "cisco"), ("nxos", "port-bounce", "cisco"),
    ("nxos", "poe-cycle", None), ("fortiadc", "port-bounce", None), ("fortios", "change", None),
])
def test_one_family_runs_the_port_cycle(platform, kind, owner):
    device, record = SimpleNamespace(platform=platform), {"kind": kind}
    assert [name for name in OWNED if family(name).runs_cycle(device, record, execute.CYCLE_KINDS)] == (
        [owner] if owner else [])


# --- Fortinet ---------------------------------------------------------------------------------------------------------

class Trusthost:
    """The adapter and the account checks of a trusthost plan."""

    def __init__(self, seconds=600, refused=None, absent=True, state=lambda *_: "accounts", bind=lambda *_: None):
        self.now = datetime.datetime(2026, 1, 1)
        self.record = {"safeguard": {"fire_at": (self.now + datetime.timedelta(seconds=seconds)).strftime(
            execute.FIRE_AT_FORMAT)}}
        self.refused, self.absent, self.left, self.validated = refused, absent, [], []
        self.check_write_state, self.bind_plan = state, bind
        self.observe = lambda *_arguments: "observed"

    def clock(self, _access):
        return self.now

    def before_write(self, _access, _record, left, _device):
        self.left.append(left)
        return self.refused

    def safeguard_absent(self, *_arguments):
        return self.absent

    def validate_record(self, _runtime, _device, _record, accounts, side):
        self.validated.append((accounts, side))

    def refusal(self, plan):
        return family("ft").trusthost_refusal(True, self, None, self, None, None, self.record, plan, monotonic=None)

    def write_refusal(self):
        return family("ft").trusthost_write_refusal(True, self, None, self, None, None, self.record, {})


def test_an_unchanged_trusthost_plan_may_install_its_safeguard():
    assert Trusthost().refusal({"key": "admin"}) is None
    assert family("ft").trusthost_refusal(False, None, None, None, None, None, {}, {}, monotonic=None) is None


@pytest.mark.parametrize("fields, expected", [
    (dict(bind=lambda _access, _device, plan, *_: plan.update(trust_after="other")),
     dict(reason_codes=["plan_changed"], reason_details=[])),
    (dict(state=raises(OSError("synthetic"))), dict(reason_code="plan_changed")),
    (dict(state=raises(Rejected(["changed"]))), dict(reason_code="plan_changed")),
])
def test_a_changed_trusthost_plan_is_refused(fields, expected):
    plan = {"key": "admin"}
    assert Trusthost(**fields).refusal(plan) == (execute.PLAN_CHANGED, expected)
    assert plan == {"key": "admin"}


def test_a_coded_trusthost_refusal_of_the_role_keeps_its_code_and_reason():
    details = [{"code": "fortios_session_source_unknown"}]
    refused = Rejected(["no source"], reason_codes=["fortios_session_source_unknown"], reason_details=details)
    assert Trusthost(state=raises(refused)).refusal({}) == (
        "no source", dict(reason_codes=["fortios_session_source_unknown"], reason_details=details))


def test_a_trusthost_change_is_not_written_without_its_proofs():
    lab = Trusthost(seconds=90)
    assert lab.write_refusal() is None and lab.left == [90.0]
    assert Trusthost(refused="no time").write_refusal() == "no time"
    lab = Trusthost()
    lab.clock = raises(OSError("synthetic"))
    assert lab.write_refusal() == "the trusthost safeguard could not be verified before writing"
    assert Trusthost(state=raises(Rejected(["changed"]))).write_refusal() == execute.PLAN_CHANGED


@pytest.mark.parametrize("trusthost, seconds, late", [(True, 29, True), (True, 30, False), (False, 0, False)])
def test_a_trusthost_change_is_confirmed_only_in_time(trusthost, seconds, late):
    lab = Trusthost(seconds=seconds)
    device = SimpleNamespace(confirm_margin_seconds=30)
    assert family("ft").trusthost_too_late(trusthost, lab, None, lab.record, device) is late


def test_a_trusthost_safeguard_must_be_gone_after_the_removal():
    lab = Trusthost()
    family("ft").check_trusthost_removal(True, lab, None, lab, None, None, lab.record, "text")
    assert lab.validated == [("observed", "after")]
    lab.absent = False
    with pytest.raises(Rejected, match="trusthost safeguard cleanup could not be verified"):
        family("ft").check_trusthost_removal(True, lab, None, lab, None, None, lab.record, "text")
    family("ft").check_trusthost_removal(False, None, None, None, None, None, {}, "text")


def test_the_forced_login_failure_keeps_its_class():
    from netops_admin import admin_accounts

    login = family("ft").new_login(True, SimpleNamespace(verify_fresh=raises(admin_accounts.ForcedLoginFailure(["x"]))),
                                   None, None, {}, Trusthost(), monotonic=None, fail_check=True)
    assert login[:3] == ("trust_fresh_logins", "trust_login_failed", "new administrator login unverified")
    with pytest.raises(admin_accounts.ForcedLoginFailure):
        login[3]()


def test_a_changed_api_administrator_checksum_is_refused_after_the_removal():
    tab_admin = plugin_host.exports("fortios_tab_admin")

    class Access:
        def query(self, command):
            if command == tab_admin.API_CHECKSUM:
                return "system.api-user: %s\n" % " ".join(["ab"] * 16)
            return 'config system api-user\n    edit "automation"\n    next\nend\n'

    module = family("ft")
    checksum = tab_admin.api_checksum(Access())
    module.check_api_removal(True, Access(), checksum)
    module.check_api_removal(False, None, None)
    with pytest.raises(Rejected, match="checksum changed during safeguard removal") as refused:
        module.check_api_removal(True, Access(), "other")
    assert refused.value.reason_codes == [tab_admin.MANAGEMENT_READBACK]


@pytest.mark.parametrize("table, expected", [("API_TABLE", ("state",)), ("PROFILE", None)])
def test_only_an_api_administrator_ends_its_postcheck_with_the_management_readback(monkeypatch, table, expected):
    batch = plugin_host.native("admin.batch")
    seen = []
    monkeypatch.setattr(batch, "management_readback", lambda *arguments, host: seen.append(arguments) or "state")
    name = batch.API_TABLE if table == "API_TABLE" else next(iter(batch.MANAGEMENT_TABLES - {batch.API_TABLE}))
    assert family("ft").management_readback(True, None, {"table": name}, 1, None) == expected
    assert len(seen) == 1
    assert family("ft").management_readback(False, None, {"table": name}, 1, None) is None


def test_the_identity_of_the_object_is_journaled_only_when_the_device_gave_one():
    module, record = family("ft"), {}
    module.journal_identity(record, None)
    module.journal_new_identity(record, [])
    module.journal_confirmed(record, [], False, None)
    assert record == {} and module.expected_identity({"a": 1}, []) == {"a": 1}
    identity = [{"new_uuid": "new"}]
    module.journal_identity(record, "created")
    module.journal_new_identity(record, identity)
    module.journal_confirmed(record, identity, True, "sum")
    assert record == {"fortios_object_uuid": "created", "confirm_identity": identity, "warnings": identity,
                      "api_after_checksum": "sum"}
    assert module.expected_identity({"uuid": "old"}, identity) == {"uuid": "new"}


# --- Extreme ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("snapshot, verdict, expected", [
    (lambda: "text", {"result": "match"}, None),
    (lambda: "text", {"result": "mismatch", "differences": ["a", "b"]},
     ("2 differences", "running configuration changed; save skipped", ["a", "b"])),
    (raises(OSError("synthetic")), None, ("OSError", "running configuration could not be verified; save skipped", None)),
])
def test_a_separate_save_needs_the_verified_running_configuration(monkeypatch, snapshot, verdict, expected):
    table = next(iter(plugin_host.xt_layer("adapter.exec_exos").SEPARATE_SAVE))
    monkeypatch.setattr(plugin_host.host().engine, "verify", lambda *_arguments, **_options: verdict)
    access = SimpleNamespace(snapshot=snapshot)
    assert family("xt").separate_save_refusal("exec_exos", access, {"table": table}) == expected
    assert family("xt").separate_save_refusal("exec_exos", None, {"table": "vlan"}) is None
    assert family("xt").separate_save_refusal("eos", None, {"table": table}) is None


# --- Cisco, EOS and Junos ---------------------------------------------------------------------------------------------

def test_a_changed_cisco_starting_scope_is_not_written(monkeypatch):
    from netops_core.plugins.cs.plan import cisco_accounts

    verdict = {"result": "match"}
    monkeypatch.setattr(cisco_accounts, "plan_start", lambda *_: None)
    monkeypatch.setattr(plugin_host.host().admin_accounts, "verify", role_callback(lambda *_: verdict))
    check = family("cisco").identity_recheck_failure
    access = SimpleNamespace(snapshot=lambda: "text")
    assert check(True, None, None, access, None, {}, {}) is None
    verdict["result"] = "mismatch"
    assert check(True, None, None, access, None, {}, {}) == "Rejected"
    assert check(True, None, None, SimpleNamespace(snapshot=role_callback(raises(OSError()))), None, {}, {}) == "OSError"
    assert check(False, None, None, None, None, {}, {}) is None


def test_a_span_session_is_checked_again_before_the_write(monkeypatch):
    from netops_core.plugins.cs.plan import cisco_capture_profiles

    verdict, seen = {"result": "match"}, []
    monkeypatch.setattr(plugin_host.host().engine, "verify", role_callback(lambda *_: verdict))
    plan = {"platform": "iosxe", "table": cisco_capture_profiles.SPAN, "op": "create", "prechecks": ["earlier"]}
    adapter = SimpleNamespace(plan_prechecks=lambda *arguments: seen.append(arguments[2]["prechecks"]))
    access = SimpleNamespace(snapshot=lambda: "text")
    family("cisco").recheck_before_write(adapter, access, None, plan)
    assert seen == [[]] and plan["prechecks"] == ["earlier"]
    verdict["result"] = "mismatch"
    with pytest.raises(Rejected) as refused:
        family("cisco").recheck_before_write(adapter, access, None, plan)
    assert refused.value.reason_codes == ["plan_changed"] and len(seen) == 1


@pytest.mark.parametrize("when", ["before", "during"])
def test_a_cisco_identity_must_hold_through_the_confirmation(monkeypatch, when):
    from netops_core.plugins.cs.plan import cisco_accounts

    monkeypatch.setattr(cisco_accounts, "matches_after", lambda *_: False)
    with pytest.raises(Rejected, match="the verified Cisco identity changed %s confirmation" % when):
        family("cisco").require_identity(True, None, None, None, None, {}, {}, "text", when)
    family("cisco").require_identity(False, None, None, None, None, {}, {}, "text", when)


def test_a_cisco_identity_change_needs_every_line_accepted():
    plan = {"commands": ["a", "b"]}
    family("cisco").require_accepted(True, 2, plan)
    family("cisco").require_accepted(False, None, plan)
    with pytest.raises(Rejected, match="did not acknowledge"):
        family("cisco").require_accepted(True, 1, plan)


def test_an_unproved_session_discard_is_not_a_return(monkeypatch):
    access = SimpleNamespace(snapshot=lambda: "text")
    monkeypatch.setattr(execute, "_returned", lambda *_: True)
    returned = partial(family("eos").session_returned, check_returned=plugin_host._service(execute._returned))
    assert returned(False, None, access, {}, {}, None) is None
    assert returned(True, SimpleNamespace(discard_routing_session=lambda *_: True), access, {}, {}, None) is True
    assert returned(True, SimpleNamespace(discard_routing_session=lambda *_: False), access, {}, {}, None) is False
    assert returned(True, SimpleNamespace(discard_routing_session=raises(OSError())), access, {}, {}, None) is False


@pytest.mark.parametrize("install, problems, answered, failed", [
    (None, [], None, None), (None, ["unread"], None, 1), ("refused", ["busy"], None, None), (None, ["bad"], 2, 2),
])
def test_an_unverified_atomic_batch_names_its_failed_step(install, problems, answered, failed):
    record = {"safeguard": {"install": install}, "steps": [],
              "batch_results": [{"index": 1, "result": "planned"}, {"index": 2, "result": "planned"}]}
    access = SimpleNamespace(line_sent=None)

    def apply_batch(current, *_arguments):
        assert current.line_sent == "sent"
        return problems, 7.0, answered

    result = family("junos").install_batch(SimpleNamespace(monotonic=None), SimpleNamespace(apply_batch=apply_batch),
                                           access, record, {}, None, 1.0, None, "sent",
                                           started_batch_steps=plugin_host._service(execute._started_batch_steps))
    assert result == (problems, 7.0, failed) and access.line_sent is None
    assert [each["index"] for each in record["batch_results"] if each["result"] == "failed"] == (
        [failed] if failed else [])


def test_a_changed_junos_secret_is_not_deleted(monkeypatch):
    monkeypatch.setattr(junos_aaa, "capture", lambda *_: "current")
    monkeypatch.setattr(junos_aaa, "tag", lambda key, _plan, value: key + value)
    monkeypatch.setattr(junos_aaa, "spec_for_secret", lambda _access, spec: "secret " + spec)
    access = SimpleNamespace(snapshot=lambda: "text")
    plan = {"op": "delete", "table": "t", "key": "k", junos_aaa.STATE: {"tag": "key-current"}}
    write_spec = family("junos").write_spec
    assert write_spec(lambda: "key-", access, "spec", plan, "chosen") == "secret spec"
    assert write_spec(None, None, "spec", {}, "chosen") == "chosen"
    plan[junos_aaa.STATE]["tag"] = "key-other"
    with pytest.raises(Rejected) as refused:
        write_spec(lambda: "key-", access, "spec", plan, "chosen")
    assert refused.value.reason_codes == ["plan_changed"]


def test_a_restored_junos_secret_must_be_the_original(monkeypatch):
    monkeypatch.setattr(junos_aaa, "capture", lambda *_: "$9$committed")
    monkeypatch.setattr(junos_aaa, "tag", lambda *_: "tag")
    monkeypatch.setattr(junos_aaa, "SECRET", SimpleNamespace(fullmatch=lambda value: value.startswith("$9$")))
    bind = family("junos").bind_committed_secret
    plan = {"op": "create", "table": "t", "key": "k", junos_aaa.STATE: {}}
    with pytest.raises(Rejected) as refused:
        bind(lambda: "key", SimpleNamespace(junos_aaa_secret="$9$original"), plan, "text")
    assert refused.value.reason_codes == ["secret_readback_unverified"] and plan[junos_aaa.STATE] == {}
    bind(lambda: "key", SimpleNamespace(junos_aaa_secret="$9$committed"), plan, "text")
    assert plan[junos_aaa.STATE] == {"committed_tag": "tag"}


def test_a_restarted_junos_timer_reports_its_failure():
    restarted = family("junos").restarted_timer
    error = OSError("synthetic")
    assert restarted(False, SimpleNamespace(), None, {}) is None
    assert restarted(True, SimpleNamespace(safeguard_rearmed=raises(error)), None, {}) is None
    assert restarted(False, SimpleNamespace(safeguard_rearmed=lambda *_: []), None, {}) == ([], None)
    assert restarted(False, SimpleNamespace(safeguard_rearmed=raises(error)), None, {}) == (
        ["the timer after the change is unreadable (OSError)"], error)
