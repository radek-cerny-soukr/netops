"""The Cisco steps of an Admin change, its return and its verification, isolated from the roles and from modules that
other parts of the family provide.

The fakes stand for the other Cisco modules and for the Admin host. The flow modules are real."""

import inspect
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from netops_core import host as contracts, registry
from netops_core.api import Family, Rejected
from netops_core.domain import Role
from netops_core.plugins import cs

PREFIX = cs.__name__ + "."
# Names that other modules take from each layer.
NAMES = {
    "apply": """CLEAR_HELP checkpoint_kind clear_takes_impact cycle_action exec_action execute_user is_checkpoint
        is_exec_action is_snmp_user journal_fields own_clear previews_only refuse_upgrade reject_user_update
        require_port_preview saves_ios wireless_client""",
    "change": """accounts_after bounce_refusal changes_identity identity_recheck_failure journals_accounts
        left_to_safeguard new_login observe_link recheck_before_write require_accepted require_identity waits_for_link
        write_spec""",
    "clear": "_execute_cisco_checkpoint _execute_ios_save",
    "device_access": """ECHOED_READ_PLATFORMS MULTIPLEXED_SSH_PLATFORMS SESSION_LISTINGS SHARED_SSH_PLATFORMS
        cisco_password_query query_seconds without_echo""",
    "recover": """_recover_capture account_after account_plan bounce_confirmed capture_unfinished channel_access cycle
        recover_bounce recover_cycle recover_snmp_user refresh_sent snmp_user""",
    "return": """_block_exec_banner_loss _exec_banner_lost _snmp_notify_matches awaits_enrollment bounded_read
        enrollment_deadline reads_disarmed require_notify_binding restores_baseline running_only settlement_reserve
        timer_absent unverified_return""",
    "stored": """OPTIONAL_FIELDS POE_CYCLE_TABLES SAVE_PLATFORMS check_accounts check_batch_step check_clear_entries
        check_exec_actions check_link_state check_maintenance check_member_state check_notify_binding
        check_wireless_clear cycles_inline_power has_secret_object invalid_startup_save lacks_batch_mark
        port_impact_fields reads_cdp refuses_endpoint_impact secret_names valid_secret_create valid_secret_remove""",
    "undo": """account_password compares_check_view created_snmp_user inverse_changes refuse_checkpoint
        refuse_returned_capture save_kinds unblock_access""",
    "verify": """acl_sequence batch_text effective_states entries expected_rest nat_rest_digest nat_vfr_differences
        owns_entries require_verifiable set_platform""",
}
# What family_cisco_stored takes from the other modules while it is imported.
STORED_IMPORTS = {
    "plan.cisco_accounts": dict(FIELD="account-field"),
    "plan.cisco_bgp_profiles": dict(REFRESH="bgp-refresh"),
    "plan.cisco_capture_profiles": {},
    "plan.cisco_edge_gateway": dict(NAT_VFR_FIELD="nat-field"),
    "plan.cisco_port_settings": dict(PLATFORMS=("ios", "iosxe", "nxos"), TABLES=("port-setting",)),
    "plan.cisco_routing": dict(registered=lambda platform, table: table == "route"),
    "plan.cisco_snmp_profile": {},
    "plan.cisco_snmp_vacm": dict(OPERATIONAL_NOTIFY="notify-field"),
    "plan.ios": dict(PLATFORMS=("ios", "iosxe"), POE_CYCLE_TABLE="poe-cycle"),
    "plan.nxos": dict(impact_table=lambda table: table == "interface"),
    "adapter.cisco_maintenance": {},
    "adapter.cisco_restore": {},
    "adapter.ios_save": {},
}
RUNTIME, DEVICE, ACCESS = object(), SimpleNamespace(platform="ios"), object()


def run(script, *arguments):
    subprocess.run([sys.executable, "-B", "-c", script, *arguments], check=True, timeout=120)


def test_layers_load_without_roles_and_other_plugins():
    run("""
import sys
from netops_core import plugins, registry
from netops_core.api import Family

prefix = "netops_core.plugins.cs."
for name in sys.argv[1:]:
    registry.layer(Family.CISCO, "adapter.family_cisco_" + name)
loaded = {name for name in sys.modules if name.startswith("netops_core.plugins.")}
own = {prefix + "adapter.family_cisco_" + name for name in sys.argv[1:]}
assert loaded - own == {prefix[:-1], prefix + "adapter"}, loaded - own
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert "cs" in plugins.PACKAGE_NAMES and not plugins._ROLES
""", *sorted(NAMES.keys() - {"stored"}))


@pytest.mark.parametrize("first", ["import", "registry"])
def test_import_and_registry_share_the_module(first):
    script = """
import sys
from ast import literal_eval
from importlib import import_module
from types import ModuleType
from pytest import MonkeyPatch
from netops_core import registry
from netops_core.api import Family

first, imports, *names = sys.argv[1:]
prefix = "netops_core.plugins.cs."
for package in ("plan", "adapter"):
    import_module(prefix + package)
for name, members in literal_eval(imports).items():
    module = ModuleType(prefix + name)
    vars(module).update(members)
    sys.modules[module.__name__] = module
for name in names:
    suffix = "adapter.family_cisco_" + name
    path = prefix + suffix
    if first == "import":
        direct = import_module(path)
    layer = registry.layer(Family.CISCO, suffix)
    if first == "registry":
        direct = import_module(path)
    assert direct is layer is sys.modules[path]
    assert layer.__name__ == path
    member = "Rejected" if hasattr(layer, "Rejected") else "re"
    for source, target in ((direct, layer), (layer, direct)):
        with MonkeyPatch.context() as patch:
            patch.setattr(source, member, path)
            assert getattr(target, member) == path
"""
    constants = {name: {key: value for key, value in members.items() if not callable(value)}
                 for name, members in STORED_IMPORTS.items()}
    run(script, first, repr(constants), *sorted(NAMES))


def fake(monkeypatch, **modules):
    """Replace other Cisco modules; the names start with plan_ or adapter_."""
    found = {}
    for name, members in modules.items():
        layer, _, short = name.partition("_")
        module = ModuleType(PREFIX + layer + "." + short)
        vars(module).update(members)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        monkeypatch.setattr(sys.modules[PREFIX + layer], short, module, raising=False)
        found[short] = module
    return SimpleNamespace(**found)


@pytest.fixture
def layers(monkeypatch):
    """The nine modules; the one that needs the others during its import gets the fakes."""
    for name in ("plan", "adapter"):
        __import__(PREFIX + name)
    stored = "adapter.family_cisco_stored"
    fake(monkeypatch, **{name.replace(".", "_", 1): members for name, members in STORED_IMPORTS.items()})
    monkeypatch.delitem(sys.modules, PREFIX + stored, raising=False)
    monkeypatch.delattr(sys.modules[PREFIX + "adapter"], "family_cisco_stored", raising=False)
    yield SimpleNamespace(**{name.rstrip("_"): registry.layer(Family.CISCO, "adapter.family_cisco_" + name)
                             for name in NAMES}, returning=registry.layer(Family.CISCO, "adapter.family_cisco_return"))
    sys.modules.pop(PREFIX + stored, None)
    vars(sys.modules[PREFIX + "adapter"]).pop("family_cisco_stored", None)


@pytest.mark.parametrize("name", NAMES)
def test_every_name_is_offered(layers, name):
    module = getattr(layers, name)
    assert [entry for entry in NAMES[name].split() if not hasattr(module, entry)] == []
    assert module.__name__ == PREFIX + "adapter.family_cisco_" + name


PROTOCOLS = dict(execute=contracts.CiscoExecution, access=contracts.CiscoAccess, admin_accounts=contracts.CiscoAccounts,
                 config=contracts.CiscoConfig, engine=contracts.CiscoEngine, oneshot=contracts.CiscoOneshot,
                 profiles=contracts.CiscoProfiles, save=contracts.CiscoSave)


@contextmanager
def admin(**groups):
    """An active Admin call. Every service call is checked against its protocol and recorded."""
    calls = []

    def service(group, name, answer):
        signature = inspect.signature(getattr(PROTOCOLS[group], name))

        def call(*args, **kwargs):
            signature.bind(None, *args, **kwargs)
            calls.append((name, *args, *([kwargs] if kwargs else [])))
            return answer(*args, **kwargs) if inspect.isfunction(answer) else answer
        return call

    bound = {}
    for group, members in groups.items():
        assert members.keys() <= contracts.get_protocol_members(PROTOCOLS[group])
        bound[group] = SimpleNamespace(**{
            name: service(group, name, value) if inspect.isfunction(inspect.getattr_static(PROTOCOLS[group], name, None))
            else value for name, value in members.items()})
    with contracts.converting_errors(lambda error: None, host=lambda: SimpleNamespace(**bound), role=Role.ADMIN):
        yield calls


class Deadline:
    """The Deadline of the Admin as far as these steps use it."""

    made = []

    def __init__(self, runtime, seconds, expired):
        self.arguments, self.expired, self.reads, self.polls = (runtime, seconds, expired), expired, [], []
        self.tightened, self.remaining, self.polling = [], 1, True
        type(self).made.append(self)

    def left(self):
        return self.remaining

    def tighten(self, end, expired):
        self.tightened.append((end, expired))

    def read(self, access, query, *arguments, floor):
        self.reads.append((access, arguments, floor))
        return query(access, *arguments)

    def poll(self, wanted, *, reserve=0):
        self.polls.append((wanted, reserve))
        return self.polling


@pytest.fixture(autouse=True)
def deadlines():
    Deadline.made = []
    return Deadline.made


def journal(**members):
    return dict(PLAN_CHANGED="plan changed", spec=lambda record, **_: "spec", step=None, error_detail="detail",
                finish=lambda runtime, record, result, *_, **__: result, Deadline=Deadline, **members)


def steps(calls):
    return [call[3] for call in calls if call[0] in ("step", "finish")]


# apply and preview --------------------------------------------------------------------------------------------------

def test_exec_actions_come_from_the_host(monkeypatch, layers):
    seen = []
    fake(monkeypatch, plan_cisco_routing=dict(PLATFORMS=("ios",)),
         adapter_cisco_restore=dict(OP="restore", target=lambda *a: seen.append(("restore", *a))),
         adapter_cisco_maintenance=dict(OP="upgrade", upgrade_request=lambda *a: seen.append(("upgrade", *a))))
    restore, upgrade = SimpleNamespace(op="restore", table="saved"), SimpleNamespace(op="upgrade", table="image")
    with pytest.raises(contracts.HostUnavailable):
        layers.apply.is_exec_action("restore")
    with admin(profiles=dict(CISCO_EXEC_ACTIONS={"restore": "saved", "upgrade": "image"})):
        assert layers.apply.is_exec_action("restore") and not layers.apply.is_exec_action("update")
        assert layers.apply.exec_action("ios", restore, None) and layers.apply.exec_action("ios", upgrade, None)
        assert layers.apply.exec_action("ios", SimpleNamespace(op="update", table="vlan"), None) is False
        for platform, request, action in (("junos", restore, None), ("ios", restore, "cycle"),
                                          ("ios", SimpleNamespace(op="restore", table="image"), None)):
            with pytest.raises(Rejected) as error:
                layers.apply.exec_action(platform, request, action)
            assert error.value.reason_codes == ["action_unsupported"]
    assert seen == [("restore", "ios", restore), ("upgrade", "ios", upgrade)]


# change -------------------------------------------------------------------------------------------------------------

def test_the_link_is_observed_within_the_deadline(monkeypatch, layers, deadlines):
    def observe(access, plan, *, start_link_poll):
        assert access is ACCESS
        start_link_poll()()
        return "attributes"

    fake(monkeypatch, plan_cisco_port_settings=dict(LINK_SETTLE_SECONDS=20, observe=observe))
    runtime = SimpleNamespace(monotonic=lambda: 100)
    device, plan = SimpleNamespace(confirm_margin_seconds=30), {}
    with admin(execute=journal(), engine=dict(observed_state="state")) as calls:
        assert layers.change.observe_link(runtime, ACCESS, plan, device, 200) == "state"
    assert calls == [("observed_state", plan, "attributes")]
    deadline, = deadlines
    assert deadline.arguments == (runtime, 70, "the Cisco configuration readback deadline was reached")
    assert deadline.tightened == [(120, "the Cisco link readback deadline was reached")]
    assert deadline.reads == [(ACCESS, (), 0)] and deadline.polls == [(1, 1)]


@pytest.mark.parametrize("failure,expected", [
    (None, None),
    (Rejected(["port moved"], reason_codes=["moved"]), (None, "port moved", {"reason_codes": ["moved"]})),
    (OSError(), (("action_preflight_failed", "OSError"), "could not recheck the port before the bounce",
                 {"reason_code": "state_unreadable"})),
])
def test_the_bounce_is_rechecked(monkeypatch, layers, failure, expected):
    adapter = fake(monkeypatch, adapter_exec_nxos={}).exec_nxos

    def recheck(*_):
        if failure:
            raise failure

    with admin(oneshot=dict(recheck=recheck)) as calls:
        assert layers.change.bounce_refusal(adapter, {"kind": "port-bounce"}, ACCESS, DEVICE, "plan") == expected
        assert layers.change.bounce_refusal(adapter, {"kind": "change"}, ACCESS, DEVICE, "plan") is None
        assert layers.change.bounce_refusal(object(), {"kind": "port-bounce"}, ACCESS, DEVICE, "plan") is None
    assert calls == [("recheck", ACCESS, DEVICE, adapter, "plan")]


@pytest.mark.parametrize("result,failure", [("match", None), ("mismatch", "Rejected")])
def test_the_account_scope_is_verified_before_the_write(monkeypatch, layers, result, failure):
    started = []
    fake(monkeypatch, plan_cisco_accounts=dict(plan_start=lambda *a: started.append(a)))
    access = SimpleNamespace(snapshot=lambda: "text")
    with admin(admin_accounts=dict(verify={"result": result})) as calls:
        assert layers.change.identity_recheck_failure(True, RUNTIME, "adapter", access, DEVICE, "record", "plan") == failure
        assert layers.change.identity_recheck_failure(False, *[None] * 6) is None
    assert started == [(RUNTIME, "adapter", access, DEVICE, "record", "plan", "text")]
    assert calls == [("verify", RUNTIME, "plan", b"text", "before")]


@pytest.mark.parametrize("result", ["match", "mismatch"])
def test_a_scoped_plan_is_verified_before_the_write(monkeypatch, layers, result):
    checks = []
    fake(monkeypatch, plan_cisco_capture_profiles=dict(SPAN="span"),
         plan_cisco_snmp_profile=dict(vacm=SimpleNamespace(manages=lambda platform, table: table == "group")))
    adapter = SimpleNamespace(plan_prechecks=lambda *a: checks.append(a))
    access = SimpleNamespace(snapshot=lambda: "text")
    with admin(engine=dict(verify={"result": result}), execute=dict(PLAN_CHANGED="plan changed")) as calls:
        layers.change.recheck_before_write(adapter, access, DEVICE, {"platform": "ios", "table": "vlan"})
        assert not calls
        plan = {"platform": "ios", "table": "group", "prechecks": ["one"]}
        if result == "match":
            layers.change.recheck_before_write(adapter, access, DEVICE, plan)
            assert checks == [(access, DEVICE, {**plan, "prechecks": []}, "text")]
        else:
            with pytest.raises(Rejected) as error:
                layers.change.recheck_before_write(adapter, access, DEVICE, plan)
            assert (error.value.reasons, error.value.reason_codes) == (["plan changed"], ["plan_changed"])
            assert not checks
    assert calls == [("verify", plan, b"text", "before")]


@pytest.mark.parametrize("identity", [False, True])
@pytest.mark.parametrize("answer", [NotImplemented, True, False])
def test_a_new_login_asks_the_eos_service_first(monkeypatch, layers, deadlines, identity, answer):
    seen = []
    fake(monkeypatch, plan_cisco_port_settings=dict(PLATFORMS=("ios",)),
         plan_cisco_management_auth=dict(TABLES=("login",), fresh_logins=lambda *a: seen.append(("logins", *a))),
         plan_cisco_accounts=dict(fresh_check=lambda *a: seen.append(("check", *a)),
                                  fresh_subject=lambda *a: seen.append(("subject", *a))))
    runtime = SimpleNamespace(monotonic=lambda: 100)
    device, plan = SimpleNamespace(platform="ios", confirm_margin_seconds=10), {"table": "login"}
    arguments = (identity, runtime, ACCESS, device, plan, "spec", "after", 125)
    with admin(execute=journal(), admin_accounts=dict(family_cisco_change__new_login=answer)) as calls:
        *names, logins = layers.change.new_login(*arguments)
        assert names == ["cisco_management_login_verified", "cisco_management_login_failed",
                         "new administrator login unverified"]
        assert not calls
        logins()
        assert layers.change.new_login(False, runtime, ACCESS, device, {"table": "vlan"}, *arguments[5:]) is None
    assert calls == [("family_cisco_change__new_login", ACCESS, device, plan, "after")]
    assert deadlines[0].arguments == (runtime, 15, "new Cisco administrator login timed out")
    expected = [("logins", ACCESS, "ios", plan, "spec")] if answer is NotImplemented else []
    if identity:
        expected.append(("check", ACCESS, "ios"))
        expected += [] if answer is False else [("subject", ACCESS, "spec", plan, "after")]
    assert seen == expected


# clear, save and checkpoint -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("before,failure,expected", [
    ({"running_sha256": "digest"}, None,
     ["change_start", "change_applied", "running_configuration_only", "postcheck_passed", "confirmed"]),
    ({"running_sha256": "other"}, None, ["rejected"]),
    ({"running_sha256": "digest"}, OSError(), ["change_start", "postcheck_failed", "unknown"]),
])
def test_a_checkpoint_is_journalled(monkeypatch, layers, before, failure, expected):
    def dispatch(*arguments):
        assert arguments == (ACCESS, selected, "text", "spec")
        if failure:
            raise failure

    selected = SimpleNamespace(operation="restore")
    fake(monkeypatch, adapter_cisco_restore=dict(
        target=lambda *_: selected, prepare=lambda *_: (before, None, None, None), dispatch=dispatch,
        configuration_digest=lambda *_: "digest", observe=lambda *_: ("observed", None), verified=lambda *_: True))
    plan = {"firmware": "1", "predicted": {"before": before}}
    adapter, record = SimpleNamespace(prechecks=lambda *_, **__: []), {"plan": plan}
    with admin(execute=journal(snapshot="text")) as calls:
        assert layers.clear._execute_cisco_checkpoint(
            RUNTIME, ACCESS, record, DEVICE, SimpleNamespace(table="saved"), adapter) == expected[-1]
    assert steps(calls) == expected
    assert calls[:2] == [("spec", record), ("snapshot", ACCESS, adapter, "saved")]
    if expected == ["rejected"]:
        assert calls[-1] == ("finish", RUNTIME, record, "rejected", "plan changed", {"reason_code": "plan_changed"})
    if failure:
        assert calls[-3:-1] == [("error_detail", plan, failure, "OSError"),
                                ("step", RUNTIME, record, "postcheck_failed", "detail")]


@pytest.mark.parametrize("reads,expected", [
    (["before", "after"], ["change_start", "change_applied", "confirmed"]),
    (["other"], ["rejected"]),
    (["before", "other"], ["change_start", "change_applied", "unknown"]),
])
def test_an_ios_save_reads_back_over_a_new_connection(monkeypatch, layers, reads, expected):
    answers = iter(reads)
    fake(monkeypatch, plan_ios=dict(privilege=lambda text: None),
         adapter_exec_ios=dict(pending=lambda _: None, persist=lambda access, spec: spec == "spec", QUERY_PRIVILEGE="q"),
         adapter_ios_save=dict(read=lambda *_: next(answers)))
    access = SimpleNamespace(check_query=lambda query: query)
    record = {"plan": {"firmware": "1", "predicted": {"before": "before", "after": "after"}}}
    with admin(execute=journal(), access=dict(fresh_ssh_readback=None)) as calls:
        assert layers.clear._execute_ios_save(RUNTIME, access, record) == expected[-1]
    if expected[-1] == "confirmed":
        expected = expected[:-1] + ["postcheck_passed", "confirmed"]
    assert steps(calls) == expected
    if len(reads) > 1:
        assert calls[3] == ("fresh_ssh_readback", access) and calls[2][3] == "change_applied"
    else:
        assert calls == [("finish", RUNTIME, record, "rejected", "plan changed", {"reason_code": "plan_changed"})]


@pytest.mark.parametrize("digest,expected", [
    ("same", ["change_start", "change_applied", "bgp_refresh_sent", "refresh-sent"]), ("other", ["rejected"])])
def test_a_bgp_refresh_is_journalled(monkeypatch, layers, digest, expected):
    before = {"peer": "p", "remote-as": 1, "established": 1, "dropped": 0, "refresh-sent": 1}
    fake(monkeypatch, plan_cisco_bgp_profiles=dict(
             config_digest=lambda *_: digest, refresh_read=lambda *_: {**before, "state": "established", "refresh-sent": 2}),
         plan_cisco_routing=dict(refuse=lambda reason, code: Rejected([reason], reason_codes=[code])),
         plan_cisco_capture_profiles=dict(CaptureTarget=type("CaptureTarget", (), {})),
         adapter_family_cisco_dispatch=dict(BGP_REFRESH_SENT="sent"),
         adapter_family_cisco_prepare=dict(_cisco_bgp_prechecks=lambda *_: before))
    plan = {"platform": "ios", "device": "one", "snapshot_sha256": "same", "commands": ["clear"],
            "predicted": {"before": before}}
    pauses, record = [], {"plan": plan}
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"one": DEVICE}), sleep=pauses.append)
    access = SimpleNamespace(snapshot=lambda: "text", apply=lambda commands, spec: 1 if spec == "spec" else 0)
    with admin(execute=journal(), access=dict(fresh_ssh_readback=None)) as calls:
        assert layers.clear.run_clear(runtime, access, record, object(), "request") == expected[-1]
    assert steps(calls) == expected
    if digest == "same":
        assert ("fresh_ssh_readback", access) in calls and pauses == [3]
        assert calls[-1] == ("finish", runtime, record, "refresh-sent", "sent")
    else:
        assert calls == [("finish", runtime, record, "rejected", "plan changed", {"reason_code": "plan_changed"})]


class HostAccessError(Exception):
    pass


@pytest.mark.parametrize("failure,expected", [
    (None, ["change_start", "capture_export_started", "postcheck_passed", "confirmed"]),
    (HostAccessError(), ["change_start", "postcheck_failed", "unknown"]),
    (TimeoutError(), ["change_start", "postcheck_failed", "unknown"]),
    (OSError(), None),
])
def test_a_capture_takes_the_access_error_of_the_host(monkeypatch, layers, failure, expected):
    def run_capture(access, spec, target, sleep, *, export_started):
        assert (access, spec, sleep) == (reader, "spec", "sleep")
        if failure:
            raise failure
        export_started()
        return "readback"

    target_type = type("CaptureTarget", (), {})
    fake(monkeypatch, plan_ios=dict(clear_snapshot_digest=lambda _: "same"), plan_cisco_capture_profiles=dict(
        CaptureTarget=target_type, capture_prechecks=lambda *_: None, run_capture=run_capture))
    reader = SimpleNamespace(snapshot=lambda: "text")
    runtime = SimpleNamespace(config=SimpleNamespace(devices={"one": DEVICE}), sleep="sleep")
    record = {"device": "one", "plan": {"snapshot_sha256": "same"}}
    with admin(execute=journal(), access=dict(AccessError=HostAccessError)) as calls:
        if expected is None:
            with pytest.raises(OSError):
                layers.clear.run_clear(runtime, reader, record, target_type(), None)
        else:
            assert layers.clear.run_clear(runtime, reader, record, target_type(), None) == expected[-1]
            assert steps(calls) == expected


def test_a_clear_reads_the_clock_and_deadline_of_the_host(monkeypatch, layers, deadlines):
    seen = []

    def readback(plan, observed, age, *, since_send):
        seen.append((observed, age, since_send))
        return True, "readback"

    fake(monkeypatch, plan_cisco_port_auth=dict(REAUTH="reauth"), plan_ios=dict(clear_snapshot_digest=lambda _: "ios"),
         adapter_exec_nxos=dict(observe_clear=lambda *_: "observed"),
         adapter_nxos_clear=dict(readback=readback, config_digest=lambda _: "nxos"),
         adapter_exec_ios=dict(observe_clear=lambda access, target: "observed",
                               clear_readback=lambda *_, **__: (bool(deadlines[0].polls), "readback")))
    access = SimpleNamespace(snapshot=lambda: "text")
    device = SimpleNamespace(reauth_readback_seconds=40)
    runtime = SimpleNamespace(monotonic=lambda: 50, config=SimpleNamespace(devices={"one": device}))
    record = {"plan": {"platform": "nxos", "table": "arp"}, "created_at_epoch": 900, "device": "one"}
    with admin(execute=journal(time=SimpleNamespace(time=lambda: 1000))):
        assert layers.clear.read_back_clear(runtime, access, record, None, spec=None, sent=45, before=None) == (True, "nxos")
        assert seen == [("observed", 100, 5)] and not deadlines
        record["plan"] = {"platform": "iosxe", "table": "reauth"}
        target = SimpleNamespace(table="reauth")
        assert layers.clear.read_back_clear(runtime, access, record, target, spec=None, sent=45, before=1) == (True, "ios")
    deadline, = deadlines
    assert deadline.arguments == (runtime, 40, "reauthentication readback timed out")
    assert deadline.reads == [(access, (target,), 0)] * 2 and deadline.polls == [(2, 1)]


# recover ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("protected,expected", [
    (False, ["capture_cleanup_verified", "reverted"]), (True, ["unknown"])])
def test_an_interrupted_capture_is_cleaned(monkeypatch, layers, protected, expected):
    cleaned, pauses = [], []

    @contextmanager
    def operation(access):
        assert access == ("access", device)
        yield ACCESS

    target = SimpleNamespace(key="port")
    fake(monkeypatch, plan_cisco_capture_profiles=dict(
        CAPTURE_SECONDS=5, capture_from_plan=lambda plan: target,
        cleanup_capture=lambda *a, **fields: cleaned.append((a, fields))))
    device = SimpleNamespace(protected_device=protected, isolated_diagnostic_ports=("port",))
    runtime = SimpleNamespace(access_factory=lambda device: ("access", device), sleep=pauses.append)
    with admin(execute=journal(stored_plan="plan"),
               access=dict(AccessError=HostAccessError, operation=operation)) as calls:
        assert layers.recover._recover_capture(runtime, device, "record", ["capture_export_started"]) == expected[-1]
    assert calls[0] == ("stored_plan", runtime, "record") and steps(calls) == expected
    if not protected:
        assert cleaned == [((ACCESS, "spec", target), {"verify_owner": True, "file_attempted": True})] and pauses == [6]


@pytest.mark.parametrize("eos", [False, True])
def test_the_recovered_account_asks_the_eos_service(monkeypatch, layers, eos):
    seen = []
    fake(monkeypatch, plan_cisco_management_auth=dict(fresh_logins=lambda *a: seen.append(("logins", *a))),
         plan_cisco_accounts=dict(matches_after=lambda *_: True, fresh_check=lambda *a: seen.append(("check", *a))))
    done = ("cisco_management_login_verified", "confirm_start")
    arguments = (RUNTIME, "adapter", ACCESS, DEVICE, "record", "plan", "text")
    with admin(execute=journal(), admin_accounts=dict(family_cisco_recover__account_after=eos)) as calls:
        assert layers.recover.account_after(*arguments, done, False)
        assert calls == [("family_cisco_recover__account_after", ACCESS, DEVICE, "plan", "text"),
                         *([] if eos else [("spec", "record")])]
        assert seen == [*([] if eos else [("logins", ACCESS, "ios", "plan", "spec")]), ("check", ACCESS, "ios")]
        calls.clear()
        assert layers.recover.account_after(*arguments, done, True)
        assert not layers.recover.account_after(*arguments, (), False) and not calls


# return and enrollment ----------------------------------------------------------------------------------------------

def test_the_return_uses_the_journal_and_the_cycle_kinds_of_the_host(monkeypatch, layers):
    adapter = fake(monkeypatch, adapter_exec_ios=dict(EXEC_BANNER_LOST="lost", EXEC_BANNER_LOST_REASON="reason")).exec_ios
    record = {}
    with admin(execute=journal(CYCLE_KINDS=("cycle",))) as calls:
        assert layers.returning.restores_baseline(adapter, {"kind": "cycle"}, {"platform": "iosxe"})
        assert not layers.returning.restores_baseline(adapter, {"kind": "change"}, {"platform": "iosxe"})
        assert not layers.returning.restores_baseline(object(), {"kind": "cycle"}, {"platform": "iosxe"})
        assert layers.returning._block_exec_banner_loss(RUNTIME, record, {"differences": ["one"]}) == "unknown"
    assert calls == [("finish", RUNTIME, record, "unknown", "reason", ["one"])] and record == {"reason_codes": ["lost"]}


@pytest.mark.parametrize("code,forced", [
    (None, None), ("revert_timer_read_failed", None),
    ("revert_timer_still_active", "the IOS enrollment revert timer did not expire")])
def test_the_enrollment_wait_goes_through_the_host(monkeypatch, layers, code, forced):
    def wait(*_):
        if code:
            raise Rejected(["detail"], reason_codes=[code])
        return "deadline"

    # The host member is the only place to replace the wait.
    monkeypatch.setattr(layers.returning, "_wait_for_ios_enrollment_expiry", None)
    with admin(execute=dict(wait_for_ios_enrollment_expiry=wait)) as calls:
        assert layers.returning.enrollment_deadline(RUNTIME, ACCESS, "record", 5) == (
            (None, (code, "detail", forced)) if code else ("deadline", None))
    assert calls == [("wait_for_ios_enrollment_expiry", RUNTIME, ACCESS, "record", 5)]


def enrollment(monkeypatch, timer):
    fake(monkeypatch, adapter_exec_ios=dict(ENROLLMENT_TIMER_SECONDS=60, DRIFT_FRACTION=0.5, enrollment_pending_timer=timer),
         adapter_family_cisco_dispatch=dict(
             IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS=30, IOS_ENROLLMENT_FINAL_READ_SECONDS=7,
             IOS_ENROLLMENT_RESERVE_BY_FIRMWARE={"slow": 90}, IOS_ENROLLMENT_TIMER_WAITS=2))


@pytest.mark.parametrize("firmware,reserve", [("slow", 90), ("other", 30)])
def test_the_enrollment_timer_ends_within_its_limits(monkeypatch, layers, deadlines, firmware, reserve):
    clock = SimpleNamespace(now=0)
    enrollment(monkeypatch, lambda access, record: None if clock.now > 300 else "timer")
    runtime = SimpleNamespace(monotonic=lambda: clock.now)
    record = {"safeguard": {"verified": True, "minutes": 2}, "plan": {"firmware": firmware}}

    def sleep(deadline, access, remaining):
        clock.now += remaining

    def poll(self, wanted, *, reserve=0):
        self.polls.append((wanted, reserve))
        clock.now += wanted
        return True

    monkeypatch.setattr(Deadline, "poll", poll)
    with admin(execute=dict(Deadline=Deadline, sleep_to_end=sleep, EXPIRY_POLL_SECONDS=150),
               config=dict(SAFEGUARD_MAX_SECONDS=120)) as calls:
        final = layers.returning._wait_for_ios_enrollment_expiry(runtime, ACCESS, record, 100)
    waiting, readback = deadlines
    # due 100 s, half of the two minutes back, one more timer and the reserve
    end = 100 + 60 + 120 + reserve
    assert waiting.arguments == (runtime, end, "the IOS enrollment revert timer wait limit was reached")
    assert waiting.tightened == [(end, waiting.expired)]
    assert calls == [("sleep_to_end", waiting, ACCESS, 160)]
    assert waiting.polls == [(150, 7)] and waiting.reads == [(ACCESS, (record,), 0)] * 2
    assert final is readback and readback.arguments == (
        runtime, reserve, "the IOS enrollment readback limit after the revert timer was reached")


def test_an_active_or_unverified_enrollment_timer_is_refused(monkeypatch, layers):
    enrollment(monkeypatch, lambda access, record: "timer")
    monkeypatch.setattr(Deadline, "poll", lambda *_, **__: False)
    runtime, plan = SimpleNamespace(monotonic=lambda: 1000), {"firmware": "other"}
    with admin(execute=dict(Deadline=Deadline, EXPIRY_POLL_SECONDS=5), config=dict(SAFEGUARD_MAX_SECONDS=120)):
        for minutes, code in ((2, "revert_timer_still_active"), (3, "revert_timer_read_failed"), (0, "revert_timer_read_failed")):
            with pytest.raises(Rejected) as error:
                layers.returning._wait_for_ios_enrollment_expiry(
                    runtime, ACCESS, {"safeguard": {"verified": True, "minutes": minutes}, "plan": plan}, 100)
            assert error.value.reason_codes == [code]


# stored plan --------------------------------------------------------------------------------------------------------

def test_a_stored_plan_asks_the_host_for_actions_and_the_save(layers):
    assert layers.stored.SAVE_PLATFORMS == ("nxos", "ios", "iosxe") and layers.stored.POE_CYCLE_TABLES == ("poe-cycle",)
    assert layers.stored.OPTIONAL_FIELDS == {"member_digests", "ios_batch_step", "cisco_link_was_up", "account-field",
                                             "nat-field", "notify-field"}
    refuses = layers.stored.refuses_endpoint_impact
    with admin(profiles=dict(CISCO_EXEC_ACTIONS={"restore": "saved"}),
               save=dict(valid_plan=lambda plan: plan["valid"])) as calls:
        assert refuses({"platform": "nxos", "table": "vlan"}) and not refuses({"platform": "ios", "table": "vlan"})
        for table in ("interface", "port-setting", "route", "saved", "bgp-refresh"):
            assert not refuses({"platform": "nxos", "table": table})
        plans = [dict(op="save", platform="nxos", valid=valid) for valid in (True, False)]
        assert [layers.stored.invalid_startup_save(plan) for plan in plans] == [False, True]
        assert not layers.stored.invalid_startup_save(dict(op="save", platform="ios"))
        assert not layers.stored.invalid_startup_save(dict(op="update", platform="nxos"))
    assert calls == [("valid_plan", plan) for plan in plans]


def test_former_paths_are_absent():
    source = Path(cs.__file__).parents[5] / "netops-admin/src/netops_admin"
    for name in NAMES:
        assert not (source / f"family_cisco_{name}.py").exists()
