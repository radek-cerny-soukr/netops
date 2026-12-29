"""The return by the safeguard, the wait for its timer and the compensation ask the family for its part."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import (
    access as access_module, admin_accounts, engine, execute, execute_compensating,
    execute_return, family_ruckus, fortinet_execution, plugin_host,
)
from netops_admin.errors import Rejected
from netops_core import api
from netops_core.plugins.cs.adapter import exec_ios, exec_nxos
from netops_core.plugins.cs.plan import ios

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
family_junos_return = plugin_host.family_layer("junos", "adapter.family_junos_return")

PACKAGE = Path(execute.__file__).parent
LAYERS = {
    "ft": lambda: plugin_host.family_layer("fortios", "adapter.return_fortinet"),
    "xt": lambda: plugin_host.xt_layer("adapter.return_extreme"),
    "ru": lambda: plugin_host.ru_layer("adapter.return_ruckus"),
    "cisco": lambda: plugin_host.cisco_layer("adapter.family_cisco_return"),
    "junos": lambda: family_junos_return,
}
OFFERED = {
    "ft": "schema_plan ntp_plan settle_ntp require_api_checksum checked_policy_return adc_write_session_lost "
          "defer_adc_compensation needs_inverse_check inverse_check snmp_inverse_check ha_return_failure "
          "snmp_restored_check write_refusal create_refusal snmp_delete_refusal postwrite_digest check_rollout "
          "post_audit ha_sync_refusal snmp_create_refusal",
    "xt": "configures record_save writes_file recover_stage is_file_access",
    "ru": "unverified_passphrase inverse_refusal relay_inverse verify_recreated unreadable_recreation "
          "recreated_passphrase missing_recreation changed_passphrase observe_arguments generated_passphrase "
          "unverified_login",
    "cisco": "restores_baseline running_only _exec_banner_lost _block_exec_banner_loss _snmp_notify_matches "
             "require_notify_binding unverified_return awaits_enrollment enrollment_deadline bounded_read "
             "reads_disarmed timer_absent _wait_for_ios_enrollment_expiry",
    "junos": "adopts_change_head",
}
# Names of the moved branches that the common steps no longer read.
GONE = {
    "execute_return": "exec_ios ios cisco_snmp_vacm schema_runtime fortios_ntp fortios_tab_admin MEMBER_TABLE "
                      "EXEC_BANNER_LOST exos_restore CYCLE_KINDS _wait_for_ios_enrollment_expiry",
    "execute_wait": "exec_ios IOS_ENROLLMENT_FINAL_READ_SECONDS IOS_ENROLLMENT_TIMER_WAITS "
                    "IOS_ENROLLMENT_RESERVE_BY_FIRMWARE IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS",
    "execute_compensating": "exec_ruckus exec_exos_acl management ruckus_users passphrase_only writes_passphrase "
                            "fortiadc_admin_session_scope _adapter_key PASSPHRASE_TOKEN NEW_PASSPHRASE",
}


# where the branches are -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("family", LAYERS)
def test_the_family_offers_its_part(family):
    layer = LAYERS[family]()
    assert [name for name in OFFERED[family].split() if not callable(getattr(layer, name, None))] == []


@pytest.mark.parametrize("module", GONE)
def test_the_common_steps_name_no_moved_branch(module):
    tree = ast.parse((PACKAGE / (module + ".py")).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
    assert names & set(GONE[module].split()) == set()


def test_the_platform_of_a_plan_names_the_compensating_adapter():
    """The plugin decides by the platform where the common step compared the adapter."""
    assert [platform for platform in execute._adapters() if execute._adapter(platform) is family_ruckus.execution()] == [
        "ruckus"]


# The devices and the journal of a return --------------------------------------------------------------------------

RUCKUS = plugin_host.ru_layer("plan.ruckus")
MANAGEMENT = RUCKUS.management
EXOS_POLICY = plugin_host.xt_layer("plan.exos_acl").POLICY
EXOS_FILE = plugin_host.xt_layer("adapter.exec_exos_acl").FileAccess
VACM = engine.cisco_snmp_vacm
NOTIFY = VACM.OPERATIONAL_NOTIFY
API_TABLE = plugin_host.exports("fortios_tab_admin").API_TABLE
DIFFERENCES = ["one difference"]
MATCH = {"result": "match", "object_matches": True, "rest_matches": True, "differences": [], "warnings": []}
FOREIGN = {**MATCH, "result": "mismatch", "rest_matches": False, "differences": DIFFERENCES}
CHANGED = {**FOREIGN, "object_matches": False}
FAILURES = (Rejected(["refused"], reason_codes=["refused_code"]), access_module.AccessError("session failed", 2),
            access_module.SSHConnectionRefused(), RuntimeError("lost"))


class World:
    """Everything outside the return: the device, the store and the prediction. It journals each call in order.

    `script` gives the answer of a call by its name (a list: one after the other); the default is the first choice."""

    current = None

    def __init__(self, **script):
        self.script = {name: list(value) if isinstance(value, list) else value for name, value in script.items()}
        self.log, self.now = [], 0.0

    def answer(self, name, choices):
        value = self.script.get(name, choices[0])
        return (value.pop(0) if value else choices[0]) if isinstance(value, list) else value

    def ask(self, name, *choices, seen=()):
        value = self.answer(name, choices)
        self.log.append((name, *seen))
        if isinstance(value, Exception):
            raise value
        return value

    # runtime
    store = property(lambda self: self)
    config = property(lambda self: SimpleNamespace(devices={"lab": "device"}))
    save = lambda self, record: self.log.append(("save", record["safeguard"]["mechanism"]))
    sleep = lambda self, seconds: None

    def monotonic(self):
        self.now += 1
        return self.now

    # journal
    def step(self, _runtime, record, step, detail=None):
        self.log.append(("step", step, detail))
        record.setdefault("steps", []).append({"step": step})

    def finish(self, _runtime, _record, result, reason=None, differences=None, reason_code=None, **more):
        self.log.append(("finish", result, reason, differences, reason_code, more))
        return {"result": result, "reason": reason, "differences": differences, "reason_code": reason_code, **more}

    def names(self, kind="step"):
        return [entry[1] for entry in self.log if entry[0] == kind]


class Access:
    """The session of the device; its errors are those of the role."""

    def __init__(self, world):
        self.world = world

    def __getattr__(self, name):
        if name in ("write_session_lost",):
            return lambda: self.world.ask(name, False, True)
        if name in ("recover_stage", "secret_value", "check_query"):
            return lambda *arguments: self.world.ask(name, "text", *FAILURES, seen=arguments)
        if name == "snapshot":
            return lambda: self.world.ask(name, "before", *FAILURES)
        raise AttributeError(name)

    def apply(self, commands, spec):
        return self.world.ask("apply", 1, *FAILURES, seen=(tuple(commands), spec))


class FileAccess(EXOS_FILE):
    def __init__(self, access):
        self.access = access

    def recover_stage(self):
        return self.access.recover_stage()

    def apply(self, commands, spec):
        return self.access.apply(commands, spec)


def refusal(text="api refused"):
    return api.Rejected([text], reason_codes=["api_code"])


def replace_boundaries(patch):
    """Replace the calls that leave the return by the answers of World.current."""
    def ask(name, *choices, use=(), before=None):
        def call(*arguments, **named):
            world = World.current
            if before is not None:
                before(*arguments, **named)
            seen = tuple(arguments[index] if type(index) is int else named.get(index) for index in use)
            return world.ask(name, *choices, seen=seen)
        return call

    # The host is assembled once per process from the functions of the role: before they are replaced.
    host = plugin_host.host()
    verdicts = (CHANGED, MATCH, FOREIGN)
    verify = ask("verify", *verdicts, *FAILURES[:1], use=(1, "expect"))
    patch.setattr(execute, "_step", lambda *arguments: World.current.step(*arguments))
    patch.setattr(execute, "_finish", lambda *arguments, **named: World.current.finish(*arguments, **named))
    patch.setattr(execute, "_snapshot", ask("snapshot", "text", *FAILURES, use=(2,)))
    patch.setattr(execute, "_spec", lambda _record, **_named: "spec")
    patch.setattr(execute, "_compensating_spec", lambda _record, _access, compensation=False: ("spec", compensation))
    patch.setattr(execute, "_wait_for_expiry", ask("wait", None, *FAILURES[:1]))
    patch.setattr(execute, "_token_revocation", ask("revocation", None))
    patch.setattr(execute, "_wait_for_ios_enrollment_expiry", ask(
        "enrollment wait", None, Deadline(), Rejected(["active"], reason_codes=["revert_timer_still_active"]),
        Rejected(["unread"], reason_codes=["revert_timer_read_failed"])))
    patch.setattr(engine, "verify", verify)
    patch.setattr(host.engine, "verify", plugin_host._service(verify))
    patch.setattr(host.execute, "step", lambda *arguments: World.current.step(*arguments))
    patch.setattr(host.execute, "finish", lambda *arguments, **named: World.current.finish(*arguments, **named))
    patch.setattr(engine, "observed_state", lambda _plan, attributes: attributes)
    patch.setattr(engine, "check_view", lambda _plan, state: state)
    patch.setattr(admin_accounts, "verify", ask("verify", *verdicts, *FAILURES, use=(3,)))
    patch.setattr(admin_accounts, "is_plan", lambda _plan: False)
    patch.setattr(access_module, "fresh_ssh_readback", ask("fresh login", None))

    # Ruckus: below the decisions of the compensation
    from netops_core.plugins.ru.adapter import exec_ruckus
    from netops_core.plugins.ru.plan import ruckus

    choices = (None, refusal(), api.AccessError("api access"), RuntimeError("lost"))
    patch.setattr(exec_ruckus, "read", lambda query, command: query(command))
    for name, use in (("user_password", (1,)), ("require_user_password_tag", (1, 3)), ("resolve", (0,))):
        patch.setattr(exec_ruckus, name, ask(name, *choices, use=use,
                                             before=lambda *arguments: secret(*arguments)))
    patch.setattr(exec_ruckus, "verify_user_password", ask("verify user", *choices, use=(1, 2, 3),
                                                          before=lambda *arguments: secret(*arguments)))
    patch.setattr(exec_ruckus, "verify_trap", ask("verify trap", *choices, use=(1, 2, 3, "tag"),
                                                 before=lambda *arguments, tag=None: secret(*arguments)))
    patch.setattr(exec_ruckus, "group_memberships", ask("memberships", "own", None))
    patch.setattr(exec_ruckus, "observe", ask("observe", "after", "other", refusal(), use=("after",)))
    patch.setattr(exec_ruckus, "accounts_check", ask("accounts", "own", "other"))
    patch.setattr(ruckus, "load", lambda text, _firmware: listing(text))
    patch.setattr(ruckus, "require_group_membership", ask("membership", None, refusal("other group"), use=(0,)))
    patch.setattr(ruckus, "restoration_security", ask("security", None, refusal("other security")))
    patch.setattr(ruckus, "render_relay_state", lambda key, state, replace: ["relay", key, state, replace])

    # Fortinet: the operations in the plugin that already had their own module
    from netops_core.plugins.ft.adapter import return_fortinet, undo
    from netops_core.plugins.ft.adapter import fortiadc_admin_session_scope as scope
    from netops_core.plugins.ft.plan import fortios_ntp, fortios_tab_admin

    adc = {"compensation.adc_inverse_check": lambda world, named: (
               world.answer("inverse check", (None, "ended")), world.answer("inverse verdict", verdicts), "text 2"),
           "undo.compensating_snmp_delete_refusal": lambda world, named: world.answer(
               "delete refusal", (None, ("detail", "reason", "code"), (None, "reason", "code"))),
           "undo.compensating_snmp_create_refusal": lambda world, named: world.answer("login refusal", (None, "bad login")),
           "undo.fortiadc_post_audit": lambda world, named: (
               named["compensate"]("audit finding") if world.answer("audit", (False, True)) else None)}

    def adc_step(name, _access, **named):
        world = World.current
        shown = {key: value for key, value in named.items() if key not in ("runtime", "record", "plan", "snapshot",
                                                                           "compensate")}
        world.log.append((name, sorted(shown.items(), key=lambda item: item[0])))
        if name in adc:
            return adc[name](world, named)
        return world.answer(name, (None, "ended"))

    patch.setattr(fortinet_execution, "adc_step", adc_step)
    refusals = (None, ("adc reason", "adc_code"))
    patch.setattr(undo, "compensating_write_refusal", ask("write refusal", *refusals))
    patch.setattr(undo, "compensating_create_refusal", ask("create refusal", *refusals))
    patch.setattr(undo, "compensating_ha_sync_refusal", ask("sync refusal", *refusals))
    patch.setattr(scope, "target_snapshot_digest", ask("digest", "digest", refusal(), use=(1,)))
    for name, value in (("rollout_postcheck", ask("rollout", None, FAILURES[0])), ("observe", ask("observe", "after", "other",
                        FAILURES[0])), ("accounts_check", ask("accounts", "own", "other"))):
        patch.setattr(fortinet_execution.exec_fortiadc, name, value, raising=False)
    patch.setattr(fortios_ntp, "applies", lambda plan: plan["table"] == "ntp")
    patch.setattr(fortios_ntp, "settle", lambda runtime, _access, record, plan, device, *, reason, host, exec_fortios: (
        World.current.log.append(("ntp", device, reason, exec_fortios)) or "ntp settled"))
    patch.setattr(plugin_host, "capability", lambda *arguments: arguments)
    patch.setattr(fortios_tab_admin, "api_checksum", ask("api checksum", "sum", "other", refusal()))
    # Patch the name used by the return step, including when its module was already loaded.
    patch.setattr(return_fortinet, "checked_policy_return", ask("policy return", [], [{"new_uuid": "u"}], refusal()))

    # Cisco, Junos and FortiOS: the safeguard on the device
    adapters = (exec_ios, exec_nxos, exec_junos, fortinet_execution.exec_fortios)
    for adapter in adapters:
        for name, options in (("revert_now", (True, False, *FAILURES)), ("remove_safeguard", (True, False)),
                              ("safeguard_disarmed", (False, True)), ("adopt_change_head", (True, False, FAILURES[0])),
                              ("persist", (True, False, *FAILURES))):
            if name in ("persist", "remove_safeguard", "safeguard_disarmed") or hasattr(adapter, name):
                patch.setattr(adapter, name, ask(name, *options), raising=False)
    patch.setattr(exec_ios, "observe", ask("ios observe", "before", "other", FAILURES[0]))
    patch.setattr(exec_ios, "has_exec_banner", ask("banner", True, False))
    patch.setattr(exec_ios, "safeguard_state", ask("state", "fired", "pending"))
    patch.setattr(exec_ios, "safeguard_absent", ask("absent", True, False, FAILURES[0], RuntimeError("lost")))
    for adapter in (plugin_host.xt_layer("adapter.exec_exos_acl")._target, execute._adapter("ios", False, "vlan")):
        patch.setattr(adapter, "observe", ask("observe", "after", "other", refusal()))
        patch.setattr(adapter, "accounts_check", ask("accounts", "own", "other"))
        patch.setattr(adapter, "persist", ask("persist", True, False, *FAILURES))
    patch.setattr(plugin_host.xt_layer("adapter.exos_restore")._target, "record_save",
                  lambda _runtime, device, _access: World.current.log.append(("record save", device)))


def secret(first, *others):
    """A Ruckus function that needs a vault value reads it from the session it was given."""
    reader = first if hasattr(first, "secret_value") else others[0]
    reader.secret_value("vault")


def listing(_text):
    world = World.current
    keys = world.answer("listed", (True, False))
    return SimpleNamespace(
        management=SimpleNamespace(users=("key",) if keys else ()), group_memberships="listed",
        in_use=lambda _key: world.answer("in use", (False, True)),
        relays=world.answer("relays", ({}, {"key": {}}, None)))


class Deadline:
    def read(self, access, query, *arguments, floor):
        World.current.log.append(("bounded", floor))
        return query(access, *arguments)


@pytest.fixture
def boundaries(monkeypatch):
    replace_boundaries(monkeypatch)
    monkeypatch.setattr(World, "current", None)
    yield


def make_plan(platform, table, op="update", **fields):
    return {"platform": platform, "table": table, "op": op, "key": "key", "firmware": "1", "commands": ["change"],
            "inverse": ["inverse"], "predicted": {"before": "before", "after": "after"}, **fields}


def make_record(plan, **fields):
    return {"change_id": "a" * 32, "device": "lab", "plan": plan, "accounts": "own", "steps": [],
            "safeguard": {"verified": True}, **fields}


def adapter_of(plan):
    return execute._adapter(plan["platform"], False, plan["table"])


def compensate(plan, reason="change failed", *, module=execute_compensating, world=None, **named):
    World.current = world
    access = Access(world)
    if plan["table"] == EXOS_POLICY:
        access = FileAccess(access)
    return module._compensate(world, adapter_of(plan), access, make_record(plan), plan, reason, **named)


def execute_change(plan, *, module=execute_compensating, world=None, kind="apply", undo=False):
    World.current = world
    access = FileAccess(Access(world)) if plan["table"] == EXOS_POLICY else Access(world)
    return module._execute_compensating(world, adapter_of(plan), access, make_record(plan, kind=kind), plan,
                                        "device", undo=undo, adc_scope="scope")


def settle(plan, reason="prediction mismatch", *, module=execute_return, world=None, due=1000, **fields):
    World.current = world
    return module._settle_after_expiry(world, Access(world), make_record(plan, **fields), plan, reason, due)


def revert(plan, reason="prediction mismatch", *, module=execute_return, world=None, forced=False, **fields):
    World.current = world
    return module._revert_now(world, adapter_of(plan), Access(world), make_record(plan, **fields), plan, reason,
                              enrollment_forced=forced)


def persist(plan, *, module=execute_return, world=None, **fields):
    World.current = world
    return module._persist(world, adapter_of(plan), Access(world), make_record(plan, **fields))


# The compensation ---------------------------------------------------------------------------------------------------

USERS, TRAP, WLAN, RELAY = RUCKUS.ruckus_users.TABLE, MANAGEMENT.TRAP_TABLE, RUCKUS.TABLE, RUCKUS.RELAY_TABLE
UNREAD = RuntimeError("lost")


@pytest.mark.parametrize(("table", "op", "script", "result", "reason"), [
    (USERS, "update", {"listed": False}, "unknown", "compensation could not verify that the local user exists"),
    (TRAP, "create", {"verify": [CHANGED, FOREIGN]}, "unknown", "compensation could not identify the approved Ruckus state"),
    (TRAP, "create", {"verify": [CHANGED, MATCH], "verify trap": refusal()}, "unknown",
     "compensation could not identify the approved trap receiver"),
    (TRAP, "delete", {"verify": [CHANGED, CHANGED]}, "unknown",
     "compensation could not verify that the Ruckus object is absent"),
    (USERS, "delete", {"verify": [CHANGED, MATCH], "secret_value": FAILURES[1]}, "unknown",
     "compensation has no verified password from before the local user deletion"),
    (TRAP, "delete", {"verify": [CHANGED, MATCH], "secret_value": FAILURES[1]}, "unknown",
     "compensation could not resolve the original vault reference"),
    (WLAN, "create", {"snapshot": UNREAD, "membership": refusal("other group")}, "unknown", "other group"),
    (WLAN, "create", {"membership": refusal("other group")}, "revert-failed", "other group"),
    (WLAN, "delete", {"snapshot": UNREAD}, "unknown", "cannot determine whether the WLAN is absent for recreation"),
    (WLAN, "delete", {"in use": True}, "revert-failed", "the WLAN still exists and differs from its previous state"),
    (WLAN, "delete", {"security": refusal("other security")}, "revert-failed", "other security"),
])
def test_an_unproven_ruckus_state_is_not_returned(boundaries, table, op, script, result, reason):
    world = World(**script)
    settled = compensate(make_plan("ruckus", table, op), world=world)
    assert (settled["result"], settled["reason"]) == (result, reason)
    assert "apply" not in [entry[0] for entry in world.log]
    assert settled["differences"] == (DIFFERENCES if result == "revert-failed" else None)


@pytest.mark.parametrize(("table", "script", "result", "reason"), [
    (USERS, {"verify": [CHANGED, MATCH, MATCH], "verify user": refusal()}, "unknown",
     "compensation could not verify the recreated Ruckus object"),
    (TRAP, {"verify": [CHANGED, MATCH, CHANGED]}, "unknown", "compensation could not verify the recreated Ruckus object"),
    (TRAP, {"verify": [CHANGED, MATCH, MATCH]}, "reverted", "change failed"),
    (WLAN, {"snapshot": ["text", UNREAD]}, "unknown", "WLAN recreation is unverified. If present, it has a new"
     " passphrase to set in the Unleashed web interface."),
    (WLAN, {"verify": [CHANGED, MATCH]}, "revert-failed", RUCKUS.NEW_PASSPHRASE),
])
def test_a_recreated_ruckus_object_is_proven_by_its_secret(boundaries, table, script, result, reason):
    world = World(**script)
    settled = compensate(make_plan("ruckus", table, "delete", ruckus_user_password_tag="tag"), world=world)
    assert (settled["result"], settled["reason"]) == (result, reason)
    assert "compensation_applied" in world.names()


def test_a_missing_relay_is_created_and_an_unproven_one_waits_for_recover(boundaries):
    plan = make_plan("ruckus", RELAY)
    world = World(verify=[CHANGED, MATCH])
    assert compensate(plan, world=world)["result"] == "reverted"
    assert next(entry[1] for entry in world.log if entry[0] == "apply") == ("relay", "key", "before", False)
    world = World(verify=[CHANGED, MATCH], relays={"key": {}})
    compensate(plan, world=world)
    assert next(entry[1] for entry in world.log if entry[0] == "apply") == ("inverse",)
    for script in ({"snapshot": UNREAD}, {"snapshot": ["text", UNREAD]}, {"verify": [CHANGED, CHANGED]}):
        world = World(**script)
        assert compensate(plan, world=world)["result"] == "unknown"
        assert world.names()[-1] == "relay_recovery_pending"


def test_a_passphrase_that_cannot_be_restored_is_named(boundaries):
    alone = make_plan("ruckus", WLAN, commands=[RUCKUS.PASSPHRASE_TOKEN], predicted={"before": "same", "after": "same"})
    settled = compensate(alone, world=World())
    assert settled["reason"] == "change failed. " + RUCKUS.UNVERIFIED_PASSPHRASE
    world = World(verify=[CHANGED, MATCH])
    settled = compensate(make_plan("ruckus", WLAN, inverse=[RUCKUS.PASSPHRASE_TOKEN]), world=world)
    assert (settled["result"], settled["reason"]) == ("reverted", "change failed. " + RUCKUS.CHANGED_PASSPHRASE)
    assert ("step", "compensation_partial", RUCKUS.CHANGED_PASSPHRASE) in world.log


def test_a_lost_fortiadc_session_leaves_the_return_to_recover(boundaries):
    plan = make_plan("fortiadc", "pool")
    for script, recovering in (({"write_session_lost": True}, False),
                               ({"snapshot": UNREAD, "write_session_lost": [False, True]}, False),
                               ({"snapshot": UNREAD}, True), ({"write_session_lost": [False, True]}, False),
                               ({"snapshot": ["text", UNREAD], "write_session_lost": [False, False, True]}, False),
                               ({"snapshot": ["text", UNREAD]}, True)):
        world = World(**script)
        assert compensate(plan, world=world, recovering=recovering)["result"] == "unknown", script
        assert world.names()[-1] == "compensation_recovery_pending", script


@pytest.mark.parametrize(("name", "fields", "script"), [
    ("compensation.adc_snmp_inverse_check", {"fortiadc_snmp": {"refs": {}}}, {}),
    ("compensation.adc_ha_compensation_failure", {"fortiadc_ha_role": "primary"}, {"verify": MATCH}),
    ("compensation.adc_snmp_restored_check", {"fortiadc_snmp": {"refs": {}}}, {"verify": MATCH}),
])
def test_a_fortiadc_check_ends_the_compensation(boundaries, name, fields, script):
    assert compensate(make_plan("fortiadc", "pool", **fields), world=World(**script, **{name: "ended"})) == "ended"
    world = World(**script, **{name: "ended"})
    compensate(make_plan("fortiadc", "pool"), world=world)
    assert name not in [entry[0] for entry in world.log]


def test_a_state_that_stays_unreadable_is_unknown(boundaries):
    world = World(**{"snapshot": UNREAD, "inverse verdict": MATCH, "inverse check": None})
    assert compensate(make_plan("fortiadc", "pool"), world=world)["result"] == "reverted"
    ended = World(**{"snapshot": UNREAD, "inverse check": "ended"})
    assert compensate(make_plan("fortiadc", "pool"), world=ended) == "ended"


def test_the_staging_file_of_a_policy_is_removed_first(boundaries):
    plan = make_plan("exos", EXOS_POLICY)
    settled = compensate(plan, world=World(recover_stage=FAILURES[0]))
    assert (settled["result"], settled["reason"]) == ("unknown", "policy staging cleanup unverified")
    world = World(verify=MATCH)
    assert compensate(plan, world=world)["result"] == "reverted"
    assert world.log[1] == ("recover_stage",)


# The compensating change --------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("fields", "script", "started", "expected"), [
    ({}, {"write refusal": ("adc reason", "adc_code")}, False, ("adc reason", "adc_code")),
    ({"op": "create"}, {"create refusal": ("adc reason", "adc_code")}, True, ("adc reason", "adc_code")),
    ({"op": "delete", "fortiadc_snmp": {}}, {}, True, None),
    ({"op": "delete", "fortiadc_snmp": {"refs": {}}}, {"delete refusal": ("detail", "reason", "code")}, True,
     ("reason", "code")),
    ({"op": "delete", "fortiadc_snmp": {"refs": {}}}, {"delete refusal": (None, "reason", "code")}, True,
     ("reason", "code")),
])
def test_a_fortiadc_change_is_refused_before_the_write(boundaries, fields, script, started, expected):
    world = World(verify=MATCH, **script)
    settled = execute_change(make_plan("fortiadc", "pool", **fields), world=world)
    assert ("change_start" in world.names()) is (started or expected is None)
    if expected is None:
        assert settled["result"] == "confirmed"
        return
    assert (settled["result"], settled["reason"], settled["reason_code"]) == ("rejected", *expected)
    assert "apply" not in [entry[0] for entry in world.log]
    detail = script.get("delete refusal", (None,))[0]
    assert ("snmp_credentials_unverified" in world.names()) is (detail == "detail")


@pytest.mark.parametrize(("fields", "script", "reason"), [
    ({}, {"accounts": "other"}, "administrator table"), ({}, {"rollout": FAILURES[0]}, "backend health unverified"),
    ({}, {"audit": True}, "audit finding"),
    ({"op": "create", "fortiadc_snmp": {"refs": {}}}, {"login refusal": "bad login"}, "SNMPv3 credentials unverified"),
])
def test_a_fortiadc_change_that_fails_after_the_write_is_returned(boundaries, fields, script, reason):
    world = World(verify=[MATCH, CHANGED, MATCH], **{"inverse verdict": MATCH}, **script)
    if "accounts" in script:
        world = World(verify=[MATCH], **script)
    settled = execute_change(make_plan("fortiadc", "pool", **fields), world=world)
    assert (settled["result"], settled["reason"]) == ("reverted", reason)
    assert ("step", "compensation_start", reason) in world.log
    checked = [entry for entry in world.log if entry[0] == "compensation.adc_inverse_check"]
    assert all(dict(entry[1])["adc_postwrite"] == "digest" for entry in checked)


@pytest.mark.parametrize("plan", [make_plan("exos", EXOS_POLICY), make_plan("ios", "vlan"), make_plan("ruckus", TRAP)],
                         ids=lambda plan: plan["platform"])
def test_only_fortiadc_reads_its_export_after_the_write(boundaries, plan):
    world = World(verify=MATCH)
    assert execute_change(plan, world=world)["result"] == "confirmed"
    assert "audit_not_run" in world.names() and "undo.fortiadc_post_audit" not in [entry[0] for entry in world.log]
    world = World(verify=MATCH)
    assert execute_change(make_plan("fortiadc", "pool"), world=world)["result"] == "confirmed"
    assert "audit_not_run" not in world.names() and "undo.fortiadc_post_audit" in [entry[0] for entry in world.log]


def test_an_unsynchronized_fortiadc_primary_waits_for_recover(boundaries):
    plan = make_plan("fortiadc", "pool", fortiadc_ha_role="primary")
    world = World(verify=MATCH, **{"sync refusal": ("adc reason", "adc_code")})
    settled = execute_change(plan, world=world)
    assert (settled["result"], settled["reason_code"]) == ("unknown", "adc_code")
    assert world.names()[-2:] == ["postcheck_failed", "compensation_recovery_pending"]


@pytest.mark.parametrize(("op", "undo", "warning"), [
    ("create", False, RUCKUS.CREATED_PASSPHRASE), ("create", True, RUCKUS.NEW_PASSPHRASE),
    ("update", True, RUCKUS.CHANGED_PASSPHRASE)])
def test_a_generated_passphrase_is_named_with_the_confirmation(boundaries, monkeypatch, op, undo, warning):
    monkeypatch.setattr(execute, "_persist", lambda *_arguments: True)
    world = World(verify=MATCH)
    plan = make_plan("ruckus", WLAN, op, commands=[RUCKUS.PASSPHRASE_TOKEN])
    settled = execute_change(plan, world=world, undo=undo)
    assert (settled["result"], settled["reason"]) == ("confirmed", warning)
    assert ("step", "undo_partial", warning) in world.log if undo else "undo_partial" not in world.names()
    assert "audit_not_run" in world.names() and ("observe", True) in world.log


def test_a_ruckus_user_without_a_login_and_a_change_that_is_not_saved(boundaries, monkeypatch):
    plan = make_plan("ruckus", USERS, "create", ruckus_user_login=False)
    monkeypatch.setattr(execute, "_persist", lambda *_arguments: True)
    assert execute_change(plan, world=World(verify=MATCH))["reason"] == RUCKUS.ruckus_users.PASSWORD_UNVERIFIED
    assert execute_change({**plan, "ruckus_user_login": True}, world=World(verify=MATCH))["reason"] is None
    monkeypatch.setattr(execute, "_persist", lambda *_arguments: False)
    assert execute_change(plan, world=World(verify=MATCH))["reason"] == "not persisted"


# The return by the safeguard ----------------------------------------------------------------------------------------

GROUP = make_plan("iosxe", VACM.GROUP, **{NOTIFY: "notify"})
MEMBER = make_plan("ios", ios.MEMBER_TABLE)


def test_the_original_notification_binding_is_proven(boundaries):
    for call in (revert, settle):
        world = World(verify=MATCH, revert_now=True, **{"ios observe": "other"})
        assert call(GROUP, world=world)["result"] == "unknown"
        assert "revert_unverified" in world.names()
        assert call(GROUP, world=World(verify=MATCH))["result"] == "reverted"
    # a plan that records no generated binding is not read again
    world = World(verify=MATCH, **{"ios observe": "other"})
    assert revert(make_plan("iosxe", VACM.GROUP, predicted={"before": None, "after": {}}), world=world)["result"] == "reverted"


def test_an_unreadable_nxos_return_keeps_the_armed_safeguard(boundaries):
    plan = make_plan("nxos", "vlan")
    assert revert(plan, world=World(snapshot=UNREAD)) is None
    assert revert(plan, world=World(verify=CHANGED)) is None
    settled = revert(plan, world=World(verify=MATCH, remove_safeguard=False))
    assert (settled["result"], settled["reason"]) == ("unknown", "safeguard cleanup unverified")
    settled = revert(plan, world=World(verify=MATCH, persist=UNREAD))
    assert (settled["result"], settled["reason"]) == ("reverted", "not persisted")


@pytest.mark.parametrize("call", (revert, settle))
def test_a_member_port_with_other_differences_is_not_proven_returned(boundaries, call):
    fields = {"kind": "poe-cycle"}
    script = {"verify": FOREIGN, "revert_now": [True] if call is revert else [False], "banner": True}
    settled = call(MEMBER, world=World(**script), **fields)
    assert (settled["result"], settled["reason"]) == ("unknown", "EtherChannel return unverified")
    settled = call(make_plan("ios", "interface"), world=World(**script), **fields)
    assert (settled["result"], settled["differences"]) == ("reverted", DIFFERENCES)


def test_a_lost_exec_banner_blocks_the_device(boundaries):
    script = {"verify": FOREIGN, "banner": False, "state": "fired"}
    for call in (revert, settle):
        settled = call(make_plan("ios", "interface"), world=World(**script), exec_banner_before=True)
        assert (settled["result"], settled["reason"]) == ("unknown", exec_ios.EXEC_BANNER_LOST_REASON)


def test_the_enrollment_reads_within_the_deadline_of_the_timer(boundaries):
    plan, enrollment = make_plan("ios", "interface"), {"kind": "enrollment", "reason": "enrollment self-test"}
    world = World(verify=MATCH, **{"enrollment wait": Deadline()})
    assert settle(plan, world=world, **enrollment)["result"] == "reverted"
    assert world.log.count(("bounded", 0)) == 3 and ("wait",) not in world.log
    assert [entry[0] for entry in world.log].count("remove_safeguard") == 0
    world = World(verify=MATCH, absent=FAILURES[0], **{"enrollment wait": Deadline()})
    assert settle(plan, world=world, **enrollment)["reason"] == "safeguard cleanup unverified"
    world = World(verify=CHANGED, safeguard_disarmed=False, **{"enrollment wait": Deadline()})
    assert settle(plan, world=world, **enrollment)["result"] in ("unknown", "revert-failed")


@pytest.mark.parametrize(("code", "returned", "expected"), [
    ("revert_timer_still_active", True, ("reverted", "revert_timer_forced", True)),
    ("revert_timer_still_active", False, ("unknown", "revert_timer_still_active", False)),
    ("revert_timer_read_failed", True, ("unknown", "revert_timer_read_failed", False))])
def test_only_an_active_timer_is_returned_by_force(boundaries, code, returned, expected):
    world = World(verify=MATCH, revert_now=returned, **{"enrollment wait": Rejected(["detail"], reason_codes=[code])})
    settled = settle(make_plan("ios", "interface"), "enrollment self-test", world=world, kind="enrollment")
    assert (settled["result"], settled["reason_code"], settled.get("block", False)) == expected
    assert ("step", code, "detail") in world.log


def test_junos_adopts_the_head_only_with_the_budget_left(boundaries):
    plan, budget = make_plan("junos", "vlan"), exec_junos.REVERT_NOW_SECONDS
    for due, adopted in ((budget + 50, True), (budget - 1, False)):
        world = World(verify=MATCH)
        settle(plan, world=world, due=due)
        assert (("adopt_change_head",) in world.log) is adopted
        assert ("revert_now_skipped" in world.names()) is not adopted


def test_the_fortios_return_restores_the_api_checksum_and_the_policy(boundaries):
    plan = make_plan("fortios", API_TABLE, api_checksum="sum")
    # the adapter leaves the return of an API administrator to its safeguard
    waits = {"revert_now": False}
    assert settle(plan, world=World(verify=MATCH, **waits))["result"] == "reverted"
    world = World(verify=MATCH, **waits, **{"api checksum": "other"})
    assert settle(plan, world=world)["result"] == "unknown"
    assert next(entry[2] for entry in world.log if entry[:2] == ("step", "revert_unverified")).startswith("Rejected")
    world = World(verify=MATCH, **{"api checksum": "other"})
    assert settle({**plan, "table": "firewall address"}, world=world)["result"] == "reverted"
    assert settle(make_plan("fortios", "ntp"), "reason", world=(world := World())) == "ntp settled"
    assert world.log == [("ntp", "device", "reason", ("execution", "fortios"))]


def test_what_is_saved_after_a_change(boundaries):
    world = World()
    assert persist(make_plan("iosxe", "port"), world=world, kind="poe-cycle") and world.log == []
    service = sorted(ios.ios_services.TABLES)[0]
    for plan in (make_plan("iosxe", service), make_plan("iosxe", "batch", batch_steps=[{"table": service}]),
                 make_plan("exos", "vlan", **{execute.EXOS_SAVE_MODE: execute.EXOS_RUNNING_ONLY})):
        world = World()
        assert persist(plan, world=world) and world.names() == ["running_configuration_only"]
    assert persist(make_plan("ios", service), world=(world := World())) and world.names() == ["configuration_saved"]
    assert not persist(make_plan("ios", service), world=World(persist=UNREAD))
