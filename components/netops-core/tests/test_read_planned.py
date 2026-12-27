"""The computing core of the role's planned and table reads (K/read/sources.py) and the Fortinet decisions inside
them (P/ft/read/planned.py). The expectations in read_planned_pins.py were captured once from the original readers of
the role. The tests compare results with these fixed expectations.

The recipes below are the glue the role keeps around the core: they are written here the way the role's thin
wrappers call the functions, so that the pinned results also check the hand-over."""

import json
from contextlib import contextmanager

import pytest

from netops_core import api
from netops_core.plugins.ft.read import exec as ft_exec, fortios_vdom, planned
from netops_core.read import sources
from netops_core.transport_read import PlannedCostExceeded

import read_planned_cases as c
import read_planned_pins as pins


def normal(value):
    return json.loads(json.dumps(value))


# ---- switch table

@pytest.mark.parametrize("name", sorted(c.SWITCH_CASES))
def test_switch_table_data_matches_the_original(name):
    profile, kwargs = c.SWITCH_CASES[name]
    s = c.Services()
    s.families = (planned,)
    outcome = c.outcome(lambda: sources.switch_table_data(c.auth(profile), s=s, **kwargs))
    assert normal(outcome) == pins.SWITCH_TABLES[name]["outcome"]
    assert normal(s.calls) == pins.SWITCH_TABLES[name]["calls"]


def test_switch_table_pins_cover_every_case():
    assert set(pins.SWITCH_TABLES) == set(c.SWITCH_CASES)


class Family:
    """A family of the role: it takes part through the hooks it implements and logs when it is asked."""

    def __init__(self, log, name, **hooks):
        self.log, self.name = log, name
        for hook, answer in hooks.items():
            setattr(self, hook, self._hook(hook, answer))

    def _hook(self, hook, answer):
        def ask(s, *args):
            self.log.append(self.name + "." + hook)
            return answer(s, *args) if callable(answer) else answer
        return ask


def run_table(families, profile="cisco_ios", **kwargs):
    s = c.Services()
    s.families = families
    result = sources.switch_table_data(c.auth(profile), s=s, **kwargs)
    return result, s


def test_hooks_are_asked_in_order_and_the_first_answer_wins():
    log = []
    answered = {"status": "ok", "records": [], "table": "vlan", "coverage": {}, "sources": []}
    first = Family(log, "a", table_claim=None, join_early=None)
    second = Family(log, "b", table_claim=answered, join_early={**answered, "early": True})
    third = Family(log, "c", table_claim={"status": "ok", "records": [{"x": 1}], "coverage": {}, "sources": []},
                   join_early={"never": True})
    result, s = run_table((first, second, third), table="mac_entry")
    assert log == ["a.table_claim", "b.table_claim", "a.join_early", "b.join_early"]
    assert result["early"] is True and result["records"] == []
    assert not [call for call in s.calls if call[0] == "normalized_query"]


def test_a_refusal_before_the_read_sends_nothing():
    def refuse(s, ask):
        raise api.PolicyScopeError("the MAC read is not enabled")

    s = c.Services()
    s.families = (Family([], "a", preflight=refuse),)
    with pytest.raises(api.PolicyScopeError, match="not enabled"):
        sources.switch_table_data(c.auth("cisco_ios"), table="mac_entry", s=s)
    assert not [call for call in s.calls if call[0] == "normalized_query"]


def test_joins_the_managed_name_the_narrowing_and_the_filters_apply_in_this_order():
    log = []

    def early(s, ask, result, read):
        log.append("early:" + str(result.get("managed_switch")))
        return {**result, "early": True}

    def late(s, ask, result, read):
        log.append("late:" + str(result.get("managed_switch")))
        return {**result, "late": True}

    def narrow(s, ask, result):
        ask.filters.pop("vlan")      # the hook edits the filters in place; both records stay in the result
        log.append("narrow")
        return {**result, "narrowed": True}

    family = Family([], "a", join_early=early, join_late=late, narrow=narrow)
    result, s = run_table((family,), table="mac_entry", vlan_id=20, mac="aa", managed_switch="S1")
    assert log == ["early:None", "late:S1", "narrow"]
    assert (result["early"], result["late"], result["narrowed"], result["managed_switch"]) == (True, True, True, "S1")
    # the filters apply after the hook: the removed one (vlan 20, which only `bb` carries) no longer applies,
    # the other (mac aa) does
    assert result["records"] == [{"mac": "aa", "vlan": 10}]


def test_the_generic_ip_interface_join_runs_only_when_no_family_joined():
    plain, _ = run_table((Family([], "a", join_late=None),), table="ip_interface")
    assert plain["ip_join"] == [{"id": 1}]
    claimed, s = run_table((Family([], "a", join_late=lambda s, ask, result, read: {**result, "own": True}),),
                           table="ip_interface")
    assert claimed["own"] is True and "ip_join" not in claimed
    assert not [call for call in s.calls if call[0] == "ip_interfaces.join"]


def test_a_family_that_reads_the_counters_through_the_table_path_skips_the_counter_reader():
    result, s = run_table((Family([], "a", table_counters=True),), table="interface_errors", interface="p1")
    assert [call[0] for call in s.calls if call[0].startswith(("port_errors.read", "normalized_query"))] == [
        "normalized_query"]
    assert result["ok"] is True


# ---- planned step

def _planned_case(name):
    cost, srcs, behaviour = c.PLANNED_CASES[name]
    budget = c.Budget()
    holder = {}

    @contextmanager
    def bind(allowed, used, counter):
        holder["current"] = (allowed, used, counter)
        yield

    reader = c.planned_reader(behaviour, srcs, budget, lambda: holder["current"])
    spec = {"sources": [dict(item) for item in srcs], "cost": cost, "tool": "switch_read", "id": "t1",
            "arguments": {"table": "route"}}
    outcome = c.outcome(lambda: sources.run_planned(
        spec, budget, new_counter=ft_exec.PlannedCommands, bind=bind,
        dispatch=lambda tool, arguments, step_id: reader(arguments), exceeded=PlannedCostExceeded))
    return outcome, budget


@pytest.mark.parametrize("name", sorted(c.PLANNED_CASES))
def test_run_planned_matches_the_original(name):
    outcome, budget = _planned_case(name)
    expected = pins.PLANNED[name]
    assert normal(outcome) == expected["outcome"]
    assert (budget.sessions, budget.began) == (expected["sessions"], expected["began"])


@pytest.mark.parametrize(("limit", "failure", "expected"), [
    (3, None, ("PolicyScopeError", 2, 1)), (3, TimeoutError("late"), ("TimeoutError", 2, 1)),
    (1, None, ("PlannedCostExceeded", 1, 1)),
], ids=["required-missing", "reader-fails", "over-cost"])
def test_a_refused_step_names_its_commands_and_sessions(limit, failure, expected):
    budget, counters = c.Budget(), []

    @contextmanager
    def bind(allowed, used, counter):
        counters.append(counter)
        yield

    def dispatch(tool, arguments, step_id):
        budget.sessions += 1
        for _ in range(2):
            counters[0].charge()
        if failure is not None:
            raise failure
        return {"ok": True, "records": []}

    spec = {"sources": c.PLANNED_SOURCES, "cost": limit, "tool": "switch_read", "id": "t1", "arguments": {}}
    with pytest.raises(Exception) as caught:
        sources.run_planned(spec, budget, new_counter=ft_exec.PlannedCommands, bind=bind, dispatch=dispatch,
                            exceeded=PlannedCostExceeded)
    error = caught.value
    sent = error.sent if isinstance(error, PlannedCostExceeded) else error.planned_commands
    assert (type(error).__name__, sent, error.planned_sessions) == expected


def test_planned_pins_cover_every_case():
    assert set(pins.PLANNED) == set(c.PLANNED_CASES)


@pytest.mark.parametrize("cost", [3, 2])
def test_rest_client_read_matches_the_original(cost):
    budget = c.Budget()
    calls = []
    spec = {"sources": [dict(c._item("client", required=False), transport="https", profile="fortinet")],
            "cost": cost, "tool": "wifi_clients", "id": "other", "arguments": {}}
    holder = {}

    def add_session():
        budget.sessions += 1

    def dispatch(tool, arguments, step_id):
        return planned.rest_clients(
            c.auth("fortinet"), c.REST_QUERIES, clients_result=c.rest_clients_result(calls), remaining=budget.remaining,
            charge_command=holder["counter"].charge, add_session=add_session,
            check_source=lambda *args: calls.append(["check", *args]),
            record_scope=lambda profile, name, parameters, scope, **kw: calls.append(
                ["record", profile, name, parameters, scope, kw]))

    @contextmanager
    def bind(allowed, used, counter):
        holder["counter"] = counter
        yield

    outcome = c.outcome(lambda: sources.run_planned(spec, budget, new_counter=ft_exec.PlannedCommands, bind=bind,
                                                    dispatch=dispatch, exceeded=PlannedCostExceeded))
    expected = pins.REST["cost_%d" % cost]
    assert normal(outcome) == expected["outcome"]
    assert normal(calls) == expected["calls"]
    assert budget.sessions == expected["sessions"]


def test_the_rest_endpoints_are_the_ones_the_pins_were_taken_with():
    assert planned.REST_CLIENT_ENDPOINTS == c.REST_ENDPOINTS


# ---- planned SSH read (the Fortinet part)

def _planned_ssh_recipe(status, query, inventory, overview):
    """What the role's `_read_planned_ssh` does for FortiOS, with the decisions made by the plugin."""
    calls, scope = [], {}
    found, refusal = planned.planned_scope(status, inventory, query)
    if refusal is not None:
        return refusal, calls
    scope["scope"] = found
    calls.append(["overview_ssh", scope])
    result = planned.disabled_vdom_result(dict(overview), found)
    calls.append(["record", "fortinet", query, None, result, {}])
    if (membership := planned.membership_record(result)) is not None:
        calls.append(["check", "fortinet", fortios_vdom.MEMBERSHIP_QUERY, {}])
        calls.append(["record", "fortinet", fortios_vdom.MEMBERSHIP_QUERY, {}, membership, {}])
    return result, calls


@pytest.mark.parametrize("name", sorted(c.PLANNED_SSH_CASES))
def test_planned_ssh_decisions_match_the_original(name):
    box = {}

    def run():
        result, box["calls"] = _planned_ssh_recipe(*c.PLANNED_SSH_CASES[name])
        return result

    outcome = c.outcome(run)
    expected = pins.PLANNED_SSH[name]
    assert normal(outcome) == expected["outcome"]
    assert normal(box.get("calls", [])) == expected["calls"]


def test_planned_ssh_pins_cover_every_case():
    assert set(pins.PLANNED_SSH) == set(c.PLANNED_SSH_CASES)


# ---- normalized read (the Fortinet decisions)

_VERDICT = {None: "scoped", "identity_unverified": "identity_unverified",
            "vdom_membership_unverified": "vdom_refused:vdom_membership_unverified"}


@pytest.mark.parametrize("name", sorted(c.MANAGED_CASES))
def test_managed_identity_matches_the_original(name):
    table, query, parameters, output, found = c.MANAGED_CASES[name]
    verdict = planned.managed_identity(table, query, parameters.get("managed_switch"), found, output)
    assert _VERDICT[verdict] == pins.MANAGED[name]


def test_managed_identity_pins_cover_every_case():
    assert set(pins.MANAGED) == set(c.MANAGED_CASES)


@pytest.mark.parametrize("name", sorted(c.STP_CASES))
def test_local_stp_state_matches_the_original(name):
    query, output, rc = c.STP_CASES[name]
    expected = pins.STP[name]
    assert planned.local_stp_state(query, expected["state_in"], rc) == expected["state_out"]


def test_the_stp_pins_include_every_state_the_rule_changes():
    changed = {(pin["state_in"], pin["state_out"]) for pin in pins.STP.values() if pin["state_in"] != pin["state_out"]}
    assert changed == {("not_applicable", "empty"), ("not_applicable", "unsupported")}


@pytest.mark.parametrize("name", sorted(c.LOCAL_SWITCH_CASES))
def test_local_switch_text_matches_the_original(name):
    text, interface_output, _ = c.LOCAL_SWITCH_CASES[name]
    expected = pins.LOCAL_SWITCH[name]
    asked = []
    answer = planned.local_switch_text(text, interface_output,
                                       lambda: asked.append(1) or expected["interface_ok"] is not False, c.CAPTURE_LIMIT)
    if expected["status"] == "truncated":
        assert answer is None
        assert asked == []     # the original did not classify the companion read of a capture over the limit
    else:
        assert answer == expected["text"]
        assert asked == [1]


# ---- endpoint location

@pytest.mark.parametrize("name", sorted(c.LOCATE_CASES))
def test_location_scope_and_redrawn_echo_match_the_original(name):
    status, table, command, output = c.LOCATE_CASES[name]
    expected = pins.LOCATE_ECHO[name]
    try:
        scope = planned.locate_scope(table, status, {"diagnostic_vdoms": ["root"]})
    except fortios_vdom.VdomRefused as refused:
        assert expected["outcome"] == {"refused": refused.code}
        return
    assert scope == expected["scope"]
    if table != "identity":
        assert planned.strip_redrawn_echo(output, command) == expected["parse"]


class LimitReached(Exception):
    """The role's own limit error: the role converts `ReadLimit` to it at its boundary."""


class SharedBudget:
    def __init__(self, max_reads):
        self.reads, self.max_reads = 0, max_reads

    def take(self):
        if self.reads >= self.max_reads:
            raise LimitReached("read_limit")
        self.reads += 1


@pytest.mark.parametrize("cap", [None, 2])
def test_each_location_read_is_charged_to_the_target_and_to_the_shared_cap(cap):
    budget, target_reads = SharedBudget(10 ** 6 if cap is None else cap), {"t1": 0}

    def read():
        try:
            sources.charge_target_read(target_reads, "t1", c.LOCATE_LIMIT, budget.take)
        except sources.ReadLimit as limit:
            raise LimitReached(str(limit)) from None
        return "ok"

    outcomes = [c.outcome(read) for _ in range(c.LOCATE_ATTEMPTS)] + [["reads", budget.reads]]
    assert normal(outcomes) == pins.LOCATE_CHARGE["shared_cap_%s" % cap]


@pytest.mark.parametrize("name", sorted(c.LOCATION_CASES))
def test_the_resolution_step_precedes_the_location_result_like_the_original(name):
    location = c.LOCATION_CASES[name]
    before = json.dumps(location, sort_keys=True)
    result = sources.with_resolution(json.loads(before), c.RESOLVED, c.RESOLVED["resolution"])
    expected = pins.LOCATION[name]
    assert normal(result) == expected["outcome"][1] == expected["progress"][0]


def test_charge_target_read_without_a_shared_cap_counts_only_the_target():
    reads = {"t1": 0}
    for _ in range(2):
        sources.charge_target_read(reads, "t1", 2)
    with pytest.raises(sources.ReadLimit, match="target_read_limit"):
        sources.charge_target_read(reads, "t1", 2)
    assert reads == {"t1": 2}
