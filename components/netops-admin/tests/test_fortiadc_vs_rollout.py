"""The FortiADC profile load-balance virtual-server/rollout (create and update) through the common Admin engine.

The virtual server entry has the fields measured on 7.6.7 build0676 (fixtures/fortiadc_e17/vs.out) and the listing of
interfaces is a part of the measured full export. Derived here, not measured: how the simulated device applies the
commands, the health-check settings in the pool listing, vs_stat that follows the pool of the virtual server, and the
entry of a new virtual server in the local DNS server list, built like the entries of the measured export."""
from __future__ import annotations

import copy

import pytest
from approved_apply import approved_apply
from fake_fortiadc_admin import FakeADC, PROMPT
from fortiadc_audit_fixture import EXPORT
from test_fortiadc_admin_runtime import make_runtime, request, steps

from netops_admin import execute
from netops_admin.errors import Rejected

TABLE = "load-balance virtual-server/rollout"
LISTING = "show load-balance virtual-server"
STAGED = {"type": "l7-load-balance", "interface": "port1", "ip": "192.0.2.89", "port": 18080,
          "load-balance-profile": "LB_PROF_HTTP", "load-balance-method": "LB_METHOD_ROUND_ROBIN",
          "load-balance-pool": "pool-b", "status": "disable"}
HEALTH = ["        set health-check-ctrl enable", "        set health-check-list LB_HLTHCK_HTTP"]
CREATE = ["config load-balance virtual-server", 'edit "vs-new"', "set type l7-load-balance", "set interface port1",
          "set ip 192.0.2.89", "set load-balance-profile LB_PROF_HTTP",
          "set load-balance-method LB_METHOD_ROUND_ROBIN", "set status disable", "set load-balance-pool pool-b",
          "set port 18080", "next", "end"]


def switch_pool(pool):
    return ["config load-balance virtual-server", 'edit "vs-a"', "set load-balance-pool " + pool, "next", "end"]


class RolloutADC(FakeADC):
    def __init__(self):
        super().__init__()
        serving = {key: str(value) for key, value in STAGED.items() if key != "status"}
        self.virtual_servers = {"vs-a": {**serving, "ip": "192.0.2.90", "load-balance-pool": "pool-a"},
                                "vs-b": {**serving, "ip": "192.0.2.91"}}

    def query(self, command):
        if command == "show system interface":
            self.queries.append(command)
            _, start, tail = EXPORT.read_text(encoding="utf-8").partition("config system interface\n")
            body, following, _ = tail.partition("config system dns\n")
            assert start and following
            return PROMPT + start + body + PROMPT
        answer = super().query(command)
        if command == "show load-balance pool":
            for name in self.pools:
                edit = '    edit "%s"\n' % name
                assert answer.count(edit) == 1
                answer = answer.replace(edit, edit + "\n".join(HEALTH) + "\n")
        return answer

    def check_query(self, command):
        if command == LISTING:
            answer = self.query(command)
            self.check_queries.append(command)
            return answer
        return super().check_query(command)

    def _vs_stat(self, name):
        pool = self.virtual_servers[name]["load-balance-pool"]
        self.health[name] = dict.fromkeys(self.pools[pool], "UP")
        return super()._vs_stat(name)

    def audit_export(self):
        text = super().audit_export()
        if "vs-new" not in self.virtual_servers:
            return text
        head, start, tail = text.partition("edit DEFAULT_DNS_SERVER\n")
        assert start and "config virtual-server-list\n" in tail
        mirror = ("edit vs-new\n    set address-type ipv4\n    set ip %s\n    unset gateway\n    unset instance\n"
                  "    unset description\n    set health-check-inherit enable\nnext\n" % self.virtual_servers["vs-new"]["ip"])
        return head + start + tail.replace("config virtual-server-list\n", "config virtual-server-list\n" + mirror, 1)

    def apply(self, commands, spec):
        self.applied_blocks.append(list(commands))
        assert commands[0] == "config load-balance virtual-server" and commands[-1] == "end"
        action, name = commands[1].split()
        name = name.strip('"')
        if action == "delete":
            assert len(commands) == 3
            del self.virtual_servers[name]
            return
        assert action == "edit" and commands[-2] == "next"
        entry = self.virtual_servers.setdefault(name, {})
        for command in commands[2:-2]:
            verb, field, value = command.split()
            assert verb == "set"
            entry[field] = value


def change_of(op):
    if op == "create":
        return request(table=TABLE, op=op, key="vs-new", changes=STAGED)
    return request(table=TABLE, op=op, key="vs-a", changes={"load-balance-pool": "pool-b"}, endpoint_impact="vs-a")


@pytest.mark.parametrize(("op", "key", "forward", "reverse"), [
    ("create", "vs-new", CREATE, ["config load-balance virtual-server", 'delete "vs-new"', "end"]),
    ("update", "vs-a", switch_pool("pool-b"), switch_pool("pool-a")),
])
def test_rollout_preview_apply_readback_and_undo(tmp_path, op, key, forward, reverse):
    device = RolloutADC()
    original = copy.deepcopy(device.virtual_servers)
    runtime = make_runtime(tmp_path, device)
    change = change_of(op)

    preview = execute.preview(runtime, "adc", change)
    assert preview["result"] == "ready" and preview["commands"] == forward, preview
    assert device.applied_blocks == [] and device.virtual_servers == original

    device.check_queries.clear()
    applied = execute.apply(runtime, "adc", change, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", (applied, steps(applied))
    assert device.check_queries[-1] == LISTING and "check_identity_passed" in steps(applied)
    expected = ({key: {name: str(value) for name, value in STAGED.items()}} if op == "create"
                else {key: {**original[key], "load-balance-pool": "pool-b"}})
    assert device.virtual_servers == {**original, **expected}

    reason = "return the original virtual servers"
    returning = execute.preview_undo(runtime, applied["change_id"], reason, issue=True)
    assert returning["result"] == "ready" and returning["commands"] == reverse, returning
    undone = execute.undo(runtime, applied["change_id"], reason, expected_plan_sha256=returning["plan_sha256"])
    assert undone["result"] == "confirmed", (undone, steps(undone))
    assert device.check_queries[-1] == LISTING and "check_identity_passed" in steps(undone)
    assert device.virtual_servers == original
    assert device.applied_blocks == [forward, reverse]


@pytest.mark.parametrize(("op", "fields", "reason"), [
    ("create", {"changes": {**STAGED, "status": "enable"}}, "create the virtual server disabled"),
    ("update", {"endpoint_impact": None}, "requires endpoint_impact naming the object"),
])
def test_rollout_refusal_writes_nothing(tmp_path, op, fields, reason):
    device = RolloutADC()
    original = copy.deepcopy(device.virtual_servers)
    runtime = make_runtime(tmp_path, device)
    values = {"table": TABLE, "op": op, "key": "vs-new" if op == "create" else "vs-a",
              "changes": STAGED if op == "create" else {"load-balance-pool": "pool-b"}, **fields}
    preview = execute.preview(runtime, "adc", request(**values))
    assert preview["result"] == "rejected" and any(reason in item for item in preview["reasons"]), preview
    with pytest.raises(Rejected) as refused:
        approved_apply(runtime, "adc", request(**values))
    assert any(reason in item for item in refused.value.reasons), refused.value.reasons
    assert device.applied_blocks == [] and device.virtual_servers == original
