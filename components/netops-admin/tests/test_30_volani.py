"""The result of every kind of change call, right and wrong, through both entries of the Admin plugin host.

Each case runs through `plugin_host.registry().pin(...)` and `plugin_host.plugin_call(...)`. EXPECTED holds one row
per case: the returned document or the refusal, how often the operation scope was opened and closed, the device
sessions, reads and writes, the journal records, and what a call after the end of the scope does. The rows are
measured data. A row that differs is a change of behaviour, so the test offers no way to rewrite them.

Case IDs are `<os>:<kind>[/<variant>]:<entry>`. Calls that share an ID must give the same result.

The port cycles and the steps of FortiOS and FortiADC run in full: their handlers, their plan checks and their journal
are the real ones and only the transport to the device is simulated. A write is a command that reached the transport.
"""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from contextvars import Context
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from functools import wraps
import hashlib
from inspect import signature
import json
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import test_eos
import test_execute_exos
import test_fabric_engine_mcp_workflows as fe
import test_fabric_engine_pair as fe_pair
import test_fortiadc_admin_runtime as adc
import test_fortiadc_e18_actions as adc_actions
import test_fortios_firewall_ipsec as sessions
import test_fortios_oneshot as oneshot
import test_ios
import test_junos
import test_linux_admin as lx
import test_nxos
import test_nxos_nxos_interface_ownership as nx_batch
import test_plan_required_every_table as every_table
import test_ruckus_e23 as e23
import test_zoneflex_admin as zf
from enrollment_helpers import certify
from fake_fortiadc_admin import FakeADC
from legacy_cycle import legacy_cycle
from netops_admin import enrollment, execute, fortinet_execution, plugin_host
from netops_admin.operation_host import Disclosure, Grammar, Pair
from netops_admin.request import parse_request
from netops_core import registry as core_registry
from netops_core.api import (
    Apply, Family, MissingOperation, OperationContext, Plan, PluginResources, Preview, Undo,
)
from netops_core.domain import Operation, Role
from netops_core.host import current_host, operation_context
from netops_core.platforms import MANIFEST
from netops_core.profile_request import ProfileBatch, Request

ENTRIES = ("pin", "plugin_call")
CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")
# One change operation per system. FortiOS and FortiADC register no table:op operation, only actions and steps.
CHANGES = {
    "exos": "vlan:create", "fabric_engine": "vlan:create", "linux": "vlan:create", "ruckus_unleashed": "wlan:update",
    "ruckus_zoneflex": "device-name:update", "arista_eos": "interface:update", "juniper_junos": "interface:update",
    **dict.fromkeys(CISCO, "interface:update"),
}
BATCHES = ("arista_eos", "juniper_junos", *CISCO)
SYSTEMS = (*CHANGES, "fortios", "fortiadc")
GRAMMARS = {"exos": 'configure isis vlan v-core hello-password encrypted hmac-md5 "#$QUFBQQ==" level 2',
            "fabric_engine": "username u1 password MySecretKey-psk", "cisco_nxos": "  key-string x"}
CYCLES = ("port-bounce", "poe-cycle")
STEPS = {
    "fortios": ("actions.read_fortios_poe", "clear.execute_fortios_clear"),
    "fortiadc": ("exec_fortiadc.run_counter_action", "exec_fortiadc.run_device_action", "certificate-import",
                 "certificate-import.recover"),
}
TARGET, PEER = "edge", "peer"


# --- expected rows -------------------------------------------------------------------------------------------------

def check(case_id, actual):
    assert case_id in EXPECTED, f"no expected row for {case_id}: {actual}"
    assert actual == EXPECTED[case_id], case_id


def complete(owned, seen):
    """Every row that belongs to this test was produced by it."""
    missing = [case_id for case_id in EXPECTED if owned(case_id) and case_id not in seen]
    assert not missing, missing


class Rows:
    def __init__(self, os, entry, kinds):
        self.os, self.entry, self.kinds, self.seen = os, entry, kinds, set()

    def __call__(self, kind, outcome):
        if outcome.refused:
            assert outcome.writes == 0, (self.os, kind, self.entry, outcome.text)
        assert outcome.opened == outcome.closed and not outcome.open_after, (self.os, kind, self.entry, outcome.text)
        case_id = f"{self.os}:{kind}:{self.entry}"
        self.seen.add(case_id)
        check(case_id, outcome.text)

    def finish(self):
        assert {case_id.split(":")[1] for case_id in self.seen} == set(self.kinds)
        complete(lambda case_id: case_id in {f"{self.os}:{kind}:{self.entry}" for kind in self.kinds}, self.seen)


# --- one observed call ---------------------------------------------------------------------------------------------

VOLATILE = re.compile(r".*(_at|_at_epoch|_epoch|_id|_ids)|admin_version|undo_of|expires.*|.*sha256|.*digest")
KEPT = ("request_id",)
# The name of a safeguard on the device contains the start of the random change identifier.
RANDOM = (
    (re.compile(r"\bnetops-?[0-9a-f]{6,12}(?=t?\b)"), "<safeguard>"), (re.compile(r"(?<=-)[0-9a-f]{12}\b"), "<id>"),
    (re.compile(r"\b[0-9a-f]{32}\b"), "<id>"), (re.compile(r"\b[0-9a-f]{64}\b"), "<sha256>"),
    (re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)?"), "<time>"),
)
EPOCH = range(1_500_000_000, 10_000_000_000)


def canonical(value):
    """The document without times, random identifiers and the digests that contain them."""
    if isinstance(value, dict):
        return {str(key): canonical(item) for key, item in value.items()
                if key in KEPT or not VOLATILE.fullmatch(str(key))}
    if isinstance(value, (list, tuple)):
        return [canonical(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(map(canonical, value))
    if isinstance(value, str):
        for pattern, name in RANDOM:
            value = pattern.sub(name, value)
        return value
    if isinstance(value, (int, float)) and int(value) in EPOCH:
        return "<time>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise TypeError(f"no canonical form of {type(value).__name__}")


def digest(value):
    text = json.dumps(canonical(value), sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def codes(value):
    return ",".join(map(str, value)) if value else "-"


@dataclass
class Outcome:
    text: str
    value: object
    refused: bool
    writes: int
    opened: int
    closed: int
    open_after: bool


class Watch:
    """The process registry, observing the outermost operation scope only: nested scopes are an implementation detail.

    A call straight to execute has nested scopes only."""

    def __init__(self, view, entry):
        self._view, self._depth = view, int(entry == "execute")
        self.opened = self.closed = 0
        self.invoke = None

    def __getattr__(self, name):
        return getattr(self._view, name)

    @contextmanager
    def pin(self, operation, resources, **selectors):
        outer = self._depth == 0

        @contextmanager
        def scope():
            with resources as bound:
                self.opened += outer
                try:
                    yield bound
                finally:
                    self.closed += outer

        self._depth += 1
        try:
            with self._view.pin(operation, scope(), **selectors) as invoke:
                if outer:
                    self.invoke = invoke
                yield invoke
        finally:
            self._depth -= 1

    def late(self, call):
        """One more call after the end of the scope."""
        if self.invoke is None:
            return "unopened"
        try:
            self.invoke(call)
        except RuntimeError as error:
            return "closed" if str(error) == "operation scope has ended" else type(error).__name__
        except Exception as error:  # noqa: BLE001 - any other answer is recorded
            return type(error).__name__
        return "OPEN"


@dataclass
class Bench:
    """A runtime with counters of its device and journal."""

    os: str
    runtime: object
    target: str
    reads: object
    writes: object
    journal: object
    sessions: list = field(default_factory=list)

    def __post_init__(self):
        factory = self.runtime.access_factory

        def opened(device):
            self.sessions.append(device.name)
            return factory(device)

        self.runtime.access_factory = opened

    def counts(self):
        return len(self.sessions), self.reads(), self.writes(), self.journal()


KEEP = object()


def by_pin(view, operation, call, target, runtime, services=KEEP):
    if services is KEEP:
        services = operation_context(operation, plugin_host.operation_host(operation.name, operation.os))
        if hasattr(call, "runtime"):
            call = replace(call, runtime=runtime)
    with view.pin(operation, nullcontext(PluginResources(target, services=services))) as invoke:
        return invoke(call)


def by_plugin_call(_view, operation, call, target, runtime):
    if hasattr(call, "runtime"):
        call = replace(call, runtime=None)
    return plugin_host.plugin_call(operation.name, operation.os, call, target=target, runtime=runtime)


def by_execute(_view, operation, call, target, runtime):
    """The way of a Fortinet profile change, which has no operation of its own, and of the command line to a cycle."""
    if operation.name in CYCLES:
        adapter = fortinet_execution.exec_fortios
        if call.preview:
            return adapter.preview(runtime, target, operation.name, call.request)
        return adapter.apply(runtime, target, operation.name, call.request,
                             expected_plan_sha256=call.expected_plan_sha256)
    if isinstance(call, Undo):
        if call.apply:
            return execute.undo(runtime, call.change_id, call.reason, expected_plan_sha256=call.expected_plan_sha256)
        return execute.preview_undo(runtime, call.change_id, call.reason, issue=call.issue)
    if isinstance(call, Preview):
        return execute.preview(runtime, target, call.request)
    return execute.apply(runtime, target, call.request, expected_plan_sha256=call.expected_plan_sha256)


DELIVERIES = {"pin": by_pin, "plugin_call": by_plugin_call, "execute": by_execute}


def observe(entry, operation, bench, call, *, target=None, runtime=KEEP, show=None, **options):
    before = bench.counts()
    watch = Watch(plugin_host.registry(), entry)
    value, refused = None, False
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(plugin_host, "registry", lambda: watch)
        try:
            value = DELIVERIES[entry](watch, operation, call, target or bench.target,
                                      bench.runtime if runtime is KEEP else runtime, **options)
        except AssertionError:
            raise
        except Exception as error:  # noqa: BLE001 - the type of the refusal is the measured result
            refused = True
            own = getattr(error, "operation", None)
            named = "-" if own is None else "own" if own == operation else f"{own.os} {own.name}"
            text = f"raise {type(error).__name__} operation={named} codes={codes(getattr(error, 'reason_codes', None))}"
        else:
            shown = value if show is None else show(value)
            if isinstance(shown, dict):
                refused = shown.get("result") in ("rejected", "refused")
                text = "return " + " ".join(f"{name}={shown.get(name, '-')}" for name in ("ok", "status", "result"))
                text += f" codes={codes(shown.get('reason_codes'))} sha256={digest(shown)}"
            else:
                text = f"return {shown}"
        late = watch.late(call)
    sessions, reads, writes, journal = (now - then for now, then in zip(bench.counts(), before, strict=True))
    text += (f" | scope={watch.opened}/{watch.closed} sessions={sessions} reads={reads} writes={writes}"
             f" journal={journal} late={late}")
    return Outcome(text, value, refused, writes, watch.opened, watch.closed, late not in ("closed", "unopened"))


# --- devices of the real changes -----------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def fresh_host():
    """The host binds the functions a laboratory replaces, so no test inherits those of another."""
    plugin_host.registry.cache_clear()
    plugin_host.host.cache_clear()
    yield
    plugin_host.registry.cache_clear()
    plugin_host.host.cache_clear()


READS = ("query", "check_query", "query_status", "check_query_status", "query_interactive", "with_interactive_reader",
         "snapshot")


def counted(device, os, writes=("apply",)):
    """Count the outermost reads and every write of a simulated device.

    A Junos session without a commit loads a candidate, compares it and leaves it, so it counts as a read."""
    count = dict(reads=0, writes=0)
    depth = [0]

    def wrap(name, kind):
        real = getattr(device, name)

        def call(*args, **kwargs):
            compared = os == "juniper_junos" and kind == "writes" and not any(
                line.startswith("commit") for line in args[0])
            if compared:
                count["reads"] += 1
            else:
                count[kind] += kind == "writes" or not depth[0]
            depth[0] += 1
            try:
                return real(*args, **kwargs)
            finally:
                depth[0] -= 1

        setattr(device, name, call)

    for name in READS:
        if callable(getattr(device, name, None)):
            wrap(name, "reads")
    for name in writes:
        wrap(name, "writes")
    return dict(reads=lambda: count["reads"], writes=lambda: count["writes"])


@dataclass
class Lab:
    bench: Bench
    item: Request
    foreign_plan: str
    variant: str = ""
    before_undo: object = lambda: None
    impact: str | None = None

    @property
    def operation(self):
        return Operation(Role.ADMIN, self.bench.os, f"{self.item.table}:{self.item.op}")


def journal_of(runtime):
    return lambda: len(runtime.store.records())


def plan_of_peer(runtime, target, item, enroll):
    """The hash of a ready preview of the same change on another device of the inventory."""
    runtime.config.devices[PEER] = replace(runtime.config.devices[target], name=PEER)
    enroll(PEER)
    preview = execute.preview(runtime, PEER, item if item.device is None else replace(item, device=PEER))
    assert preview["result"] == "ready", preview
    return preview["plan_sha256"]


def simulated(os, device, runtime, target, item, variant="", **options):
    foreign = plan_of_peer(runtime, target, item, lambda name: certify(runtime, device, name))
    bench = Bench(os, runtime, target, **counted(device, os), journal=journal_of(runtime))
    return Lab(bench, item, foreign, variant, **options)


LABS = {
    "arista_eos": "eos-interface", "arista_eos/static-route": "eos-static-route", "cisco_ios": "ios-interface",
    "cisco_xe": "iosxe-interface", "cisco_nxos": "nxos-interface", "exos": "exos-vlan",
    "juniper_junos": "junos-interface", "fortios": "fortios-firewall-address", "fortiadc": "fortiadc-pool-member",
}


def open_lab(name, tmp_path, monkeypatch):
    os, _, variant = name.partition("/")
    return simulated(os, *every_table.CASES[LABS[name]](tmp_path, monkeypatch), variant)


FLOW = ("preview", "missing-plan", "foreign-plan", "changed-plan", "apply", "undo-preview", "undo-changed-plan", "undo")


def changed(value):
    """The same hash with one other character."""
    return ("1" if value[0] == "0" else "0") + value[1:]


def flow(lab, entry):
    """Preview, refused and approved apply, and the journaled return of one change."""
    bench, item, operation = lab.bench, lab.item, lab.operation
    kinds = [kind + (f"/{lab.variant}" if lab.variant else "") for kind in FLOW]
    rows = Rows(bench.os, entry, kinds)
    named = dict(zip(FLOW, kinds, strict=True))

    def step(kind, call):
        outcome = observe(entry, operation, bench, call)
        rows(named[kind], outcome)
        return outcome.value

    plan = step("preview", Preview(item))["plan_sha256"]
    step("missing-plan", Apply(item))
    assert lab.foreign_plan != plan
    step("foreign-plan", Apply(item, lab.foreign_plan))
    step("changed-plan", Apply(item, changed(plan)))
    record = step("apply", Apply(item, plan))
    lab.before_undo()
    undo = Undo(record["change_id"], "restore", issue=True, endpoint_impact=lab.impact)
    inverse = step("undo-preview", undo)["plan_sha256"]
    step("undo-changed-plan", replace(undo, issue=False, apply=True, expected_plan_sha256=changed(inverse)))
    # Some systems spend the approval of an undo on the refused attempt, so the right one gets a new approval.
    inverse = execute.preview_undo(bench.runtime, record["change_id"], "restore", issue=True,
                                   endpoint_impact=lab.impact)["plan_sha256"]
    step("undo", replace(undo, issue=False, apply=True, expected_plan_sha256=inverse))
    rows.finish()


@pytest.mark.parametrize("name, entry", [
    (name, entry) for name in LABS for entry in ("pin", "plugin_call", "execute")
    if (entry == "execute") == name.startswith("forti")])
def test_change(tmp_path, monkeypatch, name, entry):
    flow(open_lab(name, tmp_path, monkeypatch), entry)


admin = fe.admin
zoneflex = zf.zoneflex
enrolled, fake, runtime = lx.enrolled, lx.fake, lx.runtime
lab = nx_batch.lab


@pytest.mark.parametrize("entry", ENTRIES)
def test_fabric_engine_change(admin, entry):
    runtime, wire, _ = admin
    wire.running = fe.fixture("running-derived")
    wire.configure_profile = lambda command: fe.configure_vlan(wire, command)

    def enroll(name):
        enrollment.run(runtime, name, None, fabric_engine=True)

    enroll("example")
    item = parse_request(json.dumps(fe.vlan_body()).encode())
    foreign = plan_of_peer(runtime, "example", item, enroll)

    def save():
        saving = parse_request(json.dumps(fe.save_body()).encode())
        plan = execute.preview(runtime, "example", saving)
        assert execute.apply(runtime, "example", saving, expected_plan_sha256=plan["plan_sha256"])["result"] == "confirmed"

    bench = Bench("fabric_engine", runtime, "example", lambda: len(wire.commands) - len(wire.writes),
                  lambda: len(wire.writes), journal_of(runtime))
    flow(Lab(bench, item, foreign, before_undo=save), entry)


@pytest.mark.parametrize("entry", ENTRIES)
def test_zoneflex_change(zoneflex, entry):
    runtime, ap, _clock = zf.enrolled(zoneflex)
    item = zf.request()
    foreign = plan_of_peer(runtime, "ap", item, lambda name: enrollment.run(runtime, name, None))
    bench = Bench("ruckus_zoneflex", runtime, "ap", lambda: len(ap.commands()) - len(ap.writes()),
                  lambda: len(ap.writes()), journal_of(runtime))
    flow(Lab(bench, item, foreign), entry)


@pytest.mark.parametrize("entry", ENTRIES)
def test_unleashed_change(tmp_path, entry):
    runtime, device = e23.lab(tmp_path)
    item = replace(e23.change("wlan-tuning", e23.WLAN, load_balancing="enabled", directed_threshold=10),
                   request_id="req-unleashed-0001")
    flow(simulated("ruckus_unleashed", device, runtime, "ap", item), entry)


@pytest.mark.parametrize("entry", ENTRIES)
def test_linux_change(runtime, fake, entry):
    key = "eth1:192.0.2.20/24"
    item = lx.request("ip-address", "create", key)
    foreign = plan_of_peer(runtime, lx.DEVICE, item, lambda name: enrollment.run(runtime, name, None))
    bench = Bench("linux", runtime, lx.DEVICE,
                  lambda: len(fake.log) + len(fake.check_log) - len(lx.device_writes(fake)),
                  lambda: len(lx.device_writes(fake)), journal_of(runtime))
    flow(Lab(bench, item, foreign, impact=key), entry)


@pytest.mark.parametrize("entry", ENTRIES)
def test_nxos_batch_change(lab, entry):
    device, runtime = lab
    item = nx_batch.batch(nx_batch.CREATE_VLAN, nx_batch.MOVE_PORT)
    flow(simulated("cisco_nxos", device, runtime, nx_batch.DEVICE, item, "batch"), entry)


# --- the pair change -----------------------------------------------------------------------------------------------

PAIR = Operation(Role.ADMIN, "fabric_engine", "pair:virtual-ist:create")
PAIR_FLOW = tuple(kind + "/pair" for kind in FLOW)
PAIR_WRITES = ("arm", "write", "inverse", "cancel", "cancel-refused")


def pair_bench(tmp_path, monkeypatch):
    lab, runtime, body, peers = fe_pair.mcp_pair_lab(tmp_path, monkeypatch)
    count = [0]
    run = fe_pair.Transport.run

    def counted_run(self, command):
        count[0] += 1
        return run(self, command)

    monkeypatch.setattr(fe_pair.Transport, "run", counted_run)
    bench = Bench("fabric_engine", runtime, peers[0], lambda: count[0],
                  lambda: sum(event[0] in PAIR_WRITES for event in lab.events), journal_of(runtime))
    return lab, bench, plugin_host.xt_layer("plan.fabric_engine_pair").requests(**body), body, peers


@pytest.mark.parametrize("entry", ENTRIES)
def test_pair_change(tmp_path, monkeypatch, entry):
    lab, bench, requests, body, peers = pair_bench(tmp_path, monkeypatch)
    rows = Rows("fabric_engine", entry, (*PAIR_FLOW, "pair-swapped/device", "foreign-journal/pair-target"))

    def step(kind, call, **options):
        outcome = observe(entry, PAIR, bench, call, **options)
        rows(kind, outcome)
        return outcome.value

    def right(kind, call):
        """A right call that pin refuses is repeated through plugin_call, so the next call has its state."""
        value = step(kind, call)
        return observe("plugin_call", PAIR, bench, call).value if value is None else value

    plan = right("preview/pair", Pair(requests))["plan_sha256"]
    # The approval of the same two changes with the peers in the other order belongs to the other device.
    mirrored = observe("plugin_call", PAIR, bench, Pair(requests[::-1]), target=peers[1]).value["plan_sha256"]
    assert mirrored != plan
    approved = Pair(requests, apply=True, expected_plan_sha256=plan)
    step("pair-swapped/device", replace(approved, requests=requests[::-1]))
    step("missing-plan/pair", replace(approved, expected_plan_sha256=None))
    step("foreign-plan/pair", replace(approved, expected_plan_sha256=mirrored))
    step("changed-plan/pair", replace(approved, expected_plan_sha256=changed(plan)))
    record = right("apply/pair", approved)
    for index, name in enumerate(peers):
        saving = parse_request(json.dumps(dict(
            device=name, table="startup-config", key="startup-config", op="save", changes={},
            reason="Save the approved pair", user_request="Save the pair", request_id=f"example-save-{index}")).encode())
        saved = execute.preview(bench.runtime, name, saving)
        assert execute.apply(bench.runtime, name, saving,
                             expected_plan_sha256=saved["plan_sha256"])["result"] == "confirmed"
    undo = Undo(record["change_id"], "restore", issue=True, endpoint_impact=body["key"])
    step("foreign-journal/pair-target", undo, target=peers[1])
    inverse = right("undo-preview/pair", undo)["plan_sha256"]
    undo = replace(undo, issue=False, apply=True)
    step("undo-changed-plan/pair", replace(undo, expected_plan_sha256=changed(inverse)))
    right("undo/pair", replace(undo, expected_plan_sha256=inverse))
    assert lab.sides == [0, 0] and lab.armed == [False, False]
    rows.finish()


@pytest.mark.parametrize("entry", ENTRIES)
def test_pair_whose_second_cancel_is_refused_returns_both(tmp_path, monkeypatch, entry):
    lab, bench, requests, _body, _peers = pair_bench(tmp_path, monkeypatch)
    rows = Rows("fabric_engine", entry, ("second-cancel-refused/pair",))
    plan = observe("plugin_call", PAIR, bench, Pair(requests)).value["plan_sha256"]
    lab.failure = "cancel"
    rows("second-cancel-refused/pair",
         observe(entry, PAIR, bench, Pair(requests, apply=True, expected_plan_sha256=plan)))
    assert lab.sides == [0, 0] and lab.armed == [False, False]
    rows.finish()


# --- wrong calls ---------------------------------------------------------------------------------------------------

WRITE_SERVICES = ("apply", "undo", "operate")


@pytest.fixture
def services(monkeypatch):
    """The execution services behind both entries. The transitional layer calls the module, a plugin the host."""
    execution = Mock()
    bound = plugin_host.host().execute
    for name in ("preview", "apply", "preview_undo", "undo"):
        monkeypatch.setattr(execute, name, getattr(execution, name))
        monkeypatch.setattr(bound, name, getattr(execution, name))
    monkeypatch.setattr(core_registry.layer(Family.EXTREME, "plan.fabric_engine_pair"), "operate", execution.operate)
    return execution


def bench_for(os, calls, *, platform=None, peer_platform=None, record=None):
    """An inventory of two devices and a journal of one record in front of replaced services."""
    key = MANIFEST[os].admin
    devices = {TARGET: SimpleNamespace(name=TARGET, platform=platform or key),
               PEER: SimpleNamespace(name=PEER, platform=peer_platform or key)}
    store = Mock()
    store.operation.return_value = record
    runtime = SimpleNamespace(config=SimpleNamespace(devices=devices), store=store, access_factory=Mock())
    return Bench(os, runtime, TARGET,
                 lambda: sum(call[0] not in WRITE_SERVICES for call in calls.mock_calls),
                 lambda: sum(call[0] in WRITE_SERVICES for call in calls.mock_calls),
                 lambda: sum(call[0] != "operation" for call in store.mock_calls))


def change_request(table, op, **fields):
    return replace(Request(TARGET, table, op, "example", {}, "approved change", "operator request", "req-example"),
                   **fields)


def batch_request(*steps):
    first = steps[0]
    return ProfileBatch(TARGET, "batch", "update", "batch", steps, first.reason, first.user_request, first.request_id)


def served(_value):
    return "served"


def journal_record(os, table, op, /, **fields):
    record = dict(device=TARGET, plan=dict(table=table, op=op, platform=MANIFEST[os].admin))
    for name, value in fields.items():
        (record if name in ("device", "pair_devices") else record["plan"])[name] = value
    return record


UNDOS = tuple(Undo("change", "restore", apply=apply) for apply in (False, True))


def both(item):
    return Preview(item), Apply(item, "0" * 64)


def wrong_changes(os, entry):
    """(kind, calls, inventory and journal of the bench, options of the call); every call of a kind has one result."""
    table, op = CHANGES[os].split(":")
    item = change_request(table, op)
    valid = journal_record(os, table, op)
    yield "foreign-device", both(replace(item, device=PEER)), {}, {}
    yield "unknown-device", both(replace(item, device="absent")), {}, dict(target="absent")
    yield "foreign-platform", (*both(item), *UNDOS), dict(platform="other", record=valid), {}
    yield "foreign-operation/table", both(replace(item, table="other")), {}, {}
    yield "foreign-operation/op", both(replace(item, op="other")), {}, {}
    yield "foreign-operation/kind", (Disclosure({}), Grammar(), item, Pair((item, item))), {}, {}
    yield "missing-journal", UNDOS, {}, {}
    for name in ("device", "table", "op", "platform"):
        yield f"foreign-journal/{name}", UNDOS, dict(record=journal_record(os, table, op, **{name: "other"})), {}
    yield "missing-runtime", (*both(item), *UNDOS), {}, dict(runtime=None)
    if entry == "pin":
        own = Operation(Role.ADMIN, os, CHANGES[os])
        other = OperationContext(replace(own, name="disclosure"), plugin_host.host())
        yield "missing-context", (*both(item), *UNDOS), dict(record=valid), dict(services=None)
        yield "foreign-context", (*both(item), *UNDOS), dict(record=valid), dict(services=other)


CHANGE_KINDS = ("foreign-device", "unknown-device", "foreign-platform", "foreign-operation/table",
                "foreign-operation/op", "foreign-operation/kind", "missing-journal", "foreign-journal/device",
                "foreign-journal/table", "foreign-journal/op", "foreign-journal/platform", "missing-runtime")
CONTEXT_KINDS = ("missing-context", "foreign-context")


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os", CHANGES)
def test_wrong_change(services, os, entry):
    rows = Rows(os, entry, (*CHANGE_KINDS, "foreign-operation/binding", "unknown-operation",
                            *(CONTEXT_KINDS if entry == "pin" else ())))
    operation = Operation(Role.ADMIN, os, CHANGES[os])
    for kind, calls, state, options in wrong_changes(os, entry):
        for call in calls:
            rows(kind, observe(entry, operation, bench_for(os, services, **state), call, show=served, **options))
    item = change_request(*CHANGES[os].split(":"))
    # The right call under another change of the same system, and under a name that no system registers.
    other = min((op for op in plugin_host.registry().operations if op.os == os and op.name.count(":") == 1
                 and not op.name.startswith(("batch:", "pair:", "undo:", "profile:")) and op != operation),
                key=lambda op: op.name)
    for kind, wrong in (("foreign-operation/binding", other), ("unknown-operation", replace(operation, name="other:create"))):
        for call in both(item):
            rows(kind, observe(entry, wrong, bench_for(os, services), call, show=served))
    rows.finish()


STEP_KINDS = ("batch-step/device", "foreign-operation/batch-request", "foreign-operation/single-request")
STEP_OPERATIONS = ("batch-step/table", "batch-step/op")


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os", BATCHES)
def test_wrong_batch(services, os, entry):
    # Direct pin calls with an unknown Cisco step have their rows among the looser checks.
    loose = os in CISCO and entry == "pin"
    rows = Rows(os, entry, STEP_KINDS + (() if loose else STEP_OPERATIONS))
    operation = Operation(Role.ADMIN, os, "batch:update")
    step = change_request(*CHANGES[os].split(":"))
    for name in ("device",) if loose else ("device", "table", "op"):
        for call in both(batch_request(step, replace(step, key="second", **{name: "other"}))):
            rows(f"batch-step/{name}", observe(entry, operation, bench_for(os, services), call, show=served))
    for call in both(step):
        rows("foreign-operation/single-request", observe(entry, operation, bench_for(os, services), call, show=served))
    for call in both(batch_request(step, replace(step, key="second"))):
        rows("foreign-operation/batch-request",
             observe(entry, replace(operation, name=CHANGES[os]), bench_for(os, services), call, show=served))
    rows.finish()


PAIR_KINDS = ("pair-swapped/order", "pair-swapped/same", "pair-swapped/single", "pair-swapped/op",
              "foreign-platform/pair", "foreign-journal/pair-order", "foreign-journal/pair-single",
              "foreign-journal/pair-missing", "foreign-operation/pair")


@pytest.mark.parametrize("entry", ENTRIES)
def test_wrong_pair(services, entry):
    rows = Rows("fabric_engine", entry, PAIR_KINDS)
    first = change_request("virtual-ist", "create")
    second = replace(first, device=PEER)

    def refuse(kind, *calls, **state):
        for call in calls:
            rows(kind, observe(entry, PAIR, bench_for("fabric_engine", services, **state), call, show=served))

    def pairs(*requests):
        return Pair(requests), Pair(requests, apply=True, expected_plan_sha256="0" * 64)

    refuse("pair-swapped/order", *pairs(second, first))
    refuse("pair-swapped/same", *pairs(first, first))
    refuse("pair-swapped/single", *pairs(first))
    refuse("pair-swapped/op", *pairs(first, replace(second, op="update")))
    refuse("foreign-operation/pair", *both(first), first)
    record = journal_record("fabric_engine", "virtual-ist", "create", pair_devices=[TARGET, PEER])
    refuse("foreign-platform/pair", *pairs(first, second), *UNDOS, peer_platform="other", record=record)
    refuse("foreign-journal/pair-order", *UNDOS, record=dict(record, pair_devices=[PEER, TARGET]))
    refuse("foreign-journal/pair-single", *UNDOS, record=dict(record, pair_devices=[TARGET]))
    refuse("foreign-journal/pair-missing", *UNDOS, record=journal_record("fabric_engine", "virtual-ist", "create"))
    rows.finish()


# --- port cycles of FortiOS ----------------------------------------------------------------------------------------

CYCLE_FLOW = ("preview", "missing-plan", "foreign-plan", "changed-plan", "apply")
CYCLE_KINDS = ("foreign-device", "unknown-device", "foreign-platform", "foreign-operation/table",
               "foreign-operation/op", "foreign-operation/kind", "missing-runtime")


def switch_lab(tmp_path):
    """A FortiGate with a managed switch whose port powers an endpoint, and its peer in the inventory."""
    switch = oneshot.Switch("fg80-poe")
    switch.ap_is_bridge = False
    runtime = oneshot.runtime_for(tmp_path, switch)
    runtime.config.devices[PEER] = replace(runtime.config.devices["lab"], name=PEER)
    certify(runtime, switch, PEER)
    return switch, Bench("fortios", runtime, "lab", **counted(switch, "fortios"), journal=journal_of(runtime))


@contextmanager
def other_platform(bench):
    """The target under another platform in the inventory."""
    devices = bench.runtime.config.devices
    device = devices[bench.target]
    devices[bench.target] = replace(device, platform="other")
    try:
        yield devices[bench.target]
    finally:
        devices[bench.target] = device


@pytest.mark.parametrize("entry", (*ENTRIES, "execute"))
@pytest.mark.parametrize("action", CYCLES)
def test_fortios_cycle(tmp_path, action, entry):
    def named(kind):
        return f"{kind}-{action}" if "/" in kind else f"{kind}/{action}"

    kinds = CYCLE_FLOW + (() if entry == "execute" else CYCLE_KINDS) + (CONTEXT_KINDS if entry == "pin" else ())
    rows = Rows("fortios", entry, tuple(map(named, kinds)))
    switch, bench = switch_lab(tmp_path)
    # The registry gives the plugin's own class, which the host compares with type().
    cycle = plugin_host.capability("cycle_call", "fortios")
    operation = Operation(Role.ADMIN, "fortios", action)
    item = fortinet_execution.exec_fortios.request(action, bench.target, switch.key, "approved change",
                                                   "operator request", "req-cycle-0001", switch.key)

    def approve(target=bench.target):
        """The plan hash of a new ready preview; an attempt with a wrong plan spends the previous one."""
        preview = fortinet_execution.exec_fortios.preview(bench.runtime, target, action, replace(item, device=target))
        assert preview["result"] == "ready", preview
        return preview["plan_sha256"]

    def step(kind, *calls, **options):
        for call in calls:
            outcome = observe(entry, operation, bench, call, **options)
            rows(named(kind), outcome)
        return outcome.value

    foreign = approve(PEER)
    plan = step("preview", cycle(None, item, True))["plan_sha256"]
    assert foreign != plan

    def cycles(request):
        return cycle(None, request, True), cycle(None, request, False, plan)

    if entry != "execute":
        step("foreign-device", *cycles(replace(item, device=PEER)))
        step("unknown-device", *cycles(replace(item, device="absent")), target="absent")
        with other_platform(bench):
            step("foreign-platform", *cycles(item))
        step("foreign-operation/table", *cycles(replace(item, table="other")))
        step("foreign-operation/op", *cycles(replace(item, op="other")))
        step("foreign-operation/kind", *both(item), *UNDOS, Disclosure({}), item)
        step("missing-runtime", *cycles(item), runtime=None)
    if entry == "pin":
        step("missing-context", *cycles(item), services=None)
        step("foreign-context", *cycles(item), services=OperationContext(
            replace(operation, name="disclosure"), plugin_host.host()))
    for kind, wrong in (("missing-plan", None), ("foreign-plan", foreign), ("changed-plan", changed(plan))):
        assert approve() == plan
        step(kind, cycle(None, item, False, wrong))
    assert approve() == plan and not switch.applied_blocks
    assert step("apply", cycle(None, item, False, plan))["result"] == "confirmed" and switch.applied_blocks
    rows.finish()


# --- steps of FortiOS and FortiADC ---------------------------------------------------------------------------------

wired = sessions.wired


def at_handover(monkeypatch, name, os, change, measure):
    """Run a whole approved change and measure its step where the runner hands the arguments to the handler.

    The arguments, the open access and the journal are those of production. The registry holds the real handler, and the
    measured call has no host of the surrounding change."""
    plugin_host.registry()
    module, _, function = name.rpartition(".")
    module = plugin_host.native("admin." + module, os)
    real, results = getattr(module, function), []

    @wraps(real)
    def handler(*args, **options):
        arguments = dict(signature(real).bind(*args, **options).arguments)
        del arguments["host"]
        results.append(Context().run(measure, arguments))
        return results[-1]

    monkeypatch.setattr(module, function, handler)
    assert change()["result"] == "confirmed" and len(results) == 1


def with_peer(runtime, target):
    runtime.config.devices[PEER] = replace(runtime.config.devices[target], name=PEER)
    return runtime


def poe_step(_request, _monkeypatch, tmp_path, measure):
    switch, bench = switch_lab(tmp_path)
    measure(bench, dict(runtime=bench.runtime, device_name=bench.target, key=switch.key))


def session_clear_step(request, monkeypatch, _tmp_path, measure):
    runtime, wire, _ = request.getfixturevalue("wired")
    with_peer(runtime, "lab")

    def cleared():
        return sum(command == sessions.CLEAR for _role, command in wire.commands)

    bench = Bench("fortios", runtime, "lab", lambda: len(wire.commands) - cleared(), cleared, journal_of(runtime))
    item = sessions.change()
    plan = sessions.preview(runtime, item)["plan_sha256"]
    at_handover(monkeypatch, "clear.execute_fortios_clear", "fortios",
                lambda: execute.apply(runtime, "lab", item, expected_plan_sha256=plan),
                lambda arguments: measure(bench, arguments))


def adc_action_step(name, table, key, op):
    def run(_request, monkeypatch, tmp_path, measure):
        device = adc_actions.MaintenanceADC()
        runtime = with_peer(adc.make_runtime(tmp_path, device,
                                             fortiadc_maintenance=adc_actions.maintenance_paths(tmp_path)), "adc")
        bench = Bench("fortiadc", runtime, "adc", **counted(device, "fortiadc", ("apply", "fortiadc_confirm_action")),
                      journal=journal_of(runtime))
        item = adc_actions.operational_request(table, key, op=op)
        at_handover(monkeypatch, name, "fortiadc",
                    lambda: adc_actions.apply(runtime, item, execute.preview(runtime, "adc", item)),
                    lambda arguments: measure(bench, arguments))
    return run


def certificate_files(directory):
    """A valid certificate with its private key, and the fingerprint the device reports."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.invalid")])
    leaf = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(private, hashes.SHA256()))
    certificate, key = directory / "certificate.pem", directory / "key.pem"
    certificate.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.touch(mode=0o600)
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return dict(name="example", certificate_path=certificate, key_path=key), leaf.fingerprint(hashes.SHA1()).hex()


class CertificateSession:
    """The HTTPS session of the management interface with one place for local certificates."""

    def __init__(self, device, fingerprint):
        self.device, self.fingerprint = device, fingerprint
        self.installed, self.reads, self.writes, self.lost = [], 0, 0, None

    def read(self, endpoint, *, vdom):
        assert vdom == "global"
        self.reads += 1
        if endpoint == "platform/info":
            status = self.device.query("get system status").splitlines()[0]
            return {"firmwareVersion": status.partition(":")[2].strip()}
        assert endpoint == "system_certificate_local"
        return list(self.installed)

    def upload_certificate(self, _media_type, _body):
        self.writes += 1
        self.installed.append(dict(mkey="example", status="OK", fingerprint=self.fingerprint))
        if self.lost is not None:
            raise self.lost
        return 0


def certificate_step(recovery):
    def run(_request, monkeypatch, tmp_path, measure):
        device = FakeADC()
        runtime = with_peer(adc.make_runtime(tmp_path, device, fortiadc_https_sha256="a" * 64), "adc")
        files, fingerprint = certificate_files(tmp_path)
        session = CertificateSession(device, fingerprint)
        module = plugin_host.native("admin.fortiadc_certificate_import", "fortiadc")
        monkeypatch.setattr(module, "certificate_https", lambda _device, _credential: nullcontext(session))
        count = counted(device, "fortiadc")
        bench = Bench("fortiadc", runtime, "adc", lambda: count["reads"]() + session.reads,
                      lambda: count["writes"]() + session.writes, journal_of(runtime))
        entry = runtime.config.devices["adc"]
        approved = fortinet_execution.import_certificate(runtime, entry, **files)
        assert approved["result"] == "ready", approved
        arguments = dict(files, confirm=approved["plan_sha256"])
        if recovery:
            # The answer to the upload is lost, so the journal keeps an import with an unknown result.
            session.lost = module.RequestError("timeout")
            lost = fortinet_execution.import_certificate(runtime, entry, **arguments)
            assert lost["result"] == "unknown", lost
            arguments = dict(record=runtime.store.operation(lost["change_id"]))
        measure(bench, dict(runtime=runtime, device=entry, **arguments))
    return run


STEP_LABS = {
    "actions.read_fortios_poe": poe_step,
    "clear.execute_fortios_clear": session_clear_step,
    "exec_fortiadc.run_counter_action": adc_action_step("exec_fortiadc.run_counter_action", "arp-flush", "port3",
                                                        "clear"),
    "exec_fortiadc.run_device_action": adc_action_step("exec_fortiadc.run_device_action", "reboot", "adc", "execute"),
    "certificate-import": certificate_step(recovery=False),
    "certificate-import.recover": certificate_step(recovery=True),
}
# The results of the right calls. Only the PoE status and the recovery of an import write nothing to the device.
STEP_RESULTS = {**dict.fromkeys(STEP_LABS, "confirmed"), "actions.read_fortios_poe": "ok"}
STEP_READS = ("actions.read_fortios_poe", "certificate-import.recover")


def step_kinds(name, entry):
    kinds = ["step", "foreign-device", "foreign-operation", "unknown-device", "foreign-platform"]
    if name not in ("actions.read_fortios_poe", "certificate-import"):
        kinds += ["foreign-journal-device", "foreign-journal-plan-device", "foreign-journal-table", "foreign-journal-op",
                  "missing-journal"]
        kinds += ["foreign-journal-kind"] if name == "certificate-import.recover" else ["foreign-journal-platform"]
    return tuple(f"{kind}/{name}" for kind in (*kinds, *(CONTEXT_KINDS if entry == "pin" else ())))


def step_document(value):
    """The result without the fingerprint of the certificate made for this run."""
    plan = value.get("plan")
    return dict(value, plan=dict(plan, fingerprint="<sha1>")) if plan and "fingerprint" in plan else value


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os, name", [(os, name) for os, steps in STEPS.items() for name in steps])
def test_fortinet_step(request, tmp_path, monkeypatch, os, name, entry):
    rows = Rows(os, entry, step_kinds(name, entry))
    operation = Operation(Role.ADMIN, os, name)

    def measure(bench, arguments):
        devices = bench.runtime.config.devices

        def step(kind, *, call=None, options=None, **changes):
            # Each call gets a record of its own, because a handler continues the record it receives.
            call = {**arguments, **changes} if call is None else call
            if isinstance(call, dict) and "record" in call:
                call["record"] = deepcopy(call["record"])
            outcome = observe(entry, operation, bench, call, show=step_document, **(options or {}))
            if kind != "step":
                assert outcome.writes == 0, (kind, name, outcome.text)
            rows(f"{kind}/{name}", outcome)
            return outcome

        if name == "actions.read_fortios_poe":
            step("foreign-device", device_name=PEER)
            step("unknown-device", device_name="absent", options=dict(target="absent"))
        elif name.startswith("certificate-import"):
            step("foreign-device", device=devices[PEER])
            step("unknown-device", options=dict(target="absent"))
        else:
            step("foreign-device", options=dict(target=PEER))
            step("unknown-device", options=dict(target="absent"))
        with other_platform(bench) as device:
            step("foreign-platform", **(dict(device=device) if "device" in arguments else {}))
        step("foreign-operation", call=Apply(change_request("other", "update"), "0" * 64))
        if "record" in arguments:
            record = arguments["record"]
            plan = record["plan"]
            step("foreign-journal-device", record=dict(record, device=PEER))
            step("foreign-journal-plan-device", record=dict(record, plan=dict(plan, device=PEER)))
            step("foreign-journal-table", record=dict(record, plan=dict(plan, table="other")))
            step("foreign-journal-op", record=dict(record, plan=dict(plan, op="other")))
            step("missing-journal", record=None)
            if name == "certificate-import.recover":
                step("foreign-journal-kind", record=dict(record, kind="other"))
            else:
                step("foreign-journal-platform", record=dict(record, plan=dict(plan, platform="other")))
        if entry == "pin":
            step("missing-context", options=dict(services=None))
            step("foreign-context", options=dict(services=OperationContext(
                replace(operation, name="disclosure"), plugin_host.host())))
        right = step("step")
        assert right.value["result"] == STEP_RESULTS[name], right.value
        assert bool(right.writes) != (name in STEP_READS), right.text
        return right.value

    STEP_LABS[name](request, monkeypatch, tmp_path, measure)
    rows.finish()


# --- calls that change nothing -------------------------------------------------------------------------------------

def offline_plans():
    exos = (test_execute_exos.FakeExos().snapshot(), test_execute_exos.request(), dict(firmware="33.7.1.6"))
    return {
        "exos": exos,
        "arista_eos": (test_eos.BASELINE, test_eos.request(), dict(firmware=test_eos.FIRMWARE)),
        "juniper_junos": (test_junos.BASELINE, test_junos.request(), dict(firmware=test_junos.FIRMWARE)),
        **{os: (test_ios.baseline(node), test_ios.request(test_ios.FakeIos(node)), dict(firmware=test_ios.NODES[node][1]))
           for os, node in (("cisco_ios", "iosvl2"), ("cisco_xe", "iolxe-l2"))},
        "cisco_nxos": (test_nxos.BASELINE, test_nxos.request(), dict(firmware=test_nxos.FIRMWARE)),
    }


OFFLINE = ("exos", "arista_eos", "juniper_junos", *CISCO)
PLAN_KINDS = ("plan", "plan-platform-option", "plan-text-snapshot", "plan-foreign-operation")


def plan_document(value):
    plan, selected = value
    return dict(plan=plan, operation=selected is not None)


def idle_bench(os):
    return bench_for(os, Mock())


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os", OFFLINE)
def test_offline_plan(os, entry):
    snapshot, item, options = offline_plans()[os]
    snapshot = snapshot if isinstance(snapshot, bytes) else snapshot.encode()
    kinds = PLAN_KINDS[:1] + PLAN_KINDS[2:] if os in CISCO and entry == "pin" else PLAN_KINDS
    rows = Rows(os, entry, kinds)
    operation = Operation(Role.ADMIN, os, f"{item.table}:{item.op}")
    call = Plan(snapshot, item, options)

    def plan(kind, call):
        rows(kind, observe(entry, operation, idle_bench(os), call, runtime=None, show=plan_document))

    plan("plan", call)
    if "plan-platform-option" in kinds:
        plan("plan-platform-option", replace(call, options=dict(options, platform=MANIFEST[os].admin)))
    plan("plan-text-snapshot", replace(call, snapshot=snapshot.decode()))
    plan("plan-foreign-operation", replace(call, request=replace(item, op="other")))
    rows.finish()


@pytest.mark.parametrize("entry", ENTRIES)
def test_plan_of_an_operation_that_only_returns_a_change(entry):
    rows = Rows("cisco_nxos", entry, ("plan-undo-only",))
    operation = Operation(Role.ADMIN, "cisco_nxos", "undo:span-session:delete")
    item = change_request("span-session", "delete", key="1")
    for options in ({}, {"undo": False}, {"undo": "yes"}):
        rows("plan-undo-only", observe(entry, operation, idle_bench("cisco_nxos"), Plan(b"", item, options), runtime=None,
                                       show=plan_document))
    rows.finish()


DISCLOSURE_KINDS = ("disclosure", "disclosure-foreign-call", "disclosure-foreign-call/grammar")
DOCUMENT = {"result": "ready", "commands": ["configure snmpv3 add user u authentication md5 x"],
            "routing_key": "R0uting-Key-Canary"}


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os", SYSTEMS)
def test_disclosure(os, entry):
    def show(value):
        # FortiOS and FortiADC answer with their disclosure layer, the other systems with the public document.
        return value if isinstance(value, dict) else type(value).__name__

    rows = Rows(os, entry, DISCLOSURE_KINDS)
    operation = Operation(Role.ADMIN, os, "disclosure")
    outcome = observe(entry, operation, idle_bench(os), Disclosure(dict(DOCUMENT)), runtime=None, show=show)
    assert "Canary" not in repr(outcome.value)
    rows("disclosure", outcome)
    item = change_request("other", "update")
    for call in (Preview(item), Apply(item), item):
        rows("disclosure-foreign-call", observe(entry, operation, idle_bench(os), call, show=show))
    rows("disclosure-foreign-call/grammar", observe(entry, operation, idle_bench(os), Grammar(), show=show))
    rows.finish()


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("os", GRAMMARS)
def test_secret_grammar(os, entry):
    def masked(grammar):
        line = GRAMMARS[os]
        text = {"exos": lambda: grammar.Masker().line(line), "fabric_engine": lambda: grammar.mask_line(line),
                "cisco_nxos": lambda: grammar.Masker("nxos").command(line)[0]}[os]()
        assert text != line
        return "masked sha256=" + digest(text)

    rows = Rows(os, entry, ("secret-grammar", "secret-grammar-foreign-call"))
    operation = Operation(Role.ADMIN, os, "secret_syntax")
    rows("secret-grammar", observe(entry, operation, idle_bench(os), Grammar(), runtime=None, show=masked))
    for call in (Preview(change_request("other", "update")), Disclosure({})):
        rows("secret-grammar-foreign-call", observe(entry, operation, idle_bench(os), call, show=served))
    rows.finish()


# --- Cisco ---------------------------------------------------------------------------------------------------------

def cisco_trace(os, entry, directory, patch):
    """Run each entry with its own inventory, device and journal. Keep reads, writes and locks in order."""
    device, runtime, target, item = every_table.CASES[LABS[os]](directory, patch)
    bench = Bench(os, runtime, target, **counted(device, os), journal=journal_of(runtime))
    operation = Operation(Role.ADMIN, os, CHANGES[os])
    events = []

    def watch_command(name):
        method = getattr(device, name)

        @wraps(method)
        def command(*args, **kwargs):
            events.append((name, canonical(args[0]) if args else None))
            return method(*args, **kwargs)

        patch.setattr(device, name, command)

    def watch_lock(owner, name):
        lock = getattr(owner, name)

        @contextmanager
        def held(*args):
            key = args[0].name if name == "_target_lock" else args
            with lock(*args) as value:
                events.append(("acquire", name, key))
                yield value
            events.append(("release", name, key))

        patch.setattr(owner, name, held)

    for name in (*READS, "apply"):
        if callable(getattr(device, name, None)):
            watch_command(name)
    watch_lock(runtime.store, "lock")
    watch_lock(runtime.store, "admission")
    watch_lock(execute, "_target_lock")

    def step(kind, call):
        events.append(("start", kind))
        outcome = observe(entry, operation, bench, call)
        check(f"{os}:{kind}:{entry}", outcome.text)
        assert outcome.opened == outcome.closed == 1 and not outcome.open_after
        events.append(("finish", outcome.text, sorted(digest(record) for record in runtime.store.records())))
        return outcome.value

    plan = step("preview", Preview(item))["plan_sha256"]
    record = step("apply", Apply(item, plan))
    undo = Undo(record["change_id"], "restore", issue=True)
    inverse = step("undo-preview", undo)
    assert inverse["undo_of"] == record["change_id"]
    restored = step("undo", replace(undo, issue=False, apply=True, expected_plan_sha256=inverse["plan_sha256"]))
    assert {row["change_id"] for row in runtime.store.records()} == {record["change_id"], restored["change_id"]}
    assert device.unsent_lines == 0
    assert {event[1] for event in events if event[0] == "acquire"} == {"lock", "admission", "_target_lock"}
    return events


@pytest.mark.parametrize("os", CISCO)
def test_cisco_change_by_plugin_call(tmp_path, monkeypatch, os):
    with monkeypatch.context() as patch:
        pinned = cisco_trace(os, "pin", tmp_path / "pin", patch)
    with monkeypatch.context() as patch:
        assert cisco_trace(os, "plugin_call", tmp_path / "plugin_call", patch) == pinned


@pytest.mark.parametrize("os", CISCO)
@pytest.mark.parametrize("entry", ENTRIES)
def test_cisco_missing_context(services, monkeypatch, os, entry):
    """Lose the context after binding a valid runtime, including the context built by plugin_call."""
    operation = Operation(Role.ADMIN, os, CHANGES[os])
    table, op = CHANGES[os].split(":")
    bench = bench_for(os, services, record=journal_record(os, table, op))
    monkeypatch.setattr(plugin_host, "operation_context", lambda operation, host: None)
    for call in (*both(change_request(table, op)), *UNDOS):
        options = dict(services=None) if entry == "pin" else {}
        outcome = observe(entry, operation, bench, replace(call, runtime=bench.runtime), **options)
        check(f"{os}:missing-context:pin", outcome.text)
    assert not services.mock_calls and bench.counts() == (0, 0, 0, 0)


@pytest.mark.parametrize("os", CISCO)
def test_cisco_explicit_runtime_must_own_target(services, os):
    """A valid runtime in the request cannot rescue an explicit runtime with the wrong inventory."""
    table, op = CHANGES[os].split(":")
    journal = journal_record(os, table, op)
    owned = bench_for(os, services, record=journal)
    other = bench_for(os, services, platform="other", record=journal)
    for call in (*both(change_request(table, op)), *UNDOS):
        with pytest.raises(MissingOperation) as refused:
            plugin_host.plugin_call(CHANGES[os], os, replace(call, runtime=owned.runtime),
                                    target=TARGET, runtime=other.runtime)
        assert refused.value.operation == Operation(Role.ADMIN, os, CHANGES[os])
    assert not services.mock_calls and owned.counts() == other.counts() == (0, 0, 0, 0)


class PreviewSubclass(Preview):
    """A caller's own request type."""

    __slots__ = ()


class ApplySubclass(Apply):
    __slots__ = ()


LOOSER = ("request-subclass", "request-subclass-apply", "missing-context", "runtime-only-in-services",
          "batch-step-table", "batch-step-table-apply", "batch-step-op", "batch-step-op-apply",
          "platform-option", "plan-snapshot-only", "apply-snapshot-only")


@pytest.mark.parametrize("os", CISCO)
def test_cisco_looser_checks(tmp_path, monkeypatch, request, os):
    """Check direct Cisco calls with one deviation from a valid request."""
    lab = open_lab(os, tmp_path, monkeypatch)
    seen = set()

    def row(name, outcome):
        if outcome.refused:
            assert outcome.writes == 0
        seen.add(f"cisco:volnejsi:{name}:{os}")
        check(f"cisco:volnejsi:{name}:{os}", outcome.text)

    # An approved plan that differs from the current one only in the unrelated rest of the snapshot.
    bench, operation = lab.bench, lab.operation
    plan = observe("pin", operation, bench, Preview(lab.item)).value["plan_sha256"]
    device = bench.runtime.access_factory(bench.runtime.config.devices[bench.target])
    edits = unrelated(device)
    row("apply-snapshot-only", observe("pin", operation, bench, Apply(lab.item, plan)))
    assert edits

    snapshot, item, options = offline_plans()[os]
    call = Plan(snapshot.encode(), item, options)
    first = observe("pin", operation, idle_bench(os), call, runtime=None, show=plan_document)
    other = observe("pin", operation, idle_bench(os), replace(call, snapshot=with_unrelated_line(snapshot).encode()),
                    runtime=None, show=plan_document)
    same = first.value[0]["plan_sha256"] == other.value[0]["plan_sha256"]
    other.text += f" plan={'same' if same else 'changed'}"
    row("plan-snapshot-only", other)
    row("platform-option", observe("pin", operation, idle_bench(os),
                                   replace(call, options=dict(options, platform=MANIFEST[os].admin)), runtime=None,
                                   show=plan_document))

    services = request.getfixturevalue("services")
    table, op = CHANGES[os].split(":")
    item = change_request(table, op)
    operation = Operation(Role.ADMIN, os, CHANGES[os])
    batch = replace(operation, name="batch:update")

    def loose(name, operation, call, **options):
        row(name, observe("pin", operation, bench_for(os, services), call, show=served, **options))

    # Only the one deviation is wrong here: the call is handed over like every right call of the platform.
    preview, apply = both(item)
    loose("request-subclass", operation, PreviewSubclass(preview.request))
    loose("request-subclass-apply", operation, ApplySubclass(apply.request, apply.expected_plan_sha256))
    for name in ("table", "op"):
        preview, apply = both(batch_request(item, replace(item, key="second", **{name: "other"})))
        loose(f"batch-step-{name}", batch, preview)
        loose(f"batch-step-{name}-apply", batch, apply)
    # The wrong context is the deviation itself: a runtime in place of the operation context.
    for name in ("missing-context", "runtime-only-in-services"):
        bench = bench_for(os, services)
        call = Preview(item, runtime=bench.runtime) if name == "missing-context" else Preview(item)
        row(name, observe("pin", operation, bench, call, show=served, services=bench.runtime))
    complete(lambda case_id: case_id.startswith("cisco:volnejsi:") and case_id.endswith(":" + os), seen)
    assert {case_id.split(":")[2] for case_id in seen} == set(LOOSER)


def with_unrelated_line(text):
    """The configuration with a banner-free line that no table of the plan owns."""
    lines = text.splitlines()
    index = next(index for index, line in enumerate(lines) if line.startswith("interface "))
    return "\n".join([*lines[:index], "ip host unrelated.example.net 192.0.2.99", *lines[index:]]) + "\n"


def unrelated(device):
    """Another administrator adds the same unrelated line on the simulated device. Returns the edited reads."""
    edits = []

    def edited(value):
        text = value.decode() if isinstance(value, bytes) else value
        if not isinstance(text, str) or "\ninterface " not in text:
            return value
        edits.append(len(text))
        text = with_unrelated_line(text)
        return text.encode() if isinstance(value, bytes) else text

    query = device.query
    device.query = lambda command: edited(query(command)) if "running-config" in command else query(command)
    if hasattr(device, "snapshot"):
        snapshot = device.snapshot
        device.snapshot = lambda: edited(snapshot())
    return edits


# --- completeness --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("platform", ["eos", "junos"])
@pytest.mark.parametrize("fault, step", [
    ("state", "port_state_unreadable"),
    ("write", "change_failed"),
    ("accounts", "postcheck_failed"),
    ("snapshot", "postcheck_failed"),
    ("incomplete", "audit_incomplete"),
    ("audit", "audit_failed"),
    ("observe", "check_identity_failed"),
    ("return", "port_enable_failed"),
])
def test_interrupted_timed_cycle_returns_to_original_configuration(
        platform, fault, step, legacy_cycle, tmp_path, monkeypatch):
    """Fail once after arming. Allow the real timer, settlement and readback to run."""
    import test_eos_eos_port_maintenance as eos
    import test_junos_junos_port_maintenance as junos

    if platform == "eos":
        cycle, target, device = eos.eos_cycle, "lab-ceos", eos.FakeEos()
        runtime = eos.make_runtime(tmp_path, device)
        change = eos.bounce(endpoint_impact=eos.PORT)
    else:
        cycle, target, device = junos.junos_cycle, junos.NAME, junos.FakeJunos()
        runtime = junos.make_runtime(tmp_path, device)
        change = junos.cycle_request(cycle.BOUNCE)
    original = list(device.lines)
    preview = cycle.preview(runtime, target, cycle.BOUNCE, change)
    assert preview["result"] == "ready"
    # Patch the implementation, keeping preview and apply on the role-facing adapter.
    module = core_registry.layer(core_registry.role_family(platform, Role.ADMIN), f"adapter.{platform}_cycle")
    run = module.run
    failed = []

    def interrupted(runtime, adapter, access, *args, **kwargs):
        host = current_host(Role.ADMIN)
        member, name = {
            "state": (module, "_state"),
            "write": (device, "apply"),
            "accounts": (adapter, "accounts_check"),
            "snapshot": (device, "snapshot"),
            "incomplete": (host.audit_gate, "evaluate"),
            "audit": (host.audit_gate, "evaluate"),
            "observe": (module, "_observe"),
            "return": (module, "_guarded_write") if platform == "eos" else (adapter, "revert_now"),
        }[fault]
        real = getattr(member, name)
        calls = 0
        fail_at = 2 if platform == "eos" and fault == "return" else 1

        def fail_once(*a, **kw):
            nonlocal calls
            calls += 1
            if calls != fail_at:
                return real(*a, **kw)
            failed.append(fault)
            if fault == "accounts":
                return {"changed": True}
            if fault == "incomplete":
                raise host.audit_gate.Incomplete(["missing rule"], {"rule": "unavailable"})
            raise TimeoutError("interrupted")

        with monkeypatch.context() as patch:
            patch.setattr(member, name, fail_once)
            return run(runtime, adapter, access, *args, **kwargs)

    monkeypatch.setattr(module, "run", interrupted)
    record = cycle.apply(runtime, target, cycle.BOUNCE, change, expected_plan_sha256=preview["plan_sha256"])
    assert failed == [fault], (record.get("result"), record.get("reason"))
    steps = (eos if platform == "eos" else junos).steps(record)
    assert step in steps and "confirm_start" not in steps
    assert record["result"] == "reverted"
    assert device.lines == original
    if platform == "eos":
        assert device.timer is None
    else:
        assert not device.pending()


def test_operations_of_the_admin_registry():
    operations = plugin_host.registry().operations
    assert len(operations) == 1158
    assert {os: sum(operation.os == os for operation in operations) for os in CISCO} == {
        "cisco_ios": 146, "cisco_xe": 161, "cisco_nxos": 146}
    assert sum(MANIFEST[operation.os].vendor == "cisco" for operation in operations) == 453
    assert {operation.os for operation in operations} == set(SYSTEMS)
    assert {operation.os for operation in operations if operation.name == "batch:update"} == set(BATCHES)
    assert {operation.os for operation in operations if operation.name == "secret_syntax"} == set(GRAMMARS)


WRONG_KINDS = ("foreign-device", "foreign-platform", "foreign-operation", "missing-plan", "foreign-plan", "changed-plan",
               "foreign-journal", "pair-swapped", "batch-step/op", "batch-step/device", "batch-step/table",
               "missing-context", "foreign-context")
# Combinations without a row, as patterns of <os>:<kind>:<entry>, and why.
NOT_APPLICABLE = {
    "*:missing-context:plugin_call": "plugin_call builds its own context; Cisco fault injection uses the pin row",
    "*:foreign-context:plugin_call": "plugin_call builds the operation context itself",
    "[!f]*:pair-swapped:*": "only Fabric Engine changes a pair",
    "forti*:pair-swapped:*": "only Fabric Engine changes a pair",
    "exos:batch-step/*": "the system plans no batch",
    "fabric_engine:batch-step/*": "the system plans no batch",
    "linux:batch-step/*": "the system plans no batch",
    "ruckus_*:batch-step/*": "the system plans no batch",
    "forti*:batch-step/*": "no batch operation is registered; a batch is planned inside execute",
    "cisco_*:batch-step/op:pin": "has its row among the looser checks, cisco:volnejsi:batch-step-op",
    "cisco_*:batch-step/table:pin": "has its row among the looser checks, cisco:volnejsi:batch-step-table",
    "fortiadc:missing-plan:*": "no profile change is registered as an operation; it has the rows of the entry execute",
    "fortiadc:foreign-plan:*": "no profile change is registered as an operation; it has the rows of the entry execute",
    "fortiadc:changed-plan:*": "no profile change is registered as an operation; it has the rows of the entry execute",
}


def has_row(os, kind, entry):
    return any(re.fullmatch(rf"{re.escape(os)}:{re.escape(kind)}([-/].*)?:{entry}", case_id) for case_id in EXPECTED)


def test_every_wrong_kind_has_a_row_or_a_reason():
    used = set()
    for os in SYSTEMS:
        for kind in WRONG_KINDS:
            for entry in ENTRIES:
                name = f"{os}:{kind}:{entry}"
                reasons = [pattern for pattern in NOT_APPLICABLE if fnmatchcase(name, pattern)]
                used.update(reasons)
                assert has_row(os, kind, entry) != bool(reasons), (name, reasons)
    assert used == set(NOT_APPLICABLE)


def owned_rows():
    """The IDs that the tests of this file produce, from their parameters."""
    def rows(os, entry, kinds):
        return {f"{os}:{kind}:{entry}" for kind in kinds}

    owned = {f"cisco:volnejsi:{name}:{os}" for name in LOOSER for os in CISCO}
    for name in (*LABS, "fabric_engine", "ruckus_zoneflex", "ruckus_unleashed", "linux", "cisco_nxos/batch"):
        os, _, variant = name.partition("/")
        entries = ("execute",) if os.startswith("forti") else ENTRIES
        for entry in entries:
            owned |= rows(os, entry, [kind + (f"/{variant}" if variant else "") for kind in FLOW])
    for action in CYCLES:
        owned |= rows("fortios", "execute", [f"{kind}/{action}" for kind in CYCLE_FLOW])
    for entry in ENTRIES:
        contexts = CONTEXT_KINDS if entry == "pin" else ()
        owned |= rows("fabric_engine", entry, (*PAIR_FLOW, *PAIR_KINDS, "pair-swapped/device",
                                               "foreign-journal/pair-target", "second-cancel-refused/pair"))
        for os in CHANGES:
            owned |= rows(os, entry, (*CHANGE_KINDS, *contexts, "foreign-operation/binding", "unknown-operation"))
        for os in BATCHES:
            owned |= rows(os, entry, STEP_KINDS + (() if os in CISCO and entry == "pin" else STEP_OPERATIONS))
        for action in CYCLES:
            owned |= rows("fortios", entry, [f"{kind}-{action}" if "/" in kind else f"{kind}/{action}"
                                             for kind in (*CYCLE_FLOW, *CYCLE_KINDS, *contexts)])
        for os, steps in STEPS.items():
            for name in steps:
                owned |= rows(os, entry, step_kinds(name, entry))
        for os in OFFLINE:
            owned |= rows(os, entry, PLAN_KINDS[:1] + PLAN_KINDS[2:] if os in CISCO and entry == "pin" else PLAN_KINDS)
        owned |= rows("cisco_nxos", entry, ("plan-undo-only",))
        for os in SYSTEMS:
            owned |= rows(os, entry, DISCLOSURE_KINDS)
        for os in GRAMMARS:
            owned |= rows(os, entry, ("secret-grammar", "secret-grammar-foreign-call"))
    return owned


def test_every_row_belongs_to_a_test():
    assert set(EXPECTED) == owned_rows()


# Rows that differ between the two entries, as patterns of <os>:<kind>, and why.
PAIR_HOST = "the pair planner reads the current Admin host, which plugin_call sets and a bare pin does not"
ENTRIES_DIFFER = {
    "*:unknown-operation": "plugin_call answers an unregistered operation like an unknown platform",
    "*:missing-runtime*": "plugin_call refuses before it opens the operation scope",
    "fabric_engine:preview/pair": PAIR_HOST,
    "fabric_engine:apply/pair": PAIR_HOST,
    "fabric_engine:[!u]*-plan/pair": PAIR_HOST,
    "fabric_engine:second-cancel-refused/pair": PAIR_HOST,
}


def test_both_entries_give_the_same_result():
    used = set()
    for case_id, expected in EXPECTED.items():
        name, _, entry = case_id.rpartition(":")
        if entry != "pin" or f"{name}:plugin_call" not in EXPECTED:
            continue
        reasons = [pattern for pattern in ENTRIES_DIFFER if fnmatchcase(name, pattern)]
        used.update(reasons)
        assert (EXPECTED[f"{name}:plugin_call"] != expected) == bool(reasons), name
    assert used == set(ENTRIES_DIFFER)


# Measured rows, sorted by case ID.
EXPECTED = {
    "arista_eos:apply/static-route:pin": "return ok=- status=finished result=confirmed codes=- sha256=07c10213f5d5f193d0e7cb4c34ee95ce00bd98788870a1b570695d277713a988 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "arista_eos:apply/static-route:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=07c10213f5d5f193d0e7cb4c34ee95ce00bd98788870a1b570695d277713a988 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "arista_eos:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=89476b352ba0c01cfebb95e767d2ed7a14c4129988fd887ff1c0be0600ad1651 | scope=1/1 sessions=1 reads=18 writes=4 journal=1 late=closed",
    "arista_eos:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=89476b352ba0c01cfebb95e767d2ed7a14c4129988fd887ff1c0be0600ad1651 | scope=1/1 sessions=1 reads=18 writes=4 journal=1 late=closed",
    "arista_eos:batch-step/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:batch-step/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:batch-step/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:batch-step/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:batch-step/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:batch-step/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:changed-plan/static-route:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:changed-plan/static-route:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "arista_eos:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/batch-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/batch-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/single-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/single-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-plan/static-route:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:foreign-plan/static-route:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "arista_eos:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-plan/static-route:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-plan/static-route:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "arista_eos:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan-platform-option:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan:pin": "return ok=- status=- result=- codes=- sha256=c6e589fce1cf6c68a9a9aed4d53d6bf13a71fc2296c472abefdaab4a37341fcc | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=c6e589fce1cf6c68a9a9aed4d53d6bf13a71fc2296c472abefdaab4a37341fcc | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:preview/static-route:pin": "return ok=- status=- result=ready codes=- sha256=ef46f71ee77cd76bec95cab8bcec4ef825908277c0d501ff4abd0084ccf13800 | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "arista_eos:preview/static-route:plugin_call": "return ok=- status=- result=ready codes=- sha256=ef46f71ee77cd76bec95cab8bcec4ef825908277c0d501ff4abd0084ccf13800 | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "arista_eos:preview:pin": "return ok=- status=- result=ready codes=- sha256=b7045c06428bd81138875a728b857774df0ae2298a906ac949577d35b9c4b8d4 | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=b7045c06428bd81138875a728b857774df0ae2298a906ac949577d35b9c4b8d4 | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:undo-changed-plan/static-route:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:undo-changed-plan/static-route:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "arista_eos:undo-preview/static-route:pin": "return ok=- status=- result=ready codes=- sha256=6bf59c052fec1a14d94942ddd3d47cb2452d2a2be8bc4e5d57429c435a6cdbbc | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "arista_eos:undo-preview/static-route:plugin_call": "return ok=- status=- result=ready codes=- sha256=6bf59c052fec1a14d94942ddd3d47cb2452d2a2be8bc4e5d57429c435a6cdbbc | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "arista_eos:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=a27033856a01bd6747b02a2048b543ce5585e053275ffc80d29dabf9e7ac0307 | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=a27033856a01bd6747b02a2048b543ce5585e053275ffc80d29dabf9e7ac0307 | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "arista_eos:undo/static-route:pin": "return ok=- status=finished result=confirmed codes=- sha256=190f704f7823af4c8eddee72bc9f7a65e8acd8320f0b87a4a9a156e1e0ce03f2 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "arista_eos:undo/static-route:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=190f704f7823af4c8eddee72bc9f7a65e8acd8320f0b87a4a9a156e1e0ce03f2 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "arista_eos:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=9187b8ff4158f22d28a67adf8f89b70af2f33b8283fe7c227eb6469cf8c1aa8f | scope=1/1 sessions=1 reads=18 writes=4 journal=1 late=closed",
    "arista_eos:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=9187b8ff4158f22d28a67adf8f89b70af2f33b8283fe7c227eb6469cf8c1aa8f | scope=1/1 sessions=1 reads=18 writes=4 journal=1 late=closed",
    "arista_eos:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "arista_eos:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "arista_eos:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:apply-snapshot-only:cisco_ios": "return ok=- status=finished result=confirmed codes=- sha256=7d0c90d6444a3a395d96c739c2864162cbabda5a15c7875bfe3f1f7b5fa49ad4 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco:volnejsi:apply-snapshot-only:cisco_nxos": "return ok=- status=finished result=confirmed codes=- sha256=bf2fb7fd1d55299ad82cdad19d1f0bfda3034c392fff0c05ac8f17c939aa2214 | scope=1/1 sessions=1 reads=30 writes=5 journal=1 late=closed",
    "cisco:volnejsi:apply-snapshot-only:cisco_xe": "return ok=- status=finished result=confirmed codes=- sha256=e655353505961cab303953719a8bc9b59eb9a42aceffd15a3d9452aeef092ba7 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco:volnejsi:batch-step-op-apply:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-op-apply:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-op-apply:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-op:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-op:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-op:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table-apply:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table-apply:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table-apply:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:batch-step-table:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:missing-context:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:missing-context:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:missing-context:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:plan-snapshot-only:cisco_ios": "return ok=- status=- result=- codes=- sha256=f9e6277e582d8851bf47122f05b5b526c9f9d79a7f8ddc8fe2d5f84cdd19e198 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed plan=same",
    "cisco:volnejsi:plan-snapshot-only:cisco_nxos": "return ok=- status=- result=- codes=- sha256=90d24840786de381ac710b7838108fda8c84c458a4f87c2c1127d4be5d899ceb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed plan=same",
    "cisco:volnejsi:plan-snapshot-only:cisco_xe": "return ok=- status=- result=- codes=- sha256=f97300ef929ed56381ab6fbbf2976111b42d035333d3d560e4e28585377e2d28 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed plan=same",
    "cisco:volnejsi:platform-option:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:platform-option:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:platform-option:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass-apply:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass-apply:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass-apply:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:request-subclass:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco:volnejsi:runtime-only-in-services:cisco_ios": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:runtime-only-in-services:cisco_nxos": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco:volnejsi:runtime-only-in-services:cisco_xe": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_ios:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=7d0c90d6444a3a395d96c739c2864162cbabda5a15c7875bfe3f1f7b5fa49ad4 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_ios:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=7d0c90d6444a3a395d96c739c2864162cbabda5a15c7875bfe3f1f7b5fa49ad4 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_ios:batch-step/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:batch-step/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:batch-step/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:batch-step/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_ios:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/batch-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/batch-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/single-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/single-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_ios:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_ios:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan:pin": "return ok=- status=- result=- codes=- sha256=f9e6277e582d8851bf47122f05b5b526c9f9d79a7f8ddc8fe2d5f84cdd19e198 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=f9e6277e582d8851bf47122f05b5b526c9f9d79a7f8ddc8fe2d5f84cdd19e198 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:preview:pin": "return ok=- status=- result=ready codes=- sha256=ce99acdd9cb257727193b78fb122f7f61e1b386c0b917daca43d8977b7dec3b2 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_ios:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=ce99acdd9cb257727193b78fb122f7f61e1b386c0b917daca43d8977b7dec3b2 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_ios:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_ios:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=ca8381b081f460958e27332aa6daa838c7b3d834b3e6958640743cd30ecd9138 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_ios:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=ca8381b081f460958e27332aa6daa838c7b3d834b3e6958640743cd30ecd9138 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_ios:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=561b8a496ec942cbfca1114042a99f71104401b203f291b9b3d0f3288c0a12ec | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_ios:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=561b8a496ec942cbfca1114042a99f71104401b203f291b9b3d0f3288c0a12ec | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_ios:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_ios:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_ios:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_nxos:apply/batch:pin": "return ok=- status=finished result=confirmed codes=- sha256=a7f3609988614a8e8e6669ba6ba270df54cc57c1c0381bd04e3e4c4a36c91b4c | scope=1/1 sessions=1 reads=59 writes=6 journal=1 late=closed",
    "cisco_nxos:apply/batch:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=a7f3609988614a8e8e6669ba6ba270df54cc57c1c0381bd04e3e4c4a36c91b4c | scope=1/1 sessions=1 reads=59 writes=6 journal=1 late=closed",
    "cisco_nxos:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=bf2fb7fd1d55299ad82cdad19d1f0bfda3034c392fff0c05ac8f17c939aa2214 | scope=1/1 sessions=1 reads=30 writes=5 journal=1 late=closed",
    "cisco_nxos:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=bf2fb7fd1d55299ad82cdad19d1f0bfda3034c392fff0c05ac8f17c939aa2214 | scope=1/1 sessions=1 reads=30 writes=5 journal=1 late=closed",
    "cisco_nxos:batch-step/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:batch-step/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:batch-step/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:batch-step/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:changed-plan/batch:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:changed-plan/batch:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_nxos:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/batch-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/batch-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/single-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/single-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-plan/batch:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-plan/batch:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_nxos:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-plan/batch:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-plan/batch:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_nxos:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-undo-only:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan-undo-only:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan:pin": "return ok=- status=- result=- codes=- sha256=90d24840786de381ac710b7838108fda8c84c458a4f87c2c1127d4be5d899ceb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=90d24840786de381ac710b7838108fda8c84c458a4f87c2c1127d4be5d899ceb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:preview/batch:pin": "return ok=- status=- result=ready codes=- sha256=7199c44a1898020c19115e603a565ccf36e5ae276cf50e8f7263b381cd84077f | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:preview/batch:plugin_call": "return ok=- status=- result=ready codes=- sha256=7199c44a1898020c19115e603a565ccf36e5ae276cf50e8f7263b381cd84077f | scope=1/1 sessions=1 reads=19 writes=0 journal=0 late=closed",
    "cisco_nxos:preview:pin": "return ok=- status=- result=ready codes=- sha256=b3f702c24a3654fb7f81afcd4b4a982b6559acd783b821acb6f4215c97813d29 | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_nxos:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=b3f702c24a3654fb7f81afcd4b4a982b6559acd783b821acb6f4215c97813d29 | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_nxos:secret-grammar-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:secret-grammar-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:secret-grammar:pin": "return masked sha256=dbf05ceda26ef381f7394a4a2b97a5298675609e75348b6092690d8b13e3882e | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:secret-grammar:plugin_call": "return masked sha256=dbf05ceda26ef381f7394a4a2b97a5298675609e75348b6092690d8b13e3882e | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-changed-plan/batch:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=21 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-changed-plan/batch:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=21 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-preview/batch:pin": "return ok=- status=- result=ready codes=- sha256=3baa5f664f435f6cd14e345ab2406de603475ead36928c30e189372acee98ea7 | scope=1/1 sessions=1 reads=21 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-preview/batch:plugin_call": "return ok=- status=- result=ready codes=- sha256=3baa5f664f435f6cd14e345ab2406de603475ead36928c30e189372acee98ea7 | scope=1/1 sessions=1 reads=21 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=6ad261d71e5058b0a89600056220886c5d22b89d56045dc295b2f865f2e771f9 | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_nxos:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=6ad261d71e5058b0a89600056220886c5d22b89d56045dc295b2f865f2e771f9 | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_nxos:undo/batch:pin": "return ok=- status=finished result=confirmed codes=- sha256=97c7d40a6d730d596f314f55d7e993cba641422b98a5fdfa93e7894ccf6d904f | scope=1/1 sessions=1 reads=62 writes=6 journal=1 late=closed",
    "cisco_nxos:undo/batch:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=97c7d40a6d730d596f314f55d7e993cba641422b98a5fdfa93e7894ccf6d904f | scope=1/1 sessions=1 reads=62 writes=6 journal=1 late=closed",
    "cisco_nxos:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=e1215a34ec8ff70866bda6cc9e18378df56aefaa52d478b831d8df957dbece9c | scope=1/1 sessions=1 reads=30 writes=5 journal=1 late=closed",
    "cisco_nxos:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=e1215a34ec8ff70866bda6cc9e18378df56aefaa52d478b831d8df957dbece9c | scope=1/1 sessions=1 reads=30 writes=5 journal=1 late=closed",
    "cisco_nxos:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_nxos:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_nxos:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_xe:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=e655353505961cab303953719a8bc9b59eb9a42aceffd15a3d9452aeef092ba7 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_xe:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=e655353505961cab303953719a8bc9b59eb9a42aceffd15a3d9452aeef092ba7 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_xe:batch-step/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:batch-step/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:batch-step/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:batch-step/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_xe:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/batch-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/batch-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/single-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/single-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_xe:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_xe:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan:pin": "return ok=- status=- result=- codes=- sha256=f97300ef929ed56381ab6fbbf2976111b42d035333d3d560e4e28585377e2d28 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=f97300ef929ed56381ab6fbbf2976111b42d035333d3d560e4e28585377e2d28 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:preview:pin": "return ok=- status=- result=ready codes=- sha256=8e64a0de17c2680eb5e4bc14080811d71b7b69626b06c289dc8f3d23219b13c3 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_xe:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=8e64a0de17c2680eb5e4bc14080811d71b7b69626b06c289dc8f3d23219b13c3 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_xe:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=10 writes=0 journal=0 late=closed",
    "cisco_xe:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=98790612ecad456eb327257474de5bdc03672b9826c1a5e448df30057436c965 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_xe:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=98790612ecad456eb327257474de5bdc03672b9826c1a5e448df30057436c965 | scope=1/1 sessions=1 reads=11 writes=0 journal=0 late=closed",
    "cisco_xe:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=cc18a07cd0384a8ca1cd54192c597172010cadcb8293d534c1a5a14a2d243733 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_xe:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=cc18a07cd0384a8ca1cd54192c597172010cadcb8293d534c1a5a14a2d243733 | scope=1/1 sessions=1 reads=24 writes=4 journal=1 late=closed",
    "cisco_xe:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "cisco_xe:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "cisco_xe:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "exos:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=8be99127152eded0a500ca67b7ec1e2a4aaa5c84c74fec98aa94cca2597a4c7a | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "exos:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=8be99127152eded0a500ca67b7ec1e2a4aaa5c84c74fec98aa94cca2597a4c7a | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "exos:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "exos:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "exos:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "exos:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan-platform-option:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan:pin": "return ok=- status=- result=- codes=- sha256=b9d223a614712eb6c65b25a99fef1aae314e1d40b8b747267fabc97060f0fdab | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=b9d223a614712eb6c65b25a99fef1aae314e1d40b8b747267fabc97060f0fdab | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:preview:pin": "return ok=- status=- result=ready codes=- sha256=c4b4cad4f1ed6c67ebbc295bd383ad28dedad0e42299f4ac8a11e12beab4d5a7 | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "exos:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=c4b4cad4f1ed6c67ebbc295bd383ad28dedad0e42299f4ac8a11e12beab4d5a7 | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "exos:secret-grammar-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:secret-grammar-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:secret-grammar:pin": "return masked sha256=2b12ec2d54d42a422d0f889e6d1c063d7e63ebfb815efc5b0c8bb35ce0ecdec0 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:secret-grammar:plugin_call": "return masked sha256=2b12ec2d54d42a422d0f889e6d1c063d7e63ebfb815efc5b0c8bb35ce0ecdec0 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=5 writes=0 journal=0 late=closed",
    "exos:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=71f3ab05fa889ca4f57756a2032015c34e72eda020fb121357a6424e846b16b4 | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "exos:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=71f3ab05fa889ca4f57756a2032015c34e72eda020fb121357a6424e846b16b4 | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "exos:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=c4a377b3ceffa7a4b667771a29ec0f20047ed95d462051b35a8a9285169c55d9 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "exos:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=c4a377b3ceffa7a4b667771a29ec0f20047ed95d462051b35a8a9285169c55d9 | scope=1/1 sessions=1 reads=19 writes=4 journal=1 late=closed",
    "exos:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "exos:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "exos:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fabric_engine:apply/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:apply/pair:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=ff3c564b979193104487c19e54b605da9b0775496f0b12331d3b4ab4d958447b | scope=1/1 sessions=2 reads=154 writes=6 journal=1 late=closed",
    "fabric_engine:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=6fe7958c0ea0f618ee47a1c6d4092c5a6f9974a2b90cc7a0d3a388cb1a9e3edb | scope=1/1 sessions=2 reads=27 writes=3 journal=1 late=closed",
    "fabric_engine:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=6fe7958c0ea0f618ee47a1c6d4092c5a6f9974a2b90cc7a0d3a388cb1a9e3edb | scope=1/1 sessions=2 reads=27 writes=3 journal=1 late=closed",
    "fabric_engine:changed-plan/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:changed-plan/pair:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fabric_engine:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-missing:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-missing:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-order:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-order:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-single:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-single:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-target:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/pair-target:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/pair:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/pair:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-plan/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-plan/pair:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-platform/pair:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-platform/pair:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fabric_engine:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-plan/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-plan/pair:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fabric_engine:pair-swapped/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/order:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/order:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/same:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/same:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/single:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:pair-swapped/single:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:preview/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:preview/pair:plugin_call": "return ok=- status=- result=ready codes=- sha256=5dfe0b36f1fc104e6e13632eb1bbdf37b9f800bfc80464044b7ad926de938c93 | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:preview:pin": "return ok=- status=- result=ready codes=- sha256=4eb525d847df4e57ebe8a00b18bc68728b76c8ff166e922eeb425e1b67171f2c | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=4eb525d847df4e57ebe8a00b18bc68728b76c8ff166e922eeb425e1b67171f2c | scope=1/1 sessions=1 reads=13 writes=0 journal=0 late=closed",
    "fabric_engine:second-cancel-refused/pair:pin": "raise HostUnavailable operation=- codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:second-cancel-refused/pair:plugin_call": "return ok=- status=finished result=reverted codes=fabric_engine_cancel_unknown sha256=f587e8f1188179b3eb536bc7342812b8e8e761ea5fa5713d639f2b87dbb11be1 | scope=1/1 sessions=2 reads=229 writes=11 journal=1 late=closed",
    "fabric_engine:secret-grammar-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:secret-grammar-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:secret-grammar:pin": "return masked sha256=63679088b9bc5dfe14e893aeabaacca0198b394dc1d2e8c746eac6390a15ba31 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:secret-grammar:plugin_call": "return masked sha256=63679088b9bc5dfe14e893aeabaacca0198b394dc1d2e8c746eac6390a15ba31 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:undo-changed-plan/pair:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:undo-changed-plan/pair:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=14 writes=0 journal=0 late=closed",
    "fabric_engine:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=14 writes=0 journal=0 late=closed",
    "fabric_engine:undo-preview/pair:pin": "return ok=- status=- result=ready codes=- sha256=d5ecb6abdeecb5aa0b52e45012ee4a347a9a41f84f086aed968d95e5d44bce0b | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:undo-preview/pair:plugin_call": "return ok=- status=- result=ready codes=- sha256=d5ecb6abdeecb5aa0b52e45012ee4a347a9a41f84f086aed968d95e5d44bce0b | scope=1/1 sessions=2 reads=36 writes=0 journal=0 late=closed",
    "fabric_engine:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=91f2e9a298a28b673b754c169daedd42aade198b2f106ad9c953dbfa73807af5 | scope=1/1 sessions=1 reads=14 writes=0 journal=0 late=closed",
    "fabric_engine:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=91f2e9a298a28b673b754c169daedd42aade198b2f106ad9c953dbfa73807af5 | scope=1/1 sessions=1 reads=14 writes=0 journal=0 late=closed",
    "fabric_engine:undo/pair:pin": "return ok=- status=finished result=confirmed codes=- sha256=26da57768d012709a187e564e863ae32755dd8ea1e35cc2bb32d6f0039856f74 | scope=1/1 sessions=2 reads=154 writes=6 journal=1 late=closed",
    "fabric_engine:undo/pair:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=26da57768d012709a187e564e863ae32755dd8ea1e35cc2bb32d6f0039856f74 | scope=1/1 sessions=2 reads=154 writes=6 journal=1 late=closed",
    "fabric_engine:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=1ef1f7e142b403d379c82bd3b84fad8cca95018881878dca4587057ab3186f1f | scope=1/1 sessions=2 reads=28 writes=3 journal=1 late=closed",
    "fabric_engine:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=1ef1f7e142b403d379c82bd3b84fad8cca95018881878dca4587057ab3186f1f | scope=1/1 sessions=2 reads=28 writes=3 journal=1 late=closed",
    "fabric_engine:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fabric_engine:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fabric_engine:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:apply:execute": "return ok=- status=finished result=confirmed codes=- sha256=c73ac5d8bd44dc4efef5367fb300129bad8de2e1099389f7a785ad3d1398376e | scope=0/0 sessions=1 reads=7 writes=1 journal=1 late=unopened",
    "fortiadc:changed-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortiadc:disclosure-foreign-call/grammar:pin": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:disclosure-foreign-call/grammar:plugin_call": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:disclosure:pin": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:disclosure:plugin_call": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-context/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:foreign-context/certificate-import:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:foreign-context/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:foreign-context/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:foreign-device/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/certificate-import:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/certificate-import:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-device/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-device/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-kind/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-kind/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-op/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-plan-device/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-platform/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-platform/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-platform/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-platform/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-journal-table/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/certificate-import:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/certificate-import:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-operation/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortiadc:foreign-platform/certificate-import.recover:pin": "return ok=- status=finished result=unknown codes=- sha256=c768a6fd31dab44c6ccb57edbde37d74cfdfbdea6a58cb73cfc06828cc880107 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/certificate-import.recover:plugin_call": "return ok=- status=finished result=unknown codes=- sha256=c768a6fd31dab44c6ccb57edbde37d74cfdfbdea6a58cb73cfc06828cc880107 | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/certificate-import:pin": "raise Rejected operation=- codes=fortiadc_certificate_input_invalid | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/certificate-import:plugin_call": "raise Rejected operation=- codes=fortiadc_certificate_input_invalid | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:foreign-platform/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-context/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:missing-context/certificate-import:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:missing-context/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:missing-context/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:missing-journal/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-journal/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-journal/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-journal/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-journal/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-journal/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:missing-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortiadc:preview:execute": "return ok=- status=- result=ready codes=- sha256=aadb80e2e94867cc63c98d22d91197d14fc4b022b1dc749c1132af5ae86cc872 | scope=0/0 sessions=1 reads=4 writes=0 journal=0 late=unopened",
    "fortiadc:step/certificate-import.recover:pin": "return ok=- status=finished result=confirmed codes=- sha256=0d43e4d2b9428bd6387ee7bb2b6e323c8a6c7780b9fad734e7377ce11ea15414 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "fortiadc:step/certificate-import.recover:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=0d43e4d2b9428bd6387ee7bb2b6e323c8a6c7780b9fad734e7377ce11ea15414 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "fortiadc:step/certificate-import:pin": "return ok=- status=- result=confirmed codes=- sha256=b274acd8dcb89a6aba3adc169057e693dd08cd3faba6e254877ff419c3a71086 | scope=1/1 sessions=1 reads=8 writes=1 journal=1 late=closed",
    "fortiadc:step/certificate-import:plugin_call": "return ok=- status=- result=confirmed codes=- sha256=b274acd8dcb89a6aba3adc169057e693dd08cd3faba6e254877ff419c3a71086 | scope=1/1 sessions=1 reads=8 writes=1 journal=1 late=closed",
    "fortiadc:step/exec_fortiadc.run_counter_action:pin": "return ok=- status=finished result=confirmed codes=- sha256=253f4eadcf8158d528dfec61a4116e11166255549cbb797a5e6aed4e1c013cfd | scope=1/1 sessions=0 reads=4 writes=1 journal=0 late=closed",
    "fortiadc:step/exec_fortiadc.run_counter_action:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=253f4eadcf8158d528dfec61a4116e11166255549cbb797a5e6aed4e1c013cfd | scope=1/1 sessions=0 reads=4 writes=1 journal=0 late=closed",
    "fortiadc:step/exec_fortiadc.run_device_action:pin": "return ok=- status=finished result=confirmed codes=- sha256=d4cad974d0cf1e77723ce55581595b6adcf71e0d42f5e83efcb14598858dc632 | scope=1/1 sessions=0 reads=5 writes=1 journal=0 late=closed",
    "fortiadc:step/exec_fortiadc.run_device_action:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=d4cad974d0cf1e77723ce55581595b6adcf71e0d42f5e83efcb14598858dc632 | scope=1/1 sessions=0 reads=5 writes=1 journal=0 late=closed",
    "fortiadc:undo-changed-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortiadc:undo-preview:execute": "return ok=- status=- result=ready codes=- sha256=59da6409a2bf11c14c474f7a5c6c67bf61c6a2551d45dcd2457b808278233ce1 | scope=0/0 sessions=1 reads=4 writes=0 journal=0 late=unopened",
    "fortiadc:undo:execute": "return ok=- status=finished result=confirmed codes=- sha256=1593ea4f20f33eef81687f543f63fe92e90764c75ad6c43876afcef80fcf9002 | scope=0/0 sessions=1 reads=7 writes=1 journal=1 late=unopened",
    "fortiadc:unknown-device/certificate-import.recover:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/certificate-import.recover:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/certificate-import:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/certificate-import:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/exec_fortiadc.run_counter_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/exec_fortiadc.run_counter_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/exec_fortiadc.run_device_action:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortiadc:unknown-device/exec_fortiadc.run_device_action:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:apply/poe-cycle:execute": "return ok=- status=finished result=confirmed codes=- sha256=5619821599df894d92c404387b059502ca34e736512aac1f3d7c3b0097d02f6b | scope=0/0 sessions=1 reads=20 writes=1 journal=1 late=unopened",
    "fortios:apply/poe-cycle:pin": "return ok=- status=finished result=confirmed codes=- sha256=5619821599df894d92c404387b059502ca34e736512aac1f3d7c3b0097d02f6b | scope=1/1 sessions=1 reads=20 writes=1 journal=1 late=closed",
    "fortios:apply/poe-cycle:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=5619821599df894d92c404387b059502ca34e736512aac1f3d7c3b0097d02f6b | scope=1/1 sessions=1 reads=20 writes=1 journal=1 late=closed",
    "fortios:apply/port-bounce:execute": "return ok=- status=finished result=confirmed codes=- sha256=d26f0b36f7634134de2fdaa569faeddc993113058bb78e748e2ebe8d7644a876 | scope=0/0 sessions=1 reads=16 writes=2 journal=1 late=unopened",
    "fortios:apply/port-bounce:pin": "return ok=- status=finished result=confirmed codes=- sha256=d26f0b36f7634134de2fdaa569faeddc993113058bb78e748e2ebe8d7644a876 | scope=1/1 sessions=1 reads=16 writes=2 journal=1 late=closed",
    "fortios:apply/port-bounce:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=d26f0b36f7634134de2fdaa569faeddc993113058bb78e748e2ebe8d7644a876 | scope=1/1 sessions=1 reads=16 writes=2 journal=1 late=closed",
    "fortios:apply:execute": "return ok=- status=finished result=confirmed codes=- sha256=0bac082ab0a977ed0c112228458dabdbfbeb70768363798c8be55564751c562d | scope=0/0 sessions=1 reads=18 writes=3 journal=1 late=unopened",
    "fortios:changed-plan/poe-cycle:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:changed-plan/poe-cycle:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:changed-plan/poe-cycle:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:changed-plan/port-bounce:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=6 writes=0 journal=0 late=unopened",
    "fortios:changed-plan/port-bounce:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "fortios:changed-plan/port-bounce:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "fortios:changed-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortios:disclosure-foreign-call/grammar:pin": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:disclosure-foreign-call/grammar:plugin_call": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:disclosure:pin": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:disclosure:plugin_call": "return Layer | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-context/actions.read_fortios_poe:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:foreign-context/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:foreign-context/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:foreign-context/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:foreign-device/actions.read_fortios_poe:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/actions.read_fortios_poe:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-device/port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-device/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-device/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-op/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-op/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-plan-device/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-plan-device/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-platform/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-platform/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-table/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-journal-table/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/actions.read_fortios_poe:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/actions.read_fortios_poe:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/kind-poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/kind-poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/kind-port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/kind-port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/op-poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/op-poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/op-port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/op-port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/table-poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/table-poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/table-port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-operation/table-port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-plan/poe-cycle:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:foreign-plan/poe-cycle:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-plan/poe-cycle:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-plan/port-bounce:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=6 writes=0 journal=0 late=unopened",
    "fortios:foreign-plan/port-bounce:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "fortios:foreign-plan/port-bounce:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=6 writes=0 journal=0 late=closed",
    "fortios:foreign-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortios:foreign-platform/actions.read_fortios_poe:pin": "raise Rejected operation=- codes=action_unsupported | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/actions.read_fortios_poe:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:foreign-platform/port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-context/actions.read_fortios_poe:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-context/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-context/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-context/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-journal/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-journal/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-plan/poe-cycle:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-plan/poe-cycle:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-plan/poe-cycle:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-plan/port-bounce:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-plan/port-bounce:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-plan/port-bounce:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-runtime/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-runtime/poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:missing-runtime/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:missing-runtime/port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "fortios:preview/poe-cycle:execute": "return ok=- status=- result=ready codes=- sha256=07ff91a860d252f7b3141b1f52d092025c98d37fa88b22bcb753df5fbd6fb0b9 | scope=0/0 sessions=1 reads=8 writes=0 journal=0 late=unopened",
    "fortios:preview/poe-cycle:pin": "return ok=- status=- result=ready codes=- sha256=07ff91a860d252f7b3141b1f52d092025c98d37fa88b22bcb753df5fbd6fb0b9 | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "fortios:preview/poe-cycle:plugin_call": "return ok=- status=- result=ready codes=- sha256=07ff91a860d252f7b3141b1f52d092025c98d37fa88b22bcb753df5fbd6fb0b9 | scope=1/1 sessions=1 reads=8 writes=0 journal=0 late=closed",
    "fortios:preview/port-bounce:execute": "return ok=- status=- result=ready codes=- sha256=4cb63f14d877e6d7fd33434de028da9801670fc16eb746518c2c6ff22e500c0a | scope=0/0 sessions=1 reads=7 writes=0 journal=0 late=unopened",
    "fortios:preview/port-bounce:pin": "return ok=- status=- result=ready codes=- sha256=4cb63f14d877e6d7fd33434de028da9801670fc16eb746518c2c6ff22e500c0a | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "fortios:preview/port-bounce:plugin_call": "return ok=- status=- result=ready codes=- sha256=4cb63f14d877e6d7fd33434de028da9801670fc16eb746518c2c6ff22e500c0a | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "fortios:preview:execute": "return ok=- status=- result=ready codes=- sha256=93b677ba6731408aa042ad0338d8d5cb947fc67ec1c96a1e91188f3482daddb1 | scope=0/0 sessions=1 reads=4 writes=0 journal=0 late=unopened",
    "fortios:step/actions.read_fortios_poe:pin": "return ok=- status=- result=ok codes=- sha256=9397edf1a8a7ca3e6fdeb811a7c0217d64d3dfea71791cd2eed7ce3f99fbe6e5 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "fortios:step/actions.read_fortios_poe:plugin_call": "return ok=- status=- result=ok codes=- sha256=9397edf1a8a7ca3e6fdeb811a7c0217d64d3dfea71791cd2eed7ce3f99fbe6e5 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "fortios:step/clear.execute_fortios_clear:pin": "return ok=- status=finished result=confirmed codes=- sha256=bbc103bd1c4a58233005811e38d21c020025089f3c65779a19ee310cbb4c2c49 | scope=1/1 sessions=0 reads=34 writes=1 journal=0 late=closed",
    "fortios:step/clear.execute_fortios_clear:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=bbc103bd1c4a58233005811e38d21c020025089f3c65779a19ee310cbb4c2c49 | scope=1/1 sessions=0 reads=34 writes=1 journal=0 late=closed",
    "fortios:undo-changed-plan:execute": "raise Rejected operation=- codes=plan_changed | scope=0/0 sessions=1 reads=3 writes=0 journal=0 late=unopened",
    "fortios:undo-preview:execute": "return ok=- status=- result=ready codes=- sha256=8d6142cc6a33e1766513f9ede2b85d1a76998f6a5b645ab2b8c45d7114ebc73e | scope=0/0 sessions=1 reads=4 writes=0 journal=0 late=unopened",
    "fortios:undo:execute": "return ok=- status=finished result=confirmed codes=- sha256=facb45969ad6dee0fe999d6d9b824e546718b25fc6935b491586a152ca85234f | scope=0/0 sessions=1 reads=18 writes=3 journal=1 late=unopened",
    "fortios:unknown-device/actions.read_fortios_poe:pin": "raise Rejected operation=- codes=action_unsupported | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/actions.read_fortios_poe:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/clear.execute_fortios_clear:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/clear.execute_fortios_clear:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/poe-cycle:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/poe-cycle:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/port-bounce:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "fortios:unknown-device/port-bounce:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=61093f69be3ddd3de52e4e494cba3f5ef9086082e4826cadfe70bbcba658c64b | scope=1/1 sessions=1 reads=19 writes=3 journal=1 late=closed",
    "juniper_junos:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=61093f69be3ddd3de52e4e494cba3f5ef9086082e4826cadfe70bbcba658c64b | scope=1/1 sessions=1 reads=19 writes=3 journal=1 late=closed",
    "juniper_junos:batch-step/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:batch-step/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:batch-step/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:batch-step/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:batch-step/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:batch-step/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "juniper_junos:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/batch-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/batch-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/single-request:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/single-request:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "juniper_junos:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "juniper_junos:plan-foreign-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan-foreign-operation:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan-platform-option:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan-platform-option:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan-text-snapshot:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan-text-snapshot:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan:pin": "return ok=- status=- result=- codes=- sha256=455755104a1aff1ecdf61a44b153ced4f24ac5165fae97903f90affec24c481e | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:plan:plugin_call": "return ok=- status=- result=- codes=- sha256=455755104a1aff1ecdf61a44b153ced4f24ac5165fae97903f90affec24c481e | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:preview:pin": "return ok=- status=- result=ready codes=- sha256=7f27386bcb5af6eafefbdad3d506773560f9cbf0c28b20aca7c248fbf1bb326f | scope=1/1 sessions=1 reads=9 writes=0 journal=0 late=closed",
    "juniper_junos:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=7f27386bcb5af6eafefbdad3d506773560f9cbf0c28b20aca7c248fbf1bb326f | scope=1/1 sessions=1 reads=9 writes=0 journal=0 late=closed",
    "juniper_junos:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=7 writes=0 journal=0 late=closed",
    "juniper_junos:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=232b5e1c7141237606111e93fb6dc00af15bb902b1401ea99c30f1e4fdd93096 | scope=1/1 sessions=1 reads=9 writes=0 journal=0 late=closed",
    "juniper_junos:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=232b5e1c7141237606111e93fb6dc00af15bb902b1401ea99c30f1e4fdd93096 | scope=1/1 sessions=1 reads=9 writes=0 journal=0 late=closed",
    "juniper_junos:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=c1cf94bacc01f95664543f9b5575759b827eee55fcd8793b7a7971ea7ef650a1 | scope=1/1 sessions=1 reads=19 writes=3 journal=1 late=closed",
    "juniper_junos:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=c1cf94bacc01f95664543f9b5575759b827eee55fcd8793b7a7971ea7ef650a1 | scope=1/1 sessions=1 reads=19 writes=3 journal=1 late=closed",
    "juniper_junos:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "juniper_junos:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "juniper_junos:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "linux:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=eb61919ec34a845e58f1816fd4743c6f79a58913b936e3e38d083bf25dca2d72 | scope=1/1 sessions=1 reads=46 writes=4 journal=1 late=closed",
    "linux:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=eb61919ec34a845e58f1816fd4743c6f79a58913b936e3e38d083bf25dca2d72 | scope=1/1 sessions=1 reads=46 writes=4 journal=1 late=closed",
    "linux:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "linux:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "linux:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-plan:pin": "raise Rejected operation=- codes=linux_preview_required | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-plan:plugin_call": "raise Rejected operation=- codes=linux_preview_required | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "linux:preview:pin": "return ok=- status=- result=ready codes=- sha256=2ba0b81bb0e5366c36b198909eeab94dd81f73a9d7fa17c83d7ef22b5a34abcd | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=2ba0b81bb0e5366c36b198909eeab94dd81f73a9d7fa17c83d7ef22b5a34abcd | scope=1/1 sessions=1 reads=33 writes=0 journal=0 late=closed",
    "linux:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=35 writes=0 journal=0 late=closed",
    "linux:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=35 writes=0 journal=0 late=closed",
    "linux:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=fc6fab6ff6f30816970df7f8f7d48490d1c677036db17ffa362c9ea709b57972 | scope=1/1 sessions=1 reads=35 writes=0 journal=0 late=closed",
    "linux:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=fc6fab6ff6f30816970df7f8f7d48490d1c677036db17ffa362c9ea709b57972 | scope=1/1 sessions=1 reads=35 writes=0 journal=0 late=closed",
    "linux:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=9c30fa77c42613c97b8d3ef1597d44fbc4e1759b8bca0600adfdd8a9cb4ee24d | scope=1/1 sessions=1 reads=48 writes=4 journal=1 late=closed",
    "linux:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=9c30fa77c42613c97b8d3ef1597d44fbc4e1759b8bca0600adfdd8a9cb4ee24d | scope=1/1 sessions=1 reads=48 writes=4 journal=1 late=closed",
    "linux:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "linux:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "linux:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_unleashed:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=75642097644c862e579534b6933a04fe4a7ee1fa44d7d4c5776f706149c3d0be | scope=1/1 sessions=1 reads=4 writes=1 journal=1 late=closed",
    "ruckus_unleashed:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=75642097644c862e579534b6933a04fe4a7ee1fa44d7d4c5776f706149c3d0be | scope=1/1 sessions=1 reads=4 writes=1 journal=1 late=closed",
    "ruckus_unleashed:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_unleashed:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_unleashed:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_unleashed:preview:pin": "return ok=- status=- result=ready codes=- sha256=5f23685d9318d226917f42958709d6143c41dc084b9233ed382d7f48bcba3a67 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "ruckus_unleashed:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=5f23685d9318d226917f42958709d6143c41dc084b9233ed382d7f48bcba3a67 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "ruckus_unleashed:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=1 writes=0 journal=0 late=closed",
    "ruckus_unleashed:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=dc873889fa5982bdc9e79ad131b734268fa4de28c188561c9242a2447e784630 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "ruckus_unleashed:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=dc873889fa5982bdc9e79ad131b734268fa4de28c188561c9242a2447e784630 | scope=1/1 sessions=1 reads=2 writes=0 journal=0 late=closed",
    "ruckus_unleashed:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=272364fa4865fc77de52216594621f49e5eef1e651f1166a6fa899bb4fb11440 | scope=1/1 sessions=1 reads=4 writes=1 journal=1 late=closed",
    "ruckus_unleashed:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=272364fa4865fc77de52216594621f49e5eef1e651f1166a6fa899bb4fb11440 | scope=1/1 sessions=1 reads=4 writes=1 journal=1 late=closed",
    "ruckus_unleashed:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_unleashed:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_unleashed:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_zoneflex:apply:pin": "return ok=- status=finished result=confirmed codes=- sha256=a7638d145d86e5a5b9da146cfc127f44c86913013e4b638d05887f7f8f1b6885 | scope=1/1 sessions=3 reads=8 writes=1 journal=1 late=closed",
    "ruckus_zoneflex:apply:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=a7638d145d86e5a5b9da146cfc127f44c86913013e4b638d05887f7f8f1b6885 | scope=1/1 sessions=3 reads=8 writes=1 journal=1 late=closed",
    "ruckus_zoneflex:changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure-foreign-call/grammar:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure-foreign-call/grammar:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure-foreign-call:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure-foreign-call:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure:pin": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:disclosure:plugin_call": "return ok=- status=- result=ready codes=- sha256=d264b7c8497dc849eddb7b5959f07804ecd1b505e53eff46c16545b2596020bb | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_zoneflex:foreign-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-journal/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/binding:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/binding:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/kind:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/kind:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/op:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/op:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/table:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-operation/table:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-platform:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:foreign-platform:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-context:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_zoneflex:missing-journal:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-journal:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-runtime:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:missing-runtime:plugin_call": "raise MissingOperation operation=own codes=- | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_zoneflex:preview:pin": "return ok=- status=- result=ready codes=- sha256=75b570566c524b76c5211b1ebfbca6d86f3a51182ecea9e6fd9339d53cf8e897 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=75b570566c524b76c5211b1ebfbca6d86f3a51182ecea9e6fd9339d53cf8e897 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:undo-changed-plan:pin": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:undo-changed-plan:plugin_call": "raise Rejected operation=- codes=plan_changed | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:undo-preview:pin": "return ok=- status=- result=ready codes=- sha256=923e1a3dd796af7f595cc480db725d5ff5f6641ead7c9ccaf39623052d30e5d8 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:undo-preview:plugin_call": "return ok=- status=- result=ready codes=- sha256=923e1a3dd796af7f595cc480db725d5ff5f6641ead7c9ccaf39623052d30e5d8 | scope=1/1 sessions=1 reads=3 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:undo:pin": "return ok=- status=finished result=confirmed codes=- sha256=cbaf03c1c82e93423733ebd91c99b2e6abe1be50ace60c064e2f715a926da7fd | scope=1/1 sessions=3 reads=8 writes=1 journal=1 late=closed",
    "ruckus_zoneflex:undo:plugin_call": "return ok=- status=finished result=confirmed codes=- sha256=cbaf03c1c82e93423733ebd91c99b2e6abe1be50ace60c064e2f715a926da7fd | scope=1/1 sessions=3 reads=8 writes=1 journal=1 late=closed",
    "ruckus_zoneflex:unknown-device:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:unknown-device:plugin_call": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=closed",
    "ruckus_zoneflex:unknown-operation:pin": "raise MissingOperation operation=own codes=- | scope=1/1 sessions=0 reads=0 writes=0 journal=0 late=unopened",
    "ruckus_zoneflex:unknown-operation:plugin_call": "raise Rejected operation=- codes=action_unsupported | scope=0/0 sessions=0 reads=0 writes=0 journal=0 late=unopened",
}
