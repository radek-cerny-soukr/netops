"""The Admin host service behind every plugin: which calls it lets through and which it refuses before any write.

Each system gets a correct call and then the same call with one deviation. A row holds the exact result (or the type
and the text of the error), the calls of the service, the opened and closed contexts, the writes and the journal
lookups. EXPECTED was measured on the released tree and is not derived from the code under test.

The service is the Admin entry point behind the plugin handler. For Fortinet steps the handler runs in full.
Calls count the observed transport methods and writes count dispatches to the simulated device. For port actions
we record only the handoff to the Admin service. Catalogue lookups need no service.
"""

from __future__ import annotations

import importlib.util
import json
import re
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints

import pytest

from netops_admin import engine, execute, operation_host as service, plugin_host, public_output
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.host import AdminHost, operation_context
from netops_core.platforms import MANIFEST
from netops_core.profile_request import ProfileBatch, Request
from netops_core.registry import layer

TARGET, PEER = "edge", "peer"
PATHS = ("pin", "plugin_call")
AREAS = ("device", "operation", "plan", "journal", "pair", "batch", "context", "type", "runtime", "read")
FORTINET = ("fortios", "fortiadc")
CISCO = ("cisco_ios", "cisco_xe", "cisco_nxos")
# System -> (its change, another system with an operation of the same name).
CHANGES = {
    "exos": ("vlan:create", "fabric_engine"),
    "fabric_engine": ("vlan:create", "exos"),
    "arista_eos": ("interface:update", "juniper_junos"),
    "juniper_junos": ("interface:update", "arista_eos"),
    "linux": ("vlan:create", "exos"),
    "ruckus_unleashed": ("wlan:update", "ruckus_zoneflex"),
    "ruckus_zoneflex": ("wlan:update", "ruckus_unleashed"),
    "cisco_ios": ("vlan:create", "cisco_xe"),
    "cisco_xe": ("vlan:create", "cisco_nxos"),
    "cisco_nxos": ("vlan:create", "cisco_ios"),
}
SYSTEMS = (*FORTINET, *CHANGES)
PAIRED = {"fabric_engine": "pair:virtual-ist:create"}
BATCHED = ("arista_eos", "juniper_junos", *CISCO)
INVERSE = {"linux": "undo:vlan:create", "ruckus_unleashed": "undo:local-user:delete",
           **dict.fromkeys(CISCO, "undo:span-session:delete")}
GRAMMARS = ("exos", "fabric_engine", "cisco_nxos")
STEPS = {
    "fortios": ("actions.read_fortios_poe", "clear.execute_fortios_clear"),
    "fortiadc": ("certificate-import", "certificate-import.recover", "exec_fortiadc.run_counter_action",
                 "exec_fortiadc.run_device_action"),
}

DOCUMENTS = {"fortios": "profile:firewall address", "fortiadc": "profile:system dns"}
# What a system does not have, by name. test_unused_parts_are_absent checks each against the registry.
UNUSED = {
    "fortios": ("plan", "pair", "batch", "inverse", "grammar"),
    "fortiadc": ("plan", "pair", "batch", "inverse", "grammar", "one-shot"),
    "exos": ("pair", "batch", "inverse"),
    "fabric_engine": ("batch", "inverse"),
    "arista_eos": ("pair", "inverse", "grammar"),
    "juniper_junos": ("pair", "inverse", "grammar"),
    "linux": ("pair", "batch", "grammar"),
    "ruckus_unleashed": ("pair", "batch", "grammar"),
    "ruckus_zoneflex": ("pair", "batch", "inverse", "grammar"),
    "cisco_ios": ("pair", "grammar"),
    "cisco_xe": ("pair", "grammar"),
    "cisco_nxos": ("pair",),
}
# plugin_call builds the context itself, so a caller can only meet an incomplete host there.
PIN_ONLY_CONTEXTS = ("none", "foreign operation", "foreign role")


class Subclasses:
    """Subclasses that keep the class name, so a handler that compares names does not refuse them by itself."""

    Preview = type("Preview", (api.Preview,), {"__slots__": ()})
    Apply = type("Apply", (api.Apply,), {"__slots__": ()})
    Undo = type("Undo", (api.Undo,), {"__slots__": ()})
    Plan = type("Plan", (api.Plan,), {"__slots__": ()})
    Request = type("Request", (Request,), {})


class World:
    """One target with its peer, a journal and counters of everything behind the host check."""

    def __init__(self, os):
        self.os, self.key = os, MANIFEST[os].admin
        self.calls, self.opened, self.closed, self.writes, self.lookups = [], 0, 0, 0, 0
        self.inputs = {}
        self.record = dict(device=TARGET, plan={})
        self.runtime, self.other = self.new_runtime(), self.new_runtime()

    def new_runtime(self):
        devices = {name: SimpleNamespace(name=name, platform=self.key) for name in (TARGET, PEER)}
        return SimpleNamespace(config=SimpleNamespace(devices=devices), store=SimpleNamespace(operation=self.lookup))

    @property
    def devices(self):
        return self.runtime.config.devices

    def lookup(self, change):
        self.lookups += 1
        return self.record if change == "change" else None

    @contextmanager
    def scope(self, resources):
        """The context of one call. The Admin's own declaration lookups use the default target and do not count."""
        counted = resources.target != plugin_host.DEFAULT_TARGET
        self.opened += counted
        try:
            yield resources
        finally:
            self.closed += counted

    def show(self, value):
        if value is self.runtime or value is self.other:
            return "runtime" if value is self.runtime else "other runtime"
        if isinstance(value, ProfileBatch):
            return "batch[%s]" % ", ".join(map(self.show, value.changes))
        if isinstance(value, Request):
            return f"{value.table}:{value.op}@{value.device}"
        if isinstance(value, (tuple, list)):
            return "(%s)" % ", ".join(map(self.show, value))
        if isinstance(value, dict):
            if "plan" in value:
                return "record"
            return "{%s}" % ", ".join(f"{name}={self.show(item)}" for name, item in value.items())
        if isinstance(value, (SimpleNamespace, api.PluginResources)):
            return type(value).__name__
        if hasattr(value, "__dataclass_fields__"):
            return f"{type(value).__name__}({self.show(vars(value))})"
        return repr(value)

    def service(self, name, writes=lambda options: False):
        def run(*args, **options):
            self.calls.append(name)
            self.writes += bool(writes(options))
            shown = [self.show(item) for item in args] + [f"{key}={self.show(options[key])}" for key in sorted(options)]
            return f"{name}({', '.join(shown)})"

        return run

    def track(self, access, name, *, write=False):
        """Count entry to a method on a fresh simulated transport, including an unsuccessful dispatch."""
        method = getattr(access, name)

        def observed_method(*args, **kwargs):
            self.calls.append(name)
            self.writes += write
            return method(*args, **kwargs)

        setattr(access, name, observed_method)


def always(options):
    return True


@dataclass
class Case:
    area: str
    name: str
    operation: Operation
    call: object
    target: str = TARGET
    change: object = None                    # changes the world just before the call
    context: str = "complete"
    runtime: object = None                   # the runtime argument of plugin_call
    paths: tuple = PATHS
    extra: dict = field(default_factory=dict)


def item(name, device=TARGET, **fields):
    table, op = name.removeprefix("undo:").removeprefix("pair:").rsplit(":", 1)
    return replace(Request(device, table, op, "example", {}, "approved change", "operator request", "req-example"),
                   **fields)


def patch_item(target, name, value):
    return lambda: target.__setitem__(name, value)


def journal_cases(w, label, operation, table, op, *, pair=False):
    """The return of a journaled change: the preview and the execution, each with one field of the record changed."""
    good = dict(device=TARGET, change_id="change", plan=dict(table=table, op=op, platform=w.key, device=TARGET))
    if pair:
        good["pair_devices"] = [TARGET, PEER]
        good["plan"]["devices"] = [TARGET, PEER]

    def record(**fields):
        return lambda: setattr(w, "record", dict(good, **fields))

    def plan(**fields):
        return record(plan=dict(good["plan"], **fields))

    for apply in (False, True):
        kind = "undo" if apply else "preview undo"
        prefix = f"{label}: {kind}: "
        call = api.Undo("change", "restore", apply=apply, runtime=w.runtime)
        deviations = {
            "correct": record(), "record of another device": record(device=PEER), "plan of another device": plan(device=PEER),
            "another table": plan(table="another-table"), "another action": plan(op="another"),
            "another platform": plan(platform="another"), "another change": record(change_id="another"),
            "record without a plan": record(plan=None),
        }
        if pair:
            deviations |= {
                "no peers": record(pair_devices=None), "one peer": record(pair_devices=[TARGET]),
                "three peers": record(pair_devices=[TARGET, PEER, "third"]), "peers swapped": record(pair_devices=[PEER, TARGET]),
                "the target twice": record(pair_devices=[TARGET, TARGET]), "other peers in the plan": plan(devices=[TARGET, "third"]),
            }
        else:
            deviations["record of a pair"] = record(pair_devices=[TARGET, PEER])
        for name, change in deviations.items():
            yield Case("journal", prefix + name, operation, call, change=change)
        yield Case("journal", prefix + "unknown change", operation, replace(call, change_id="unknown"), change=record())

        def unknown(before=record()):
            before()
            del w.devices[TARGET]

        def platform(before=record()):
            before()
            w.devices[TARGET].platform = "another"

        yield Case("device", prefix + "unknown device", operation, call, change=unknown)
        yield Case("device", prefix + "another platform in the inventory", operation, call, change=platform)
        yield Case("device", prefix + "another target", operation, call, target=PEER, change=record())
        if pair:
            def peer(before=record()):
                before()
                w.devices[PEER].platform = "another"

            yield Case("device", prefix + "another platform of the peer", operation, call, change=peer)


def device_cases(w, label, operation, call, moved):
    """`moved` is the same call with a request that names another device."""
    prefix = label + ": "
    yield Case("device", prefix + "correct", operation, call)
    yield Case("device", prefix + "request for another device", operation, moved)
    yield Case("device", prefix + "another target", operation, call, target=PEER)
    yield Case("device", prefix + "unknown device", operation, call, change=lambda: w.devices.pop(TARGET))
    yield Case("device", prefix + "another name in the inventory", operation, call,
               change=lambda: setattr(w.devices[TARGET], "name", "another"))
    yield Case("device", prefix + "another platform in the inventory", operation, call,
               change=lambda: setattr(w.devices[TARGET], "platform", "another"))


def context_cases(label, operation, call):
    for context in ("complete", *PIN_ONLY_CONTEXTS, "incomplete host"):
        yield Case("context", f"{label}: {context}", operation, call, context=context,
                   paths=("pin",) if context in PIN_ONLY_CONTEXTS else PATHS)


def runtime_cases(w, label, operation, call):
    prefix = label + ": "
    yield Case("runtime", prefix + "missing", operation, replace(call, runtime=None), extra=dict(services=None))
    yield Case("runtime", prefix + "without an inventory", operation, replace(call, runtime=SimpleNamespace()),
               extra=dict(services=SimpleNamespace()))
    # pin: the call names another object than the context. plugin_call: the argument differs from the call.
    yield Case("runtime", prefix + "another object in the call", operation, replace(call, runtime=w.other), paths=("pin",))
    yield Case("runtime", prefix + "another object in the argument", operation, call, runtime=w.other,
               paths=("plugin_call",))


def change_cases(w):
    """The systems whose changes are table:op operations."""
    os = w.os
    name, foreign = CHANGES[os]

    def operation(name, os=os):
        return Operation(Role.ADMIN, os, name)

    bound, request = operation(name), item(name)
    preview, apply = api.Preview(request, runtime=w.runtime), api.Apply(request, "approved", True, runtime=w.runtime)
    undo = api.Undo("change", "restore", runtime=w.runtime)
    plan = api.Plan(b"snapshot", request, {"firmware": "1"})
    table, op = name.split(":")

    for call in (preview, apply):
        kind = type(call).__name__
        yield from device_cases(w, kind, bound, call, replace(call, request=item(name, PEER)))
        for label, wrong in (("another table", item(name, table="another-table")), ("another action", item(name, op="another"))):
            yield Case("operation", f"{kind}: {label}", bound, replace(call, request=wrong))
        yield Case("operation", f"{kind}: operation of another system", operation(name, foreign), call)
        yield Case("operation", f"{kind}: undeclared operation", operation("another-table:create"), call)
        yield Case("operation", f"{kind}: sent to disclosure", operation("disclosure"), call)
    yield Case("operation", "Undo: sent to disclosure", operation("disclosure"), undo)
    yield Case("operation", "Undo: operation of another system", operation(name, foreign), undo,
               change=lambda: setattr(w, "record", dict(device=TARGET, plan=dict(table=table, op=op))))

    yield Case("plan", "correct", bound, plan)
    yield Case("plan", "snapshot is text", bound, replace(plan, snapshot="snapshot"))
    yield Case("plan", "option platform", bound, replace(plan, options={"platform": w.key}))
    yield Case("plan", "superfluous undo", bound, replace(plan, options={"undo": True}))
    yield Case("plan", "another table", bound, replace(plan, request=item(name, table="another-table")))
    yield Case("plan", "another action", bound, replace(plan, request=item(name, op="another")))
    yield Case("plan", "operation of another system", operation(name, foreign), plan)
    if os in INVERSE:
        inverse = operation(INVERSE[os])
        wanted = item(INVERSE[os])
        for label, options in (("correct", {"undo": True}), ("missing undo", {}), ("undo is false", {"undo": False}),
                               ("undo is text", {"undo": "yes"}), ("option platform", {"undo": True, "platform": w.key})):
            yield Case("plan", f"inverse: {label}", inverse, api.Plan(b"snapshot", wanted, options))
        for call in (api.Preview(wanted, runtime=w.runtime), api.Apply(wanted, runtime=w.runtime), undo):
            yield Case("operation", f"inverse: {type(call).__name__}", inverse, call, change=patch_item(
                w.record, "plan", dict(table=wanted.table, op=wanted.op)))

    yield from journal_cases(w, "change", bound, table, op)

    first, second = item(name), item(name, PEER)
    if os in PAIRED:
        yield from pair_cases(w, operation(PAIRED[os]), bound)
    else:
        yield Case("pair", "sent to a single change", bound, service.Pair((first, second), runtime=w.runtime))
    if os in BATCHED:
        yield from batch_cases(w, operation("batch:update"), bound, request)
    else:
        yield Case("batch", "sent to a single change", bound, api.Preview(batch(request), runtime=w.runtime))

    yield from context_cases("Preview", bound, preview)
    yield from context_cases("Plan", bound, plan)
    yield from runtime_cases(w, "Preview", bound, preview)
    yield from runtime_cases(w, "Apply", bound, apply)
    for case in runtime_cases(w, "Undo", bound, undo):
        case.change = patch_item(w.record, "plan", dict(table=table, op=op))
        yield case

    journaled = patch_item(w.record, "plan", dict(table=table, op=op))
    yield Case("type", "subclass of Preview", bound, Subclasses.Preview(request, runtime=w.runtime))
    yield Case("type", "subclass of Apply", bound, Subclasses.Apply(request, "approved", runtime=w.runtime))
    yield Case("type", "subclass of Undo", bound, Subclasses.Undo("change", "restore", runtime=w.runtime), change=journaled)
    yield Case("type", "subclass of Plan", bound, Subclasses.Plan(b"snapshot", request, {}))
    for label, call in (("unknown type", SimpleNamespace(request=request, runtime=w.runtime)), ("bare request", request),
                        ("nothing", None), ("Disclosure", service.Disclosure({})), ("Grammar", service.Grammar())):
        yield Case("type", label, bound, call)

    disclosure = operation("disclosure")
    yield Case("read", "disclosure: correct", disclosure, service.Disclosure({"a": 1}))
    for label, call in (("Plan", plan), ("Grammar", service.Grammar()), ("nothing", None)):
        yield Case("read", f"disclosure: {label}", disclosure, call)
    if os in GRAMMARS:
        grammar = operation("secret_syntax")
        yield Case("read", "grammar: correct", grammar, service.Grammar())
        for label, call in (("Plan", plan), ("Preview", preview), ("Disclosure", service.Disclosure({})), ("nothing", None)):
            yield Case("read", f"grammar: {label}", grammar, call)


def pair_cases(w, operation, single):
    first, second = item(operation.name), item(operation.name, PEER)
    for apply in (False, True):
        call = service.Pair((first, second), apply, runtime=w.runtime)
        prefix = "execution: " if apply else "preview: "
        for label, requests in (
                ("correct", (first, second)), ("one member", (first,)), ("three members", (first, second, second)),
                ("list of members", [first, second]), ("first member on another device", (second, first)),
                ("both members on the target", (first, first)), ("member with another action", (first, replace(second, op="another"))),
                ("member with another table", (first, replace(second, table="another-table"))),
                ("unknown second device", (first, replace(second, device="unknown")))):
            yield Case("pair", prefix + label, operation, replace(call, requests=requests))
        yield Case("pair", prefix + "another platform of the peer", operation, call,
                   change=lambda: setattr(w.devices[PEER], "platform", "another"))
        yield Case("pair", prefix + "sent to a single change", single, call)
        yield Case("device", f"pair: {prefix}another target", operation, call, target=PEER)
        yield Case("device", f"pair: {prefix}unknown device", operation, call, change=lambda: w.devices.pop(TARGET))
        yield Case("device", f"pair: {prefix}another platform in the inventory", operation, call,
                   change=lambda: setattr(w.devices[TARGET], "platform", "another"))
    yield Case("pair", "Preview of one member", operation, api.Preview(first, runtime=w.runtime))
    yield Case("plan", "pair: Plan", operation, api.Plan(b"snapshot", first, {}))
    yield from journal_cases(w, "pair", operation, first.table, first.op, pair=True)
    yield from context_cases("Pair", operation, call)
    yield from runtime_cases(w, "Pair", operation, call)


def batch(*steps, **fields):
    return ProfileBatch(**{**vars(item("batch:update", key="batch")), "changes": steps, **fields})


def batch_cases(w, operation, single, step):
    other = replace(step, key="second")
    correct = batch(step, other)
    for kind in (api.Preview, api.Apply):
        call = kind(correct, runtime=w.runtime)
        prefix = f"{kind.__name__}: "
        for label, request in (
                ("correct", correct), ("nested batch", batch(step, correct)),
                ("nested batch as a plain step", batch(step, item("batch:update"))),
                ("step of another device", batch(step, replace(other, device=PEER))),
                ("unknown step", batch(step, replace(other, table="another-table"))),
                ("list of steps", batch(step, changes=[step, other])),
                ("subclass of a step", batch(step, Subclasses.Request(**vars(other)))),
                ("batch for another device", batch(step, other, device=PEER)),
                ("plain request", item("batch:update"))):
            yield Case("batch", prefix + label, operation, replace(call, request=request))
        yield Case("batch", prefix + "another platform in the inventory", operation, call,
                   change=lambda: setattr(w.devices[TARGET], "platform", "another"))
        yield Case("batch", prefix + "sent to a single change", single, call)
    yield Case("plan", "batch: correct", operation, api.Plan(b"snapshot", correct, {}))
    yield Case("plan", "batch: snapshot is text", operation, api.Plan("snapshot", correct, {}))
    yield from journal_cases(w, "batch", operation, "batch", "update")


PORT = "S000SSSS00000003:port3"
CERT_NAME = "example"


def enrolled_runtime(w, directory, access):
    from enrollment_helpers import certify
    from test_execute import make_runtime as fortios_runtime
    from test_fortiadc_admin_runtime import make_runtime as adc_runtime

    if w.os == "fortios":
        runtime = fortios_runtime(directory, access)
        device = runtime.config.devices.pop("lab")
    else:
        runtime = adc_runtime(directory, access, certified=False, fortiadc_https_sha256="a" * 64)
        device = runtime.config.devices.pop("adc")
    runtime.config.devices.update({name: replace(device, name=name) for name in (TARGET, PEER)})
    return certify(runtime, access, TARGET)


def certificate_files(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.invalid")])
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(private.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(private, hashes.SHA256()))
    certificate, key = directory / "cert.pem", directory / "key.pem"
    certificate.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.touch(mode=0o600)
    key.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    return dict(name=CERT_NAME, certificate_path=certificate, key_path=key), leaf.fingerprint(hashes.SHA1()).hex()


def certificate_inputs(w, directory, patch, name):
    from fake_fortiadc_admin import FakeADC

    access = FakeADC()
    w.runtime = enrolled_runtime(w, directory, access)
    installed = []

    class Session:
        def read(self, endpoint, *, vdom):
            assert vdom == "global"
            if endpoint == "platform/info":
                version = access.query("get system status").splitlines()[0].partition(":")[2].strip()
                return {"firmwareVersion": version}
            assert endpoint == "system_certificate_local"
            return list(installed)

        def upload_certificate(self, media_type, body):
            installed.append(dict(mkey=CERT_NAME, status="OK", fingerprint=fingerprint))
            return 0

    session = Session()
    certificates = plugin_host.native("admin.fortiadc_certificate_import", "fortiadc")
    patch.setattr(certificates, "certificate_https", lambda device, credential: nullcontext(session))
    w.track(session, "upload_certificate", write=True)
    if name == "certificate-import":
        arguments, fingerprint = certificate_files(directory)
        # Approve the unmodified request before the row introduces its single deviation.
        preview = plugin_host.plugin_call(name, w.os, dict(runtime=w.runtime, device=w.devices[TARGET], **arguments),
                                          target=TARGET)
        assert preview["result"] == "ready" and not w.writes
        w.inputs[name] = dict(arguments, confirm=preview["plan_sha256"])
    else:
        fingerprint = "a" * 40
        installed.append(dict(mkey=CERT_NAME, status="OK", fingerprint=fingerprint))
    w.track(session, "read")


def clear_inputs(w):
    from test_fortios_firewall_ipsec import KEY, TUPLE, Wire

    wire = Wire(None)
    wire.filters = {"rw": {}, "ro": {}}

    def query(role, command):
        reply = wire.reply(role, command)
        return reply.rc, reply.stdout.decode()

    def apply(commands, spec):
        for command in commands:
            reply = wire.reply("rw", command)
            assert reply.rc == 0
        return len(commands)

    access = SimpleNamespace(query_status=lambda command: query("rw", command),
                             check_query_status=lambda command: query("ro", command), apply=apply)
    adapter = plugin_host.exports("exec_fortios")
    target = plugin_host.exports("fortios").clear_target(KEY, TUPLE)
    _, firmware, _ = adapter.clear_identity(access, host=plugin_host.host())
    before = adapter.clear_checked_observation(access, target, firmware)
    plan = dict(firmware=firmware, snapshot_sha256=adapter.clear_checksum(access), predicted=dict(before=before))
    for method in ("query_status", "check_query_status", "apply"):
        w.track(access, method, write=method == "apply")
    return dict(access=access, target=target, plan=plan)


def adc_action_inputs(w, directory, name):
    from test_fortiadc_e18_actions import MaintenanceADC, counters, maintenance, maintenance_paths

    access = MaintenanceADC()
    adapter = plugin_host.exports("exec_fortiadc", w.os)
    device = w.devices[TARGET]
    firmware = plugin_host.capability("planning", w.os).firmware_of(access.status_text)
    plan = dict(firmware=firmware, snapshot_sha256=adapter._action_digest(access))
    arguments = dict(access=access, plan=plan)
    if name == "exec_fortiadc.run_counter_action":
        target = counters.CounterAction("arp-flush", "port3")
        before = adapter.counter_state(access, device, adapter.prompt_spec("edge"), target)
        plan["commands"] = target.commands(before, firmware)
    else:
        target = maintenance.MaintenanceAction("reboot", TARGET)
        paths = maintenance_paths(directory)
        evidence = Path(paths["console_check_file"])
        evidence.write_text(json.dumps({**json.loads(evidence.read_text()), "device": TARGET}))
        device.fortiadc_maintenance = w.other.config.devices[TARGET].fortiadc_maintenance = paths
        before = adapter.action_state(access, device, target, None)
        arguments["peer"] = None
    plan["predicted"] = dict(before=before)
    for method in ("fortiadc_audit_read", "apply", "fortiadc_confirm_action"):
        w.track(access, method, write=method != "fortiadc_audit_read")
    return dict(arguments, target=target)


@contextmanager
def step_inputs(w, case):
    """Build only the selected step's transport and files, before generating its deviations in a fresh world."""
    name = case.extra.get("step")
    if not name or not isinstance(case.call, dict):
        yield
        return
    with TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as patch:
        directory = Path(tmp)
        if name == "actions.read_fortios_poe":
            from test_fortios_ap import Wireless

            access = Wireless()
            w.runtime = enrolled_runtime(w, directory, access)
            if case.area == "runtime":
                w.other = enrolled_runtime(w, directory / "other", access)
            w.track(access, "check_query")
        elif name.startswith("certificate-import"):
            certificate_inputs(w, directory, patch, name)
        else:
            for runtime in (w.runtime, w.other):
                runtime.sleep = lambda seconds: None
                device = runtime.config.devices[TARGET]
                device.protected, device.protected_device = {}, False
                device.address, device.check_address = "192.0.2.40", None
            if w.os == "fortios":
                w.inputs[name] = clear_inputs(w)
            else:
                w.inputs[name] = adc_action_inputs(w, directory, name)

        if name not in ("certificate-import", "actions.read_fortios_poe"):
            # These handlers receive an existing record. Keep their journal in memory.
            def finish(runtime, record, result, reason=None, **options):
                record.update(result=result, reason=reason)
                return record

            def step(runtime, record, step, detail=None):
                record.setdefault("steps", []).append(dict(step=step, detail=detail))

            group = plugin_host.host().execute
            patch.setattr(group, "step", step)
            patch.setattr(group, "finish", finish)
        yield


def fortinet_result(w, case, result):
    name = case.operation.name
    if isinstance(result, str):
        return result
    if name == "plan.digest":
        return result.__name__
    if name.startswith("profile:"):
        return f"profile {result['platform']} {result['table']}"
    runtime = w.show(case.call["runtime"])
    if name == "actions.read_fortios_poe":
        return f"{runtime} {w.show(result)}"
    return f"{name} {runtime} {result['result']}" + (f" ({result['reason']})" if result.get("reason") else "")


def fortinet_cases(w):
    """One-shot actions, the steps with a named target and the calls that carry no change."""
    os = w.os

    def operation(name, os=os):
        return Operation(Role.ADMIN, os, name)

    opaque, document = operation("plan.digest"), operation(DOCUMENTS[os])
    change = item("firewall address:update")
    calls = [("Preview", api.Preview(change, runtime=w.runtime)), ("Apply", api.Apply(change, runtime=w.runtime)),
             ("Undo", api.Undo("change", "restore", runtime=w.runtime)), ("Plan", api.Plan(b"snapshot", change)),
             ("bare request", change)]
    if os == "fortios":
        adapter = plugin_host.exports("exec_fortios")
        # The registry gives the plugin's own class, which the host compares with type().
        cycle = plugin_host.capability("cycle_call", os)
        for action, other in (("port-bounce", "poe-cycle"), ("poe-cycle", "port-bounce")):
            bound = operation(action)
            request = item(adapter.TABLES[action] + ":update", key=PORT, endpoint_impact=PORT,
                           changes=adapter.ACTION_CHANGES[action])
            for preview in (True, False):
                call = cycle(w.runtime, request, preview)
                kind = f"{action}: {'preview' if preview else 'execution'}: "
                yield from device_cases(w, kind[:-2], bound, call,
                                        replace(call, request=replace(request, device=PEER)))
                yield Case("operation", kind + "another action", bound, replace(call, request=replace(request, op="another")))
                yield Case("operation", kind + "table of the other action", bound,
                           replace(call, request=replace(request, table=adapter.TABLES[other])))
                yield Case("operation", kind + "operation of another system", operation(action, "fortiadc"), call)
            yield from context_cases(action, bound, call)
            yield from runtime_cases(w, action, bound, call)
            derived = type("CycleCall", (cycle,), {})
            yield Case("type", f"{action}: subclass of CycleCall", bound, derived(w.runtime, request, False))
            for label, wrong in (*calls, ("nothing", None), ("unknown type", SimpleNamespace(request=request))):
                yield Case("type", f"{action}: {label}", bound, wrong)
        calls.append(("CycleCall", call))
    for name in STEPS[os]:
        for case in step_cases(w, operation(name), calls):
            case.extra["step"] = name
            yield case
    for label, call in calls:
        yield Case("type", f"{opaque.name}: {label}", opaque, call)
        yield Case("type", f"{document.name}: {label}", document, call)
    yield Case("read", f"{opaque.name}: correct", opaque, None)
    yield Case("read", f"{document.name}: correct", document, None)
    yield Case("read", f"{document.name}: a request", document, {"key": "value"})


def step_cases(w, operation, calls):
    name, prefix = operation.name, operation.name + ": "
    certificate = name.startswith("certificate-import")
    record = dict(device=TARGET, plan=dict(device=TARGET, platform=w.key))
    call = dict(runtime=w.runtime, **w.inputs.get(name, {}))
    if name == "actions.read_fortios_poe":
        call.update(device_name=TARGET, key=PORT)
    elif certificate:
        call["device"] = w.devices[TARGET]
        if name == "certificate-import.recover":
            certificates = plugin_host.exports("fortiadc_certificate_import", "fortiadc")
            record.update(kind=certificates.KIND, status="running", steps=[{"step": "change_start"}])
            record["plan"].update(name=CERT_NAME, fingerprint="a" * 40, address="192.0.2.40",
                                  https_port=443, https_sha256="a" * 64)
            record["plan"].update(table=certificates.CERT_TABLE, op="create")
            call["record"] = record
    else:
        table, op = {"clear.execute_fortios_clear": ("sessions", "clear"),
                     "exec_fortiadc.run_counter_action": ("arp-flush", "clear"),
                     "exec_fortiadc.run_device_action": ("reboot", "execute")}[name]
        record["plan"].update(table=table, op=op)
        record["hostname"] = TARGET
        record["plan"].update(call.pop("plan", {}))
        call["record"] = record
        call.setdefault("target", None)  # Only the initial enumeration lacks a transport.

    yield Case("device", prefix + "correct", operation, call)
    yield Case("device", prefix + "another target", operation, call, target=PEER)
    if name == "actions.read_fortios_poe":
        yield Case("device", prefix + "another device in the call", operation, dict(call, device_name=PEER))
    elif certificate:
        yield Case("device", prefix + "another device in the call", operation, dict(call, device=w.devices[PEER]))
        yield Case("device", prefix + "no device in the call", operation, dict(call, device=None))
    yield Case("device", prefix + "unknown device", operation, call, change=lambda: w.devices.pop(TARGET))

    def foreign_platform():
        # Keep the object in the call identical to the inventory entry, even for a frozen Device.
        object.__setattr__(w.devices[TARGET], "platform", "another")

    yield Case("device", prefix + "another platform in the inventory", operation, call, change=foreign_platform)
    if "record" in call:
        def plan(**fields):
            return dict(call, record=dict(record, plan=dict(record["plan"], **fields)))

        for label, wrong in (
                ("correct", call), ("record of another device", dict(call, record=dict(record, device=PEER))),
                ("plan of another device", plan(device=PEER)), ("another table", plan(table="another-table")),
                ("another action", plan(op="another")), ("another platform", plan(platform="another")),
                ("unknown change", dict(call, record=None)), ("record without a plan", dict(call, record=dict(record, plan=None)))):
            yield Case("journal", prefix + label, operation, wrong)
        if certificate:
            yield Case("journal", prefix + "another kind of record", operation, dict(call, record=dict(record, kind="another")))
        if "target" in call:
            target = call["target"]
            # The session target has no table field. Keep its filter and add only the foreign label.
            if target is None:
                wrong = None
            elif hasattr(target, "table"):
                wrong = replace(target, table="another-table")
            else:
                wrong = SimpleNamespace(**vars(target), commands=target.commands, table="another-table")
            yield Case("operation", prefix + "target of another table", operation, dict(call, target=wrong))
    foreign = {"fortios": ("fortiadc", "exec_fortiadc.run_counter_action"),
               "fortiadc": ("fortios", "clear.execute_fortios_clear")}[operation.os]
    yield Case("operation", prefix + "step of another system", Operation(Role.ADMIN, *foreign), call)
    yield from context_cases(name, operation, call)
    yield Case("runtime", prefix + "missing", operation, {key: value for key, value in call.items() if key != "runtime"})
    yield Case("runtime", prefix + "without an inventory", operation, dict(call, runtime=SimpleNamespace()))
    yield Case("runtime", prefix + "another object in the call", operation, dict(call, runtime=w.other))
    for label, wrong in (*calls, ("nothing", None), ("unknown type", object())):
        yield Case("type", prefix + label, operation, wrong)


def cases(w):
    return list(fortinet_cases(w) if w.os in FORTINET else change_cases(w))


@contextmanager
def observed(w):
    """Count the services, contexts and writes of one call. The host object and the role modules get the same fakes."""
    bound = plugin_host.host()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(plugin_host, "nullcontext", w.scope)
        if w.os in FORTINET:
            preview = w.service("handed to handler: preview_plan")
            patch.setattr(bound.execute, "preview_plan", lambda *args, **kw: (preview(*args, **kw),))

            def apply(runtime, device, request, state, **options):
                assert state is bound.execute.ANY_STATE
                return w.service("handed to handler: apply_counted")(runtime, device, request, **options)

            patch.setattr(bound.execute, "apply_counted", apply)
            yield patch
            return
        for group, module, members in (
                ("execute", execute, dict(preview=None, apply=always, preview_undo=None, undo=always)),
                ("engine", engine, dict(build_plan_with_operation=None)),
                ("public_output", public_output, dict(response=None))):
            for name, writes in members.items():
                fake = w.service(name, writes) if writes else w.service(name)
                patch.setattr(getattr(bound, group), name, fake)
                patch.setattr(module, name, fake)
        pair = layer(api.Family.EXTREME, "plan.fabric_engine_pair")
        patch.setattr(pair, "operate", w.service("operate", lambda options: options["apply"]))
        yield patch


def context(w, case):
    """The services of a direct pin."""
    operation, bound = case.operation, plugin_host.host()
    if case.context == "none":
        return None
    if case.context == "foreign operation":
        return api.OperationContext(replace(operation, name="disclosure"), bound)
    if case.context == "foreign role":
        return api.OperationContext(replace(operation, role=Role.HELPER), bound)
    if case.context == "incomplete host":
        return api.OperationContext(operation, object())
    if w.os in FORTINET:
        bound = plugin_host.operation_host(operation.name, operation.os)
    return operation_context(operation, bound)


def run(w, case, path):
    """The row of one call: its outcome | service calls, opened/closed contexts, writes, journal lookups."""
    with observed(w) as patch:
        if case.change is not None:
            case.change()
        invoke = None
        try:
            if path == "pin":
                resources = api.PluginResources(case.target, services=context(w, case))
                with plugin_host.registry().pin(case.operation, w.scope(resources)) as invoke:
                    result = invoke(case.call)
            else:
                if case.context == "incomplete host":
                    patch.setattr(plugin_host, "operation_host", lambda name, platform: object())
                result = plugin_host.plugin_call(case.operation.name, case.operation.os, case.call, target=case.target,
                                                 runtime=case.runtime)
        except Exception as error:  # noqa: BLE001 (the type is a part of the row)
            assert getattr(error, "operation", case.operation) == case.operation
            text = str(error).replace(str(case.operation), "OPERATION")
            text = text.replace(f"{case.operation.os} {case.operation.name}", "OPERATION")
            text = text.replace(", ".join(sorted(get_type_hints(AdminHost))), "EVERY GROUP")
            outcome = f"{type(error).__name__}: {text}"
            if w.os in FORTINET and getattr(error, "reason_codes", None):
                outcome += " [" + ", ".join(error.reason_codes) + "]"
        else:
            if w.os in FORTINET:
                outcome = fortinet_result(w, case, result)
            else:
                outcome = result if isinstance(result, str) else "grammar " + result.__name__.rpartition(".")[2]
        if invoke is not None:
            with pytest.raises(RuntimeError, match="operation scope has ended"):
                invoke(case.call)
    return f"{outcome} | {len(w.calls)} {w.opened}/{w.closed} {w.writes} {w.lookups}"


def measure(os, path, area=None):
    """The rows of one system on one path, each call in a world of its own."""
    rows = {}
    for index, case in enumerate(cases(World(os))):
        if path in case.paths and area in (None, case.area):
            w = World(os)
            key = f"{case.area}: {case.name}"
            assert key not in rows, key
            with step_inputs(w, case):
                rows[key] = run(w, cases(w)[index], path)
    return rows


# measure() on the released tree, with the approved Cisco plugin_call rows from §100
# and the FortiOS session target check.
# Each group lists systems, paths and cases by area. A row is the outcome, then the
# service calls, the opened/closed contexts, the writes and the journal lookups. CHANGE, KEY, FOREIGN and SYSTEM stand
# for the operation, the Admin platform keys and the name of the system.
EXPECTED = (
    (("fortios",), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            device = port-bounce: preview: request for another device; port-bounce: preview: another target;
              port-bounce: preview: unknown device; port-bounce: preview: another name in the inventory;
              port-bounce: preview: another platform in the inventory;
              port-bounce: execution: request for another device; port-bounce: execution: another target;
              port-bounce: execution: unknown device; port-bounce: execution: another name in the inventory;
              port-bounce: execution: another platform in the inventory;
              poe-cycle: preview: request for another device; poe-cycle: preview: another target;
              poe-cycle: preview: unknown device; poe-cycle: preview: another name in the inventory;
              poe-cycle: preview: another platform in the inventory; poe-cycle: execution: request for another device;
              poe-cycle: execution: another target; poe-cycle: execution: unknown device;
              poe-cycle: execution: another name in the inventory;
              poe-cycle: execution: another platform in the inventory; actions.read_fortios_poe: another target;
              actions.read_fortios_poe: another device in the call; clear.execute_fortios_clear: another target;
              clear.execute_fortios_clear: unknown device;
              clear.execute_fortios_clear: another platform in the inventory
            operation = port-bounce: preview: another action; port-bounce: preview: table of the other action;
              port-bounce: execution: another action; port-bounce: execution: table of the other action;
              poe-cycle: preview: another action; poe-cycle: preview: table of the other action;
              poe-cycle: execution: another action; poe-cycle: execution: table of the other action;
              actions.read_fortios_poe: step of another system; clear.execute_fortios_clear: target of another table;
              clear.execute_fortios_clear: step of another system
            journal = clear.execute_fortios_clear: record of another device;
              clear.execute_fortios_clear: plan of another device; clear.execute_fortios_clear: another table;
              clear.execute_fortios_clear: another action; clear.execute_fortios_clear: another platform;
              clear.execute_fortios_clear: unknown change; clear.execute_fortios_clear: record without a plan
            type = port-bounce: subclass of CycleCall; port-bounce: Preview; port-bounce: Apply; port-bounce: Undo;
              port-bounce: Plan; port-bounce: bare request; port-bounce: nothing; port-bounce: unknown type;
              poe-cycle: subclass of CycleCall; poe-cycle: Preview; poe-cycle: Apply; poe-cycle: Undo;
              poe-cycle: Plan; poe-cycle: bare request; poe-cycle: nothing; poe-cycle: unknown type;
              actions.read_fortios_poe: Preview; actions.read_fortios_poe: Apply; actions.read_fortios_poe: Undo;
              actions.read_fortios_poe: Plan; actions.read_fortios_poe: bare request;
              actions.read_fortios_poe: CycleCall; actions.read_fortios_poe: nothing;
              actions.read_fortios_poe: unknown type; clear.execute_fortios_clear: Preview;
              clear.execute_fortios_clear: Apply; clear.execute_fortios_clear: Undo;
              clear.execute_fortios_clear: Plan; clear.execute_fortios_clear: bare request;
              clear.execute_fortios_clear: CycleCall; clear.execute_fortios_clear: nothing;
              clear.execute_fortios_clear: unknown type; profile:firewall address: Preview;
              profile:firewall address: Apply; profile:firewall address: Undo; profile:firewall address: Plan;
              profile:firewall address: bare request; plan.digest: CycleCall; profile:firewall address: CycleCall
            runtime = port-bounce: without an inventory; poe-cycle: without an inventory;
              clear.execute_fortios_clear: missing; clear.execute_fortios_clear: without an inventory
            read = profile:firewall address: a request
        """,
        "TypeError: read_fortios_poe() missing 1 required positional argument: 'runtime' | 0 1/1 0 0": """
            runtime = actions.read_fortios_poe: missing
        """,
        "AttributeError: 'types.SimpleNamespace' object has no attribute 'config' | 0 1/1 0 0": """
            runtime = actions.read_fortios_poe: without an inventory
        """,
        "other runtime {result='ok', device='edge', key='S000SSSS00000003:port3', poe='Delivering Power', "
        "watts='4.70', current_ma=88} | 1 1/1 0 0": """
            runtime = actions.read_fortios_poe: another object in the call
        """,
        "runtime {result='ok', device='edge', key='S000SSSS00000003:port3', poe='Delivering Power', "
        "watts='4.70', current_ma=88} | 1 1/1 0 0": """
            device = actions.read_fortios_poe: correct
            context = actions.read_fortios_poe: complete
        """,
        "Rejected: PoE status requires a configured FortiOS device [action_unsupported] | 0 1/1 0 0": """
            device = actions.read_fortios_poe: unknown device;
              actions.read_fortios_poe: another platform in the inventory
        """,
        "clear.execute_fortios_clear other runtime confirmed | 35 1/1 1 0": """
            runtime = clear.execute_fortios_clear: another object in the call
        """,
        "clear.execute_fortios_clear runtime confirmed | 35 1/1 1 0": """
            device = clear.execute_fortios_clear: correct
            journal = clear.execute_fortios_clear: correct
            context = clear.execute_fortios_clear: complete
        """,
        "handed to handler: apply_counted(runtime, 'edge', poe-cycle:update@edge, action='poe-cycle', "
        "expected_plan=None) | 1 1/1 0 0": """
            device = poe-cycle: execution: correct
            context = poe-cycle: complete
        """,
        "handed to handler: preview_plan(runtime, 'edge', poe-cycle:update@edge, action='poe-cycle') | 1 1/1 0 0": """
            device = poe-cycle: preview: correct
        """,
        "handed to handler: apply_counted(runtime, 'edge', port-bounce:update@edge, action='port-bounce', "
        "expected_plan=None) | 1 1/1 0 0": """
            device = port-bounce: execution: correct
            context = port-bounce: complete
        """,
        "handed to handler: preview_plan(runtime, 'edge', port-bounce:update@edge, action='port-bounce') | 1 1/1 "
        "0 0": """
            device = port-bounce: preview: correct
        """,
        "profile fortios firewall address | 0 1/1 0 0": """
            read = profile:firewall address: correct
        """,
    }),
    (("fortios",), ("pin",), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            operation = port-bounce: preview: operation of another system;
              port-bounce: execution: operation of another system; poe-cycle: preview: operation of another system;
              poe-cycle: execution: operation of another system
            context = port-bounce: none; port-bounce: foreign operation; port-bounce: foreign role;
              port-bounce: incomplete host; poe-cycle: none; poe-cycle: foreign operation; poe-cycle: foreign role;
              poe-cycle: incomplete host; actions.read_fortios_poe: none; actions.read_fortios_poe: foreign operation;
              actions.read_fortios_poe: foreign role; actions.read_fortios_poe: incomplete host;
              clear.execute_fortios_clear: none; clear.execute_fortios_clear: foreign operation;
              clear.execute_fortios_clear: foreign role; clear.execute_fortios_clear: incomplete host
            runtime = port-bounce: missing; poe-cycle: missing
        """,
        "handed to handler: apply_counted(other runtime, 'edge', poe-cycle:update@edge, action='poe-cycle', "
        "expected_plan=None) | 1 1/1 0 0": """
            runtime = poe-cycle: another object in the call
        """,
        "handed to handler: apply_counted(other runtime, 'edge', port-bounce:update@edge, action='port-bounce', "
        "expected_plan=None) | 1 1/1 0 0": """
            runtime = port-bounce: another object in the call
        """,
    }),
    (("fortios", "fortiadc"), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            type = plan.digest: Preview; plan.digest: Apply; plan.digest: Undo; plan.digest: Plan;
              plan.digest: bare request
        """,
        "netops_core.plugins.ft.plan.digest | 0 1/1 0 0": """
            read = plan.digest: correct
        """,
    }),
    (("fortios",), ("plugin_call",), {
        "MissingOperation: OPERATION | 0 0/0 0 0": """
            runtime = port-bounce: missing; poe-cycle: missing
        """,
        "Rejected: unknown platform 'fortiadc' [action_unsupported] | 0 0/0 0 0": """
            operation = port-bounce: preview: operation of another system;
              port-bounce: execution: operation of another system; poe-cycle: preview: operation of another system;
              poe-cycle: execution: operation of another system
        """,
        "TypeError: incomplete admin host: EVERY GROUP | 0 0/0 0 0": """
            context = port-bounce: incomplete host; poe-cycle: incomplete host;
              actions.read_fortios_poe: incomplete host; clear.execute_fortios_clear: incomplete host
        """,
        "handed to handler: apply_counted(other runtime, 'edge', poe-cycle:update@edge, action='poe-cycle', "
        "expected_plan=None) | 1 1/1 0 0": """
            runtime = poe-cycle: another object in the argument
        """,
        "handed to handler: apply_counted(other runtime, 'edge', port-bounce:update@edge, action='port-bounce', "
        "expected_plan=None) | 1 1/1 0 0": """
            runtime = port-bounce: another object in the argument
        """,
    }),
    (("fortiadc",), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            device = certificate-import: another target; certificate-import: another device in the call;
              certificate-import: no device in the call; certificate-import: unknown device;
              certificate-import.recover: another target; certificate-import.recover: another device in the call;
              certificate-import.recover: no device in the call; certificate-import.recover: unknown device;
              exec_fortiadc.run_counter_action: another target; exec_fortiadc.run_counter_action: unknown device;
              exec_fortiadc.run_counter_action: another platform in the inventory;
              exec_fortiadc.run_device_action: another target; exec_fortiadc.run_device_action: unknown device;
              exec_fortiadc.run_device_action: another platform in the inventory
            operation = certificate-import: step of another system;
              certificate-import.recover: step of another system;
              exec_fortiadc.run_counter_action: target of another table;
              exec_fortiadc.run_counter_action: step of another system;
              exec_fortiadc.run_device_action: target of another table;
              exec_fortiadc.run_device_action: step of another system
            journal = certificate-import.recover: record of another device;
              certificate-import.recover: plan of another device; certificate-import.recover: another table;
              certificate-import.recover: another action; certificate-import.recover: unknown change;
              certificate-import.recover: record without a plan; certificate-import.recover: another kind of record;
              exec_fortiadc.run_counter_action: record of another device;
              exec_fortiadc.run_counter_action: plan of another device;
              exec_fortiadc.run_counter_action: another table; exec_fortiadc.run_counter_action: another action;
              exec_fortiadc.run_counter_action: another platform; exec_fortiadc.run_counter_action: unknown change;
              exec_fortiadc.run_counter_action: record without a plan;
              exec_fortiadc.run_device_action: record of another device;
              exec_fortiadc.run_device_action: plan of another device; exec_fortiadc.run_device_action: another table;
              exec_fortiadc.run_device_action: another action; exec_fortiadc.run_device_action: another platform;
              exec_fortiadc.run_device_action: unknown change; exec_fortiadc.run_device_action: record without a plan
            type = certificate-import: Preview; certificate-import: Apply; certificate-import: Undo;
              certificate-import: Plan; certificate-import: bare request; certificate-import: nothing;
              certificate-import: unknown type; certificate-import.recover: Preview;
              certificate-import.recover: Apply; certificate-import.recover: Undo; certificate-import.recover: Plan;
              certificate-import.recover: bare request; certificate-import.recover: nothing;
              certificate-import.recover: unknown type; exec_fortiadc.run_counter_action: Preview;
              exec_fortiadc.run_counter_action: Apply; exec_fortiadc.run_counter_action: Undo;
              exec_fortiadc.run_counter_action: Plan; exec_fortiadc.run_counter_action: bare request;
              exec_fortiadc.run_counter_action: nothing; exec_fortiadc.run_counter_action: unknown type;
              exec_fortiadc.run_device_action: Preview; exec_fortiadc.run_device_action: Apply;
              exec_fortiadc.run_device_action: Undo; exec_fortiadc.run_device_action: Plan;
              exec_fortiadc.run_device_action: bare request; exec_fortiadc.run_device_action: nothing;
              exec_fortiadc.run_device_action: unknown type; profile:system dns: Preview; profile:system dns: Apply;
              profile:system dns: Undo; profile:system dns: Plan; profile:system dns: bare request
            runtime = certificate-import: missing; certificate-import: without an inventory;
              certificate-import: another object in the call; certificate-import.recover: missing;
              certificate-import.recover: without an inventory;
              certificate-import.recover: another object in the call; exec_fortiadc.run_counter_action: missing;
              exec_fortiadc.run_counter_action: without an inventory; exec_fortiadc.run_device_action: missing;
              exec_fortiadc.run_device_action: without an inventory
            read = profile:system dns: a request
        """,
        "certificate-import runtime confirmed | 5 1/1 1 0": """
            device = certificate-import: correct
            context = certificate-import: complete
        """,
        "Rejected: certificate import needs a configured FortiADC HTTPS pin and a valid name and approval "
        "[fortiadc_certificate_input_invalid] | 0 1/1 0 0": """
            device = certificate-import: another platform in the inventory
        """,
        "certificate-import.recover runtime confirmed | 2 1/1 0 0": """
            device = certificate-import.recover: correct
            journal = certificate-import.recover: correct; certificate-import.recover: another platform
            context = certificate-import.recover: complete
        """,
        "certificate-import.recover runtime unknown (product_identity) | 0 1/1 0 0": """
            device = certificate-import.recover: another platform in the inventory
        """,
        "exec_fortiadc.run_counter_action other runtime confirmed | 3 1/1 1 0": """
            runtime = exec_fortiadc.run_counter_action: another object in the call
        """,
        "exec_fortiadc.run_counter_action runtime confirmed | 3 1/1 1 0": """
            device = exec_fortiadc.run_counter_action: correct
            journal = exec_fortiadc.run_counter_action: correct
            context = exec_fortiadc.run_counter_action: complete
        """,
        "exec_fortiadc.run_device_action other runtime confirmed | 3 1/1 1 0": """
            runtime = exec_fortiadc.run_device_action: another object in the call
        """,
        "exec_fortiadc.run_device_action runtime confirmed | 3 1/1 1 0": """
            device = exec_fortiadc.run_device_action: correct
            journal = exec_fortiadc.run_device_action: correct
            context = exec_fortiadc.run_device_action: complete
        """,
        "profile fortiadc system dns | 0 1/1 0 0": """
            read = profile:system dns: correct
        """,
    }),
    (("fortiadc",), ("pin",), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            context = certificate-import: none; certificate-import: foreign operation;
              certificate-import: foreign role; certificate-import: incomplete host; certificate-import.recover: none;
              certificate-import.recover: foreign operation; certificate-import.recover: foreign role;
              certificate-import.recover: incomplete host; exec_fortiadc.run_counter_action: none;
              exec_fortiadc.run_counter_action: foreign operation; exec_fortiadc.run_counter_action: foreign role;
              exec_fortiadc.run_counter_action: incomplete host; exec_fortiadc.run_device_action: none;
              exec_fortiadc.run_device_action: foreign operation; exec_fortiadc.run_device_action: foreign role;
              exec_fortiadc.run_device_action: incomplete host
        """,
    }),
    (("fortiadc",), ("plugin_call",), {
        "TypeError: incomplete admin host: EVERY GROUP | 0 0/0 0 0": """
            context = certificate-import: incomplete host; certificate-import.recover: incomplete host;
              exec_fortiadc.run_counter_action: incomplete host; exec_fortiadc.run_device_action: incomplete host
        """,
    }),
    (("exos", "fabric_engine", "arista_eos", "juniper_junos", "linux", "ruckus_unleashed",
      "ruckus_zoneflex", "cisco_ios", "cisco_xe", "cisco_nxos"), ("pin",), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            device = Preview: request for another device; Preview: another target; Preview: unknown device;
              Preview: another name in the inventory; Preview: another platform in the inventory;
              Apply: request for another device; Apply: another target; Apply: unknown device;
              Apply: another name in the inventory; Apply: another platform in the inventory
            operation = Preview: another table; Preview: another action; Preview: operation of another system;
              Preview: sent to disclosure; Apply: another table; Apply: another action;
              Apply: operation of another system; Apply: sent to disclosure; Undo: sent to disclosure;
              Preview: undeclared operation; Apply: undeclared operation
            plan = another table; another action
            context = Preview: none; Preview: foreign operation; Preview: foreign role; Preview: incomplete host;
              Plan: foreign operation; Plan: foreign role
            type = unknown type; bare request; nothing; Disclosure; Grammar
            runtime = Preview: without an inventory; Apply: without an inventory; Undo: without an inventory;
              Preview: missing; Apply: missing; Undo: missing
            read = disclosure: Plan
        """,
        "MissingOperation: OPERATION | 0 1/1 0 1": """
            device = change: preview undo: unknown device; change: preview undo: another platform in the inventory;
              change: preview undo: another target; change: undo: unknown device;
              change: undo: another platform in the inventory; change: undo: another target
            operation = Undo: operation of another system
            journal = change: preview undo: record of another device; change: preview undo: plan of another device;
              change: preview undo: another table; change: preview undo: another action;
              change: preview undo: another platform; change: preview undo: another change;
              change: preview undo: record without a plan; change: preview undo: record of a pair;
              change: preview undo: unknown change; change: undo: record of another device;
              change: undo: plan of another device; change: undo: another table; change: undo: another action;
              change: undo: another platform; change: undo: another change; change: undo: record without a plan;
              change: undo: record of a pair; change: undo: unknown change
        """,
        "apply(runtime, 'edge', CHANGE@edge, allow_lab=True, expected_plan_sha256='approved') | 1 1/1 1 0": """
            device = Apply: correct
        """,
        "build_plan_with_operation('FOREIGN', b'snapshot', CHANGE@edge, firmware='1') | 1 1/1 0 0": """
            plan = operation of another system
        """,
        "build_plan_with_operation('KEY', b'snapshot', CHANGE@edge, firmware='1') | 1 1/1 0 0": """
            plan = correct
            context = Plan: complete
        """,
        "build_plan_with_operation('KEY', b'snapshot', CHANGE@edge, undo=True) | 1 1/1 0 0": """
            plan = superfluous undo
        """,
        "preview(runtime, 'edge', CHANGE@edge, allow_lab=False) | 1 1/1 0 0": """
            device = Preview: correct
        """,
        "preview_undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) | 1 "
        "1/1 0 1": """
            journal = change: preview undo: correct
        """,
        "response({a=1}) | 1 1/1 0 0": """
            read = disclosure: correct
        """,
        "undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, expected_plan_sha256=None) "
        "| 1 1/1 1 1": """
            journal = change: undo: correct
        """,
    }),
    (("exos", "fabric_engine", "arista_eos", "juniper_junos",
      "linux", "ruckus_unleashed", "ruckus_zoneflex", *CISCO), ("plugin_call",), {
        "MissingOperation: OPERATION | 0 0/0 0 0": """
            runtime = Preview: missing; Apply: missing; Undo: missing
        """,
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            device = Preview: request for another device; Preview: another target; Preview: unknown device;
              Preview: another name in the inventory; Preview: another platform in the inventory;
              Apply: request for another device; Apply: another target; Apply: unknown device;
              Apply: another name in the inventory; Apply: another platform in the inventory
            operation = Preview: another table; Preview: another action; Preview: operation of another system;
              Preview: sent to disclosure; Apply: another table; Apply: another action;
              Apply: operation of another system; Apply: sent to disclosure; Undo: sent to disclosure
            plan = another table; another action
            type = unknown type; bare request; nothing; Disclosure; Grammar
            runtime = Preview: without an inventory; Apply: without an inventory; Undo: without an inventory
            read = disclosure: Plan
        """,
        "MissingOperation: OPERATION | 0 1/1 0 1": """
            device = change: preview undo: unknown device; change: preview undo: another platform in the inventory;
              change: preview undo: another target; change: undo: unknown device;
              change: undo: another platform in the inventory; change: undo: another target
            operation = Undo: operation of another system
            journal = change: preview undo: record of another device; change: preview undo: plan of another device;
              change: preview undo: another table; change: preview undo: another action;
              change: preview undo: another platform; change: preview undo: another change;
              change: preview undo: record without a plan; change: preview undo: record of a pair;
              change: preview undo: unknown change; change: undo: record of another device;
              change: undo: plan of another device; change: undo: another table; change: undo: another action;
              change: undo: another platform; change: undo: another change; change: undo: record without a plan;
              change: undo: record of a pair; change: undo: unknown change
        """,
        "Rejected: unknown platform 'SYSTEM' | 0 0/0 0 0": """
            operation = Preview: undeclared operation; Apply: undeclared operation
        """,
        "TypeError: incomplete admin host: EVERY GROUP | 0 0/0 0 0": """
            context = Preview: incomplete host; Plan: incomplete host
        """,
        "apply(other runtime, 'edge', CHANGE@edge, allow_lab=True, expected_plan_sha256='approved') | 1 1/1 1 0": """
            runtime = Apply: another object in the argument
        """,
        "apply(runtime, 'edge', CHANGE@edge, allow_lab=True, expected_plan_sha256='approved') | 1 1/1 1 0": """
            device = Apply: correct
        """,
        "build_plan_with_operation('FOREIGN', b'snapshot', CHANGE@edge, firmware='1') | 1 1/1 0 0": """
            plan = operation of another system
        """,
        "build_plan_with_operation('KEY', b'snapshot', CHANGE@edge, firmware='1') | 1 1/1 0 0": """
            plan = correct
            context = Plan: complete
        """,
        "build_plan_with_operation('KEY', b'snapshot', CHANGE@edge, undo=True) | 1 1/1 0 0": """
            plan = superfluous undo
        """,
        "preview(other runtime, 'edge', CHANGE@edge, allow_lab=False) | 1 1/1 0 0": """
            runtime = Preview: another object in the argument
        """,
        "preview(runtime, 'edge', CHANGE@edge, allow_lab=False) | 1 1/1 0 0": """
            device = Preview: correct
        """,
        "preview_undo(other runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) "
        "| 1 1/1 0 1": """
            runtime = Undo: another object in the argument
        """,
        "preview_undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) | 1 "
        "1/1 0 1": """
            journal = change: preview undo: correct
        """,
        "response({a=1}) | 1 1/1 0 0": """
            read = disclosure: correct
        """,
        "undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, expected_plan_sha256=None) "
        "| 1 1/1 1 1": """
            journal = change: undo: correct
        """,
    }),
    (("exos", "fabric_engine"), ("pin", "plugin_call"), {
        "MissingOperation: Admin operation OPERATION refuses the Disclosure request | 0 1/1 0 0": """
            read = grammar: Disclosure
        """,
        "MissingOperation: Admin operation OPERATION refuses the Grammar request | 0 1/1 0 0": """
            read = disclosure: Grammar
        """,
        "MissingOperation: Admin operation OPERATION refuses the NoneType request | 0 1/1 0 0": """
            read = disclosure: nothing; grammar: nothing
        """,
        "MissingOperation: Admin operation OPERATION refuses the Plan request | 0 1/1 0 0": """
            plan = snapshot is text; option platform
        """,
    }),
    (("exos", "arista_eos", "juniper_junos", "linux", "ruckus_unleashed", "ruckus_zoneflex", *CISCO), PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            pair = sent to a single change
        """,
    }),
    (("exos", "fabric_engine", "linux", "ruckus_unleashed", "ruckus_zoneflex"), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            batch = sent to a single change
        """,
    }),
    (("exos", "fabric_engine", "arista_eos", "juniper_junos",
      "linux", "ruckus_unleashed", "ruckus_zoneflex", *CISCO), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            type = subclass of Preview; subclass of Apply; subclass of Undo; subclass of Plan
        """,
        "preview(runtime, 'edge', CHANGE@edge, allow_lab=False) | 1 1/1 0 0": """
            context = Preview: complete
        """,
    }),
    (("exos", "fabric_engine", "arista_eos", "juniper_junos",
      "linux", "ruckus_unleashed", "ruckus_zoneflex", *CISCO), ("pin",), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            context = Plan: none; Plan: incomplete host
        """,
        "apply(other runtime, 'edge', CHANGE@edge, allow_lab=True, expected_plan_sha256='approved') | 1 1/1 1 0": """
            runtime = Apply: another object in the call
        """,
        "preview(other runtime, 'edge', CHANGE@edge, allow_lab=False) | 1 1/1 0 0": """
            runtime = Preview: another object in the call
        """,
        "preview_undo(other runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) "
        "| 1 1/1 0 1": """
            runtime = Undo: another object in the call
        """,
    }),
    (("exos",), ("pin", "plugin_call"), {
        "grammar secret_syntax_exos | 0 1/1 0 0": """
            read = grammar: correct
        """,
    }),
    (GRAMMARS, PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            read = grammar: Plan; grammar: Preview
        """,
    }),
    (("fabric_engine",), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            device = pair: preview: another target; pair: preview: unknown device;
              pair: preview: another platform in the inventory; pair: execution: another target;
              pair: execution: unknown device; pair: execution: another platform in the inventory
            plan = pair: Plan
            pair = preview: one member; preview: three members; preview: list of members;
              preview: first member on another device; preview: both members on the target;
              preview: member with another action; preview: member with another table; preview: unknown second device;
              preview: another platform of the peer; preview: sent to a single change; execution: one member;
              execution: three members; execution: list of members; execution: first member on another device;
              execution: both members on the target; execution: member with another action;
              execution: member with another table; execution: unknown second device;
              execution: another platform of the peer; execution: sent to a single change; Preview of one member
            runtime = Pair: without an inventory
        """,
        "MissingOperation: OPERATION | 0 1/1 0 1": """
            device = pair: preview undo: unknown device; pair: preview undo: another platform in the inventory;
              pair: preview undo: another target; pair: preview undo: another platform of the peer;
              pair: undo: unknown device; pair: undo: another platform in the inventory; pair: undo: another target;
              pair: undo: another platform of the peer
            journal = pair: preview undo: record of another device; pair: preview undo: plan of another device;
              pair: preview undo: another table; pair: preview undo: another action;
              pair: preview undo: another platform; pair: preview undo: another change;
              pair: preview undo: record without a plan; pair: preview undo: no peers; pair: preview undo: one peer;
              pair: preview undo: three peers; pair: preview undo: peers swapped;
              pair: preview undo: the target twice; pair: preview undo: other peers in the plan;
              pair: preview undo: unknown change; pair: undo: record of another device;
              pair: undo: plan of another device; pair: undo: another table; pair: undo: another action;
              pair: undo: another platform; pair: undo: another change; pair: undo: record without a plan;
              pair: undo: no peers; pair: undo: one peer; pair: undo: three peers; pair: undo: peers swapped;
              pair: undo: the target twice; pair: undo: other peers in the plan; pair: undo: unknown change
        """,
        "grammar voss | 0 1/1 0 0": """
            read = grammar: correct
        """,
        "operate(runtime, (virtual-ist:create@edge, virtual-ist:create@peer), apply=False, expected=None) | 1 "
        "1/1 0 0": """
            pair = preview: correct
        """,
        "operate(runtime, (virtual-ist:create@edge, virtual-ist:create@peer), apply=True, expected=None) | 1 "
        "1/1 1 0": """
            pair = execution: correct
            context = Pair: complete
        """,
        "preview_undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) | 1 "
        "1/1 0 1": """
            journal = pair: preview undo: correct
        """,
        "undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, expected_plan_sha256=None) "
        "| 1 1/1 1 1": """
            journal = pair: undo: correct
        """,
    }),
    (("fabric_engine",), ("pin",), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            context = Pair: none; Pair: foreign operation; Pair: foreign role; Pair: incomplete host
            runtime = Pair: missing
        """,
        "operate(other runtime, (virtual-ist:create@edge, virtual-ist:create@peer), apply=True, expected=None) "
        "| 1 1/1 1 0": """
            runtime = Pair: another object in the call
        """,
    }),
    (("fabric_engine",), ("plugin_call",), {
        "MissingOperation: OPERATION | 0 0/0 0 0": """
            runtime = Pair: missing
        """,
        "TypeError: incomplete admin host: EVERY GROUP | 0 0/0 0 0": """
            context = Pair: incomplete host
        """,
        "operate(other runtime, (virtual-ist:create@edge, virtual-ist:create@peer), apply=True, expected=None) "
        "| 1 1/1 1 0": """
            runtime = Pair: another object in the argument
        """,
    }),
    (("arista_eos", "juniper_junos", "linux", "ruckus_unleashed", "ruckus_zoneflex", *CISCO), PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            plan = snapshot is text; option platform
            read = disclosure: Grammar; disclosure: nothing
        """,
    }),
    (BATCHED, PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            plan = batch: snapshot is text
            batch = Preview: nested batch; Preview: step of another device; Preview: list of steps;
              Preview: subclass of a step; Preview: batch for another device; Preview: plain request;
              Preview: another platform in the inventory; Preview: sent to a single change; Apply: nested batch;
              Apply: step of another device; Apply: list of steps; Apply: subclass of a step;
              Apply: batch for another device; Apply: plain request; Apply: another platform in the inventory;
              Apply: sent to a single change
        """,
        "MissingOperation: OPERATION | 0 1/1 0 1": """
            device = batch: preview undo: unknown device; batch: preview undo: another platform in the inventory;
              batch: preview undo: another target; batch: undo: unknown device;
              batch: undo: another platform in the inventory; batch: undo: another target
            journal = batch: preview undo: record of another device; batch: preview undo: plan of another device;
              batch: preview undo: another table; batch: preview undo: another action;
              batch: preview undo: another platform; batch: preview undo: another change;
              batch: preview undo: record without a plan; batch: preview undo: record of a pair;
              batch: preview undo: unknown change; batch: undo: record of another device;
              batch: undo: plan of another device; batch: undo: another table; batch: undo: another action;
              batch: undo: another platform; batch: undo: another change; batch: undo: record without a plan;
              batch: undo: record of a pair; batch: undo: unknown change
        """,
        "apply(runtime, 'edge', batch[CHANGE@edge, CHANGE@edge], allow_lab=False, expected_plan_sha256=None) | "
        "1 1/1 1 0": """
            batch = Apply: correct
        """,
        "build_plan_with_operation('KEY', b'snapshot', batch[CHANGE@edge, CHANGE@edge]) | 1 1/1 0 0": """
            plan = batch: correct
        """,
        "preview(runtime, 'edge', batch[CHANGE@edge, CHANGE@edge], allow_lab=False) | 1 1/1 0 0": """
            batch = Preview: correct
        """,
        "preview_undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, issue=False) | 1 "
        "1/1 0 1": """
            journal = batch: preview undo: correct
        """,
        "undo(runtime, 'change', 'restore', allow_lab=False, endpoint_impact=None, expected_plan_sha256=None) "
        "| 1 1/1 1 1": """
            journal = batch: undo: correct
        """,
    }),
    (("arista_eos", "juniper_junos", *CISCO), ("pin", "plugin_call"), {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            batch = Preview: nested batch as a plain step; Preview: unknown step; Apply: nested batch as a plain step;
              Apply: unknown step
        """,
    }),
    (("linux",), ("pin", "plugin_call"), {
        "build_plan_with_operation('KEY', b'snapshot', CHANGE@edge, undo=True) | 1 1/1 0 0": """
            plan = inverse: correct
        """,
    }),
    (("linux", "ruckus_unleashed", *CISCO), PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            operation = inverse: Preview; inverse: Apply; inverse: Undo
            plan = inverse: missing undo; inverse: undo is false; inverse: undo is text; inverse: option platform
        """,
    }),
    (("ruckus_unleashed",), ("pin", "plugin_call"), {
        "build_plan_with_operation('KEY', b'snapshot', local-user:delete@edge, undo=True) | 1 1/1 0 0": """
            plan = inverse: correct
        """,
    }),
    (CISCO, PATHS, {
        "build_plan_with_operation('KEY', b'snapshot', span-session:delete@edge, undo=True) | 1 1/1 0 0": """
            plan = inverse: correct
        """,
    }),
    (("cisco_nxos",), PATHS, {
        "MissingOperation: OPERATION | 0 1/1 0 0": """
            read = grammar: Disclosure; grammar: nothing
        """,
        "grammar secret_syntax_cisco | 0 1/1 0 0": """
            read = grammar: correct
        """,
    }),
)

def expected(tables, os, path):
    """The rows of one system: {name of the case: row}, with the words CHANGE, KEY, FOREIGN and SYSTEM filled in."""
    words = {"platform 'SYSTEM'": f"platform '{os}'"}
    if os in CHANGES:
        name, foreign = CHANGES[os]
        words |= {"CHANGE@": name + "@", "'KEY'": repr(MANIFEST[os].admin), "'FOREIGN'": repr(MANIFEST[foreign].admin)}
    rows = {}
    for systems, paths, outcomes in tables:
        if os not in systems or path not in paths:
            continue
        for row, names in outcomes.items():
            for word, value in words.items():
                row = row.replace(word, value)
            _, *parts = re.split(r"(?m)^ *(\w+) = ", names)
            for area, listed in zip(parts[::2], parts[1::2], strict=True):
                for name in " ".join(listed.split()).split("; "):
                    assert rows.setdefault(f"{area}: {name}", row) is row, (os, path, name)
    return rows


MATRIX = [(os, path) for os in SYSTEMS for path in PATHS]


@pytest.mark.parametrize("area", AREAS)
@pytest.mark.parametrize(("os", "path"), MATRIX)
def test_matrix(os, path, area):
    rows = measure(os, path, area)
    assert rows == {name: row for name, row in expected(EXPECTED, os, path).items() if name.startswith(area + ": ")}


@pytest.mark.parametrize("os", CISCO)
def test_cisco_plan_disclosure_and_grammar_through_plugin_call(os):
    assert api.Family.CISCO in {p.id for p in plugin_host.registry().plugins}
    wanted = expected(EXPECTED, os, "pin")
    rows = measure(os, "plugin_call")
    names = ["plan: correct", "read: disclosure: correct"]
    if os == "cisco_nxos":
        names.append("read: grammar: correct")
    for name in names:
        assert rows[name] == wanted[name]


@pytest.mark.parametrize(("os", "path"), MATRIX)
def test_a_refusal_calls_no_service_writes_nothing_and_closes_the_context(os, path):
    rows = expected(EXPECTED, os, path)
    refused = [row for row in rows.values() if row.startswith("MissingOperation")]
    assert refused
    for row in refused:
        calls, contexts, writes, _ = row.rpartition(" | ")[2].split()
        assert (calls, writes) == ("0", "0") and contexts in ("0/0", "1/1"), row


@pytest.mark.parametrize("os", SYSTEMS)
def test_unused_parts_are_absent(os):
    names = {operation.name for operation in plugin_host.registry().operations if operation.os == os}
    changes = {name for name in names if ":" in name and not name.startswith("profile:")}
    present = {
        "plan": bool(changes), "pair": any(name.startswith("pair:") for name in names), "batch": "batch:update" in names,
        "inverse": any(name.startswith("undo:") for name in names), "grammar": "secret_syntax" in names,
        "one-shot": os not in FORTINET or {"port-bounce", "poe-cycle"} <= names,
    }
    assert {part for part, found in present.items() if not found} == set(UNUSED[os])


def test_operation_host_owns_the_admin_registry_and_requests():
    view = service.registry()
    assert view is plugin_host.registry() and isinstance(view, service.AdminRegistry)
    assert plugin_host.host().Grammar is service.Grammar
    assert issubclass(service.Disclosure, api.AdminDisclosure)
    assert service.Pair.__module__ == service.__name__


def test_cisco_profile_operations_and_extra_bindings():
    from netops_admin import profiles

    view = plugin_host.registry()
    keys = {(op.os, op.name) for op in view.operations if op.os in CISCO and op.role is Role.ADMIN}
    assert [sum(system == os for system, _ in keys) for os in CISCO] == [146, 161, 146]
    documents = set()
    for profile in profiles.load_profiles().values():
        os = profiles.admin_os(profile.platform)
        if os in CISCO:
            documents.update((os, f"{profile.table}:{op}") for op in profile.ops)
            documents.update((os, f"undo:{profile.table}:{op}") for op in profile.undo_ops)
    assert len(documents) == 446 and documents <= keys
    assert keys - documents == {
        ("cisco_ios", "disclosure"), ("cisco_ios", "batch:update"),
        ("cisco_xe", "disclosure"), ("cisco_xe", "batch:update"),
        ("cisco_nxos", "disclosure"), ("cisco_nxos", "batch:update"), ("cisco_nxos", "secret_syntax"),
    }
    sources = profiles.profile_sources()
    assert len(sources) == len({row[0] for row in sources}) == len(profiles.load_profiles()) == 461
    assert view is plugin_host.native_registry()
    assert sum(path.parent.parent.name == "plan" and "cs" in path.parts
               for _, _, _, path in plugin_host.profile_files()) == 209


def test_cisco_services_and_shared_switch_members():
    from netops_admin import admin_accounts, engine_values, slots, switch_accounts
    from netops_core import host
    from netops_core.disclosure import secret_syntax_indented

    bound = plugin_host.host()
    for name, protocol in {
        "access": host.CiscoAccess, "admin_accounts": host.CiscoAccounts, "config": host.CiscoConfig,
        "endpoint_neighbors": host.CiscoEndpointNeighbors, "engine": host.CiscoEngine, "execute": host.CiscoExecution,
        "oneshot": host.CiscoOneshot, "profiles": host.CiscoProfiles, "slots": host.CiscoSlots,
        "save": host.CiscoSave, "poe": host.CiscoPoe, "secrets": host.CiscoSecrets,
    }.items():
        assert get_protocol_members(protocol) <= vars(getattr(bound, name)).keys(), name
    assert bound.admin_accounts.observe.__wrapped__ is admin_accounts.observe
    assert bound.admin_accounts.switch_observe.__wrapped__ is switch_accounts.observe
    assert bound.admin_accounts.UserSpec is switch_accounts.UserSpec
    assert bound.admin_accounts.supports("eos", "account-ssh-key")
    assert bound.admin_accounts.secret_slot("ios", "local-account", "update") == "password"
    assert bound.slots.SECRET_CREATE == slots.SECRET_CREATE and bound.slots.SECRET_REMOVE == slots.SECRET_REMOVE
    assert bound.configuration.cisco_masker is secret_syntax_indented.Masker
    save = plugin_host.cisco_layer("adapter.family_cisco_operations").save_module("nxos")
    eos = layer(api.Family.ARISTA, "adapter.eos_save")
    assert save is bound.save
    assert (save.TABLE, save.COMMAND, save.NO_UNDO) == (eos.TABLE, eos.COMMAND, eos.NO_UNDO)
    assert bound.poe.wait_reads(10) == bound.execute.cycle_margin._wait_reads(10)
    assert engine.BATCH_UNSUPPORTED == engine_values.BATCH_UNSUPPORTED == (
        "profile batches are available on NX-OS, EOS, Junos, FortiOS, IOS and IOS XE")
    adapters = execute._adapters()
    for platform, module in (("ios", "exec_ios"), ("iosxe", "exec_ios"), ("nxos", "exec_nxos")):
        assert adapters[platform] is layer(api.Family.CISCO, "adapter." + module)


def test_cisco_layer_refusal_counts_once_against_the_hourly_limit(monkeypatch):
    from netops_admin import errors, execute_apply

    rejected = []
    store = SimpleNamespace(budget_now=lambda: 7200, note_rejection=rejected.append,
                            rejections_since=lambda since: sum(at >= since for at in rejected))
    device = SimpleNamespace(platform="ios")
    runtime = SimpleNamespace(store=store, config=SimpleNamespace(devices={TARGET: device},
                                                                 limits={"rejections_per_hour": 1}))
    request = SimpleNamespace(table=layer(api.Family.CISCO, "plan.cisco_port_settings").TABLES[0])

    def refuse(runtime, target, request, *args, **kwargs):
        plugin_host.cisco_layer("adapter.aapply").execute_apply__apply(
            "require_port_preview", runtime, target, request, None)

    monkeypatch.setattr(execute_apply, "_apply", refuse)
    with pytest.raises(errors.Rejected) as caught:
        execute_apply._apply_counted(runtime, TARGET, request)
    assert type(caught.value.__cause__) is api.Rejected
    assert caught.value.reason_codes == ["cisco_port_preview_required"]
    assert caught.value.reason_details == caught.value.__cause__.reason_details
    assert rejected == [7200]
    with pytest.raises(errors.BudgetExhausted) as limit:
        execute._budgets(runtime, device)
    assert limit.value.reason_details == [{"code": "budget_exhausted", "budget": "rejected_hour"}]


def test_admin_import_grants_for_cisco_are_named_and_local():
    spec = importlib.util.spec_from_file_location("admin_gate_checks", Path(__file__).parent / "support/check_gates.py")
    gates = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gates)

    def errors(path, source):
        return gates._file_import_errors(path, source, frozenset())

    for name, grants in gates.CS_CONNECTORS.items():
        path = gates.CS + name
        takes_role = name in ("adapter/aback.py", "adapter/aprep.py", "adapter/bindings.py",
                              "plan/aread.py", "plan/areq.py")
        assert (not errors(path, "from netops_core.domain import Role")) == takes_role
        for module, members in grants.items():
            for member in members:
                assert not errors(path, f"from {module} import {member}")
            assert errors(path, f"from {module} import unrelated")
        for member in ("ssh", "transport", "http"):
            assert errors(path, f"from netops_core import {member}")
    for name, clause in (("exec_nxos.py", "collections.abc import Callable"), ("ios_cycle.py", "functools import cache")):
        assert errors(gates.CS + "adapter/" + name, "from " + clause)
    for name in ("execute_apply.py", "gate.py", "execute_values.py"):
        for clause in ("netops_core import registry", "netops_core.api import Family"):
            assert errors("src/netops_admin/" + name, "from " + clause)
    for clause in ("collections.abc import Callable", "types import MappingProxyType",
                   "netops_core.api import PluginResources", "netops_core import legacy"):
        assert errors("src/netops_admin/operation_host.py", "from " + clause)
    host = "src/netops_admin/plugin_host.py"
    for clause in ("typing import get_protocol_members", "netops_core.disclosure import secret_syntax_indented",
                   "netops_core.host import CiscoAccess, CiscoAccounts, CiscoConfig, CiscoEndpointNeighbors, "
                   "CiscoEngine, CiscoExecution, CiscoOneshot, CiscoPoe, CiscoProfiles, CiscoSave, CiscoSecrets, CiscoSlots"):
        assert not errors(host, "from " + clause)
        assert errors("src/netops_admin/subpackage/plugin_host.py", "from " + clause)
    path = "src/netops_admin/changeset/model.py"
    assert not errors(path, "from netops_core import registry")
    assert not errors(path, "from netops_core.api import Family")
    assert errors(path, "from netops_core import unrelated")
    for clause in ("netops_core import registry", "netops_core.api import Family", "netops_core.domain import Role"):
        assert errors("src/netops_admin/unrelated.py", "from " + clause)


@pytest.mark.parametrize("os,save,member,syntax", [
    ("exos", "adapter.exos_save", "exos_syntax", "disclosure.secret_syntax_exos"),
    ("fabric_engine", "adapter.fabric_engine_save", "voss", "disclosure.voss"),
])
def test_save_and_capability_share_the_masker(os, save, member, syntax):
    assert plugin_host.XT_SECRET_SYNTAX is plugin_host._xt_bindings().GRAMMAR_LAYERS
    assert plugin_host.XT_SECRET_SYNTAX[os] == syntax
    grammar = plugin_host.plugin_call("secret_syntax", os, service.Grammar())
    assert grammar is plugin_host.xt_layer(syntax)
    assert grammar is getattr(plugin_host.xt_layer(save), member)
    line = "sample placeholder"
    masked = grammar.mask_values(line, ["placeholder"])[0] if os == "exos" else grammar.mask_line(line, ["placeholder"])
    assert "placeholder" not in masked and "sample" in masked


def test_operation_services_are_local_and_optional(monkeypatch):
    from netops_admin import fortinet_execution

    bound = plugin_host.host()
    calls = []

    def missing():
        calls.append("snmp")
        raise ModuleNotFoundError("optional dependency")

    monkeypatch.setattr(fortinet_execution, "snmp_library", missing)
    monkeypatch.setattr(fortinet_execution, "crypto", lambda: calls.append("crypto") or object())
    assert plugin_host.operation_host("execution", "fortios") is bound
    assert plugin_host.operation_host("execution", "exos") is bound
    poe = plugin_host.operation_host("actions.read_fortios_poe", "fortios")
    assert poe.access is not bound.access and poe.access.operation is plugin_host._operation
    assert vars(poe).keys() == vars(bound).keys()
    for name in ("backup", "backup-unseal", "fortios-restore"):
        backup = plugin_host.operation_host(name, "fortios")
        assert vars(backup).keys() - vars(bound).keys() == {"aesgcm", "invalid_tag", "ssh_identity"}
    assert calls == []
    with pytest.raises(ModuleNotFoundError, match="optional dependency"):
        plugin_host.operation_host("execution", "fortiadc")
    certificate = plugin_host.operation_host("certificate-import", "fortiadc")
    assert vars(certificate).keys() - vars(bound).keys() == {"crypto"}
    assert calls == ["snmp", "crypto"]
