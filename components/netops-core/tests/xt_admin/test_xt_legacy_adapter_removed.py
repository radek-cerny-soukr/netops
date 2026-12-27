"""Switch Engine (exos) and Fabric Engine (fabric_engine) are out of the legacy adapter.

Core legacy, the Helper and the Admin adapter no longer carry Extreme grammars, pair tables or parsers, and the plugin
list has no adapted layers. The Admin request check before a plugin handler (the host service of the native path)
stays and refuses a call without a runtime.

Each role also starts in a clean process and reaches exos and fabric_engine through its registry: the Helper queries,
the Auditor collection and rules over captured snapshots, the Admin offline plan and the preview and apply over the
fake transports and fixtures of the Admin tests. The summary of each role is compared with the digest measured on the
tree before this change (`FROZEN`), so a different result is a failure.
"""

import dataclasses
import hashlib
import inspect
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netops_core import legacy as core_legacy, plugins, registry
from netops_core.api import CapabilityKind as Kind, Family, MissingOperation
from netops_core.domain import Operation, Role
from netops_core.profile_request import Request

HERE = Path(__file__).resolve().parent
COMPONENTS = HERE.parents[2]
SYSTEMS = ("exos", "fabric_engine")
COUNTS = {"helper": {"exos": 120, "fabric_engine": 106}, "auditor": {"exos": 28, "fabric_engine": 25},
          "admin": {"exos": 96, "fabric_engine": 43}}
# The Fabric Engine queries of the Helper added for its diagnostics in 1.0.28; the digest below is without them.
ADDED = {"khi_performance_cpu", "khi_performance_memory", "khi_resource_scaling", "poe_main", "poe_power_measurement",
         "port_errors_all", "sys_info_fan", "sys_info_power"}
# sha256 of the summary of each role (see summary()), measured on the tree before this change.
FROZEN = {
    # Measured again for the strict layer id, which changed with the Fabric Engine command "ip-source-address". With the
    # former id in its two places the summary is the one of the tree before.
    "helper": "8ad9defccd07801bb68856a0ba34767c133fcd15dcb2b0c8f691b4dbe648d33e",
    "auditor": "cebcfbc9a02a9a4154ceb9888db9f3cea75bb166c56e03b92cbc5c7c5d2c8245",
    # The offline plan includes the Admin version and the EXOS-VM profile evidence. The Admin process no longer loads
    # the Auditor (other_roles); the rest of the summary is unchanged.
    "admin": "0d2897325d3a49de6cd1a2bb89de995d26f38e563bc8ab481b4f1c0054d47ece",
}


# Nothing of Extreme in the legacy adapter ----------------------------------------------------------------------------


def test_the_legacy_grammars_name_no_extreme_system():
    from netops_admin import legacy as admin_legacy

    assert not set(SYSTEMS) & set(core_legacy.GRAMMARS)
    assert not set(SYSTEMS) & set(admin_legacy.GRAMMARS)
    assert set(admin_legacy.GRAMMARS) == set(core_legacy.GRAMMARS)


def test_the_plugin_list_has_no_adapted_layers():
    assert not hasattr(plugins, "ADAPTED_LAYERS")
    with pytest.raises(AttributeError):
        plugins.ADAPTED_LAYERS  # noqa: B018
    assert registry.layer(Family.EXTREME, "read.edp").__name__ == "netops_core.plugins.xt.read.edp"


def test_extreme_is_native_and_not_adapted():
    assert Family.EXTREME.adapted is False
    assert Family.EXTREME in registry.native_families()


def test_core_legacy_has_no_pair_special_case_and_the_helper_no_fabric_parser():
    from netops_helper import legacy as helper_legacy

    assert not hasattr(core_legacy, "fabric_engine_adapted")
    assert "pair_tables" not in inspect.signature(core_legacy.admin).parameters
    assert not hasattr(helper_legacy, "ParseFabric")
    # A Fabric Engine profile is native: the legacy map declares nothing for it, paired table or not.
    profile = SimpleNamespace(platform="fabric_engine", table="smlt", ops=("update",), undo_ops=("restore",))
    assert core_legacy.admin([profile], zoneflex_tables=()) == {}


# The request check of the native path: a call without a runtime is refused (L-3) --------------------------------------


def request(device, table, op, key):
    return Request(device, table, op, key, {"name": "example"}, "approved change", "operator request", "req-example")


@pytest.mark.parametrize("kind", ["Preview", "Apply", "Pair"])
def test_a_request_without_a_runtime_is_refused_before_the_plugin(kind, monkeypatch):
    from netops_admin import legacy as admin_legacy, plugin_host

    if kind == "Pair":
        operation = Operation(Role.ADMIN, "fabric_engine", "pair:virtual-ist:create")
        capability = Kind.STEP_ADAPTER
        call = admin_legacy.Pair((request("left", "virtual-ist", "create", "global"),
                                  request("right", "virtual-ist", "create", "global")))
        target = "left"
    else:
        operation = Operation(Role.ADMIN, "exos", "vlan:create")
        capability = Kind.PROFILE
        call = getattr(admin_legacy, kind)(request("sw", "vlan", "create", "guest"))
        target = "sw"
    assert call.runtime is None
    with pytest.raises(MissingOperation) as refused:
        admin_legacy.checked_request(operation, capability, target, None, call)
    assert refused.value.operation == operation
    # Exercise the actual dispatch path as well. A rejected request must not even need a host.
    monkeypatch.setattr(plugin_host, "operation_host", lambda *_: pytest.fail("unexpected host lookup"))
    with pytest.raises(MissingOperation) as refused:
        plugin_host.plugin_call(operation.name, operation.os, call, target=target)
    assert refused.value.operation == operation
    # The same call with a runtime that knows the devices passes the check: the missing runtime caused the refusal.
    devices = {name: SimpleNamespace(platform=operation.os) for name in ("sw", "left", "right")}
    runtime = SimpleNamespace(config=SimpleNamespace(devices=devices))
    assert admin_legacy.checked_request(operation, capability, target, runtime, call).runtime is runtime
    with_runtime = dataclasses.replace(call, runtime=runtime)
    assert admin_legacy.checked_request(operation, capability, target, None, with_runtime).runtime is runtime


# Each role reaches exos and fabric_engine through its registry, with the result measured before this change ----------


@pytest.fixture(scope="module")
def summaries(tmp_path_factory):
    root = tmp_path_factory.mktemp("roles")
    result = {}
    for role in FROZEN:
        output = subprocess.check_output([sys.executable, "-B", __file__, role, str(root / role)], text=True,
                                         timeout=300)
        result[role] = json.loads(output.strip().splitlines()[-1])
    return result


@pytest.mark.parametrize("role", list(FROZEN))
def test_each_role_reaches_extreme_through_the_registry_as_before(summaries, role):
    summary = summaries[role]
    assert summary["counts"] == COUNTS[role]
    assert summary["adapted"] is False
    if role == "helper":
        rows = summary["rows"]["fabric_engine"]
        summary = {**summary, "counts": {**COUNTS[role], "fabric_engine": COUNTS[role]["fabric_engine"] - len(ADDED)},
                   "rows": {**summary["rows"], "fabric_engine": [row for row in rows if row[0] not in ADDED]}}
        assert {row[0] for row in rows} >= ADDED
    assert digest(summary) == FROZEN[role]


def digest(summary):
    return hashlib.sha256(json.dumps(summary, sort_keys=True).encode()).hexdigest()


# The clean process ----------------------------------------------------------------------------------------------------


def plain(value):
    """Plain JSON data of a role result (dataclasses, mappings and sequences), never an object address."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: plain(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return hashlib.sha256(value).hexdigest()
    return type(value).__name__


def pinned(view, operation, call):
    from contextlib import nullcontext

    from netops_core.api import PluginResources

    with view.pin(operation, nullcontext(PluginResources("target"))) as run:
        return run(call)


def counts(view):
    return {os: sum(1 for op in view.operations if op.os == os) for os in SYSTEMS}


def helper_summary(_root):
    from netops_helper import legacy
    from netops_helper.query_catalog import READ_QUERIES

    view = legacy.build_registry()
    rows = {}
    for os in SYSTEMS:
        profile = view.systems[os].role_keys.helper
        rows[os] = []
        for operation, (cap,) in view.operations.items():
            if operation.os != os:
                continue
            if cap.kind is Kind.QUERY:
                entry = pinned(view, operation, None)
                rows[os].append([operation.name, cap.kind.value, list(cap.slots),
                                 entry is READ_QUERIES[profile][operation.name],
                                 plain(pinned(view, operation, legacy.Slots()))])
            else:
                text = "unclassified text"
                projection = pinned(view, operation, legacy.Disclosure("unknown", text))
                rows[os].append([operation.name, cap.kind.value, plain(projection), text in repr(projection)])
    return view, rows


AUDITOR_FIXTURES = COMPONENTS / "netops-auditor" / "tests" / "fixtures"
SNAPSHOTS = {"exos": ("exos", AUDITOR_FIXTURES / "exos-switch-engine" / "5320-48T-8XE__show-configuration.conf"),
             "fabric_engine": ("fabric-engine", AUDITOR_FIXTURES / "fabric-engine" / "running-verbose-4220-fe9330.conf")}


def auditor_summary(_root):
    from netops_auditor import collect, engine, legacy
    from netops_auditor.platforms import PLATFORMS

    view = legacy.start()
    rows = {}
    for os, (key, path) in SNAPSHOTS.items():
        snapshot, _event = collect.collect_file("device", key, str(path), "default")
        tree = PLATFORMS[key].parser.parse(snapshot.text)
        findings, states = engine.evaluate(tree, "tenant", "device", engine.load_catalog(key))
        rows[os] = {"snapshot": [snapshot.platform, snapshot.channel, snapshot.sha256, snapshot.size_bytes],
                    "findings": sorted([finding.rule_id, finding.line, finding.fingerprint()] for finding in findings),
                    "states": plain(states),
                    "operations": sorted([op.name, view.select(op).kind.value] for op in view.operations
                                         if op.os == os)}
    return view, rows


# The safeguard of a Switch Engine apply has a random name (netops<6 hex digits>p or t); the rest is compared as is.
SAFEGUARD = re.compile(r"\bnetops[0-9a-f]{6}([pt])\b")


def without_safeguard_name(value):
    if isinstance(value, str):
        return SAFEGUARD.sub(r"netops<safeguard>\1", value)
    if isinstance(value, (list, tuple)):
        return [without_safeguard_name(item) for item in value]
    return plain(value)


PREVIEW_FIELDS = ("result", "table", "op", "key", "platform", "device", "commands", "reason_codes")


def preview_fields(answer):
    return {name: plain(answer[name]) for name in PREVIEW_FIELDS if name in answer}


def admin_summary(root):
    sys.path.insert(0, str(COMPONENTS / "netops-admin" / "tests"))
    from netops.bootstrap import provide_admin_configuration

    provide_admin_configuration()
    import test_fabric_engine_pair as fe_pair
    import test_plan_required_every_table as every_table
    from conftest import FIXTURES, WARN_MODES, request_bytes
    from netops_admin import approval, gate, legacy, plugin_host
    from netops_admin.errors import Rejected
    from netops_admin.request import parse_request

    def call(name, os, item, target, runtime):
        try:
            return plain(plugin_host.plugin_call(name, os, item, target=target, runtime=runtime))
        except Rejected as error:
            return ["Rejected", plain(error.reason_codes)]

    rows = {}
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(gate._FALLBACK, "input", gate.Input(document=dict(WARN_MODES)))
        patch.setattr(approval, "DEFAULT", approval.OFF)
        view = legacy.registry()
        assert plugin_host.registry().select(Operation(Role.ADMIN, "exos", "vlan:create")).handler \
            is view.select(Operation(Role.ADMIN, "exos", "vlan:create")).handler

        # Offline plans from the captured snapshots of the Admin tests.
        vlan = parse_request(request_bytes(table="vlan", key="guest", changes={"tag": 3000}))
        options = {"firmware": "33.7.1.6", "protected": {"vlan": ["Default"]}, "ports": None, "vdom": None}
        exos_plan = call("vlan:create", "exos", legacy.Plan((FIXTURES / "exos_33_7_1.conf").read_bytes(), vlan,
                                                            options), "offline", None)

        # Preview, refused apply without the plan hash and apply over the fake Switch Engine transport.
        device, runtime, name, item = every_table.CASES["exos-vlan"](root / "exos", patch)
        operation = f"{item.table}:{item.op}"
        preview = plugin_host.plugin_call(operation, "exos", legacy.Preview(item), target=name, runtime=runtime)
        refused = call(operation, "exos", legacy.Apply(item), name, runtime)
        record = plugin_host.plugin_call(operation, "exos", legacy.Apply(item, preview["plan_sha256"]), target=name,
                                         runtime=runtime)
        rows["exos"] = {"plan": exos_plan, "preview": preview_fields(preview), "refused": refused,
                        "applied": record["result"], "blocks": without_safeguard_name(device.applied_blocks)}

        # The Fabric Engine pair over the fake transports of both peers.
        lab, runtime, body, peers = fe_pair.mcp_pair_lab(root / "fabric_engine", patch)
        requests = plugin_host.xt_layer("plan.fabric_engine_pair").requests(**body)
        operation = "pair:virtual-ist:create"
        preview = plugin_host.plugin_call(operation, "fabric_engine", legacy.Pair(requests), target=peers[0],
                                          runtime=runtime)
        refused = call(operation, "fabric_engine", legacy.Pair(requests, apply=True,
                                                               expected_plan_sha256="0" * 64), peers[0], runtime)
        record = plugin_host.plugin_call(operation, "fabric_engine", legacy.Pair(
            requests, apply=True, expected_plan_sha256=preview["plan_sha256"]), target=peers[0], runtime=runtime)
        rows["fabric_engine"] = {"preview": preview_fields(preview), "refused": refused, "applied": record["result"],
                                 "writes": plain(lab.writes), "sides": plain(lab.sides)}
    return view, rows


def summary(role, root):
    """Start one role in this process and reach exos and fabric_engine through its registry."""
    for os in SYSTEMS:
        (root / os).mkdir(parents=True, exist_ok=True)
    view, rows = {"helper": helper_summary, "auditor": auditor_summary, "admin": admin_summary}[role](root)
    return {"role": role, "counts": counts(view), "adapted": Family.EXTREME.adapted,
            "other_roles": sorted({name.split(".")[0] for name in sys.modules
                                   if name.split(".")[0] in ("netops_helper", "netops_auditor", "netops_admin")}
                                  - {"netops_" + role}),
            "rows": rows}


if __name__ == "__main__":
    print(json.dumps(summary(sys.argv[1], Path(sys.argv[2])), sort_keys=True))
