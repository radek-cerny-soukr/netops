"""Switch Engine (EXOS) writes through the Admin entry points on recorded transports."""
import ast
from contextlib import nullcontext
import hashlib
import importlib
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

TESTS = Path(__file__).resolve().parents[1]
ADAPTER = "adapter.exec_exos"
ANCHORS = {
    777: "_exos_save_mode(plan)", 787: "if adapter is exec_exos:",
    2625: "saving or request.table", 2639: "adapter.ports", 2661: "isinstance(exc",
    2716: "elif saving", 2834: "exos_services.NAME", 2837: "exos_g44.TABLES",
    2840: "exos_vlan_vr.VR", 2911: "changeset and", 3089: "undo_plan and",
    3159: "exos_g44.STP_BINDING", 3441: "save_operation =", 4593: "exec_exos.SEPARATE_SAVE",
}


# Where each branch is now: the function with the comparison of the adapter key, and the function with the step it guards.
RETURN, PREPARE = "return_extreme.py", "prepare_extreme.py"
BRANCHES = {
    777: ((RETURN, "configures"), ("execute_return.py", "_persist"), "_exos_save_mode(plan)"),
    787: ((RETURN, "configures"), (RETURN, "record_save"), "if configures(plan):"),
    2625: ((PREPARE, "allows_unsaved"), (PREPARE, "allows_unsaved"), "saving or request.table"),
    2639: ((PREPARE, "configures"), ("execute_prepare.py", "_prepared"), "adapter.ports("),
    2661: ((PREPARE, "vlan_read_refusal"), ("execute_prepare.py", "_prepared"), "isinstance(exc, (AccessError"),
    2716: ((PREPARE, "saves"), ("execute_prepare.py", "_prepared"), "elif xt.saves(adapter_key, saving)"),
    2834: ((PREPARE, "plan_options"), (PREPARE, "plan_options"), "exos_services.NAME"),
    2837: ((PREPARE, "plan_options"), (PREPARE, "plan_options"), "exos_g44.TABLES"),
    2840: ((PREPARE, "plan_options"), (PREPARE, "plan_options"), "exos_vlan_vr.VR"),
    2911: ((PREPARE, "check_changeset_ports"), ("execute_prepare.py", "_prepared"), "changeset and not undo"),
    3089: ((PREPARE, "restored_rule"), (PREPARE, "restored_rule"), "undo_plan and"),
    3159: ((PREPARE, "refuse_membership"), (PREPARE, "refuse_membership"), "exos_g44.STP_BINDING"),
    3441: (("apply_extreme.py", "bind_file_plan"), ("execute_apply.py", "_apply"), "if dedicated_save:"),
    4593: (("change_extreme.py", "separate_save_refusal"), ("change_extreme.py", "separate_save_refusal"),
           "exec_exos.SEPARATE_SAVE"),
}


# Frozen branch lines of the original dispatch, before switching to platform and table keys.
ORIGINAL = (
    'if xe_service or (adapter is exec_exos and _exos_save_mode(plan) == EXOS_RUNNING_ONLY):',
    'if adapter is exec_exos:',
    'elif adapter is exec_exos and (saving or request.table in exec_exos.RUNNING_ONLY):',
    'ports = (adapter.ports(access, request.table, request.changes) if adapter is exec_exos',
    'if adapter is exec_exos and request.table == "vlan" and isinstance(exc, (AccessError, OSError, EOFError)):',
    'elif saving and adapter is exec_exos:',
    'if adapter is exec_exos and request.table == exos_services.NAME else {}),',
    'if adapter is exec_exos and request.table in exec_exos.exos_g44.TABLES else {}),',
    'if adapter is exec_exos and request.table == exec_exos.exos.exos_vlan_vr.VR',
    'if changeset and adapter is exec_exos and plan["table"] == "vlan" and plan["op"] == "create" and not undo:',
    'if (undo_plan and adapter is exec_exos and plan["table"] == exos_services.SYSLOG',
    'if adapter is exec_exos and plan["table"] == exec_exos.exos_g44.STP_BINDING:',
    'save_operation = _execute_exos_save if adapter is exec_exos else _execute_save',
    'if adapter is exec_exos and plan["table"] in exec_exos.SEPARATE_SAVE:',
)


@pytest.mark.parametrize("line,anchor", ANCHORS.items())
def test_adapter_selection(line, anchor, adapter_checks):
    from netops_admin import execute

    source, comparisons = adapter_checks
    comparison = comparisons[list(ANCHORS).index(line)]
    assert anchor in source[comparison.lineno - 1]
    assert isinstance(comparison.ops[0], ast.Is)
    key, step, text = BRANCHES[line]
    assert text in ast.unparse(function(*step)) or text in function_text(*step)
    keys = [ast.unparse(node.left) for node in ast.walk(function(*key)) if isinstance(node, ast.Compare)
            and isinstance(node.ops[0], ast.Eq) and getattr(node.comparators[0], "value", None) == "exec_exos"]
    assert len(keys) == 1 and keys[0].startswith("adapter_key")
    assert execute._adapter_key("exos", "ports") == comparison.comparators[0].id
    expected = execute._adapters()["exos"]
    for platform, adapter in execute._adapters().items():
        assert (adapter is expected) is (platform == "exos")


def function_text(name, function):
    """The source of a function of the role (execute_*) or of the adapter layer of the plugin."""
    from netops_admin import execute

    package = Path(execute.__file__).parent if name.startswith("execute_") else (
        TESTS.parent / "src/netops_core/plugins/xt/adapter")
    source = (package / name).read_text(encoding="utf-8")
    return ast.get_source_segment(source, next(
        node for node in ast.parse(source).body if getattr(node, "name", None) == function))


def function(name, function):
    return ast.parse(function_text(name, function))


@pytest.fixture(scope="module")
def adapter_checks():
    assert BRANCHES.keys() == ANCHORS.keys()
    tree = ast.parse("\n".join(re.search(r"adapter is exec_exos\b", line).group() for line in ORIGINAL))
    comparisons = [node for node in ast.walk(tree) if isinstance(node, ast.Compare)]
    assert len(comparisons) == len(ANCHORS)
    return ORIGINAL, comparisons


def test_execution_layer():
    from netops_admin import execute, plugin_host
    from netops_core import api, registry
    exos_poe = plugin_host.xt_layer("plan.exos_poe")

    with pytest.raises(ModuleNotFoundError) as missing:
        importlib.import_module("netops_admin." + "exec_exos")
    assert missing.value.name == "netops_admin." + "exec_exos"
    adapter = plugin_host.xt_layer(ADAPTER)
    assert execute._adapters()["exos"] is execute._adapter("exos") is adapter
    assert exos_poe.exec_exos is registry.layer(api.Family.EXTREME, ADAPTER)
    acl = registry.layer(api.Family.EXTREME, "adapter.exec_exos_acl")
    assert acl.exec_exos is registry.layer(api.Family.EXTREME, ADAPTER)
    assert acl.prechecks is acl.exec_exos.prechecks
    assert acl.ports is acl.exec_exos.ports
    assert plugin_host.xt_layer("adapter.exec_exos_acl").ports(None, plugin_host.xt_layer("plan.exos_acl").POLICY) is None


def recorded(path, table):
    from test_exos_aaa import stored_text, undone
    from test_exos_port_admin_poe import FakeExos, make_runtime, port_request, steps
    from test_exos_service_plans import scenario
    from netops_admin import errors, execute

    if table == "ports":
        device = FakeExos()
        runtime, item = make_runtime(path, device), port_request()
    else:
        device, runtime, item = scenario(path, table)
    before = device.snapshot()
    values = {}
    if table == "snmpv3-user":
        refs = sorted(item.changes[k] for k in ("auth-password-ref", "privacy-password-ref"))
        values = {key: "".join(chr(65 + i + j) for j in range(18)) for i, key in enumerate(refs)}
        device.secret_value = values.__getitem__

    calls = []

    def recording(name, method):
        def call(command, *args, **kwargs):
            calls.append((name, command))
            return method(command, *args, **kwargs)
        return call

    for name in ("query", "check_query", "query_status", "check_query_status", "apply"):
        setattr(device, name, recording(name, getattr(device, name)))
    preview = execute.preview(runtime, "sw", item)
    assert preview["result"] == "ready" and not device.applied_blocks
    with pytest.raises(errors.Rejected) as refused:
        execute.apply(runtime, "sw", item, expected_plan_sha256="0" * 64)
    assert refused.value.reason_codes == ["plan_changed"]
    assert not device.applied_blocks and runtime.store.rejections_since(0) == 1
    record = execute.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed" and device.snapshot() != before
    returned, inverse = undone(runtime, record)
    assert returned["result"] == "confirmed" and device.snapshot() == before
    assert not device.timers and not device.profiles
    assert device.saves == (0 if values else 2)
    audit = [json.loads(row) for row in Path(runtime.config.audit_file).read_text().splitlines()]
    assert audit and any(name.startswith("check_query") for name, _ in calls)
    for value in values.values():
        if not any(value in command for command in device.typed) or value in stored_text(path) or value in json.dumps(
                [preview, record, inverse, returned]):
            raise AssertionError("incorrect secret transport or masking")
    events = [{k: row[k] for k in ("event", "device", "table", "op", "result", "step", "status") if k in row}
              for row in audit]
    trace = [calls, device.applied_blocks, events, runtime.store.rejections_since(0)]
    for plan, result in ((preview, record), (inverse, returned)):
        trace.extend([plan["commands"], plan["predicted"], result["plan"][execute.EXOS_SAVE_MODE],
                      steps(result), result.get("readback")])
    # Only the random six-character change prefixes in timer and profile names vary between replays.
    stable = re.sub(r"netops[0-9a-f]{6}([pt])", r"netops-ID-\1", json.dumps(trace, sort_keys=True, default=str))
    return hashlib.sha256(stable.encode()).hexdigest()


def rejection(path, name):
    from test_exos_port_admin_poe import FakeExos, make_runtime, port_request
    from netops_admin import execute, plugin_host
    exos_poe = plugin_host.xt_layer("plan.exos_poe")

    mode = nullcontext()
    if name in ("endpoint_neighbors", "port_guard"):
        from test_exos_port_guard import Port3Switch, PortWithoutNeighbor, endpoint_request, enforce_mode, poe_runtime
        device = Port3Switch() if name == "endpoint_neighbors" else PortWithoutNeighbor()
        runtime = poe_runtime(path, device)
        item = endpoint_request(exos_poe.BOUNCE)
        if name == "port_guard":
            mode = enforce_mode(path)
        # One-shot actions enter the same execute._apply_counted as execute.apply.
        entry, options = exos_poe, {"action": exos_poe.BOUNCE}
    else:
        entry, options = execute, {}
        if name in ("exos_save", "access"):
            device = FakeExos()
            runtime, item = make_runtime(path, device), port_request()
        else:
            import test_exos_acl as acl
            from netops_admin.request import parse_request
            with pytest.MonkeyPatch.context() as patch:
                device, runtime = acl.runtime_for(patch, path)
                device.files[acl.NAME + ".pol"] = acl.POLICY.encode()
                item = parse_request(json.dumps(acl.attachment()).encode())
                return check_refusal(name, device, runtime, entry, item, options)
    with mode:
        return check_refusal(name, device, runtime, entry, item, options)


def check_refusal(name, device, runtime, entry, item, options):
    from netops_admin import errors
    from netops_core import api

    preview = entry.preview(runtime, "sw", item, **options)
    assert preview["result"] == "ready", preview.get("reason_codes")
    if name == "endpoint_neighbors":
        device.detail = ""
    elif name == "port_guard":
        device.fdb_text = "incomplete"
    elif name == "exos_save":
        device.unsaved = True
    elif name == "access":
        from netops_admin.access import AccessError
        read = device.query

        def fail_fdb(command):
            if command == "show fdb":
                raise AccessError("read failed")
            return read(command)

        device.query = fail_fdb
    elif name == "exec_exos_acl":
        device.truncated = True
    else:
        # Keep the attachment precheck complete and truncate only the independent observation.
        read = device.check_query_status

        def truncate_after_first(command):
            answer = read(command)
            if command == "show access-list":
                device.truncated = True
            return answer

        device.check_query_status = truncate_after_first
        name = "exec_exos_acl"
    seen = set()

    def trace(frame, event, arg):
        module = frame.f_globals.get("__name__", "").split(".")[-1]
        if module not in (name, "execute", "exec_exos"):
            return None
        if event == "exception":
            error = arg[1]
            if name == "access" and isinstance(error, api.AccessError) and module == "exec_exos":
                seen.add((module, "transport"))
            if isinstance(error, errors.Rejected):
                seen.add((module, "role"))
            if isinstance(error, api.Rejected):
                seen.add((module, "plugin"))
        if event == "return" and module == "port_guard" and isinstance(arg, errors.Rejected):
            seen.add((module, "role"))
        return trace

    old = sys.gettrace()
    try:
        sys.settrace(trace)
        with pytest.raises(errors.Rejected) as failed:
            entry.apply(runtime, "sw", item, expected_plan_sha256=preview["plan_sha256"], **options)
    finally:
        sys.settrace(old)
    assert not device.applied_blocks and runtime.store.rejections_since(0) == 1
    assert ("execute", "role") in seen, seen
    if name == "access":
        assert ("exec_exos", "transport") in seen
    elif name in ("exos_save", "exec_exos_acl"):
        assert (name, "plugin") in seen, seen
    else:
        assert (name, "role") in seen, seen
    error = failed.value
    return error.reason_codes, ("exec_exos", "plugin") in seen


if __name__ == "__main__":
    sys.path.insert(0, str(TESTS.parents[1] / "netops-admin/tests"))
    from netops_admin import gate

    gate._FALLBACK["input"] = gate.Input(document={"schema": "netops-security-modes-1", "admin_gate": "warn"})
    function = recorded if sys.argv[1] == "write" else rejection
    print(json.dumps(function(Path(sys.argv[2]), sys.argv[3])))
    sys.exit()


def replay(kind, path, name):
    return json.loads(subprocess.check_output([sys.executable, "-B", __file__, kind, str(path), name], text=True))


@pytest.mark.parametrize("table,expected", [
    ("vlan", "4a083d883dcfeb565cc380106ab85186e6dde7b3717123a67ce046fa709232f0"),
    ("ports", "9ff111a5c0a00943b99c2f5389a7b5eebb1ab08aed38178ddb05756cc42aeab8"),
    ("snmpv3-user", "0ed96037545db90d7425a74e2fcdf235df97e95b19676864b5e43c0f2b575ecc"),
])
def test_recorded_execution(tmp_path, table, expected):
    assert replay("write", tmp_path, table) == expected


def dependencies():
    yield "access"
    yield "endpoint_neighbors"
    yield "port_guard"
    yield "exos_save"
    yield "exec_exos_acl"
    yield "acl_readback"


@pytest.mark.parametrize("name", list(dependencies()))
def test_role_error_at_both_boundaries(tmp_path, name):
    codes, converted = replay("reject", tmp_path, name)
    assert codes == {"access": ["port_usage_unreadable"], "endpoint_neighbors": ["port_lldp_neighbor"], "port_guard": ["port_neighbor_unreadable"],
                     "exec_exos_acl": ["exos_acl_unreadable"], "acl_readback": ["exos_acl_unreadable"],
                     "exos_save": ["unsaved_configuration"]}[name]
    assert converted
