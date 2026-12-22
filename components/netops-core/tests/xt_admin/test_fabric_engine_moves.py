"""Fabric Engine (VOSS) plans and enrollment through the Admin execution path."""

from dataclasses import replace
from importlib import import_module
import json
import sys

import pytest


@pytest.fixture
def replay(tmp_path, monkeypatch):
    from test_fabric_engine_adapter import start_replay

    return start_replay(tmp_path, monkeypatch)


@pytest.mark.parametrize("suffix", ["accounts", "admin", "enrollment", "fabric"])
def test_layer(suffix):
    from netops_admin import plugin_host

    name = "fabric_engine_" + suffix
    with pytest.raises(ModuleNotFoundError) as missing:
        import_module("netops_admin." + name)
    assert missing.value.name == "netops_admin." + name
    layer = plugin_host.xt_layer("plan." + name)
    assert layer.__name__ == "netops_core.plugins.xt.plan." + name


@pytest.mark.parametrize("table", ["local-account", "snmpv3-user"])
def test_create_and_remove(replay, monkeypatch, table):
    from netops_admin import engine, enrollment, errors, execute, plugin_host

    sample, runtime, wire, _ = replay
    device = runtime.config.devices["example"]
    wire.running = wire.startup
    if table == "local-account":
        key, changes = sample.ACCOUNT, {"role": "ro"}
        query = sample.fe.account_query(key)
        wire.profile_reads["show boot config flags"] = sample.fixture("boot-flags")
        present = (sample.PROFILE_FIXTURES / "account-present.txt").read_bytes().replace(b"example-reader", key.encode())
        absent = b"Username does not exist.\n"
        commands = [f"username add {key} level ro enable", f"no username {key}"]
        fields = ["ACCOUNT"]
    else:
        key, changes = "exampleusm", {"security-level": "authPriv"}
        query = sample.SNMP_USER_QUERY
        present = (sample.PROFILE_FIXTURES / "snmp-users.txt").read_bytes()
        absent = b"\n".join(row for row in present.split(b"\n") if not row.startswith(key.encode()))
        absent = absent.replace(b"2 out of 2", b"1 out of 1")
        commands = [f"snmp-server user {key} sha aes", f"no snmp-server user {key}"]
        fields = ["SNMP_AUTH", "SNMP_PRIV"]
    for field in fields:
        monkeypatch.setenv(f"NETOPS_FABRIC_ENGINE_{field}_PASSWORD", "-".join(("Replay", field, str(37))))
    wire.profile_reads[query] = absent
    writes = []

    def configure(command, *, undo, credentials, confirmation):
        writes.append(command)
        wire.account_present = not undo
        wire.profile_reads[query] = absent if undo else present
        return sample.fabric_engine_ssh.Result(0, b"", "", "t0", "t1", prompt=sample.PRIVILEGED)

    wire.configure_account = configure
    result = enrollment.run(runtime, "example", None, fabric_engine=True)
    assert (result["result"], result["enrollment"]) == ("confirmed", "valid")
    request = sample.parse_request(json.dumps(dict(sample.vlan_body(), table=table, key=key, changes=changes)).encode())
    with pytest.raises(errors.Rejected) as offline:
        engine.build_plan(device.platform, wire.running, request, device.firmware)
    assert offline.value.reasons == ["unknown platform 'fabric_engine'"]
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker)
        assert runtime.store.enrollment("example") == {"protocol": "netops-fabric-engine-enrollment/1",
                                                       "binding": proof.binding}
        configs = plugin_host.xt_layer("adapter.fabric_engine_save").snapshot(writer)
        change = engine.fabric_engine_plan(device, request, proof, configs, writer, checker)
    preview = execute.preview(runtime, "example", request)
    assert preview["result"] == "ready" and preview["plan_sha256"] == change.plan_sha256
    assert preview["plan"]["safeguard"] == "explicit-inverse"
    assert preview["plan"]["commands"] == commands[:1] and preview["plan"]["inverse"] == commands[1:]
    applied = execute.apply(runtime, "example", request, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed" and wire.profile_reads[query] == present
    reason = "Remove the test principal"
    inverse = execute.preview_undo(runtime, applied["change_id"], reason, issue=True)
    undone = execute.undo(runtime, applied["change_id"], reason, inverse["plan_sha256"])
    assert undone["result"] == "confirmed" and wire.profile_reads[query] == absent
    assert writes == commands and wire.running == wire.startup and not wire.armed


def test_service_refusal(replay, monkeypatch):
    from netops_admin import enrollment, errors, execute
    from netops_core import api, registry

    sample, runtime, wire, _ = replay
    services = registry.layer(api.Family.EXTREME, "plan.fabric_engine_services")
    key = "192.0.2.10"
    device = runtime.config.devices["example"]
    runtime.config.devices["example"] = replace(device, fabric_engine_isolated=(("ntp-server", key),))
    wire.running = wire.startup
    enrollment.run(runtime, "example", None, fabric_engine=True)
    # NTP is catalog-only. Exercise the real validation on the second render, inside _rows.
    monkeypatch.setitem(services.ADMIN_LIVE_OPERATIONS, "ntp-server", ("create",))
    create = services.ntp_create
    calls = []

    def render(address, enabled):
        calls.append(address)
        return create(address, enabled if len(calls) == 1 else "invalid")

    monkeypatch.setattr(services, "ntp_create", render)
    body = dict(sample.vlan_body(), table="ntp-server", key=key, changes={"enabled": "yes"})
    request = sample.parse_request(json.dumps(body).encode())
    handled = {}

    def trace(frame, event, arg):
        if event == "line" and frame.f_code.co_name in ("admin_plan", "preview") and sys.exception() is not None:
            handled[frame.f_code.co_name] = sys.exception()
        return trace

    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        with pytest.raises(errors.Rejected) as refused:
            execute.preview(runtime, "example", request)
    finally:
        sys.settrace(previous)
    assert calls == [key, key] and not wire.writes
    assert isinstance(handled["admin_plan"], services.Refused)
    assert handled["admin_plan"].code == "invalid_value"
    assert handled["preview"] is refused.value and refused.value.reason_codes == ["invalid_value"]
    assert isinstance(refused.value.__cause__, api.Rejected)
