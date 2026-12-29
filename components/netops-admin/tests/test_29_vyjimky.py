"""Admin failure scenarios for the native EOS and Junos families."""

import pytest

from netops_admin import access, errors, execute
from netops_core import registry
from netops_core.domain import Role
from test_junos_aaa_maintenance import NAME, apply, arguments, maintenance, served


def reboot():
    return arguments(maintenance.TABLE, "reboot", maintenance.TABLE)


def notifications(runtime):
    delivered = []

    def notify(document):
        delivered.append(document["result"])
        return "sent"

    runtime.notifier = notify
    return delivered


def assert_unknown(runtime, change_id, delivered):
    record = runtime.store.operation(change_id)
    assert record["status"] == "finished"
    assert record["result"] == "unknown"
    assert record["reason_codes"] == [maintenance.UNVERIFIED]
    assert record["notification"] == "sent" and delivered == ["unknown"]
    assert record["device_blocked"] and runtime.store.blocked(NAME)["change_id"] == change_id
    assert not runtime.store.running(NAME)


@pytest.mark.parametrize("failure", [access.AccessError("offline"), access.SSHConnectionRefused(), TimeoutError()])
def test_dispatch_and_readback_both_fail(served, monkeypatch, failure):
    device, runtime = served
    delivered = notifications(runtime)
    device.prompt = False
    send = device.apply

    def offline(command):
        raise failure

    def disconnect(steps, spec):
        if steps[0][0] == "ask":
            monkeypatch.setattr(device, "query", offline)
        return send(steps, spec)

    monkeypatch.setattr(device, "apply", disconnect)
    result = apply(reboot(), expected="unknown")
    assert device.sent == 0
    assert "change_start" in result["steps"]
    assert_unknown(runtime, result["change_id"], delivered)


@pytest.mark.parametrize("path", ["status", "recover"])
@pytest.mark.parametrize("failure", [access.AccessError("offline"), access.SSHConnectionRefused(),
                                     TimeoutError(), errors.Rejected(["unavailable"])])
def test_open_fails_inside_reboot_window(served, monkeypatch, path, failure):
    device, runtime = served
    delivered = notifications(runtime)
    change_id = apply(reboot(), expected="restarting")["change_id"]
    started = runtime.store.operation(change_id)
    clock = [started["requested_at"] + 1]

    def read():
        if path == "status":
            return execute.status_record(runtime, runtime.store.operation(change_id))
        record, = execute.recover(runtime, NAME)
        return record

    def unavailable(target):
        clock[0] += delay
        raise failure

    monkeypatch.setattr(execute.time, "time", lambda: clock[0])
    monkeypatch.setattr(runtime, "access_factory", unavailable)
    delay = 0
    assert read()["status"] == "running"
    assert not delivered and not runtime.store.blocked(NAME)
    # The second attempt starts in the window but the factory fails after it closes.
    delay = started["plan"].get(maintenance.WINDOW, maintenance.RETURN_SECONDS)
    assert read()["status"] == "finished"
    assert_unknown(runtime, change_id, delivered)
    assert device.sent == 1


def cycle_case(tmp_path, platform):
    from netops_admin import plugin_host

    if platform == "junos":
        from fake_junos import FakeJunos
        from test_junos import make_runtime

        name, port, device = NAME, "ge-0/0/9", FakeJunos()
    else:
        from fake_eos import FakeEos
        from test_eos import make_runtime

        name, port, device = "lab-ceos", "Ethernet12", FakeEos()
    runtime = make_runtime(tmp_path, device, simulate_unmeasured_profiles=True)
    cycle = plugin_host.family_layer(platform, f"adapter.{platform}_cycle")
    request = cycle.request(cycle.BOUNCE, name, port, "test cycle", "bounce port", "test-bounce-001",
                            endpoint_impact=port)
    return cycle, runtime, device, name, request


def test_busy_junos_preview_counts_as_rejection(tmp_path):
    cycle, runtime, _, name, request = cycle_case(tmp_path, "junos")
    before = runtime.store.rejections_since(0)
    with runtime.store.lock(name), pytest.raises(errors.DeviceBusy):
        cycle.preview(runtime, name, cycle.BOUNCE, request)
    assert runtime.store.rejections_since(0) == before + 1


@pytest.mark.parametrize("platform", ["eos", "junos"])
@pytest.mark.parametrize("source", ["accounts", "snapshot", "ssh", "ssh_refusal",
                                    "plugin_accounts", "plugin_snapshot", "plugin_ssh_refusal"])
def test_timed_cycle_postcheck(tmp_path, monkeypatch, platform, source):
    from netops_admin import oneshot

    cycle, runtime, device, name, request = cycle_case(tmp_path, platform)
    monkeypatch.setattr(oneshot, "action_adapter", lambda platform: None)
    preview = cycle.preview(runtime, name, cycle.BOUNCE, request)
    assert preview["result"] == "ready" and not preview.get("oneshot")
    delivered = notifications(runtime)
    adapter = execute._adapters()[platform]
    owner, member = (adapter, "accounts_check") if source == "accounts" else (device, "snapshot")
    refusal, kind = errors.Rejected, source
    if source.startswith("plugin_"):
        # The class the plugin itself raises, for the accounts from the plugin's own function below the adapter.
        kind = source.removeprefix("plugin_")
        layer = registry.layer(registry.role_family(platform, Role.ADMIN), f"adapter.exec_{platform}")
        refusal = layer.Rejected
        assert refusal is not errors.Rejected
        if kind == "accounts":
            owner, member = layer, "accounts_check"
    original = getattr(owner, member)
    injected = []

    def fail_once(*args, **kwargs):
        running = runtime.store.running(name)
        if not injected and running and any(s["step"] == "change_applied" for s in running[0]["steps"]):
            injected.append(source)
            if source == "ssh":
                raise access.SSHConnectionRefused()
            if kind == "ssh_refusal":
                raise refusal(["connection refused"], reason_codes=["ssh_connection_refused"],
                              reason_details=[{"code": "ssh_connection_refused"}])
            raise refusal(["unreadable accounts"])
        return original(*args, **kwargs)

    monkeypatch.setattr(owner, member, fail_once)
    result = cycle.apply(runtime, name, cycle.BOUNCE, request, expected_plan_sha256=preview["plan_sha256"])
    assert injected == [source]
    record = runtime.store.operation(result["change_id"])
    assert record["status"] == "finished" and record["result"] == "reverted"
    assert record["notification"] == "sent" and delivered == ["reverted"]
    if source == "ssh":
        assert record["reason_codes"] == ["ssh_connection_refused"]
        assert record["reason"] == "postcheck unavailable"
        assert not runtime.store.blocked(name)
    else:
        assert record["reason"] == "administrator table"
        assert record["device_blocked"] and runtime.store.blocked(name)
        if kind == "ssh_refusal":
            assert record["reason_codes"] == ["ssh_connection_refused"]
            assert record["reason_details"] == [{"code": "ssh_connection_refused"}]


def test_snmp_preflight_retains_tag_key_refusal(tmp_path, monkeypatch):
    import test_eos_management_identity as eos
    from netops_admin import mcp_server

    device = eos.ManagementDevice()
    runtime = eos.make_runtime(tmp_path, device)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    args = eos.request(eos.snmp.TABLE, "sample-user", "create", {
        "group": "sample-group", "auth-pwd-ref": eos.AUTH, "priv-pwd-ref": eos.PRIV,
    })
    preview = eos.call("admin_preview", args)
    assert preview["result"] == "ready"
    original = runtime.store.secret_tag_key

    def unreadable():
        if runtime.store.running(args["device"]):
            raise errors.StateUnreadable(["tag key unavailable"])
        return original()

    monkeypatch.setattr(runtime.store, "secret_tag_key", unreadable)
    result = eos.call("admin_apply", dict(args, expected_plan_sha256=preview["plan_sha256"]))
    assert result["result"] == "rejected" and result["reason_codes"] == ["state_unreadable"]
    record = runtime.store.operation(result["change_id"])
    assert record["status"] == "finished" and not runtime.store.blocked(args["device"])
    assert not any(step["step"] == "change_start" for step in record["steps"])
