from dataclasses import replace

import pytest

from netops_admin import plugin_host
from netops_admin import engine, execute, oneshot, readiness
from netops_admin.errors import Rejected
from test_fortios_oneshot import Interrupted, Switch, apply, prepare, runtime_for


def test_recover_blocks_unrestored_port_and_requires_readback(tmp_path, monkeypatch):
    switch = Switch("fg60")
    runtime = runtime_for(tmp_path, switch)
    request, preview = prepare(runtime, switch, "port-bounce")
    journal = execute._step

    def interrupt(runtime, record, name, detail=None):
        journal(runtime, record, name, detail)
        if name == "off_sent":
            raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(execute, "_step", interrupt)
        with pytest.raises(Interrupted):
            apply(runtime, "port-bounce", request, preview)
    before = list(switch.applied_blocks)
    result, = execute.recover(runtime, "lab")
    assert result["result"] == "unknown"
    assert runtime.store.blocked("lab")["change_id"] == result["change_id"]
    assert switch.applied_blocks == before
    with pytest.raises(Rejected):
        execute.preview_unblock(runtime, "lab")


def test_no_model_based_qualification_code_remains():
    """The model of the device no longer selects a qualification; the helpers that read it are gone."""
    import inspect
    from netops_core.plugins.cs.adapter import exec_ios, exec_nxos
    exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    from netops_admin.fortinet_execution import exec_fortios

    for name in ("live_verified", "observed_model", "USE_SNAPSHOT_MODEL", "MODEL_MISMATCH"):
        assert not hasattr(oneshot, name), name
    for adapter in (exec_exos, exec_fortios, exec_ios, exec_junos, exec_nxos):
        assert not hasattr(adapter, "action_model"), adapter.__name__
    assert "live_model" not in inspect.signature(engine.build_plan).parameters
    assert "model" not in inspect.signature(readiness._operations).parameters
    assert "model" not in inspect.signature(readiness._result).parameters
    assert not hasattr(engine, "firmware_prechecks")


@pytest.mark.parametrize("stop", ("before", "on", "after"))
def test_real_device_access_classifies_the_mutation_boundary(stop):
    from netops_admin.access import AccessError
    from test_access import Shell, device_access
    eos_cycle = oneshot.action_adapter("eos")
    exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

    commands = ["configure terminal", "interface Ethernet12", "shutdown", "end"]
    responses = [b"switch# ", b"configure terminal\r\nswitch(config)# ",
                 b"interface Ethernet12\r\nswitch(config-if-Et12)# ",
                 b"shutdown\r\nswitch(config-if-Et12)# "]
    if stop == "before":
        responses = responses[:2]
    elif stop == "on":
        responses = responses[:3]
    shell = Shell(responses)
    access = device_access(shell)
    access.device.platform = "eos"
    original_guard = lambda: True
    access.line_guard = original_guard
    with pytest.raises(oneshot.NotSent if stop == "before" else AccessError):
        eos_cycle.ONESHOT_DRIVER.oneshot_send(access, commands, exec_eos.prompt_spec("switch"))
    assert shell.sent == commands[:{"before": 2, "on": 3, "after": 4}[stop]]
    assert access.line_guard is original_guard


def test_doctor_lists_the_action_alike_for_every_model_and_build():
    for firmware in ("4.36.1F", "4.36.2F"):
        assert readiness._operations("eos", firmware)["port-bounce"] == "port-bounce (one-shot, without a safeguard)"


def test_preview_shows_no_qualification_even_with_fortigate_model_evidence(tmp_path, monkeypatch):
    from netops_admin import plugin_host
    from netops_core.plugins.ft.plan import fortios

    switch = Switch("fg80-spare")
    runtime = runtime_for(tmp_path, switch)
    device = runtime.config.devices["lab"]
    base = engine.find_profile
    model = fortios.load(switch.snapshot(), device.firmware, requests=plugin_host.host().request).model
    assert model

    def profiles(platform, table, firmware):
        profile = base(platform, table, firmware)
        if profile.action == "port-bounce":
            entry = type("Evidence", (), {"platform": model, "version": firmware, "operations": ("apply",)})()
            return replace(profile, measured_evidence=(entry,))
        return profile

    monkeypatch.setattr(engine, "find_profile", profiles)
    monkeypatch.setattr(plugin_host.host().profiles, "find_profile", plugin_host._service(profiles))
    _, preview = prepare(runtime, switch, "port-bounce")
    assert not any("verification" in check or "automated tests" in check for check in preview["prechecks"])
