"""Fabric Engine (VOSS) L2 and L3 plans through Admin and the ACLI replay."""

from dataclasses import replace
from importlib import import_module
import json
from pathlib import Path
import runpy

import pytest


@pytest.mark.parametrize("level", [2, 3])
def test_planners_leave_admin(level):
    name = f"netops_admin.fabric_engine_l{level}"
    with pytest.raises(ModuleNotFoundError) as missing:
        import_module(name)
    assert missing.value.name == name


def test_planner_bindings():
    from netops_admin import plugin_host, profiles
    from netops_core import api, registry

    l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
    l3 = plugin_host.xt_layer("plan.fabric_engine_l3")
    assert profiles.fabric_engine_domain("vlan") is l2
    assert profiles.fabric_engine_domain("ip-interface") is l3
    for level, domain in ((2, l2), (3, l3)):
        name = f"plan.fabric_engine_l{level}"
        module = registry.layer(api.Family.EXTREME, name)
        assert module.__name__ == "netops_core.plugins.xt." + name
        assert domain.Plan is module.Plan is l2.Plan
        assert domain.ADMIN_PROFILES is module.ADMIN_PROFILES


@pytest.mark.parametrize("table, commands, inverse", [
    ("vlan", ('vlan create 3993 name "Example" type port-mstprstp 0',), ("vlan delete 3993",)),
    ("ip-interface", ("interface vlan 3993", "ip address 198.51.100.1 255.255.255.0 1", "exit"),
     ("interface vlan 3993", "no ip address 198.51.100.1", "exit")),
])
def test_plan_and_independent_readback(table, commands, inverse):
    from netops_admin import engine, enrollment, plugin_host, profiles
    from netops_admin.errors import Rejected
    from netops_admin.request import parse_request

    admin = plugin_host.xt_layer("plan.fabric_engine_admin")
    save = plugin_host.xt_layer("adapter.fabric_engine_save")

    replay = runpy.run_path(str(Path(__file__).with_name("test_xt_profile_fingerprints.py")))
    samples = runpy.run_path(str(Path(__file__).with_name("test_xt_fabric_engine_profiles.py")))
    fixtures = runpy.run_path(str(samples["ADMIN_TESTS"] / "test_fabric_engine_profiles.py"))
    _, key, op, changes, rows = next(case for case in samples["cases"](fixtures) if case[0] == table)
    request = parse_request(json.dumps(dict(table=table, key=key, op=op, changes=changes,
                                            reason="Profile replay", user_request="Preview the isolated edit",
                                            request_id="profile-example", endpoint_impact=key)).encode())
    device, wire = replay["fabric_replay"]()
    isolated = fixtures["PROTECTION"].isolated | {(table, key)}
    device = replace(device, fabric_engine_isolated=tuple(sorted(isolated)))
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(None, device, writer, checker, enrolled=False)
        wire.running = wire.startup = "\n".join(["config terminal", *rows, "end", ""]).encode()
        before = save.snapshot(writer)
        # The generic offline API does not dispatch guarded Fabric Engine changes.
        with pytest.raises(Rejected) as offline:
            engine.build_plan(device.platform, wire.running, request, device.firmware)
        assert offline.value.reasons == ["unknown platform 'fabric_engine'"]

        domain = profiles.fabric_engine_domain(table)
        args = device, request, proof, before, writer, checker
        if table == "vlan":
            change = engine.fabric_engine_plan(*args)
            assert change.commands == commands
            plan = change.domain_plan
            assert not admin.admin_verify(checker, wire.running, change, access=wire, secrets=None)
            assert admin.admin_verify(checker, change.predicted_text, change, access=wire, secrets=None)
        else:
            # L3 has a catalog renderer but no enabled live operations.
            with pytest.raises(Rejected) as refused:
                engine.fabric_engine_plan(*args)
            assert refused.value.reason_codes == ["fabric_engine_profile_unverified"]
            assert refused.value.reasons == ["Fabric Engine profile prerequisites could not be verified"]
            plan = domain.plan(before.running, table, key, op, changes,
                               protection=admin._protection(device, before.running, writer, checker))

        assert (plan.commands, plan.inverse) == (commands, inverse)
        assert plan.readback_command == "show running-config | no-more"
        with pytest.raises(Rejected) as offline_verify:
            engine.verify(plan, wire.running)
        assert offline_verify.value.reasons == ["plan is not a netops-admin-plan/1 document"]
        wire.running = "\n".join(["config terminal", *rows, *fixtures["ROWS"][table], "end", ""]).encode()
        current = save.snapshot(checker).running
        l2 = profiles.fabric_engine_domain("vlan")
        assert l2.verify(domain.snapshot, current, plan)
        assert not l2.verify(domain.snapshot, before.running, plan)
        assert l2.verify(domain.snapshot, before.running, plan, undo=True)
        assert not wire.writes
