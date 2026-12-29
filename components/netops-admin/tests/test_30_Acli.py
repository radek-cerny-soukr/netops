"""Admin dispatch with the registered Cisco layer."""

import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core import api, registry
from netops_core.api import Family
from netops_core.domain import Role
from netops_core.host import current_host, on_role_side


def test_isolated_layer():
    script = """
import sys
from netops_core import plugins, registry
from netops_core.api import Family

layer = registry.layer(Family.CISCO, "adapter.acli")
names = (
    "changeset_model__check_trunk_addition", "changeset_model__eligibility", "cli__CYCLE_FAMILIES",
    "cli___main", "cli___operate", "live_admin_builds__BUILDS", "mcp_server__CHANGESET_PREVIEW_DESCRIPTION",
    "mcp_server__CYCLE_FAMILIES", "mcp_server__INSTRUCTIONS", "mcp_server___cycle", "mcp_server__admin_apply",
    "mcp_server__admin_preview", "mcp_server__summary",
)
assert set(names) <= vars(layer).keys()
assert registry._package(Family.CISCO).FAMILY is Family.CISCO
assert not plugins._ROLES and not {"PLUGINS", "PACKAGES"}.intersection(vars(plugins))
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
root = "netops_core.plugins.cs"
assert {n for n in sys.modules if n.startswith("netops_core.plugins.")} == {
    root, root + ".adapter", root + ".adapter.acli"}
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


def test_lazy_families_and_static_data():
    script = """
from netops_core import registry
from netops_core.api import Family
cs = registry.layer(Family.CISCO, "adapter.acli")
seen = []
family = object()
cs.cli__CYCLE_FAMILIES = lambda: seen.append("cli") or family
cs.mcp_server__CYCLE_FAMILIES = lambda: seen.append("mcp") or family
from netops_admin import cli, mcp_server, live_admin_builds
assert not seen
for module in (cli, mcp_server):
    assert module.CYCLE_FAMILIES == (module.family_eos_cli, module.cli_fortinet, module.family_junos_cli, family)
    assert module.CYCLE_FAMILIES is module.CYCLE_FAMILIES
assert seen == ["cli", "mcp"]
assert list(live_admin_builds.BUILDS)[-3:] == [
    ("exos", "stpd-vlan-port"), ("ios", "port-bounce"), ("junos", "radius-target")]
assert cs.mcp_server__INSTRUCTIONS in mcp_server.INSTRUCTIONS
assert cs.mcp_server__CHANGESET_PREVIEW_DESCRIPTION in mcp_server.CHANGESET_PREVIEW_DESCRIPTION
assert registry._package(Family.CISCO).FAMILY is Family.CISCO
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.fixture
def dispatch(monkeypatch):
    from netops_admin import cli, mcp_server, plugin_host

    cs = registry.layer(Family.CISCO, "adapter.acli")
    host = object()
    converting = plugin_host.converting
    monkeypatch.setattr(plugin_host, "converting", lambda: converting(lambda: host))
    monkeypatch.setattr(plugin_host, "host", lambda: host)
    monkeypatch.setattr(plugin_host, "_FAMILY_OBJECTS", {})
    monkeypatch.setattr(plugin_host, "_XT_OBJECTS", dict(plugin_host._XT_OBJECTS))
    events = []

    def stub(name, **members):
        module = ModuleType("netops_core.plugins.cs." + name)
        vars(module).update(members)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        parent, _, attr = module.__name__.rpartition(".")
        if parent in sys.modules:
            monkeypatch.setattr(sys.modules[parent], attr, module, raising=False)
        return module

    def service(name, result):
        def run(*args, **kwargs):
            assert current_host(Role.ADMIN) is host and not on_role_side()
            events.append(name)
            return result
        return Mock(side_effect=run)

    def trace(obj, name, label=None):
        original = getattr(obj, name)

        def invoke(*args, **kwargs):
            events.append(label or name)
            return original(*args, **kwargs)
        monkeypatch.setattr(obj, name, invoke)

    for name in ("cli___main", "cli___operate", "cycle_modules", "mcp_server___cycle", "cycle_fallback",
                 "mcp_server__summary", "changeset_model__eligibility", "changeset_model__check_trunk_addition"):
        trace(cs, name)
    stub("plan.ios", PLATFORMS=("ios", "iosxe"))
    stub("plan.ios_services", TABLES={"ntp"})
    ios = stub("adapter.ios_cycle", TABLES={"port-bounce": "bounce", "poe-cycle": "power"})
    nxos = stub("adapter.exec_nxos", TABLES={"port-bounce": "bounce"})
    stub("adapter.family_cisco_cli", CYCLE_PLATFORMS=("ios", "iosxe", "nxos"),
         cycles=lambda platform, command: command in (nxos if platform == "nxos" else ios).TABLES,
         cycle_modules=lambda: {"nxos": nxos})
    for module in (cli, mcp_server):
        module._cycle_families.cache_clear()
    yield SimpleNamespace(cs=cs, ios=ios, nxos=nxos, events=events, service=service, trace=trace, stub=stub)
    for module in (cli, mcp_server):
        module._cycle_families.cache_clear()


def runtime_for(platform):
    config = SimpleNamespace(devices={"target": SimpleNamespace(platform=platform, name="target")}, lab_measurement=())
    return SimpleNamespace(config=config, audit=object(), store=Mock())


@pytest.mark.parametrize("platform,preview", [("ios", True), ("iosxe", False), ("nxos", True), ("nxos", False)])
def test_cli_cycle(dispatch, monkeypatch, platform, preview):
    from netops_admin import cli, config, plugin_host

    runtime = runtime_for(platform)
    args = SimpleNamespace(command="port-bounce", device="target", port="port", reason="reason", user_request="user",
                           request_id="request", endpoint_impact="impact", preview=preview, config=None,
                           expect_plan_sha256="approved")
    monkeypatch.setattr(config, "load_config", lambda path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda config: runtime)
    monkeypatch.setattr(cli, "_emit", lambda result: dispatch.events.append("emit"))
    dispatch.trace(plugin_host.family_layer("junos", "adapter.acli"), "cli__operate")
    dispatch.trace(cli.family_eos_cli, "cycles", "eos")
    dispatch.trace(cli.cli_fortinet, "cycles", "fortinet")
    dispatch.trace(cli.family_junos_cli, "cycles", "junos")
    dispatch.trace(dispatch.cs.cli__CYCLE_FAMILIES(), "cycles", "cisco")
    module = dispatch.nxos if platform == "nxos" else dispatch.ios
    module.request = dispatch.service("request", "cycle")
    module.preview = dispatch.service("preview", {"result": "ready"})
    module.apply = dispatch.service("apply", {"result": "confirmed"})
    assert cli._operate(args, lambda result: result) == 0
    assert dispatch.events == ["eos", "fortinet", "junos", "cisco", "cli__operate", "fortinet", "cli___operate",
                               "request", "preview" if preview else "apply", "emit"]
    module.request.assert_called_once_with("port-bounce", "target", "port", "reason", "user", "request", "impact")
    if preview:
        module.preview.assert_called_once_with(runtime, "target", "port-bounce", "cycle")
        module.apply.assert_not_called()
    else:
        module.apply.assert_called_once_with(runtime, "target", "port-bounce", "cycle", expected_plan_sha256="approved")
        module.preview.assert_not_called()


@pytest.mark.parametrize("platform", ["ios", "xe", "nxos"])
def test_backup_dispatch(dispatch, monkeypatch, platform):
    from netops_admin import cli, plugin_host

    dispatch.trace(plugin_host.family_layer("eos", "adapter.acli"), "cli__main")
    emitted = []

    def output(result):
        dispatch.events.append("emit")
        emitted.append(result)

    monkeypatch.setattr(cli, "_emit", output)
    backup = dispatch.stub("adapter.backup_" + platform, run=dispatch.service("run", {"retention_ok": False}),
                           status=dispatch.service("status", {"result": "missing"}),
                           unseal=dispatch.service("unseal", {"result": "ok"}))
    base = ["--host", "target", "--directory", "dir"]
    login = ["--login", "user", "--keep", "5"]
    args = ("target", 22, "user", "pin", Path("dir"), 5, None)
    if platform == "nxos":
        assert cli._main(["backup-nxos", *base, *login, "--ssh-host-key", "pin", "--status"]) == 0
        backup.run.assert_called_once_with(*args, status=True)
    else:
        assert cli._main(["backup-" + platform, *base, *login, "--ssh-sha256", "pin",
                          "--legacy-ssh", "rsa-sha1"]) == cli.EXIT_NOT_CONFIRMED
        backup.run.assert_called_once_with(*args, legacy="rsa-sha1")
        assert cli._main(["backup-" + platform + "-status", *base]) == cli.EXIT_NOT_CONFIRMED
        backup.status.assert_called_once_with("target", 22, Path("dir"))
    assert cli._main(["backup-unseal", "--platform", platform, "--input", "source", "--output", "file"]) == 0
    backup.unseal.assert_called_once_with(Path("source"), Path("file"))
    operations = ["run", "unseal"] if platform == "nxos" else ["run", "status", "unseal"]
    assert dispatch.events == [event for op in operations for event in ("cli__main", "cli___main", op, "emit")]
    assert emitted[-1] == {"result": "ok"}
    backup.unseal.side_effect = api.Rejected(["refused"], reason_codes=["backup_request_invalid"])
    assert cli._main(["backup-unseal", "--platform", platform, "--input", "source", "--output", "file"]) == cli.EXIT_REJECTED
    assert emitted[-1]["reason_codes"] == ["backup_request_invalid"]


def test_mcp_cycle_and_changeset(dispatch, monkeypatch):
    from netops_admin import mcp_server as mcp
    from netops_admin.changeset import model
    from netops_admin.errors import Rejected

    runtime = runtime_for("iosxe")
    device = runtime.config.devices["target"]
    dispatch.trace(mcp.family_eos_cli, "cycle_modules", "eos")
    dispatch.trace(mcp.family_junos_cli, "cycle_modules", "junos")
    assert mcp._cycle(runtime, {"device": "absent"}) == (None, None)
    assert not dispatch.events
    monkeypatch.setattr(model, "load_profiles", lambda: {})
    item = SimpleNamespace(op="update", table="ntp")
    with pytest.raises(Rejected) as refused:
        model.eligibility(runtime, device, item, 1)
    assert refused.value.reason_codes == ["changeset_step_not_returnable"]
    order = ["eos", "junos", "cycle_modules", "mcp_server___cycle"]
    assert dispatch.events == order + ["changeset_model__eligibility"]
    for platform, expected in (("ios", dispatch.ios), ("iosxe", dispatch.ios), ("nxos", dispatch.nxos)):
        dispatch.events.clear()
        device.platform = platform
        assert mcp._cycle(runtime, {"device": "target", "table": "bounce"}) == (expected, "port-bounce")
        assert dispatch.events == order
        summary = mcp.summary({"kind": "port-bounce", "plan": {"platform": platform}, "cycle": "done"})
        assert ("cycle" in summary) == (platform != "nxos")
        assert dispatch.events == order + ["mcp_server__summary"]
    device.platform = "exos"
    assert mcp._cycle(runtime, {"device": "target", "table": "port-bounce"}) == (mcp.exos_poe, "port-bounce")
    assert dispatch.events[-1] == "cycle_fallback"


def test_mcp_execution(dispatch, monkeypatch):
    from netops_admin import mcp_server as mcp

    runtime = runtime_for("ios")
    body = {"device": "target", "table": "bounce", "request_id": "id"}
    monkeypatch.setattr(mcp, "configured_runtime", lambda: runtime)
    monkeypatch.setattr(mcp, "parse_request", lambda data: "cycle")
    monkeypatch.setattr(mcp, "_approved", lambda *args: dispatch.events.append("approved"))
    monkeypatch.setattr(mcp, "_approval_issued", lambda *args: args[-1])
    dispatch.ios.preview = dispatch.service("preview", {"result": "ready"})
    dispatch.ios.apply = dispatch.service("apply", {"result": "confirmed", "plan": {"platform": "ios"}})
    assert mcp._admin_preview("target", body) == {"result": "ready"}
    assert mcp._admin_apply("target", body, "hash", None)["result"] == "confirmed"
    dispatch.ios.preview.assert_called_once_with(runtime, "target", "port-bounce", "cycle")
    dispatch.ios.apply.assert_called_once_with(runtime, "target", "port-bounce", "cycle", expected_plan_sha256="hash")
    assert dispatch.events == ["cycle_modules", "mcp_server___cycle", "preview", "cycle_modules",
                               "mcp_server___cycle", "approved", "apply", "mcp_server__summary"]


def test_trunk_order_and_refusal(dispatch, monkeypatch):
    from netops_admin.changeset import model
    from netops_admin.errors import Rejected

    def numbers(value):
        assert on_role_side()
        return {int(number) for number in value.split(",")}

    values = ModuleType("netops_admin.switch_values")
    values.vlan_numbers = Mock(side_effect=numbers)
    monkeypatch.setitem(sys.modules, values.__name__, values)
    before = {"mode": "trunk", "allowed-vlans": "1", "native-vlan": "1"}
    after = dict(before, **{"allowed-vlans": "1,2"})
    port = {"table": "vlan-membership", "key": "port", "op": "update", "predicted": {"before": before, "after": after}}
    plan = {"platform": "iosxe", "batch_steps": [{"table": "vlan", "op": "create", "key": "2"}, port]}
    model.check_trunk_addition(plan, "snapshot")
    assert values.vlan_numbers.call_args_list == [call("1,2"), call("1")]
    after["native-vlan"] = "2"
    with pytest.raises(Rejected) as error:
        model.check_trunk_addition(plan, "snapshot")
    assert error.value.reason_codes == ["action_unsupported"]
    after.update(before)
    values.vlan_numbers.reset_mock()
    model.check_trunk_addition(plan, "snapshot")
    values.vlan_numbers.assert_called_once_with("1")
    assert dispatch.events == ["changeset_model__check_trunk_addition"] * 3
