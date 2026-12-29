"""Cisco maintenance layers, their registry entries and Admin call boundaries."""

from importlib import import_module
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

import pytest


EXPORTS = {
    "backup_ios": "run status",
    "backup_nxos": "run",
    "backup_xe": "run status",
    "cisco_identity": "TABLES entries live_prechecks observe render rest_digest snapshot_after supports",
    "cisco_maintenance": "FEATURE OP upgrade_plan upgrade_request valid_upgrade_plan",
    "cisco_restore": "OP TABLE configuration_digest dispatch observe prepare read refused target valid_plan verified",
    "ios_cycle": "ONESHOT_DRIVER TABLES apply exos_poe preview recover_return request run",
    "ios_save": "KIND TIMEOUT UNREADABLE _lines after read valid_plan",
}
PREFIX = "netops_core.plugins.cs."


@pytest.mark.parametrize("case", ["layers", "import-first", "registry-first", "backups", "reads", "cycle"])
def test_isolated(case):
    subprocess.run([sys.executable, "-B", __file__, case], check=True, timeout=120)


def _dependency(path, **members):
    """Supply only dependencies absent from this checkout, inside the child."""
    name = path if path.startswith("netops_core.") else PREFIX + path
    if find_spec(name) is not None:
        return import_module(name)
    module = ModuleType(name)
    vars(module).update(members)
    sys.modules[name] = module
    return module


def _isolated():
    from netops_core import plugins

    assert not plugins._ROLES and "PACKAGES" not in vars(plugins)
    assert "cs" in plugins.PACKAGE_NAMES
    assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
    assert not [name for name in sys.modules if name.startswith("netops_core.plugins.")
                and name != PREFIX[:-1] and not name.startswith(PREFIX)]


def _import_order(import_first):
    from netops_core import registry
    from netops_core.api import Family

    for name in EXPORTS:
        path = PREFIX + "adapter." + name
        if import_first:
            direct = import_module(path)
        layer = registry.layer(Family.CISCO, "adapter." + name)
        if not import_first:
            direct = import_module(path)
        assert direct is layer is sys.modules[path]
        assert direct.__name__ == path
        member = EXPORTS[name].split()[-1]
        with patch.object(direct, member, object()) as value:
            assert getattr(layer, member) is value
        with patch.object(layer, member, object()) as value:
            assert getattr(direct, member) is value
    assert registry._package(Family.CISCO).FAMILY is Family.CISCO


def _backups(modules, host, ios):
    from netops_core import hostkey, ssh
    from netops_core.api import Rejected

    nxos = _dependency("identity.nxos_config", IDENTITY_MAX_BYTES=1024, version_identity=None, line_count=None)
    pin = "SHA256:" + "A" * 43
    directory = Path("archives")
    args = ("switch", 22, "reader", pin, directory, 2)
    body = b"!\nversion 15.2\nhostname switch\nend\n"
    for name in ("backup_ios", "backup_xe", "backup_nxos"):
        module = modules[name]
        backup = host.backup = Mock()
        backup.backup_destination.return_value = directory
        backup.save.return_value = ("artifact", True, False, b"sealed")
        backup.metrics.return_value = {"bytes": 6}
        backup.reject.side_effect = lambda code, text: Rejected([text], reason_codes=[code])
        digest = module.run(*args, None)["plan_sha256"]
        backup.backup_destination.assert_called_once_with(directory)
        backup.key.assert_not_called()
        with pytest.raises(Rejected) as refused:
            module.run(*args, "changed")
        assert refused.value.reason_codes == ["plan_changed"]
        backup.reject.assert_called_once_with("plan_changed", refused.value.reasons[0])
        backup.reset_mock()
        data = body
        options = {"magic": module.MAGIC}
        if name == "backup_nxos":
            data = b"!Command: show running-config\nversion 9\nhostname switch\ninterface Ethernet1\n"
            replies = [b"version", data, b"count"]
            options["verify_readback"] = True
        else:
            replies = [b"version", b"Building configuration...\nCurrent configuration : %d bytes\n" % len(body) + body]
            if name == "backup_ios":
                data = f"switch:22 {pin}\n".encode() + body
                options["read_previous"] = ANY
        with (patch.dict(os.environ, NETOPS_BACKUP_PASSWORD="fixture"),
              patch.object(hostkey, "scan"), patch.object(ssh, "run_command",
                  side_effect=[SimpleNamespace(rc=0, stdout=value) for value in replies]),
              patch.object(ios, "version", return_value=dict(xe=name == "backup_xe", version="15.2", image="image")),
              patch.object(ios, "refused", return_value=False),
              patch.object(nxos, "version_identity", return_value=("model", "build")),
              patch.object(nxos, "line_count", return_value=data.count(b"\n"))):
            result = module.run(*args, digest)
        assert result["result"] == "confirmed" and result["bytes"] == 6
        backup.key.assert_called_once_with()
        assert backup.backup_destination.call_args_list == [call(directory)] * 2
        backup.save.assert_called_once_with(directory, ANY, data, 2, backup.key.return_value, **options)
        backup.metrics.assert_called_once_with(b"sealed")
        if name == "backup_ios":
            backup.read_backup.return_value = data
            assert backup.save.call_args.kwargs["read_previous"]("previous") == body
            backup.read_backup.assert_called_once_with("previous", backup.key.return_value,
                                                       magic=module.MAGIC, maximum=module.MAX_BYTES + module.MAX_METADATA)


def _reads(modules, host, ios):
    from netops_core.api import Rejected

    _dependency("plan.cisco_routing", READ_ERROR=re.compile("^%"))
    _dependency("plan.ios_acl", LISTING_MARK="listing", MARK="acl")
    syntax = _dependency("netops_core.disclosure.secret_syntax_indented", Masker=None)
    save = modules["ios_save"]
    access = Mock()
    access.query_status.side_effect = host.access.AccessError("timeout")
    for reader, argument, code in ((modules["cisco_restore"], "show feature", "cisco_read_timeout"),
                                   (save, "firmware", save.TIMEOUT)):
        with pytest.raises(Rejected) as refused:
            reader.read(access, argument)
        assert refused.value.reason_codes == [code]
    assert access.query_status.call_args_list == [call("show feature"), call(save.STARTUP)]
    with (patch.object(ios, "refused", return_value=False),
          patch.object(ios, "load", return_value=SimpleNamespace(source_lines=[])),
          patch.object(syntax, "Masker") as masker):
        masker.return_value.open = False
        assert save._lines("running", "firmware", secrets=("fixture",)) == ([], [])
        masker.assert_called_once_with("ios", ("fixture",))


def _cycle(cycle, host, execution):
    from netops_core.api import Rejected

    assert cycle.exos_poe is host.poe
    assert cycle.cycle_seconds(cycle.BOUNCE) == 133
    assert cycle.cycle_seconds(cycle.POE) == 153
    assert host.poe.wait_reads.call_args_list == [call(10), call(20), call(10), call(30)]
    cycle.request(cycle.BOUNCE, "switch", "Gi1", "reason", "request", "id", "impact")
    host.request.parse_request.assert_called_once_with(json.dumps({
        "device": "switch", "table": "port-bounce", "op": "update", "key": "Gi1",
        "changes": {"admin-state": "disabled"}, "reason": "reason", "user_request": "request",
        "request_id": "id", "endpoint_impact": "impact",
    }).encode())
    driver = cycle.ONESHOT_DRIVER
    assert driver is cycle.ONESHOT_DRIVER
    host.oneshot.OffOn.assert_called_once_with(
        cycle._state, cycle._action_off, cycle._action_restored, cycle._action_ready, cycle._action_send,
        "Run the approved on step at the console to restore the port.",
        read_neighbors=execution.port_neighbors, read_link=cycle._action_link)
    cycle.oneshot_plan(SimpleNamespace(action=cycle.BOUNCE), "Gi1", {})
    off, on = [["configure terminal", "interface Gi1", line, "end"] for line in ("shutdown", "no shutdown")]
    host.oneshot.off_on_plan.assert_called_once_with(cycle.BOUNCE, off, on, pause=5, on_seconds=20)
    access = Mock()
    cycle._action_send(access, off, "spec")
    host.oneshot.send.assert_called_once_with(access, off, "spec", mutation_line=2)
    cycle._action_link(access, cycle.BOUNCE, "Gi1", {"status": "connected"})
    host.endpoint_neighbors.link_flag.assert_called_once_with("connected", ("connected",), ("notconnect", "disabled"))

    device = SimpleNamespace(platform="ios", name="switch", confirm_margin_seconds=20)
    runtime = Mock()
    runtime.config.devices = {"switch": device}
    runtime.monotonic.return_value = 0
    execute = host.execute
    execute.preview_plan.return_value = ({}, False)
    cycle.preview(runtime, "switch", cycle.BOUNCE, "request")
    execute.preview_plan.assert_called_once_with(runtime, "switch", "request", action=cycle.BOUNCE)
    execute.measured.assert_called_once_with(runtime, device, "request")
    execute.BudgetExhausted = type("BudgetExhausted", (Rejected,), {})
    execute.preview_plan.side_effect = execute.BudgetExhausted(["budget"])
    with pytest.raises(execute.BudgetExhausted):
        cycle.preview(runtime, "switch", cycle.BOUNCE, "request")
    execute.count_rejection.assert_not_called()
    with pytest.raises(Rejected):
        cycle.apply(runtime, "switch", cycle.BOUNCE, "request")
    execute.count_rejection.assert_called_once_with(runtime)
    cycle.apply(runtime, "switch", cycle.BOUNCE, "request", expected_plan_sha256="digest")
    execute.expected_plan.assert_called_once_with("request", "digest")
    execute.apply_counted.assert_called_once_with(runtime, "switch", "request",
                                                  expected_plan=execute.expected_plan.return_value, action=cycle.BOUNCE)
    adapter = Mock()
    adapter.before_write.return_value = None
    adapter.accounts_check.return_value = []
    access.snapshot.return_value = "original"
    plan = dict(key="Gi1", platform="ios", table=cycle.TABLES[cycle.BOUNCE],
                commands=off, inverse=on, cycle_state={"link": "connected"})
    record = dict(plan=plan, kind=cycle.BOUNCE, accounts=[], change_id="abcdefghijklmnop", audit_before={})
    deadline = execute.Deadline.return_value
    deadline.left.return_value = 120
    before = {"status": "connected"}
    deadline.read.side_effect = [before]
    host.engine.verify.return_value = {"result": "match"}
    cycle.run(runtime, adapter, access, record, plan, device, 140)
    execute.Deadline.assert_called_once_with(runtime, 140, cycle.TIME_LIMIT)
    deadline.tighten.assert_called_once_with(120, cycle.TIME_LIMIT)
    execute.spec.assert_called_once_with(record)
    execute.finish.assert_called_once_with(runtime, record, "rejected", host.poe.MARGIN_REASON,
                                           reason_code=host.poe.MARGIN_CODE)
    access.apply.assert_not_called()

    execute.reset_mock()
    host.engine.reset_mock()
    host.audit_gate.new_blocking.return_value = []
    host.audit_gate.rule_count.return_value = 1
    host.audit_gate.finding_count.return_value = 0
    host.audit_gate.unevaluated_note.return_value = ""
    deadline.read.side_effect = [before, "disabled", {"status": "disabled"}, "original", before]
    cycle.run(runtime, adapter, access, record, plan, device, 141)
    assert access.apply.call_args_list == [call(off, execute.spec.return_value), call(on, execute.spec.return_value)]
    runtime.sleep.assert_called_once_with(5)
    assert host.access.fresh_ssh_readback.call_args_list == [call(access)] * 2
    assert host.engine.verify.call_args_list == [call(plan, b"disabled", expect="after"),
                                                 call(plan, b"original", expect="before"),
                                                 call(plan, b"original", expect="before")]
    host.prediction.audited.assert_called_once_with("disabled", plan)
    audited = host.prediction.audited.return_value
    host.audit_gate.evaluate.assert_called_once_with("ios", audited, None, "port-bounce", {})
    host.audit_gate.check_policy.assert_called_once_with(plan, None, audited, {})
    host.audit_gate.new_blocking.assert_called_once_with("ios", {}, audited, "switch", None, "guard-abcdefghijkl-")
    host.audit_gate.rule_count.assert_called_once_with("ios")
    host.audit_gate.finding_count.assert_called_once_with({})
    host.audit_gate.unevaluated_note.assert_called_once_with({})
    assert [step.args[2] for step in execute.step.call_args_list] == [
        "port_before", "margin_checked", "change_start", "change_applied", "postcheck_passed", "audit_passed",
        "port_off_observed", "off_held", "port_enable_start", "port_enable_applied", "port_enable_verified",
        "port_on_observed", "confirm_start", "safeguard_confirmed"]
    execute.finish.assert_called_once_with(runtime, record, "confirmed", None)
    failure = OSError()
    deadline.read.side_effect = [before, failure]
    cycle.run(runtime, adapter, access, record, plan, device, 141)
    execute.error_detail.assert_called_once_with(plan, failure, "OSError")
    execute.settle_after_expiry.assert_called_once_with(runtime, access, record, plan, "postcheck unavailable",
                                                        141, failure=failure)


def _check(case):
    from netops_core import registry
    from netops_core.api import Family
    from netops_core.domain import Role
    from netops_core.host import converting_errors

    if case in ("import-first", "registry-first"):
        _import_order(case == "import-first")
        return
    modules = {name: registry.layer(Family.CISCO, "adapter." + name) for name in EXPORTS}
    _isolated()
    ios = _dependency("plan.ios", BOUNCE_TABLE="port-bounce", POE_CYCLE_TABLE="poe-cycle",
                      PLATFORMS=("ios", "iosxe"), version=None, refused=None, load=None)
    execution = _dependency("adapter.exec_ios", port_neighbors=Mock())
    host = Mock()
    host.access.AccessError = type("AccessError", (Exception,), {})
    host.poe = SimpleNamespace(MARGIN_REASON="margin", MARGIN_CODE="code", SAFEGUARD_PREFIX="guard-",
                               wait_reads=Mock(side_effect=lambda seconds: 1 + (seconds + 1) // 2))
    with converting_errors(lambda exc: exc, role=Role.ADMIN, host=lambda: host):
        if case == "layers":
            for name in ("cisco_accounts", "cisco_management_auth", "cisco_snmp_profile"):
                _dependency("plan." + name, TABLES=(name,))
            for name, members in EXPORTS.items():
                for member in members.split():
                    assert getattr(modules[name], member) is not None, (name, member)
            _isolated()
        elif case == "backups":
            _backups(modules, host, ios)
        elif case == "reads":
            _reads(modules, host, ios)
        else:
            assert case == "cycle"
            _cycle(modules["ios_cycle"], host, execution)


if __name__ == "__main__":
    _check(sys.argv[1])
